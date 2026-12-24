import 'dart:collection';
import 'dart:typed_data';

import 'package:collection/collection.dart'
    show IterableExtension, ListEquality;
import 'package:kdbx/src/crypto/protected_value.dart';
import 'package:kdbx/src/internal/content_hash.dart';
import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_binary.dart';
import 'package:kdbx/src/kdbx_consts.dart';
import 'package:kdbx/src/kdbx_custom_data.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_file.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_group.dart';
import 'package:kdbx/src/kdbx_merge_events.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:kdbx/src/utils/sequence.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;
import 'package:quiver/check.dart';
import 'package:xml/xml.dart';

final _logger = Logger('kdbx.kdbx_entry');

class KdbxKeyCommon {
  static const KEY_TITLE = 'Title';
  static const KEY_URL = 'URL';
  static const KEY_USER_NAME = 'UserName';
  static const KEY_PASSWORD = 'Password';
  static const KEY_OTP = 'OTPAuth';

  static const KdbxKey TITLE = KdbxKey._(KEY_TITLE, 'title');
  static const KdbxKey URL = KdbxKey._(KEY_URL, 'url');
  static const KdbxKey USER_NAME = KdbxKey._(KEY_USER_NAME, 'username');
  static const KdbxKey PASSWORD = KdbxKey._(KEY_PASSWORD, 'password');
  static const KdbxKey OTP = KdbxKey._(KEY_OTP, 'otpauth');

  static const List<KdbxKey> all = [
    TITLE,
    URL,
    USER_NAME,
    PASSWORD,
    OTP,
  ];
}

// this is called during initialization of [KdbxFormat] to make sure there are
// no typos in the constant declared above.
bool kdbxKeyCommonAssertConsistency() {
  assert(
    (() {
      for (final key in KdbxKeyCommon.all) {
        assert(key.key.toLowerCase() == key._canonicalKey);
      }
      return true;
    })(),
  );
  return true;
}

/// Represents a case insensitive (but case preserving) key.
class KdbxKey {
  KdbxKey(this.key) : _canonicalKey = key.toLowerCase();
  const KdbxKey._(this.key, this._canonicalKey);

  final String key;
  final String _canonicalKey;

  @override
  bool operator ==(Object other) =>
      other is KdbxKey && _canonicalKey == other._canonicalKey;

  @override
  int get hashCode => _canonicalKey.hashCode;

  @override
  String toString() {
    return 'KdbxKey{key: $key}';
  }
}

extension KdbxEntryInternal on KdbxEntry {
  KdbxEntry cloneInto(KdbxGroup otherGroup, {bool toHistoryEntry = false}) =>
      KdbxEntry.create(
          otherGroup.file,
          otherGroup,
          isHistoryEntry: toHistoryEntry,
        )
        ..forceSetUuid(uuid)
        ..let(toHistoryEntry ? (x) => null : otherGroup.addEntry)
        // Adopting, so that the copy keeps our times and a later edit of it
        // is stamped after the version it was copied from.
        ..let(
          (copy) => copy.modifyAdoptingMergedChange(
            () => copy._overwriteFrom(
              OverwriteContext.noop,
              this,
              includeHistory: !toHistoryEntry,
            ),
          ),
        )
        // An entry copied in by a merge is new, hence dirty, but holds
        // another device's state, not an unsaved edit: the same as a state a
        // merge takes over, see [KdbxEntry.merge]. So a later merge must not
        // treat it as the user's work, and a local edit before the next save
        // keeps it as a revision.
        .._revisionPending = !toHistoryEntry
        // And the device it was copied from holds it, so removing it here has
        // to be announced to them with a deletion record, however new and
        // unsaved the copy is.
        ..markKnownOutsideThisSession();

  /// Folds [other] - a second live entry which wrongly carries this entry's
  /// uuid - and its history into this entry's history. Revisions this entry
  /// already knows about (same last modification time and content) are
  /// skipped, the same way [KdbxEntry.merge] decides it.
  ///
  /// [other] itself is left alone; removing it from its group is the caller's
  /// job, see [KdbxDao.mergeDuplicateUuidEntries].
  ///
  /// Appends outside [modify], the way [KdbxEntry.merge] copies history: this
  /// entry's own fields do not change, so it must not collect a history
  /// snapshot of its current state from [onBeforeModify], and - the part that
  /// matters - must not have its lastModificationTime moved to now by
  /// [KdbxObject.onAfterAnyModify], which would make a repaired entry win
  /// every later merge against genuinely newer content on another device. The
  /// file still ends up dirty, from the caller removing [other] from its
  /// group.
  void absorbDuplicate(KdbxEntry other) {
    for (final revision in [...other.history, other]) {
      if (KdbxEntry._findHistoryEntry(history, revision) != null) {
        continue;
      }
      history.add(
        revision.cloneInto(parent!, toHistoryEntry: true)
          .._exemptFromMaintenance = true,
      );
    }
  }

  List<KdbxSubNode<dynamic>> get _overwriteNodes => [
    ...objectNodes,
    foregroundColor,
    backgroundColor,
    overrideURL,
    tags,
  ];

  void _overwriteFrom(
    OverwriteContext overwriteContext,
    KdbxEntry other, {
    bool includeHistory = false,
    bool copyLocationChanged = true,
  }) {
    // we only support overwriting history, if it is empty.
    checkArgument(
      !includeHistory || history.isEmpty,
      message: 'We can only overwrite with history, if local history is empty.',
    );
    assertSameUuid(other, 'overwrite');
    overwriteSubNodesFrom(
      overwriteContext,
      other,
      _overwriteNodes,
      other._overwriteNodes,
    );
    // overwrite all strings
    final stringsDiff = _diffMap(_strings, other._strings);
    if (stringsDiff.isNotEmpty) {
      overwriteContext.trackChange(
        this,
        node: 'strings',
        debug: 'changed: ${stringsDiff.join(',')}',
      );
    }
    _strings.clear();
    _strings.addAll(other._strings);
    // overwrite all binaries
    final newBinaries = other._binaries.map(
      (key, value) => MapEntry(
        key,
        ctx.findBinaryByValue(value) ??
            (value..let((that) => ctx.addBinary(that))),
      ),
    );
    _binaries.clear();
    _binaries.addAll(newBinaries);
    customData.overwriteFrom(other.customData);
    times.overwriteFrom(
      other.times,
      copyLocationChanged: copyLocationChanged,
    );
    if (copyLocationChanged) {
      internalAdoptPreviousParent(other.internalPreviousParent);
    }
    if (includeHistory) {
      for (final historyEntry in other.history) {
        history.add(historyEntry.cloneInto(parent!, toHistoryEntry: true));
      }
    }
  }

  List<String> _diffMap(Map<Object, Object?> a, Map<Object, Object?> b) {
    final keys = {...a.keys, ...b.keys};
    final ret = <String>[];
    for (final key in keys) {
      if (a[key] != b[key]) {
        ret.add(key.toString());
      }
    }
    return ret;
  }
}

class KdbxEntry extends KdbxObject {
  /// Creates a new entry in the given parent group.
  /// callers are still responsible for calling [parent.addEntry(..)]!
  ///
  /// FIXME: this makes no sense, we should automatically attach this to the parent.
  KdbxEntry.create(
    KdbxFile file,
    KdbxGroup parent, {
    this.isHistoryEntry = false,
  }) : _history = [],
       _customData = KdbxCustomData.create(),
       super.create(file.ctx, file, 'Entry', parent) {
    customData.entry = this;
    icon.set(KdbxIcon.Key);
  }

  KdbxEntry.read(
    KdbxReadWriteContext ctx,
    KdbxGroup? parent,
    XmlElement node, {
    this.isHistoryEntry = false,
  }) : _history = [],
       _customData =
           node
               .singleElement(KdbxXml.NODE_CUSTOM_DATA)
               ?.let((e) => KdbxCustomData.read(e)) ??
           KdbxCustomData.create(),
       super.read(ctx, parent, node) {
    customData.entry = this;
    _strings.addEntries(
      node.findElements(KdbxXml.NODE_STRING).map((el) {
        final key = KdbxKey(el.findElements(KdbxXml.NODE_KEY).single.text);
        final valueNode = el.findElements(KdbxXml.NODE_VALUE).single;
        if (valueNode.getAttribute(KdbxXml.ATTR_PROTECTED)?.toLowerCase() ==
            'true') {
          return MapEntry(key, KdbxFile.protectedValueForNode(valueNode));
        } else {
          return MapEntry(key, PlainValue(valueNode.text));
        }
      }),
    );
    _binaries.addEntries(
      node.findElements(KdbxXml.NODE_BINARY).map((el) {
        final key = KdbxKey(el.findElements(KdbxXml.NODE_KEY).single.text);
        final valueNode = el.findElements(KdbxXml.NODE_VALUE).single;
        final ref = valueNode.getAttribute(KdbxXml.ATTR_REF);
        if (ref != null) {
          final refId = int.parse(ref);
          final binary = ctx.binaryById(refId);
          if (binary == null) {
            throw KdbxCorruptedFileException(
              'Unable to find binary with id $refId',
            );
          }
          return MapEntry(key, binary);
        }

        return MapEntry(
          key,
          KdbxBinary.readBinaryXml(valueNode, isInline: true),
        );
      }),
    );
    history.addAll(
      node
              .findElements(KdbxXml.NODE_HISTORY)
              .singleOrNull
              ?.findElements('Entry')
              .map(
                (entry) =>
                    KdbxEntry.read(ctx, parent, entry, isHistoryEntry: true),
              )
              .toList() ??
          [],
    );
  }

  final bool isHistoryEntry;

  List<KdbxEntry> get history => _history;
  List<KdbxEntry> _history;

  ColorNode get foregroundColor => ColorNode(this, 'ForegroundColor');
  ColorNode get backgroundColor => ColorNode(this, 'BackgroundColor');
  StringNode get overrideURL => StringNode(this, 'OverrideURL');
  StringNode get tags => StringNode(this, KdbxXml.NODE_TAGS);

  /// Whether programs should rate the quality of the password. On unless
  /// turned off, and then the file will be written as kdbx 4.1, unless it is
  /// 3.1.
  bool get qualityCheck =>
      !node.findElements(KdbxXml.NODE_QUALITY_CHECK).any(XmlUtils.isFalse);

  set qualityCheck(bool value) {
    if (qualityCheck == value) {
      return;
    }
    final element = BooleanNode(this, KdbxXml.NODE_QUALITY_CHECK);
    // Never empty, which KeePassXC takes for off.
    if (value) {
      element.remove();
    } else {
      modify(() {
        element.remove();
        element.set(false);
      });
    }
  }

  KdbxCustomData get customData => _customData;
  KdbxCustomData _customData;

  @internal
  void internalRefreshEntry(KdbxEntry source) {
    _strings = source._strings;
    _binaries = source._binaries;
    _history = source.history;
    _customData.entry = null;
    _customData = source.customData..entry = this;
    _revisionPending = false;
  }

  @override
  set file(KdbxFile file) {
    super.file = file;
    // TODO this looks like some weird workaround, get rid of the
    // `file` reference.
    for (final historyEntry in history) {
      historyEntry.file = file;
    }
  }

  /// Whether a structural change made us dirty without recording a revision,
  /// so the next real modification still has to record one. [onBeforeModify]
  /// is only called while we are clean, so without this the move would
  /// swallow the revision belonging to the change which follows it.
  bool _revisionPending = false;

  @override
  void Function() captureMergeState() {
    final restore = super.captureMergeState();
    final strings = Map.of(_strings);
    final binaries = Map.of(_binaries);
    final revisions = history.toList();
    final pending = _revisionPending;
    return () {
      restore();
      _strings
        ..clear()
        ..addAll(strings);
      _binaries
        ..clear()
        ..addAll(binaries);
      history
        ..clear()
        ..addAll(revisions);
      _revisionPending = pending;
    };
  }

  @override
  RET modify<RET>(RET Function() modify) {
    // before the revision below, which a refused change must not leave.
    checkNotRemovedByMerge();
    // only while we are dirty: once we are clean again [onBeforeModify]
    // records the revision itself.
    if (_revisionPending &&
        isDirty &&
        !isInStructuralChange &&
        !isAdoptingMergedChange) {
      _recordRevision();
    }
    return super.modify(modify);
  }

  @override
  bool clean(TimeSequence savedAt) {
    final cleaned = super.clean(savedAt);
    if (cleaned) {
      // the saved state is the new baseline, so there is no revision left
      // to catch up on.
      _revisionPending = false;
      // and what was spared from the limits is on disk now, which is the
      // window [_exemptFromMaintenance] exists for. Held any longer, a copy
      // that stays open would keep a revision the other copy prunes, and the
      // two would trade it back and forth on every sync.
      for (final revision in history) {
        revision._exemptFromMaintenance = false;
      }
    }
    return cleaned;
  }

  @override
  void onBeforeModify() {
    super.onBeforeModify();
    if (isInStructuralChange) {
      // moving an entry does not change it, so it must not create a new
      // revision — but the next change still needs one.
      _revisionPending = true;
      return;
    }
    if (isAdoptingMergedChange) {
      // [merge] has already recorded the state it is about to overwrite.
      return;
    }
    _recordRevision();
  }

  void _recordRevision() {
    internalBeforeMergeWrite();
    _revisionPending = false;
    history.add(
      KdbxEntry.read(
        ctx,
        parent,
        toXml(),
        isHistoryEntry: true,
      )..file = file,
    );
    _maintainHistory(history);
  }

  /// Set on a revision the history limits must not reclaim.
  ///
  /// Two things set it, for the same reason: the content is the last copy of
  /// itself.
  ///
  /// [merge] sets it on the revision of an unsaved local edit it overwrites.
  /// The other copy's revisions arrive in the same merge, and when they are
  /// newer the end-of-merge prune would evict the local edit first, leaving
  /// it nowhere at all. Only an unsaved edit: a saved state is on disk
  /// already, and one the other copy lacks is usually one it pruned itself.
  ///
  /// [absorbDuplicate] sets it on what it folds in: the repair records no
  /// [KdbxDeletedObject] and does not travel, so nothing else anywhere holds
  /// that content, and it is stamped older than the survivor's own
  /// revisions, which makes it exactly what [_removeOldestHistoryEntry]
  /// would reach for first. Without this, a repair would announce that it
  /// kept the content and the user's next unrelated edit would delete it.
  ///
  /// It holds against every limit, `HistoryMaxItems` of zero included, so a
  /// database configured to keep no history still gets that one revision
  /// written once. Against `HistoryMaxSize` it also stops the pruning of
  /// everything else once the spared revisions alone are over the limit,
  /// since removing the rest could not meet it.
  ///
  /// [clean] clears it, so it lasts until the save that persists it: the
  /// window this closes is between the repair or merge and that save, which
  /// is where the content existed nowhere else. Held beyond that, a copy
  /// which stays open would keep a revision the other copy prunes, and the
  /// two would trade it back and forth on every sync. Both callers leave the
  /// entry dirty so that save does clear it: a merge's entry is dirty by
  /// definition, and [KdbxDao.mergeDuplicateUuidEntries] dirties the survivor
  /// itself, since the fold appends outside [modify] to leave the
  /// modification time alone and would otherwise leave it clean. An exemption
  /// which outlived its save would be worse than never sparing the revision:
  /// once the spared ones reach the limit they are the only thing pruning may
  /// not take, so it starts evicting the revisions the user makes afterwards
  /// instead, and they keep none of their own history.
  bool _exemptFromMaintenance = false;

  // An earlier merge or duplicate repair can leave the only copy of a
  // local edit in history until the next successful save.
  @override
  bool get hasUnsavedLocalData =>
      super.hasUnsavedLocalData ||
      history.any((revision) => revision._exemptFromMaintenance);

  /// Set only while [merge] is copying incoming changes in, so that the
  /// revision that takes does not prune before both histories have been
  /// brought together. [merge] prunes once at the end instead.
  ///
  /// This is KeePass's `CreateBackup(null)`: it passes no database precisely
  /// so that `MaintainBackups` does not run yet, with the comment "Maintain
  /// at end".
  ///
  /// Does not need to be reentrant: [merge] handles one entry at a time and
  /// the `modify` it wraps is synchronous.
  bool _isMerging = false;

  /// Drops the oldest revisions until this entry is inside the limits the
  /// database itself declares.
  ///
  /// For an edit, [revisions] is the live history. For a merge, it is the
  /// proposed union, so pruning can happen before copying any revisions.
  ///
  /// Called from [_recordRevision] — so from every path that takes a
  /// revision, including the catch-up one a structural change defers — and
  /// from the end of [merge]. That is where KeePass prunes too: its
  /// `PwEntry.MaintainBackups` runs from `CreateBackup` and from `MergeIn`,
  /// and nothing in KeePass prunes on save.
  ///
  /// What that placement is meant to buy: a database already past its limits
  /// keeps every revision of every entry nobody touches. Pruning on save
  /// would rewrite the whole database the first time a version that does this
  /// opened it — and since [KdbxMeta.create] has always written a limit into
  /// every new file, that is every database this package ever made.
  ///
  /// [merge] defers it rather than skipping it, via [_isMerging], and prunes
  /// once at the end — and only when the merge actually grew [history].
  ///
  /// Both halves of that matter, and for unrelated reasons.
  ///
  /// *Once at the end*, because pruning as the merge goes does not even hold
  /// the limit it was drawn for. It trims this copy before the loop that
  /// imports the other copy's revisions, and that loop matches by
  /// `lastModificationTime`, so a revision just pruned is no longer there to
  /// match and comes straight back from the other side. The entry ends up over
  /// the limit anyway: the test for this watches it reach four revisions
  /// against a limit of two.
  ///
  /// What the early prune is *not* is more destructive. It keeps a superset of
  /// what pruning at the end keeps, and the proof needs both of these legs: a
  /// surviving revision of *this* copy is among this copy's own newest N (and
  /// so survives a prune that only ever sees this copy), while a surviving
  /// revision of the *other* copy is re-added by the import loop regardless.
  /// Drop either leg and it does not hold — in particular it is not true that
  /// everything in the union's newest N is in this copy's newest N, since the
  /// union contains revisions this copy never had. So pruning at the end
  /// deletes at least as much, and strictly more whenever the re-imports would
  /// have put the entry back over the limit. The superset property is also
  /// modulo ties: the import loop matches on an instant, so a pruned revision
  /// sharing its `lastModificationTime` with a surviving one is not re-added.
  ///
  /// What pruning at the end buys, then, is not revisions — it is that the
  /// limit actually holds afterwards, and that survival is decided by date
  /// rather than by which file a revision happened to arrive in. KeePass
  /// orders it the same way: `MergeIn` calls `CreateBackup(null)` per entry,
  /// unions both histories in `MergeEntryHistory`, and ends with a single
  /// `MaintainBackups()`.
  ///
  /// *Only when the merge grew [history]*, because `KdbxGroup._mergeSubObjects`
  /// calls [merge] for every entry the other copy also has — which in an
  /// ordinary sync is every entry in the database. Pruning unconditionally
  /// would therefore trim an entry that is identical on both sides and that
  /// nobody has edited, purely because a sync happened, which is the mass
  /// rewrite this whole placement exists to avoid.
  ///
  /// Growth rather than "the merge changed the entry" because the two come
  /// apart: a merge that only takes over the other copy's move changes where
  /// the entry lives, through [modifyStructural], without adding a revision,
  /// and must not prune an entry whose history it never touched. The
  /// incoming-changes branch always grows the history, since it keeps the
  /// state it overwrites even when that state is an unsaved edit.
  ///
  /// KeePass does prune database-wide: its `MaintainBackups()` covers every
  /// entry, and `KdbxFile.Read.cs`'s `CommonCleanUpRead` runs it on every open
  /// as well, so that a file written by an application which ignored the limits
  /// cannot stay over them. Note what that open-time call does *not* do,
  /// though — it is annotated `// Don't mark database as modified`, so it
  /// trims in memory and the file is only rewritten if something else dirties
  /// it. We prune only what the merge itself grew, and we do persist that.
  ///
  /// What reaches here is a modification of the entry's own data, and only
  /// that. A move is not one: it goes through [modifyStructural], which
  /// records no revision, so there is nothing to maintain. That matters most
  /// for `KdbxDao.deleteEntry`, which is a move to the recycle bin — sending
  /// an entry to the trash used to prune its history on the way, costing
  /// exactly the history someone would want if they restored it. KeePass
  /// never did that, since `MaintainBackups` runs only from `CreateBackup`,
  /// and now neither do we.
  ///
  /// [KdbxMeta.historyMaxItems] and [KdbxMeta.historyMaxSize] are read from
  /// the file rather than from a constant, and honoured as KeePass defines
  /// them: negative means unlimited, zero means keep nothing. A limit the file
  /// does not declare at all is treated as unlimited — deleting revisions a
  /// database never asked us to bound is not ours to do. That last part is a
  /// deviation: KeePass, KeePassXC and KeePassDX all substitute their own
  /// defaults for an absent limit, so a file written by something that omits
  /// the elements is bounded there and unbounded here. [KdbxMeta.create]
  /// writes 20 items and 10 MiB into every new file, but those are this
  /// package's own defaults, not KeePass's, which are 10 items and 6 MiB.
  void _maintainHistory(List<KdbxEntry> revisions) {
    if (_isMerging) {
      return;
    }
    final meta = file.body.meta;

    final maxItems = meta.historyMaxItems.get();
    if (maxItems != null && maxItems >= 0) {
      while (revisions.length > maxItems) {
        if (_removeOldestHistoryEntry(revisions) == null) {
          break;
        }
      }
    }

    final maxSize = meta.historyMaxSize.get();
    if (maxSize != null && maxSize >= 0) {
      // Re-measured after every removal rather than summed once up front,
      // because [_historySize] charges a shared attachment once: dropping one
      // revision changes what the rest cost. KeePass's `MaintainBackups`
      // re-sums the same way.
      while (revisions.isNotEmpty && _historySize(revisions) > maxSize) {
        // What is spared counts against the limit too, and when it alone is
        // over it nothing removable can bring the history under; removing
        // the rest anyway would only destroy revisions for nothing.
        if (_historySize(revisions, exemptOnly: true) > maxSize) {
          break;
        }
        if (_removeOldestHistoryEntry(revisions) == null) {
          break;
        }
      }
    }
  }

  // Only local revisions are protected until our next save. A peer can
  // supply a still-open file with its own pending edits.
  bool _isExempt(KdbxEntry revision) =>
      revision._exemptFromMaintenance && history.contains(revision);

  /// Removes and returns the revision modified longest ago.
  ///
  /// Oldest by [KdbxTimes.lastModificationTime] rather than by position, like
  /// KeePass's `RemoveOldestBackup`: [merge] appends revisions it found in
  /// another copy of the file, so list order is not chronological. Ties go to
  /// the lower content hash, and between identical revisions to the lowest
  /// index. Not to the index alone, because two copies hold the revisions of
  /// one second in different orders - each its own first - so they would
  /// prune different ones, and trade them back and forth on every merge.
  ///
  /// "Oldest" is therefore only as right as the clock of whatever wrote the
  /// file. A revision dated in the future outlives every real one, and an
  /// entry another program dated in the past loses the snapshot just taken,
  /// since that snapshot carries the entry's own time. KeePass has both
  /// properties, and clamping to avoid them would change which revision is
  /// deleted on a correct clock too, so this matches KeePass; the first is
  /// pinned by a test, so a later change to clamp after all has to say so
  /// out loud. This package no longer produces the second itself: an edit
  /// here is stamped after the version it replaces even when the clock has
  /// gone backwards, see [KdbxTimes.modifiedNow].
  ///
  /// Returns null when there is nothing it may remove — [history] is empty,
  /// or everything left in it is [_exemptFromMaintenance]. Callers must stop
  /// on null rather than loop, since the limit then simply cannot be met.
  KdbxEntry? _removeOldestHistoryEntry(List<KdbxEntry> revisions) {
    var oldestIndex = -1;
    DateTime? oldest;
    for (var i = 0; i < revisions.length; i++) {
      if (_isExempt(revisions[i])) {
        continue;
      }
      final candidate = _modifiedAtOrMinDate(revisions[i]);
      if (oldest == null ||
          candidate.isBefore(oldest) ||
          (candidate == oldest &&
              compareContentHashes(
                    revisions[i]._contentHash,
                    revisions[oldestIndex]._contentHash,
                  ) <
                  0)) {
        oldestIndex = i;
        oldest = candidate;
      }
    }
    if (oldestIndex < 0) {
      return null;
    }
    return revisions.removeAt(oldestIndex);
  }

  /// A revision that records no modification time counts as the oldest there
  /// is.
  ///
  /// [KdbxTimes.read] backfills that field, so a file read through this
  /// package never reaches this fallback. It is here because the obvious
  /// null handling — skip the null, keep looking — makes a run of untimed
  /// revisions select the *newest* one instead, and this is the code path
  /// that deletes the user's data.
  ///
  /// [DateTimeUtcNode.minDate] is the same substitution
  /// [DateTimeUtcNode.isAfter] already makes, so "missing means oldest" is
  /// this package's existing convention rather than a rule invented here.
  static DateTime _modifiedAtOrMinDate(KdbxEntry revision) =>
      revision.times.lastModificationTime.get() ?? DateTimeUtcNode.minDate;

  /// Roughly what this entry's history costs, for
  /// [KdbxMeta.historyMaxSize].
  ///
  /// Each distinct attachment is counted once, and the count is seeded with
  /// the attachments the live entry still holds, so those are free. The
  /// file's binary pool keeps one copy of each [KdbxBinary] and a revision
  /// taken by [onBeforeModify] round-trips through
  /// `KdbxReadWriteContext.binaryById`, which hands back the same object — so
  /// twenty revisions of an unchanged attachment are twenty references to one
  /// set of bytes.
  ///
  /// This is a deliberate departure from both reference implementations as
  /// they stand today. KeePass's `GetSize` bills every revision the full
  /// length of its attachments, which suits its own model but here would
  /// charge a 3 MiB PDF twenty times against a 10 MiB limit and discard
  /// eighteen revisions to free nothing whatsoever. KeePassXC did de-duplicate
  /// exactly this way, seeded from the current entry, up to 2.2.x; the
  /// subtraction was dropped by 2.4 and current versions bill per revision as
  /// KeePass does. So the precedent is real but historical, and the reason to
  /// keep it is the pool, not the company.
  ///
  /// Two consequences worth knowing, because the number this produces no
  /// longer resembles either implementation. The seed is per entry while the
  /// pool is per file, so two entries sharing one [KdbxBinary] are each
  /// charged for it and pruning one frees nothing (KeePassXC 2.2.x had the
  /// same limitation). And while an attachment is still attached it is free,
  /// which makes the limit effectively a bound on string bytes — the 10 MiB
  /// default will essentially never fire for an ordinary entry.
  ///
  /// With [exemptOnly], only the revisions [_exemptFromMaintenance] spares.
  int _historySize(List<KdbxEntry> revisions, {bool exemptOnly = false}) {
    // Keyed by value rather than identity: an *inline* binary is rebuilt by
    // `KdbxEntry.read` for every snapshot, so identity would bill each
    // revision the full attachment again — the exact thing this avoids for
    // pooled ones. [KdbxBinary.valueHashCode] is memoized.
    final counted = HashSet<KdbxBinary>(
      equals: (a, b) => a.valueEqual(b),
      hashCode: (binary) => binary.valueHashCode,
    )..addAll(_binaries.values);
    var size = 0;
    for (final revision in revisions) {
      if (exemptOnly && !_isExempt(revision)) {
        continue;
      }
      size += revision._approximateSize(counted);
    }
    return size;
  }

  /// Roughly what this revision adds on top of [counted], whose members it
  /// adds its own attachments to.
  ///
  /// An approximation, and one that cannot be anything else: the two
  /// reference implementations disagree. KeePass's `GetSize` estimates
  /// in-process memory — fixed per-field overheads, characters counted twice
  /// for UTF-16 — while KeePassXC sums attribute, attachment and custom-data
  /// sizes. Neither is the serialized length. This counts string keys and
  /// values plus the bytes of every attachment not already counted, which is
  /// what actually makes a database large.
  ///
  /// Does not serialize to measure, for cost rather than for safety:
  /// [onBeforeModify] already serializes the whole entry once per edit, and
  /// doing it again per revision per removal would be the expensive part of
  /// saving.
  ///
  /// A [ProtectedValue] is measured without decrypting it to a `String`.
  /// Dart strings are immutable, so `getText()` on every revision's password
  /// at every edit would leave copies of them around for the garbage
  /// collector to deal with, which is the thing [ProtectedValue] exists to
  /// avoid. The byte count is what this needs, and the masked buffer is
  /// already the right length. That does mean protected values are counted in
  /// UTF-8 bytes and plain ones in UTF-16 code units — immaterial in an
  /// approximation that does not match either reference implementation
  /// anyway.
  int _approximateSize(Set<KdbxBinary> counted) {
    var size = 0;
    for (final string in _strings.entries) {
      final value = string.value;
      size +=
          string.key.key.length +
          (value is ProtectedValue
              ? value.valueLength
              : (value?.getText()?.length ?? 0));
    }
    for (final binary in _binaries.values) {
      if (counted.add(binary)) {
        size += binary.value.length;
      }
    }
    return size;
  }

  @override
  XmlElement toXml() {
    final el = super.toXml()..replaceSingle(customData.toXml());
    XmlUtils.removeChildrenByName(el, KdbxXml.NODE_STRING);
    XmlUtils.removeChildrenByName(el, KdbxXml.NODE_HISTORY);
    XmlUtils.removeChildrenByName(el, KdbxXml.NODE_BINARY);
    el.children.addAll(
      stringEntries.map((stringEntry) {
        final value = XmlElement(XmlName(KdbxXml.NODE_VALUE));
        if (stringEntry.value is ProtectedValue) {
          value.attributes.add(
            XmlAttribute(XmlName(KdbxXml.ATTR_PROTECTED), KdbxXml.VALUE_TRUE),
          );
          KdbxFile.setProtectedValueForNode(
            value,
            stringEntry.value as ProtectedValue?,
          );
        } else if (stringEntry.value is StringValue) {
          value.children.add(XmlText(stringEntry.value!.getText()!));
        }
        return XmlElement(XmlName(KdbxXml.NODE_STRING))
          ..children.addAll([
            XmlElement(XmlName(KdbxXml.NODE_KEY))
              ..children.add(XmlText(stringEntry.key.key)),
            value,
          ]);
      }),
    );
    el.children.addAll(
      binaryEntries.map((binaryEntry) {
        final key = binaryEntry.key;
        final binary = binaryEntry.value;
        final value = XmlElement(XmlName(KdbxXml.NODE_VALUE));
        if (binary.isInline) {
          binary.saveToXml(value);
        } else {
          final binaryIndex = ctx.findBinaryId(binary);
          value.addAttribute(KdbxXml.ATTR_REF, binaryIndex.toString());
        }
        return XmlElement(XmlName(KdbxXml.NODE_BINARY))
          ..children.addAll([
            XmlElement(XmlName(KdbxXml.NODE_KEY))
              ..children.add(XmlText(key.key)),
            value,
          ]);
      }),
    );
    if (!isHistoryEntry) {
      el.children.add(
        XmlElement(XmlName(KdbxXml.NODE_HISTORY))
          ..children.addAll(history.map((e) => e.toXml())),
      );
    }
    return el;
  }

  Map<KdbxKey, StringValue?> _strings = {};

  Map<KdbxKey, KdbxBinary> _binaries = {};

  Iterable<MapEntry<KdbxKey, KdbxBinary>> get binaryEntries =>
      _binaries.entries;

  KdbxBinary? getBinary(KdbxKey key) => _binaries[key];

  //  Map<KdbxKey, StringValue> get strings => UnmodifiableMapView(_strings);

  Iterable<MapEntry<KdbxKey, StringValue?>> get stringEntries =>
      _strings.entries;

  StringValue? getString(KdbxKey key) => _strings[key];

  void setString(KdbxKey key, StringValue? value) {
    if (_strings[key] == value) {
      _logger.finest('Value did not change for $key');
      return;
    }
    modify(() {
      if (value == null) {
        _strings.remove(key);
      } else {
        _strings[key] = value;
      }
    });
  }

  /// Reorders the string fields to match [order].
  ///
  /// Fields named in [order] come first, in that sequence; every other
  /// field follows in its current relative order. Unknown keys are
  /// ignored and duplicates count once, with their stored spelling kept.
  /// All values, including protected and null ones, are preserved as
  /// they are. The whole reorder is a single modification, and an
  /// [order] which already matches changes (and dirties) nothing.
  void reorderStrings(Iterable<KdbxKey> order) {
    final remaining = Map<KdbxKey, StringValue?>.of(_strings);
    final reordered = <KdbxKey, StringValue?>{};
    for (final key in order) {
      final stored = remaining.entries.firstWhereOrNull(
        (entry) => entry.key == key,
      );
      if (stored != null) {
        reordered[stored.key] = remaining.remove(stored.key);
      }
    }
    reordered.addAll(remaining);
    if (ListEquality<String>().equals(
      reordered.keys.map((key) => key.key).toList(),
      _strings.keys.map((key) => key.key).toList(),
    )) {
      return;
    }
    modify(() {
      _strings
        ..clear()
        ..addAll(reordered);
    });
  }

  /// Renames a string field, keeping it at its current position.
  ///
  /// Renaming onto an existing other field keeps the previous behavior
  /// of replacing that field's value; renaming a missing field changes
  /// nothing.
  void renameKey(KdbxKey oldKey, KdbxKey newKey) {
    final stored = _strings.keys.toSet().lookup(oldKey);
    if (stored == null || stored.key == newKey.key) {
      return;
    }
    if (newKey != oldKey && _strings.containsKey(newKey)) {
      modify(() {
        final value = _strings[oldKey];
        _strings.remove(oldKey);
        _strings[newKey] = value;
      });
      return;
    }
    modify(() {
      final renamed = <KdbxKey, StringValue?>{
        for (final entry in _strings.entries)
          entry.key == oldKey ? newKey : entry.key: entry.value,
      };
      _strings
        ..clear()
        ..addAll(renamed);
    });
  }

  void removeString(KdbxKey key) => setString(key, null);

  static bool _isEmptyString(StringValue? value) => value is ProtectedValue
      ? value.valueLength == 0
      : value?.getText()?.isEmpty ?? true;

  String? _plainValue(KdbxKey key) {
    final value = _strings[key];
    if (value is PlainValue) {
      return value.getText();
    }
    return _isEmptyString(value) ? null : value.toString();
  }

  String? get label =>
      _plainValue(KdbxKeyCommon.TITLE)?.takeUnlessBlank() ??
      _plainValue(KdbxKeyCommon.URL)?.takeUnlessBlank();

  set label(String? label) => setString(KdbxKeyCommon.TITLE, PlainValue(label));

  /// Creates a new binary and adds it to this entry.
  KdbxBinary createBinary({
    required bool isProtected,
    required String name,
    required Uint8List bytes,
  }) {
    // make sure we don't have a path, just the file name.
    final key = _uniqueBinaryName(path.basename(name));
    final binary = KdbxBinary(
      isInline: false,
      isProtected: isProtected,
      value: bytes,
    );
    modify(() {
      file.ctx.addBinary(binary);
      _binaries[key] = binary;
    });
    return binary;
  }

  void removeBinary(KdbxKey binaryKey) {
    modify(() {
      final binary = _binaries.remove(binaryKey);
      if (binary == null) {
        throw StateError(
          'Trying to remove binary key $binaryKey does not exist.',
        );
      }
      // binary will not be removed (yet) from file, because it will
      // be referenced in history.
      //
      // That is no longer unconditional: pruning can drop the last revision
      // referencing it, and nothing then removes it from the pool, so the
      // bytes stay in the file with nothing pointing at them. Wasteful
      // rather than wrong — no dangling reference, since the pool only ever
      // grows here — and what #15 reclaims.
    });
  }

  KdbxKey _uniqueBinaryName(String fileName) {
    final lastIndex = fileName.lastIndexOf('.');
    final baseName = lastIndex > -1
        ? fileName.substring(0, lastIndex)
        : fileName;
    final ext = lastIndex > -1 ? fileName.substring(lastIndex + 1) : 'ext';
    for (var i = 0; i < 1000; i++) {
      final k = i == 0 ? KdbxKey(fileName) : KdbxKey('$baseName$i.$ext');
      if (!_binaries.containsKey(k)) {
        return k;
      }
    }
    throw StateError('Unable to find unique name for $fileName');
  }

  /// The revision in [history] that holds the same version as [version]:
  /// the same modification time *and* the same content.
  ///
  /// Not by time alone. Times are kept to the second, so two devices editing
  /// in the same second produce two versions with one time, and matching on
  /// it took the second for the first and dropped it. Content is only
  /// compared for revisions whose time matches, which is rarely more than
  /// one.
  ///
  /// History de-duplication passes [fieldOrderMatters] as false, so a
  /// revision written back in a different field layout is still the same
  /// revision. The ancestry checks in [_mergeWinner] pass true: whether
  /// a version was made from another is about that exact version, and an
  /// order-only variant matching the recorded ancestor would let the
  /// merge outcome depend on the order replicas arrive in.
  static KdbxEntry? _findHistoryEntry(
    List<KdbxEntry> history,
    KdbxEntry version, {
    bool fieldOrderMatters = false,
  }) {
    final time = version.times.lastModificationTime.get();
    return history.firstWhereOrNull(
      (revision) =>
          revision.times.lastModificationTime.get() == time &&
          revision._sameContentAs(
            version,
            fieldOrderMatters: fieldOrderMatters,
          ),
    );
  }

  /// A hash of everything a merge copies from one version of this entry to
  /// another, except its modification time and history, for telling apart
  /// two versions from the same second. See [ContentHashBuilder].
  ///
  /// Only for *ordering* two versions known to differ. Whether two versions
  /// are the same is [_sameContentAs], which a merge asks of every entry
  /// whose time did not change, and which does not hash attachments.
  ///
  /// The field order does not matter in this variant, because it also
  /// orders history revisions, whose identity must survive a copy of the
  /// file whose writer laid the fields out differently. The merge winner
  /// decision asks for the order-sensitive variant, see [_mergeWinner].
  Uint8List get _contentHash => _computeContentHash(fieldOrderMatters: false);

  Uint8List _computeContentHash({required bool fieldOrderMatters}) {
    final builder = _contentExceptAttachmentBytes(
      fieldOrderMatters: fieldOrderMatters,
    );
    for (final binary in _sortedBinaries) {
      builder.addBytes(binary.value.value);
    }
    return builder.build();
  }

  /// Whether this and [other] hold the same content, by the same measure as
  /// [_contentHash] but without hashing. With [fieldOrderMatters] a
  /// different field order is different content; history identity passes
  /// false, the merge winner decision passes true.
  ///
  /// Unlike for the hash, an empty string is an empty string, protected or
  /// not. Up to version 2.9.0 a save wrote empty protected strings without
  /// their protection, while other programs protect every password again.
  /// Telling the two apart made every such round a merge conflict, which
  /// added a revision to the history.
  ///
  /// A merge asks this of every entry whose time is the same on both sides,
  /// which on a cold start is nearly all of them, and hashing every
  /// attachment of every one of them made a no-op merge of 40 entries with a
  /// MiB each take over a second. Attachments are compared directly instead,
  /// and not at all when both sides share one [KdbxBinary].
  bool _sameContentAs(KdbxEntry other, {bool fieldOrderMatters = false}) {
    final ours = _contentExceptAttachmentBytes(
      fieldOrderMatters: fieldOrderMatters,
      emptyStringsAlike: true,
      ignoreDefaults: true,
    ).takeBytes();
    final theirs = other
        ._contentExceptAttachmentBytes(
          fieldOrderMatters: fieldOrderMatters,
          emptyStringsAlike: true,
          ignoreDefaults: true,
        )
        .takeBytes();
    if (compareContentHashes(ours, theirs) != 0) {
      return false;
    }
    // the keys matched above, so each of ours has a counterpart.
    for (final binary in _binaries.entries) {
      final theirBinary = other._binaries[binary.key]!;
      if (!identical(binary.value, theirBinary) &&
          compareContentHashes(binary.value.value, theirBinary.value) != 0) {
        return false;
      }
    }
    return true;
  }

  List<MapEntry<KdbxKey, KdbxBinary>> get _sortedBinaries =>
      _binaries.entries.toList()
        ..sort((a, b) => a.key.key.compareTo(b.key.key));

  /// Everything [_contentHash] covers, with each attachment as its name and
  /// length; its bytes are left to the caller.
  ///
  /// Reads protected values as bytes, without decoding them to a `String`,
  /// for the reason [_approximateSize] gives.
  ContentHashBuilder _contentExceptAttachmentBytes({
    bool fieldOrderMatters = false,
    bool emptyStringsAlike = false,
    bool ignoreDefaults = false,
  }) {
    final builder = ContentHashBuilder()..addString('entry');
    final fields = _overwriteNodes;
    for (final node in fields) {
      builder
        ..addString(node.name)
        ..addString(node.contentText);
    }
    additionalXmlText(
      fields,
      ignoreDefaults: ignoreDefaults,
    ).forEach(builder.addString);
    times.addContentTo(builder);
    // Sorted by name, unless [fieldOrderMatters]: since [reorderStrings]
    // the field order is content a user arranged, so the merge winner
    // decision must see two versions which differ only in order as
    // different, or same-second replicas would keep each copy's own
    // order forever. History identity uses the sorted form, so a copy
    // of the file whose writer laid the fields out differently still
    // recognizes its own revisions.
    final strings = fieldOrderMatters
        ? _strings.entries.toList()
        : (_strings.entries.toList()
            ..sort((a, b) => a.key.key.compareTo(b.key.key)));
    builder.addString('strings ${strings.length}');
    for (final string in strings) {
      final value = string.value;
      builder.addString(string.key.key);
      if (value is ProtectedValue && value.valueLength > 0) {
        builder
          ..addString('protected')
          ..addBytes(value.binaryValue);
      } else {
        // Up to version 2.9.0 an empty protected string was read as null, and
        // devices with those versions have to settle a conflict alike.
        final text = value is ProtectedValue ? null : value?.getText();
        builder
          ..addString('plain')
          ..addString(emptyStringsAlike ? text ?? '' : text);
      }
    }
    final binaries = _sortedBinaries;
    builder.addString('binaries ${binaries.length}');
    // Not [KdbxBinary.isProtected]: a merge does not carry it over. It reuses
    // an attachment with the same bytes that this file already holds,
    // whatever that one's flag is, so two copies can hold the same version
    // with different flags - and hashing the flag made each take the other's
    // for a different version, on every merge.
    for (final binary in binaries) {
      builder
        ..addString(binary.key.key)
        ..addString('${binary.value.value.length}');
    }
    final customItems = customData.entries.toList()
      ..sort((a, b) => a.key.compareTo(b.key));
    builder.addString('custom data ${customItems.length}');
    for (final item in customItems) {
      builder
        ..addString(item.key)
        ..addString(item.value);
    }
    return builder;
  }

  /// Which of two versions of this entry a merge keeps, and whether it took
  /// comparing content to decide. `null` when there is nothing to take
  /// over either way.
  ///
  /// In order:
  ///
  /// 0. **Identity.** The same time and content is the same version, whatever
  ///    either history says.
  /// 1. **Ancestry.** A version that holds the other in its history was made
  ///    from it, so it is the later one whatever the clocks say. Only when
  ///    exactly one holds the other: both do after an edit was undone, and
  ///    then this says nothing.
  /// 2. **Time.** Otherwise the newer modification time wins.
  /// 3. **Content.** Same second, different content: the higher content hash
  ///    wins. Meaningless as an order, but every device computes the same
  ///    one, so all copies keep the same version and the loser ends up in
  ///    every copy's history. Comparing time alone kept each copy's own
  ///    version for good, with nothing to show the other had existed.
  ///
  /// Ancestry between two versions with the same time is reported as decided
  /// by content too. This package stamps an edit after the version it
  /// replaces, so two versions share a time only when they were made apart,
  /// and one holds the other only because a merge already decided them by
  /// content - usually on the other device, which then saved. The copy whose
  /// version lost there learns of it here, and has to be told the same thing.
  /// That holds for versions this package stamped. One written by an older
  /// release or another program can share its time with the version it was
  /// made from, and taking it over is then reported as decided by content
  /// although it was a plain update - the outcome is right, only the label
  /// is not.
  ({bool theirsWins, bool decidedByContent})? _mergeWinner(KdbxEntry other) {
    final sameTime = !other.wasModifiedAfter(this) && !wasModifiedAfter(other);
    // Order-sensitive, unlike the history lookups below: a field order
    // a user arranged is a change a merge has to settle, not identity.
    if (sameTime && _sameContentAs(other, fieldOrderMatters: true)) {
      return null;
    }
    final weHoldTheirs =
        _findHistoryEntry(history, other, fieldOrderMatters: true) != null;
    final theyHoldOurs =
        _findHistoryEntry(other.history, this, fieldOrderMatters: true) != null;
    if (weHoldTheirs != theyHoldOurs) {
      return (theirsWins: theyHoldOurs, decidedByContent: sameTime);
    }
    if (!sameTime) {
      return (
        theirsWins: other.wasModifiedAfter(this),
        decidedByContent: false,
      );
    }
    final order = compareContentHashes(
      other._computeContentHash(fieldOrderMatters: true),
      _computeContentHash(fieldOrderMatters: true),
    );
    if (order == 0) {
      // different content with one hash: as good as impossible, and then
      // there is no order to tell them apart by anyway.
      return null;
    }
    return (theirsWins: order > 0, decidedByContent: true);
  }

  @override
  void merge(MergeContext mergeContext, KdbxEntry other) {
    assertSameUuid(other, 'merge');
    // Only a merge that grew this entry's history may prune it. Measured
    // rather than flagged, so that a branch added here later cannot forget to
    // say so, and because "grew" and "changed" come apart on a merge that only
    // takes over a move. See [_maintainHistory].
    //
    // An entry the merge *imports* wholesale is therefore never pruned: it is
    // built by `cloneInto` before this runs, so its history is already there
    // and the gate sees no growth. Deliberate — a limit of ours is not a
    // reason to destroy history we have only just learned about — but it does
    // mean a merge can leave an entry over the limit until its owner edits
    // it.
    //
    // Measured across the whole method, including the location reconciliation
    // below: that goes through `modifyStructural`, which deliberately records
    // no revision, so it cannot open this gate on its own.
    final historyLengthBefore = history.length;
    // Taken before anything below can dirty us. Dirty without a pending
    // revision means a data edit made since the last save: a move alone
    // leaves `_revisionPending` set, and so does adopting an earlier merge.
    final hadUnsavedEdit = isDirty && !_revisionPending;
    // Where the entry lives is decided from `locationChanged`, independently
    // of the data comparison below, so reconcile it in every case.
    mergeLocationChangedFrom(mergeContext, other);
    final winner = _mergeWinner(other);
    if (winner != null && winner.theirsWins) {
      _logger.finest('$this has incoming changes.');
      // other object is newer, create new history entry and copy fields.
      // The pruning a revision normally triggers is deferred to the end of
      // this method, once the loop below has brought in the other copy's
      // revisions. See [_maintainHistory].
      _isMerging = true;
      try {
        // Recorded here, unconditionally, rather than left to
        // [onBeforeModify]: that only runs on the clean-to-dirty transition,
        // because it is there to snapshot the saved state before a user's
        // first edit. A merge into an entry with unsaved edits would
        // otherwise overwrite those edits without a trace - and AuthPass
        // merges on a save conflict, where unsaved edits are the norm.
        //
        // Not skipped when a revision with our modification time already
        // exists: times are kept to the second, so two edits within one
        // second share it, and matching on it would drop the second edit.
        _recordRevision();
        // An unsaved edit exists nowhere but in this revision until we are
        // saved - and the other copy's newer revisions, imported below, would
        // make it the first thing the end-of-merge prune evicts. See
        // [_exemptFromMaintenance].
        //
        // Only an unsaved edit. A saved state the other copy lacks is one it
        // pruned under its own limit, or holds under another time because an
        // older release restamped it; it is on disk here already, and sparing
        // it on every merge would let such revisions pile up past the limit.
        if (hadUnsavedEdit) {
          history.last._exemptFromMaintenance = true;
        }
        // Their data arrives with their times, see
        // [modifyAdoptingMergedChange].
        final changesBefore = mergeContext.changes.length;
        modifyAdoptingMergedChange(
          () => _overwriteFrom(
            mergeContext,
            other,
            copyLocationChanged: false,
          ),
        );
        // [_overwriteFrom] tracks only the fields and strings that differ.
        // It also replaces attachments, custom data and times, and we are
        // dirty either way - so a merge whose only effect was, say, removing
        // an attachment must not report that it changed nothing.
        if (mergeContext.changes.length == changesBefore) {
          mergeContext.trackChange(this, debug: 'took over the newer version');
        }
        mergeContext.trackEvent(
          MergeObjectUpdated(
            this,
            keptUnsavedEdit: hadUnsavedEdit,
            decidedByContent: winner.decidedByContent,
          ),
        );
        // What we hold now was authored on another device, so it is a state
        // of its own: a local edit made before the next save has to keep it
        // as a revision, exactly as it keeps the saved state.
        // [onBeforeModify] cannot do that, since we are dirty by now.
        _revisionPending = true;
      } finally {
        _isMerging = false;
      }
    }

    // Cloning a revision already dirties its destination file. Apply the
    // limits to the union by reference first, so a peer can repeatedly
    // offer a revision we cannot keep without triggering a save (#35).
    List<KdbxEntry>? union;
    void consider(KdbxEntry revision) {
      final known = _findHistoryEntry(union ?? history, revision);
      if (known == null) {
        (union ??= history.toList()).add(revision);
      } else {
        known._adoptEmptyStringsOf(revision);
      }
    }

    if (winner == null) {
      _adoptEmptyStringsOf(other);
    } else if (!winner.theirsWins) {
      // Check their current state against our history too (#21).
      consider(other);
    }
    other.history.forEach(consider);
    if (union != null || history.length > historyLengthBefore) {
      final revisions = union ?? history.toList();
      _maintainHistory(revisions);
      if (!const ListEquality<KdbxEntry>().equals(history, revisions)) {
        _applyMergedHistory(
          mergeContext,
          revisions,
          other,
          decidedByContent: winner?.decidedByContent ?? false,
        );
      }
    }
    mergeContext.markAsMerged(this);
  }

  /// Takes over which empty strings are protected in [other], the same
  /// version of this entry, see [_sameContentAs].
  ///
  /// This is no change, and nothing has to be saved for it. But the next save
  /// should write what the others have: version 2.9.0 and older tell the two
  /// apart, and would add a revision to their history after each of our saves.
  void _adoptEmptyStringsOf(KdbxEntry other) {
    for (final MapEntry(:key, :value) in other._strings.entries) {
      final ours = _strings[key];
      if (ours != value && _isEmptyString(ours) && _isEmptyString(value)) {
        internalBeforeMergeWrite();
        _strings[key] = value;
      }
    }
  }

  // A history-only change must reach disk without taking a revision of
  // its own or changing which version wins the next merge.
  void _applyMergedHistory(
    MergeContext mergeContext,
    List<KdbxEntry> revisions,
    KdbxEntry other, {
    required bool decidedByContent,
  }) {
    final local = history.toSet();
    modifyStructural(() {
      history.clear();
      for (final revision in revisions) {
        if (local.remove(revision)) {
          history.add(revision);
          continue;
        }
        history.add(revision.cloneInto(parent!, toHistoryEntry: true));
        mergeContext.trackChange(
          this,
          debug:
              'merge in history ${revision.times.lastModificationTime.get()}',
        );
        if (identical(revision, other)) {
          mergeContext.trackEvent(
            MergeLocalVersionKept(this, decidedByContent: decidedByContent),
          );
        }
      }
    });
    if (local.isNotEmpty) {
      mergeContext.trackChange(this, debug: 'pruned history to declared limit');
    }
  }

  String? debugLabel() => label ?? _plainValue(KdbxKeyCommon.USER_NAME);

  @override
  String toString() {
    return 'KdbxEntry{uuid=$uuid,'
        'name=${debugLabel()}}';
  }
}
