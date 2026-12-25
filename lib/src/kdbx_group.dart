import 'dart:typed_data';

import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/internal/content_hash.dart';
import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_entry.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:xml/xml.dart';

import 'kdbx_object.dart';

final _logger = Logger('kdbx_group');

class KdbxGroup extends KdbxObject {
  KdbxGroup.create({
    required KdbxReadWriteContext ctx,
    required KdbxGroup? parent,
    required String? name,
  }) : super.create(
         ctx,
         parent?.file,
         KdbxXml.NODE_GROUP,
         parent,
       ) {
    this.name.set(name);
    icon.set(KdbxIcon.Folder);
    expanded.set(true);
  }

  KdbxGroup.read(KdbxReadWriteContext ctx, KdbxGroup? parent, XmlElement node)
    : super.read(ctx, parent, node) {
    node
        .findElements(KdbxXml.NODE_GROUP)
        .map((el) => KdbxGroup.read(ctx, this, el))
        .forEach(_groups.add);
    node
        .findElements('Entry')
        .map((el) => KdbxEntry.read(ctx, this, el))
        .forEach(_entries.add);
  }

  @override
  XmlElement toXml() {
    final el = super.toXml();
    XmlUtils.removeChildrenByName(el, 'Group');
    XmlUtils.removeChildrenByName(el, 'Entry');
    el.children.addAll(groups.map((g) => g.toXml()));
    el.children.addAll(_entries.map((e) => e.toXml()));
    return el;
  }

  /// Returns all groups plus this group itself.
  List<KdbxGroup> getAllGroups() => groups
      .expand((g) => g.getAllGroups())
      .followedBy([this])
      .toList(growable: false);

  /// Returns all entries of this group and all sub groups.
  List<KdbxEntry> getAllEntries() =>
      getAllGroups().expand((g) => g.entries).toList(growable: false);

  /// Returns all groups and entries. (Including the group itself).
  Iterable<KdbxObject> getAllGroupsAndEntries() => <KdbxObject>[this]
      .followedBy(entries)
      .followedBy(groups.expand((g) => g.getAllGroupsAndEntries()));

  List<KdbxGroup> get groups => List.unmodifiable(_groups);
  List<KdbxGroup> _groups = [];

  List<KdbxEntry> get entries => List.unmodifiable(_entries);
  List<KdbxEntry> _entries = [];

  /// The uuids of all [_entries], so that adding or moving an entry does not
  /// have to read them from the XML of every entry each time. Null until it
  /// is needed, see [_loadEntryUuids].
  ///
  /// Only [addEntry] keeps it up to date. Everything else which changes
  /// [_entries] or the uuid of one of them has to set it to null.
  Set<KdbxUuid>? _entryUuids;

  Set<KdbxUuid> _loadEntryUuids() =>
      _entryUuids ??= _entries.map((e) => e.uuidOrNull).nonNulls.toSet();

  /// Whether an entry in this group other than [entry] has the same uuid.
  @internal
  bool internalHasTwinOf(KdbxEntry entry) {
    final uuid = entry.uuid;
    if (!identical(entry.parent, this)) {
      return _loadEntryUuids().contains(uuid);
    }
    // The set has the uuid of [entry] itself, so it can not tell.
    return _entries.any((e) => !identical(e, entry) && e.uuidOrNull == uuid);
  }

  /// Has to be called before the uuid of a child changes from [current].
  ///
  /// A clone gets its final uuid before it is added to [_entries]. This must
  /// not drop [_entryUuids], or importing many entries would be slow again.
  @internal
  void internalBeforeChildUuidChange(KdbxUuid? current) {
    if (current == null || (_entryUuids?.contains(current) ?? false)) {
      _entryUuids = null;
    }
  }

  @internal
  void internalRefreshChildren(
    List<KdbxGroup> groups,
    List<KdbxEntry> entries,
  ) {
    _groups = groups;
    _entries = entries;
    _entryUuids = null;
  }

  @override
  void Function() captureMergeState() {
    final restore = super.captureMergeState();
    final groups = _groups.toList();
    final entries = _entries.toList();
    return () {
      restore();
      _groups
        ..clear()
        ..addAll(groups);
      _entries
        ..clear()
        ..addAll(entries);
      _entryUuids = null;
    };
  }

  void addEntry(KdbxEntry entry) {
    if (entry.parent != this) {
      throw StateError(
        'Invalid operation. Trying to add entry which is already in another group.',
      );
    }
    final uuid = entry.uuid;
    final uuids = _loadEntryUuids();
    if (uuids.contains(uuid)) {
      throw KdbxDuplicateUuidException(
        uuid: uuid,
        message:
            'Trying to add an entry which is already in this group. Two live '
            'entries must never share a uuid, see '
            'KdbxDao.mergeDuplicateUuidEntries.',
      );
    }
    modifyStructural(() {
      _entries.add(entry);
      uuids.add(uuid);
    });
  }

  void addGroup(KdbxGroup group) {
    if (group.parent != this) {
      throw StateError(
        'Invalid operation. Trying to add group which is already in another group.',
      );
    }
    modifyStructural(() => _groups.add(group));
  }

  /// returns all parents recursively including this group.
  List<KdbxGroup> get breadcrumbs => [...?parent?.breadcrumbs, this];

  StringNode get name => StringNode(this, 'Name');

  StringNode get notes => StringNode(this, 'Notes');

  /// The tags of this group, which apply to all entries in it, in the format
  /// of `KdbxEntry.tags`: separated by `;`. The file will be written as kdbx
  /// 4.1 if any group has one, unless it is 3.1.
  StringNode get tags => StringNode(this, KdbxXml.NODE_TAGS);

  //  String get name => text('Name') ?? '';
  BooleanNode get expanded => BooleanNode(this, 'IsExpanded');

  StringNode get defaultAutoTypeSequence =>
      StringNode(this, 'DefaultAutoTypeSequence');

  BooleanNode get enableAutoType => BooleanNode(this, 'EnableAutoType');

  BooleanNode get enableSearching => BooleanNode(this, 'EnableSearching');

  UuidNode get lastTopVisibleEntry => UuidNode(this, 'LastTopVisibleEntry');

  @override
  void merge(MergeContext mergeContext, KdbxGroup other) {
    assertSameUuid(other, 'merge');

    // For a disputed parent the move and its time are applied together
    // after all groups have been visited.
    if (!mergeContext.groupMoves.containsKey(this)) {
      mergeLocationChangedFrom(mergeContext, other);
    }
    final theirsIsNewer = other.wasModifiedAfter(this);
    // Changed in the same second on both sides: neither is newer, so the
    // content decides, the same way on every device. A group has no history
    // to keep the losing version in, but both copies at least agree.
    final theirsWinsTie =
        !theirsIsNewer &&
        !wasModifiedAfter(other) &&
        !_sameContentAs(other) &&
        compareContentHashes(other._contentHash, _contentHash) > 0;
    if (theirsIsNewer || theirsWinsTie) {
      _logger.finest('merge: other group was modified $uuid');
      final changesBefore = mergeContext.changes.length;
      modifyAdoptingMergedChange(
        () => _overwriteFrom(mergeContext, other, copyLocationChanged: false),
      );
      // Whether the group is expanded, and which entry was scrolled to, is
      // view state another device happened to save, not an update anyone
      // would want to be told about.
      if (mergeContext.changes
          .skip(changesBefore)
          .any((change) => !_viewStateNodeNames.contains(change.node))) {
        mergeContext.trackEvent(
          MergeObjectUpdated(
            this,
            keptUnsavedEdit: false,
            decidedByContent: theirsWinsTie,
          ),
        );
      }
    }
    _mergeSubObjects<KdbxGroup>(
      mergeContext,
      _groups,
      other._groups,
      importToHere: (other) =>
          KdbxGroup.create(ctx: ctx, parent: this, name: other.name.get())
            ..forceSetUuid(other.uuid)
            ..let((x) => addGroup(x))
            ..let(
              (copy) => copy.modifyAdoptingMergedChange(
                () => copy._overwriteFrom(mergeContext, other),
              ),
            )
            // The device it was copied from holds it, so removing it here has
            // to be announced to them with a deletion record, however new and
            // unsaved the copy is.
            ..markKnownOutsideThisSession(),
    );
    _mergeSubObjects<KdbxEntry>(
      mergeContext,
      _entries,
      other._entries,
      importToHere: (other) => other.cloneInto(this),
    );
    mergeContext.markAsMerged(this);
  }

  void _mergeSubObjects<T extends KdbxObject>(
    MergeContext mergeContext,
    List<T> me,
    List<T> other, {
    required T Function(T obj) importToHere,
  }) {
    // possibilities:
    // 1. Not changed at all 👍
    // 2. Deleted in other
    // 3. Deleted in this
    // 4. Modified in other
    // 5. Modified in this
    // 6. Moved in other
    // 7. Moved in this

    for (final otherObj in other) {
      final uuid = otherObj.uuid;
      if (mergeContext.merged.containsKey(uuid)) {
        // the incoming file carries more than one live object with this uuid
        // (see [KdbxFile.duplicateUuidsOnOpen]). we merged the first one, and
        // must not merge another into the same local object.
        mergeContext.trackWarning(
          'Ignoring incoming object with a duplicate uuid: $otherObj',
        );
        continue;
      }
      final movedObj = mergeContext.objectIndex[uuid];
      final T? meObj;
      if (mergeContext.duplicateObjects.containsKey(uuid)) {
        // The index only has the first copy, which can be in another group
        // although there is one in this group as well.
        meObj = me.findByUuid(uuid);
      } else {
        // Not searched in [me], which takes long if there are many.
        meObj = identical(movedObj?.parent, this) ? movedObj as T : null;
      }
      if (meObj == null) {
        // moved or deleted.

        if (movedObj == null) {
          if (mergeContext.wouldOnlyBeRemoved(otherObj)) {
            // we deleted it after its last change: the other file is merely
            // behind, see [KdbxBody.merge].
            if (otherObj is KdbxGroup) {
              _mergeLeftBehind(mergeContext, otherObj);
            }
            continue;
          }
          // item was created in the other file. we have to import it
          final newMeObject = importToHere(otherObj);
          mergeContext.importedObjects.add(newMeObject);
          mergeContext.trackChange(newMeObject, debug: '(was created)');
          mergeContext.trackEvent(MergeObjectAdded(newMeObject));
          newMeObject.merge(mergeContext, otherObj);
        } else {
          if (movedObj is KdbxGroup) {
            // Even the moves we keep locally can be part of a cycle.
            final incoming = otherObj.winsLocationOver(movedObj);
            mergeContext.groupMoves[movedObj] = (
              parent: incoming ? this : movedObj.parent!,
              time:
                  (incoming ? otherObj : movedObj).times.locationChanged
                      .get() ??
                  DateTimeUtcNode.minDate,
              previousParent:
                  (incoming ? otherObj : movedObj).internalPreviousParent,
            );
          } else if (otherObj.winsLocationOver(movedObj)) {
            // item was moved in the other file, so we have to move it here.
            // every object in the index is in the tree, so it has a parent -
            // and `file.move` would refuse an object without one anyway.
            final movedFrom = movedObj.parent!;
            file.move(movedObj, this);
            // [KdbxDao.move] stamps the move as happening now, but we are
            // only replaying a move which happened in the other file - keep
            // its time, so that a third copy with an even newer move still
            // wins the next merge. And where it came from, which can be
            // another group than the one it was in here.
            movedObj.times.locationChanged.set(
              otherObj.times.locationChanged.get() ?? DateTimeUtcNode.minDate,
            );
            movedObj.internalAdoptPreviousParent(
              otherObj.internalPreviousParent,
            );
            mergeContext.trackChange(movedObj, debug: 'moved to another group');
            mergeContext.trackEvent(
              MergeObjectMoved(movedObj, from: movedFrom, to: this),
            );
          } else {
            // item was moved in this file, so nothing to do.
          }
          movedObj.merge(mergeContext, otherObj);
        }
      } else {
        meObj.merge(mergeContext, otherObj);
      }
    }
  }

  /// Merges what [deleted] - a group of the other file that we deleted, and
  /// do not copy in - holds that this file has too, somewhere else: we moved
  /// it out of the group before deleting it, more recently than the other
  /// file moved it (see `MergeContext.wouldOnlyBeRemoved`), so it stays
  /// where it is here. But the other file may hold a newer version of it,
  /// which skipping the group must not skip.
  void _mergeLeftBehind(MergeContext mergeContext, KdbxGroup deleted) {
    for (final child in [...deleted.groups, ...deleted.entries]) {
      final local = mergeContext.objectIndex[child.uuid];
      if (local == null) {
        if (child is KdbxGroup) {
          _mergeLeftBehind(mergeContext, child);
        }
      } else if (!mergeContext.merged.containsKey(child.uuid)) {
        // a group merges everything in it, too.
        local.merge(mergeContext, child);
      }
    }
  }

  /// The names of the [_overwriteNodes] which only record how the group was
  /// last shown, see [merge].
  static const _viewStateNodeNames = {'IsExpanded', 'LastTopVisibleEntry'};

  List<KdbxSubNode<dynamic>> get _overwriteNodes => [
    ...objectNodes,
    name,
    notes,
    expanded,
    defaultAutoTypeSequence,
    enableAutoType,
    enableSearching,
    lastTopVisibleEntry,
  ];

  /// A hash of everything a merge copies from one version of this group to
  /// another, except its modification time and its view state, for ordering
  /// two versions from the same second. See `ContentHashBuilder`.
  Uint8List get _contentHash => _content().build();

  /// Whether both hold the same content, however they spell its defaults.
  bool _sameContentAs(KdbxGroup other) =>
      compareContentHashes(
        _content(ignoreDefaults: true).takeBytes(),
        other._content(ignoreDefaults: true).takeBytes(),
      ) ==
      0;

  ContentHashBuilder _content({bool ignoreDefaults = false}) {
    final builder = ContentHashBuilder()..addString('group');
    final fields = _overwriteNodes;
    for (final node in fields) {
      // View state is not content: KeePass expands and collapses a group
      // without changing its modification time, so a group differing only
      // in that would be a same-second conflict, and one device's choice
      // would undo the other's on every sync. The merge still copies it
      // along with a version that wins for other reasons.
      if (_viewStateNodeNames.contains(node.name)) {
        continue;
      }
      builder
        ..addString(node.name)
        ..addString(node.contentText);
    }
    additionalXmlText(
      fields,
      ignoreDefaults: ignoreDefaults,
    ).forEach(builder.addString);
    times.addContentTo(builder);
    return builder;
  }

  void _overwriteFrom(
    MergeContext mergeContext,
    KdbxGroup other, {
    bool copyLocationChanged = true,
  }) {
    assertSameUuid(other, 'overwrite');
    overwriteSubNodesFrom(
      mergeContext,
      other,
      _overwriteNodes,
      other._overwriteNodes,
    );
    // we should probably check that [lastTopVisibleEntry] is still a
    // valid reference?
    times.overwriteFrom(
      other.times,
      copyLocationChanged: copyLocationChanged,
    );
    if (copyLocationChanged) {
      internalAdoptPreviousParent(other.internalPreviousParent);
    }
  }

  /// Without the name, because this ends up in logs.
  @override
  String toString() => 'KdbxGroup{uuid=$uuid}';
}

extension KdbxGroupInternal on KdbxGroup {
  void internalRemoveGroup(KdbxGroup group) {
    modifyStructural(() {
      if (!_groups.remove(group)) {
        throw StateError('Unable to remove $group from $this (Not found)');
      }
    });
  }

  void internalRemoveEntry(KdbxEntry entry) {
    modifyStructural(() {
      if (!_entries.remove(entry)) {
        throw StateError('Unable to remove $entry from $this (Not found)');
      }
      _entryUuids = null;
    });
  }
}
