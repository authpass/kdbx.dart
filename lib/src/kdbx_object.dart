import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:collection/collection.dart' show IterableExtension;
import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_file.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_group.dart';
import 'package:kdbx/src/kdbx_meta.dart';
import 'package:kdbx/src/kdbx_times.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:kdbx/src/utils/sequence.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:quiver/iterables.dart';
import 'package:uuid/data.dart';
import 'package:uuid/rng.dart';
import 'package:uuid/uuid.dart';
import 'package:xml/xml.dart';

// ignore: unused_element
final _logger = Logger('kdbx.kdbx_object');

class ChangeEvent<T> {
  ChangeEvent({required this.object, required this.isDirty});

  final T object;
  final bool isDirty;

  @override
  String toString() {
    return 'ChangeEvent{object: $object, isDirty: $isDirty}';
  }
}

mixin Changeable<T> {
  final _controller = StreamController<ChangeEvent<T>>.broadcast();

  Stream<ChangeEvent<T>> get changes => _controller.stream;

  TimeSequence? _isDirty;

  /// allow recursive calls to [modify]
  bool _isInModify = false;

  /// Called before the *first* modification (ie. before `isDirty` changes
  /// from false to true)
  @protected
  @mustCallSuper
  void onBeforeModify() {}

  /// Called after the *first* modification (ie. after `isDirty` changed
  /// from false to true)
  @protected
  @mustCallSuper
  void onAfterModify() {}

  /// Called after the all modifications
  @protected
  @mustCallSuper
  void onAfterAnyModify() {}

  RET modify<RET>(RET Function() modify) {
    if (isDirty || _isInModify) {
      try {
        return modify();
      } finally {
        _isDirty = TimeSequence.now();
        onAfterAnyModify();
      }
    }
    _isInModify = true;
    onBeforeModify();
    try {
      return modify();
    } finally {
      _isDirty = TimeSequence.now();
      _isInModify = false;
      onAfterModify();
      onAfterAnyModify();
      _announceChange();
    }
  }

  void _announceChange() {
    _controller.add(ChangeEvent(object: this as T, isDirty: isDirty));
  }

  bool clean(TimeSequence savedAt) {
    final dirty = _isDirty;
    if (dirty == null) {
      _logger.warning('clean() called, even though we are not even dirty.');
      return false;
    }
    if (savedAt.isBefore(dirty)) {
      _logger.fine('We got dirty after save was invoked. so we are not clean.');
      return false;
    }
    _isDirty = null;
    _announceChange();
    return true;
  }

  bool get isDirty => _isDirty != null;
}

abstract class KdbxNodeContext implements KdbxNode {
  KdbxReadWriteContext get ctx;
}

/// A synchronous merge must preserve the identity of open entries and
/// groups. Watch the original nodes, saving their state on first write.
/// New nodes only become reachable through the collections we restore.
@internal
class MergeJournal {
  final _undo = Map<KdbxNode, void Function()>.identity();
  final _xml = Map<XmlElement, List<XmlNode>>.identity();
  final _notifications = <KdbxNode>[];

  T run<T>(List<KdbxNode> nodes, T Function() merge) {
    if (nodes.any((node) => node._journal != null)) {
      throw StateError('A merge is already in progress.');
    }
    for (final node in nodes) {
      node._journal = this;
    }
    final T result;
    try {
      result = merge();
    } catch (_) {
      for (final restore in _undo.values.toList().reversed) {
        restore();
      }
      // Reattach the original nodes, including Times and protected values.
      // A deep copy would lose the references held by their wrappers.
      for (final entry in _xml.entries) {
        entry.key.children
          ..clear()
          ..addAll(entry.value);
      }
      rethrow;
    } finally {
      for (final node in nodes) {
        node._journal = null;
      }
    }
    for (final node in _notifications) {
      node._announceChange();
    }
    return result;
  }

  void _saveChildren(XmlElement element) {
    _xml.putIfAbsent(element, () => element.children.toList());
  }
}

abstract class KdbxNode with Changeable<KdbxNode> {
  KdbxNode.create(String nodeName) : _node = XmlElement(XmlName(nodeName)) {
    _isDirty = TimeSequence.now();
  }

  KdbxNode.read(XmlElement node) : _node = node;

  MergeJournal? _journal;

  @override
  void _announceChange() {
    final journal = _journal;
    if (journal == null) {
      super._announceChange();
    } else {
      journal._notifications.add(this);
    }
  }

  @override
  T modify<T>(T Function() modify) {
    internalBeforeMergeWrite();
    return super.modify(modify);
  }

  /// Also called before a merge writes outside [modify], e.g. to history.
  @internal
  void internalBeforeMergeWrite() {
    _journal?._undo.putIfAbsent(this, captureMergeState);
  }

  @internal
  void internalBeforeXmlWrite(XmlElement element) {
    _journal?._saveChildren(element);
  }

  @protected
  @mustCallSuper
  void Function() captureMergeState() {
    final dirty = _isDirty;
    final modifying = _isInModify;
    internalBeforeXmlWrite(node);
    return () {
      _isDirty = dirty;
      _isInModify = modifying;
    };
  }

  /// XML Node used while reading this KdbxNode.
  /// Must NOT be modified. Only copies which are obtained through [toXml].
  /// this node should always represent the original loaded state.
  XmlElement get node => _node;
  XmlElement _node;

  //  @protected
  //  String text(String nodeName) => _opt(nodeName)?.text;

  /// must only be called to save this object.
  @mustCallSuper
  XmlElement toXml() {
    return node.copy();
  }
}

extension IterableKdbxObject<T extends KdbxObject> on Iterable<T> {
  T? findByUuid(KdbxUuid uuid) =>
      firstWhereOrNull((element) => element.uuid == uuid);
}

extension KdbxObjectInternal on KdbxObject {
  List<KdbxSubNode<dynamic>> get objectNodes => [
    icon,
    customIconUuid,
  ];

  /// should only be used in internal code, used to clone
  /// from one kdbx file into another. (like merging).
  void forceSetUuid(KdbxUuid uuid) {
    _parent?.internalBeforeChildUuidChange(uuidOrNull);
    _uuid.set(uuid, force: true);
  }

  void assertSameUuid(KdbxObject other, String debugAction) {
    if (uuid != other.uuid) {
      throw StateError(
        'Uuid of other object does not match current object for $debugAction',
      );
    }
  }

  /// Direct child elements the model does not interpret, such as AutoType
  /// and group CustomData. Never copy a subtree managed by the serializer:
  /// it can contain protected values, binary references or other objects.
  List<XmlElement> additionalXml(List<KdbxSubNode<dynamic>> fields) {
    final handled = {
      KdbxXml.NODE_UUID,
      KdbxXml.NODE_PREVIOUS_PARENT_GROUP,
      'Times',
      ...fields.map((field) => field.name),
      if (this is KdbxGroup) ...{
        KdbxXml.NODE_GROUP,
        'Entry',
      } else ...{
        KdbxXml.NODE_STRING,
        KdbxXml.NODE_BINARY,
        KdbxXml.NODE_HISTORY,
        KdbxXml.NODE_CUSTOM_DATA,
      },
    };
    return node.children
        .whereType<XmlElement>()
        .where((element) => !handled.contains(element.name.local))
        .toList();
  }

  /// [additionalXml] as text to compare versions by. The same date must not
  /// make a difference for being spelled the kdbx 3 way in one of them.
  ///
  /// With [ignoreDefaults], nor do the tags of a group and the quality check
  /// of an entry for being written although they are the default. Only to tell
  /// whether two versions are the same. Which one wins must not depend on it:
  /// devices with version 2.9.0 have to decide alike, and count them.
  List<String> additionalXmlText(
    List<KdbxSubNode<dynamic>> fields, {
    bool ignoreDefaults = false,
  }) => [
    for (final element in additionalXml(fields)) ...[
      if (!ignoreDefaults || !_isDefault(element)) ...[
        _comparableXml(element),
      ],
    ],
  ];

  static bool _isDefault(XmlElement element) => switch (element.name.local) {
    KdbxXml.NODE_TAGS => element.innerText.isEmpty,
    KdbxXml.NODE_QUALITY_CHECK => !XmlUtils.isFalse(element),
    _ => false,
  };

  static String _comparableXml(XmlElement element) {
    final copy = element.copy();
    DateTimeUtcNode.convertToKdbx4(copy);
    return copy.toXmlString();
  }

  void overwriteSubNodesFrom(
    OverwriteContext overwriteContext,
    KdbxObject source,
    List<KdbxSubNode<dynamic>> myNodes,
    List<KdbxSubNode<dynamic>> otherNodes,
  ) {
    for (final node in zip([myNodes, otherNodes])) {
      final me = node[0];
      final other = node[1];
      if (me.set(other.get())) {
        overwriteContext.trackChange(this, node: me.name);
      }
    }
    final ours = additionalXml(myNodes);
    final theirs = source.additionalXml(otherNodes);
    if (additionalXmlText(myNodes).join() !=
        source.additionalXmlText(otherNodes).join()) {
      node.children.removeWhere(ours.contains);
      node.children.addAll(theirs.map((element) => element.copy()));
      overwriteContext.trackChange(this, node: 'additional XML');
    }
  }
}

abstract class KdbxObject extends KdbxNode {
  KdbxObject.create(
    KdbxReadWriteContext ctx,
    this._file,
    String nodeName,
    KdbxGroup? parent,
  ) : _times = KdbxTimes.create(ctx),
      _parent = parent,
      // nothing outside this file has seen a new object yet, so there is no
      // version its edits have to be stamped after.
      _hasLocalEdit = true,
      _isKnownOutsideThisSession = false,
      super.create(nodeName) {
    // Setting the UUID already registers the child with the file.
    parent?.checkNotRemovedByMerge();
    _uuid.set(KdbxUuid.random());
  }

  KdbxObject.read(KdbxReadWriteContext ctx, KdbxGroup? parent, super.node)
    : _times = KdbxTimes.read(node.findElements('Times').single, ctx),
      _parent = parent,
      _hasLocalEdit = false,
      // it came out of a file, so that file holds it.
      _isKnownOutsideThisSession = true,
      super.read();

  /// the file this object is part of. will be set AFTER loading, etc.
  KdbxFile get file => _file!;
  set file(KdbxFile file) => _file = file;

  /// TODO: We should probably get rid of this `file` reference.
  KdbxFile? _file;

  KdbxReadWriteContext get ctx => _times.ctx;

  KdbxTimes get times => _times;
  KdbxTimes _times;

  // A refresh installs a freshly parsed state without replaying an edit.
  @internal
  void internalRefreshObject(
    KdbxObject source,
    KdbxFile owner,
    KdbxGroup? parent,
  ) {
    _node = source.node;
    _times = source.times;
    _file = owner;
    _parent = parent;
    _hasLocalEdit = false;
    _replacedVersionTime = null;
    _isKnownOutsideThisSession = true;
  }

  @internal
  void internalDetachOnRefresh() {
    _parent = null;
    _removedByMerge = true;
  }

  @internal
  void internalNotifyRefresh() => _announceChange();

  KdbxUuid get uuid => _uuid.get()!;

  /// The uuid as the file actually spells it, or `null` when this object has
  /// no usable `<UUID>` element - either none at all or more than one, both of
  /// which [KdbxSubTextNode] reads as absent. [uuid] throws for such an
  /// object, so code which walks a file written by some other (possibly
  /// broken) writer has to come through here instead.
  KdbxUuid? get uuidOrNull => _uuid.get();

  UuidNode get _uuid => UuidNode(this, KdbxXml.NODE_UUID);

  IconNode get icon => IconNode(this, 'IconID');

  UuidNode get customIconUuid => UuidNode(this, 'CustomIconUUID');

  KdbxGroup? get parent => _parent;

  KdbxGroup? _parent;

  @override
  void Function() captureMergeState() {
    final restore = super.captureMergeState();
    final parent = _parent;
    final removed = _removedByMerge;
    final edited = _hasLocalEdit;
    final replaced = _replacedVersionTime;
    return () {
      restore();
      _parent = parent;
      _removedByMerge = removed;
      _hasLocalEdit = edited;
      _replacedVersionTime = replaced;
    };
  }

  /// The group this object was in before it was last moved. A merge takes it
  /// over together with the move.
  late final UuidNode previousParentGroup = UuidNode(
    this,
    KdbxXml.NODE_PREVIOUS_PARENT_GROUP,
  );

  /// [previousParentGroup], or null for any way to spell that there is none.
  @internal
  KdbxUuid? get internalPreviousParent {
    final uuid = previousParentGroup.get();
    return uuid == null || uuid.uuid.isEmpty || uuid.isNil ? null : uuid;
  }

  /// Sets [previousParentGroup] to that of a move made in another file.
  @internal
  void internalAdoptPreviousParent(KdbxUuid? uuid) {
    if (internalPreviousParent == uuid) {
      return;
    }
    modifyStructural(() {
      if (uuid == null) {
        previousParentGroup.remove();
      } else {
        previousParentGroup.set(uuid);
      }
    });
  }

  KdbxCustomIcon? get customIcon =>
      customIconUuid.get()?.let((uuid) => file.body.meta.customIcons[uuid]);

  set customIcon(KdbxCustomIcon? icon) {
    checkNotRemovedByMerge();
    if (icon != null) {
      file.body.meta.addCustomIcon(icon);
      customIconUuid.set(icon.uuid);
    } else {
      customIconUuid.set(null);
    }
  }

  // @override
  // void onAfterModify() {
  //   super.onAfterModify();
  //   times.modifiedNow();
  //   // during initial `create` the file will be null.
  //   file?.dirtyObject(this);
  // }

  @override
  void onAfterAnyModify() {
    super.onAfterAnyModify();
    if (!isInStructuralChange && !isAdoptingMergedChange) {
      if (!_hasLocalEdit) {
        _hasLocalEdit = true;
        _replacedVersionTime = times.lastModificationTime.get();
      }
      times.modifiedNow(after: _replacedVersionTime);
    }
    // during initial `create` the file will be null.
    _file?.dirtyObject(this);
  }

  /// Whether a merge or clean refresh removed this object from the tree.
  /// See [KdbxObjectRemovedException] for how to handle a stale reference.
  bool get isRemovedByMerge => _removedByMerge;
  bool _removedByMerge = false;

  @internal
  void internalMarkRemovedByMerge() => _removedByMerge = true;

  @internal
  void internalClearRemovedByMerge() => _removedByMerge = false;

  /// Throws [KdbxObjectRemovedException] if [isRemovedByMerge]. For
  /// overrides of [modify] that do work of their own before calling it.
  @protected
  void checkNotRemovedByMerge() {
    if (_removedByMerge) {
      throw KdbxObjectRemovedException(this);
    }
  }

  /// Refuses a change once a merge removed this object - it is no longer in
  /// the tree, so the change would never be saved. See
  /// [KdbxObjectRemovedException], also for what it does not cover.
  @override
  RET modify<RET>(RET Function() modify) {
    checkNotRemovedByMerge();
    return super.modify(modify);
  }

  /// Whether this object's data was edited here since it last held a version
  /// that also exists elsewhere - the one last saved or read, or one a merge
  /// took over. See [_replacedVersionTime].
  bool _hasLocalEdit;

  /// Losing this object would discard work that has never been saved.
  /// A move, a change to the children or a merge can dirty it without
  /// changing its own data.
  @internal
  bool get hasUnsavedLocalData => _hasLocalEdit;

  /// Whether anything other than this program's memory holds this object:
  /// it was read from a file, or a save of it completed, or a merge copied it
  /// in from another file.
  ///
  /// False only for an object created here and not saved since, which no copy
  /// of the database anywhere has seen. That is the question
  /// [KdbxDao.deletePermanently] asks before deciding whether removing the
  /// object is worth a `KdbxDeletedObject`: a record naming a uuid nobody has
  /// is junk, and every merge from here on carries it to every replica.
  ///
  /// Wrong in the safe direction, deliberately. Saying "known" of an object
  /// nobody else has costs one needless deletion record; saying "not known"
  /// of one another copy does hold loses the deletion, which comes back on the
  /// next sync. So every path that cannot prove an object is purely local
  /// says known - including a merge import, which is dirty and never saved
  /// yet plainly exists on the device it came from.
  ///
  /// The remaining inaccuracy is one save long: a save that was still running
  /// when the object was modified again leaves it dirty, and [clean] - which
  /// is what sets this - refuses an object dirtied after that save began. The
  /// object did reach the file. All that is forgone in that window is a
  /// record for a uuid no other copy has had time to read.
  bool _isKnownOutsideThisSession;

  /// See [_isKnownOutsideThisSession].
  bool get isKnownOutsideThisSession => _isKnownOutsideThisSession;

  /// Records that this object exists somewhere other than this program's
  /// memory, so that removing it has to be announced to the copies that hold
  /// it. For the merge import paths, which build a live object out of another
  /// file's state. See [_isKnownOutsideThisSession].
  @internal
  void markKnownOutsideThisSession() {
    _isKnownOutsideThisSession = true;
  }

  /// The modification time of the version the current edit replaces.
  ///
  /// An edit is always stamped after it, even when the clock still shows the
  /// same second - times are kept to the second, and a merge must be able to
  /// tell the edit from the version it replaced, which another device may
  /// hold. Taken once per edit rather than from the current time, so that
  /// the many changes one edit makes before it is saved do not each push the
  /// time a second further into the future.
  DateTime? _replacedVersionTime;

  @override
  bool clean(TimeSequence savedAt) {
    final cleaned = super.clean(savedAt);
    if (cleaned) {
      // the saved version is the one the next edit replaces.
      _hasLocalEdit = false;
      _isKnownOutsideThisSession = true;
    }
    return cleaned;
  }

  /// [clean], without the one part of it that only a real save may claim:
  /// this object's unsaved state is dropped, but nothing outside this
  /// program's memory has come to hold it, so [isKnownOutsideThisSession]
  /// keeps answering as before.
  ///
  /// See [KdbxFile.markClean], which is how an application reaches this.
  @internal
  bool cleanWithoutSaving(TimeSequence at) {
    final knownBefore = _isKnownOutsideThisSession;
    final cleaned = clean(at);
    _isKnownOutsideThisSession = knownBefore;
    return cleaned;
  }

  /// Whether a structural change is currently being applied, see
  /// [modifyStructural].
  @protected
  bool get isInStructuralChange => _structuralChangeDepth > 0;

  int _structuralChangeDepth = 0;

  /// Applies a change to the tree structure — a move of this object, or a
  /// change to the children of this group. Such a change does not modify the
  /// data of the object itself, so it must not update
  /// [KdbxTimes.lastModificationTime] (a move updates
  /// [KdbxTimes.locationChanged] instead): merging compares the modification
  /// time to decide whose data is newer, and for entries a modification would
  /// also create a new history revision.
  ///
  /// The object still becomes dirty, so the change is saved as usual.
  @internal
  RET modifyStructural<RET>(RET Function() body) {
    _structuralChangeDepth++;
    try {
      return modify(body);
    } finally {
      _structuralChangeDepth--;
    }
  }

  /// Whether a merge is currently copying the other file's state onto this
  /// object, see [modifyAdoptingMergedChange].
  @protected
  bool get isAdoptingMergedChange => _adoptingMergedChangeDepth > 0;

  int _adoptingMergedChangeDepth = 0;

  /// Applies a change which a merge takes over from the other file: [body]
  /// copies that file's data *and* its times onto this object.
  ///
  /// Merging is not editing. The change was authored on another device at the
  /// time the other file records, and that time has to arrive with it, so
  /// unlike [modify] this does not stamp [KdbxTimes.lastModificationTime]
  /// with now afterwards. Stamping it made every merge look like a fresh edit
  /// by the merging side: two copies merging each other then took turns
  /// "winning" without ever converging, and a copy that merely relayed an
  /// older edit beat a genuinely newer one made elsewhere.
  ///
  /// It does not record a history revision either - that is the caller's to
  /// take, before the overwrite, since only the caller knows it is replacing
  /// state. The object still becomes dirty, so the change is saved.
  @internal
  RET modifyAdoptingMergedChange<RET>(RET Function() body) {
    _adoptingMergedChangeDepth++;
    try {
      return modify(body);
    } finally {
      _adoptingMergedChangeDepth--;
      // the version taken over exists on another device, so a later edit
      // here has to be stamped after it.
      _hasLocalEdit = false;
    }
  }

  bool wasModifiedAfter(KdbxObject other) => times.lastModificationTime
      .get()!
      .isAfter(other.times.lastModificationTime.get()!);

  bool wasMovedAfter(KdbxObject other) =>
      times.locationChanged.get()!.isAfter(other.times.locationChanged.get()!);

  /// Chooses between two different parents of the same object. Prefer the
  /// root on a tie so replaying a move discarded to break a cycle cannot
  /// reintroduce it. Otherwise the parent UUID gives both devices one order.
  @internal
  bool winsLocationOver(KdbxObject other) {
    final ours = times.locationChanged.get() ?? DateTimeUtcNode.minDate;
    final theirs = other.times.locationChanged.get() ?? DateTimeUtcNode.minDate;
    if (!ours.isAtSameMomentAs(theirs)) {
      return ours.isAfter(theirs);
    }
    final a = parent!;
    final b = other.parent!;
    if (a.parent == null || b.parent == null) {
      return a.parent == null && b.parent != null;
    }
    return a.uuid.uuid.compareTo(b.uuid.uuid) > 0;
  }

  /// Takes [other]'s [KdbxTimes.locationChanged] if it is newer than ours,
  /// and [previousParentGroup] with it.
  ///
  /// Both files can also hold the same move with a different previous group:
  /// up to version 2.9.0 a merge did not take it over. Then the greater uuid
  /// wins, and any wins over none, so that both devices choose alike.
  ///
  /// Both merge directions must do this, whichever way round the *data*
  /// comparison goes. Reconciling it only where the incoming data wins would
  /// apply the newer-wins rule in one direction and nothing in the other, so
  /// two copies holding the object in the same group would keep different
  /// location times - and a third copy with a move in between would then be
  /// accepted by one of them and refused by the other, putting the object in
  /// different groups on the two devices.
  ///
  /// Adopting a location time is not a data modification, so this goes
  /// through [modifyStructural] rather than [modify]: it marks the object
  /// dirty - a write to [times] does not dirty the object which owns it -
  /// without letting [onAfterAnyModify] restamp
  /// [KdbxTimes.lastModificationTime], the very coupling this avoids.
  /// Calling [KdbxFile.dirtyObject] alone would not do: it leaves [isDirty]
  /// false, so [clean] refuses to clear the object after a save and the file
  /// stays dirty for good.
  void mergeLocationChangedFrom(
    MergeContext mergeContext,
    KdbxObject other,
  ) {
    final theirs = other.internalPreviousParent;
    if (!other.times.locationChanged.isAfter(times.locationChanged)) {
      final sameMove =
          !times.locationChanged.isAfter(other.times.locationChanged) &&
          parent?.uuid == other.parent?.uuid;
      final ours = internalPreviousParent?.uuid ?? '';
      if (sameMove && (theirs?.uuid ?? '').compareTo(ours) > 0) {
        internalAdoptPreviousParent(theirs);
        mergeContext.trackChange(
          this,
          node: KdbxXml.NODE_PREVIOUS_PARENT_GROUP,
        );
      }
      return;
    }
    modifyStructural(
      () => times.locationChanged.set(other.times.locationChanged.get()),
    );
    internalAdoptPreviousParent(theirs);
    mergeContext.trackChange(this, node: 'LocationChanged');
  }

  @override
  XmlElement toXml() {
    final el = super.toXml();
    XmlUtils.removeChildrenByName(el, 'Times');
    el.children.add(times.toXml());
    return el;
  }

  @internal
  void internalChangeParent(KdbxGroup? parent) {
    modifyStructural(() {
      previousParentGroup.set(_parent?.uuid);
      _parent = parent;
    });
  }

  void merge(MergeContext mergeContext, covariant KdbxObject other);

  bool isInRecycleBin() {
    final targetGroup = file.recycleBin;
    if (targetGroup == null) {
      return false;
    }
    return isInGroup(targetGroup);
  }

  bool isInGroup(KdbxGroup group) {
    final parent = this.parent;
    return parent != null && (parent == group || parent.isInGroup(group));
  }
}

class KdbxUuid {
  const KdbxUuid(this.uuid);

  KdbxUuid.random() : this(base64.encode(Uuid.parse(uuidGenerator.v4())));

  KdbxUuid.fromBytes(Uint8List bytes) : this(base64.encode(bytes));

  /// https://tools.ietf.org/html/rfc4122.html#section-4.1.7
  /// > The nil UUID is special form of UUID that is specified to have all
  ///   128 bits set to zero.
  static const NIL = KdbxUuid('AAAAAAAAAAAAAAAAAAAAAA==');

  static final Uuid uuidGenerator = Uuid(goptions: GlobalOptions(CryptoRNG()));

  /// base64 representation of uuid.
  final String uuid;

  Uint8List toBytes() => base64.decode(uuid);

  @override
  String toString() => uuid;

  @override
  bool operator ==(Object other) =>
      identical(this, other) || other is KdbxUuid && uuid == other.uuid;

  @override
  int get hashCode => uuid.hashCode;

  /// Whether this is the [NIL] uuid.
  bool get isNil => this == NIL;
}
