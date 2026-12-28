import 'dart:async';
import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:kdbx/src/credentials/credentials.dart';
import 'package:kdbx/src/crypto/protected_value.dart';
import 'package:kdbx/src/kdbx_consts.dart';
import 'package:kdbx/src/kdbx_dao.dart';
import 'package:kdbx/src/kdbx_entry.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_group.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/utils/sequence.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:quiver/check.dart';
import 'package:synchronized/synchronized.dart';
import 'package:xml/xml.dart' as xml;

final _logger = Logger('kdbx_file');

typedef FileSaveCallback<T> = Future<T> Function(Uint8List bytes);

class KdbxFile {
  KdbxFile(
    KdbxReadWriteContext ctx,
    this.kdbxFormat,
    this._credentials,
    KdbxHeader header,
    KdbxBody body,
  ) : _ctx = ctx,
      _header = header,
      _body = body {
    for (final obj in _allObjects) {
      obj.file = this;
    }
    _settingsSubscriptions = _watchSettings(body);
    final duplicates = findDuplicateUuidObjects();
    duplicateUuidsOnOpen = Set.unmodifiable(duplicates.keys);
    if (duplicates.isNotEmpty) {
      _logger.severe(
        'This file carries ${duplicates.length} uuid(s) which are used by '
        'more than one live object - the residue of a merge bug in kdbx up '
        'to 2.5.0. Merging it will not work correctly until it is repaired, '
        'see KdbxDao.mergeDuplicateUuidEntries. '
        '${duplicates.entries.map((e) => '${e.key}: ${e.value.length}').join(', ')}',
      );
    }
  }

  /// The uuids which were carried by more than one live object when this file
  /// was opened - the residue of the merge bug fixed after 2.5.0, which added
  /// an incoming entry's history revisions to the group as live entries.
  ///
  /// Empty for a healthy file. Reading such a file deliberately succeeds (the
  /// data is all there, and the user needs it), but callers should warn and
  /// offer to repair, see [KdbxDao.mergeDuplicateUuidEntries]. The set is a
  /// snapshot: it keeps saying what the file looked like on disk even after a
  /// repair. For the current state use [findDuplicateUuidObjects].
  late final Set<KdbxUuid> duplicateUuidsOnOpen;

  static final protectedValues = Expando<ProtectedValue>();

  static ProtectedValue? protectedValueForNode(xml.XmlElement node) {
    return protectedValues[node];
  }

  static void setProtectedValueForNode(
    xml.XmlElement node,
    ProtectedValue? value,
  ) {
    protectedValues[node] = value;
  }

  final KdbxFormat kdbxFormat;
  KdbxReadWriteContext _ctx;
  KdbxReadWriteContext get ctx => _ctx;
  Credentials get credentials => _credentials;
  set credentials(Credentials credentials) {
    // the derived key belongs to the old credentials.
    _transformedKey = null;
    body.meta.modify(() => _credentials = credentials);
  }

  Credentials _credentials;

  Uint8List? _transformedKey;

  /// Records the key derivation output for [transformedKeyCredentials].
  /// Called by [KdbxFormat] after reading or writing a kdbx4 file.
  void setTransformedKey(Uint8List transformedKey) {
    _transformedKey = transformedKey;
  }

  /// Fingerprint of the key derivation parameters currently in the header.
  ///
  /// Changes on every save. Compare against
  /// [TransformedKeyCredentials.kdfFingerprint] to tell whether a stored
  /// derived key still applies to this file.
  String get kdfFingerprint => header.kdfFingerprint;

  /// Credentials which reopen this file without re-running the key derivation
  /// function, or `null` if the file has not been read or written yet in this
  /// session (or is not kdbx4).
  ///
  /// Intended for environments that cannot afford Argon2 — notably the iOS
  /// AutoFill extension, whose process memory limit is far below what Argon2
  /// needs at usual KeePass settings.
  ///
  /// Security: this is as good as the master password *for the current
  /// revision of the file*. It expires on the next save, since
  /// [KdbxHeader.generateSalts] rotates the KDF salt — which bounds the damage
  /// a leaked copy can do, unlike the composite hash. Store it accordingly.
  TransformedKeyCredentials? get transformedKeyCredentials {
    final transformedKey = _transformedKey;
    if (transformedKey == null) {
      return null;
    }
    return TransformedKeyCredentials(
      transformedKey: transformedKey,
      kdfFingerprint: kdfFingerprint,
    );
  }

  KdbxHeader _header;
  KdbxHeader get header => _header;
  KdbxBody _body;
  KdbxBody get body => _body;
  final Set<KdbxObject> dirtyObjects = {};

  /// Whether there is anything to save: an entry or group in [dirtyObjects],
  /// or a change to the database settings (`body.meta`), which are not
  /// listed there. A change to a setting is announced on
  /// [dirtyObjectsChanged] all the same.
  bool get isDirty => dirtyObjects.isNotEmpty || body.meta.hasUnsavedChanges;

  // Settings are not KdbxObjects. Announce their first change since a save
  // on the same stream and move these listeners with the accepted snapshot.
  List<StreamSubscription<void>> _watchSettings(KdbxBody snapshot) => [
    for (final node in <KdbxNode>[snapshot.meta, snapshot.meta.customData]) ...[
      node.changes
          .where((event) => event.isDirty)
          .listen((_) => _announceDirtyObjects()),
    ],
  ];

  late List<StreamSubscription<void>> _settingsSubscriptions;
  final StreamController<Set<KdbxObject>> _dirtyObjectsChanged =
      StreamController<Set<KdbxObject>>.broadcast();

  /// lock used by [KdbxFormat] to synchronize saves,
  /// because save actions are not thread save.
  /// see [KdbxFileInternal.saveLock].
  final Lock _saveLock = Lock();

  Stream<Set<KdbxObject>> get dirtyObjectsChanged =>
      _dirtyObjectsChanged.stream;

  // ignore: prefer_function_declarations_over_variables
  static final FileSaveCallback<Uint8List> _saveToBytes = (bytes) async {
    return bytes;
  };

  // @Deprecated('Use [saveTo] instead.')
  Future<Uint8List> save() async {
    return kdbxFormat.save(this, _saveToBytes);
  }

  Future<T> saveTo<T>(FileSaveCallback<T> saveBytes) {
    return kdbxFormat.save(this, saveBytes);
  }

  /// Marks all dirty objects as clean. Called by [KdbxFormat.save].
  void onSaved(TimeSequence savedAt) {
    final cleanedObjects = dirtyObjects.where((e) => e.clean(savedAt)).toList();

    dirtyObjects.removeAll(cleanedObjects);
    body.meta.internalOnSaved(savedAt);
    _logger.finer('Saved. Remaining dirty objects: ${dirtyObjects.length}');
    _announceDirtyObjects();
  }

  /// Drops the unsaved state recorded for [objects], the way a save would,
  /// without writing anything.
  ///
  /// Only the bookkeeping changes. The objects keep every value they hold and
  /// simply stop being a reason to save the file, so an object that still
  /// carries an edit keeps it for as long as the file stays open and loses it
  /// the moment the file is read again. This is for objects whose current
  /// state has stopped mattering - above all ones just handed to
  /// [KdbxDao.deletePermanently] - and it is never a way to undo an edit.
  /// Nothing here reverts anything.
  ///
  /// Objects not listed keep their unsaved state, so a file with other pending
  /// edits is still dirty afterwards. That is why this takes a list instead of
  /// clearing the file: the object an application wants to abandon is rarely
  /// the only one the user has touched.
  ///
  /// The case it exists for is the user adding an entry, entering nothing and
  /// going back. The application removes the entry again and wants the file to
  /// look as it did before the add - no unsaved changes, no save prompt -
  /// which means clearing what the entry left behind *and* what adding it left
  /// on the group:
  ///
  /// ```dart
  /// final group = entry.parent!;
  /// file.deletePermanently(entry);
  /// file.markClean([entry, group]);
  /// ```
  ///
  /// Whether the group holds anything else unsaved is the caller's to check. A
  /// group renamed while the entry was open carries an edit of the user's, and
  /// listing it here would leave that edit unsaved with nothing left to prompt
  /// for it.
  ///
  /// With [customData], the custom data of the database
  /// (`KdbxMeta.customData`) is marked clean as well. It is no [KdbxObject],
  /// and no reason to save if an application only counts something in there:
  /// after a failed save, the new count would otherwise keep the file dirty
  /// and [prepareRefresh] from working. Other settings stay as they are.
  ///
  /// This covers every unsaved item in there, not only the application's
  /// own: also one of a plugin, or one which a [merge] brought in. Like the
  /// objects, they keep their values, but nothing is left to prompt for them.
  ///
  /// This is not a save, so it does not make anything outside this program's
  /// memory hold the objects: [KdbxObject.isKnownOutsideThisSession] goes on
  /// answering that question for itself.
  void markClean(Iterable<KdbxObject> objects, {bool customData = false}) {
    internalInvalidateRefresh();
    final at = TimeSequence.now();
    final cleanedObjects = objects
        .where((object) => object.cleanWithoutSaving(at))
        .toList();

    dirtyObjects.removeAll(cleanedObjects);
    final databaseData = body.meta.customData;
    if (customData && databaseData.isDirty) {
      databaseData.clean(at);
    }
    _logger.finer(
      'Marked ${cleanedObjects.length} object(s) clean without saving. '
      'Remaining dirty objects: ${dirtyObjects.length}',
    );
    _announceDirtyObjects();
  }

  Iterable<KdbxObject> get _allObjects => body.rootGroup
      .getAllGroups()
      .cast<KdbxObject>()
      .followedBy(body.rootGroup.getAllEntries());

  /// Live objects which share their uuid with at least one other live object,
  /// keyed by that uuid. Every value holds at least two objects. Empty for a
  /// healthy file.
  ///
  /// History entries share their parent entry's uuid by design and are not
  /// live objects, so they never show up here.
  ///
  /// Objects without a usable uuid are skipped rather than grouped together:
  /// [KdbxObject.uuid] throws where the `<UUID>` element is missing or
  /// doubled, and an empty or NIL uuid is not an identity - collapsing
  /// everything that shares one would merge unrelated entries. This runs on
  /// every read, so it must not be the thing that stops a file from opening.
  Map<KdbxUuid, List<KdbxObject>> findDuplicateUuidObjects() {
    final byUuid = <KdbxUuid, List<KdbxObject>>{};
    for (final obj in _allObjects) {
      final uuid = obj.uuidOrNull;
      if (uuid == null || uuid.uuid.isEmpty || uuid.isNil) {
        continue;
      }
      (byUuid[uuid] ??= []).add(obj);
    }
    byUuid.removeWhere((uuid, objects) => objects.length < 2);
    return byUuid;
  }

  Set<KdbxObject>? _merging;

  void dirtyObject(KdbxObject kdbxObject) {
    final pending = _merging;
    if (pending != null) {
      pending.add(kdbxObject);
      return;
    }
    dirtyObjects.add(kdbxObject);
    _announceDirtyObjects();
  }

  void _announceDirtyObjects() {
    if (_dirtyObjectsChanged.isClosed) {
      return;
    }
    // Nobody would get the copy, which takes long with many dirty objects.
    if (!_dirtyObjectsChanged.hasListener) {
      return;
    }
    _dirtyObjectsChanged.add(UnmodifiableSetView(Set.of(dirtyObjects)));
  }

  void dispose() {
    for (final subscription in _settingsSubscriptions) {
      subscription.cancel();
    }
    _dirtyObjectsChanged.close();
  }

  CachedValue<KdbxGroup>? _recycleBin;

  /// Returns the recycle bin, if it exists, null otherwise.
  KdbxGroup? get recycleBin => (_recycleBin ??= _findRecycleBin()).value;

  CachedValue<KdbxGroup> _findRecycleBin() {
    final uuid = body.meta.recycleBinUUID.get();
    if (uuid?.isNil != false) {
      return CachedValue.withNull();
    }
    try {
      return CachedValue.withValue(findGroupByUuid(uuid));
    } catch (e, stackTrace) {
      _logger.severe(
        'Inconsistency error, uuid $uuid not found in '
        '${body.rootGroup.getAllGroups().length} groups.',
        e,
        stackTrace,
      );
      return CachedValue.withNull();
    }
  }

  KdbxGroup _createRecycleBin() {
    body.meta.recycleBinEnabled.set(true);
    final group = createGroup(parent: body.rootGroup, name: 'Trash');
    group.icon.set(KdbxIcon.TrashBin);
    group.enableAutoType.set(false);
    group.enableSearching.set(false);
    body.meta.recycleBinUUID.set(group.uuid);
    _recycleBin = CachedValue.withValue(group);
    return group;
  }

  KdbxGroup getRecycleBinOrCreate() {
    return recycleBin ?? _createRecycleBin();
  }

  /// Upgrade v3 file to v4.
  void upgrade(int majorVersion) {
    checkArgument(majorVersion == 4, message: 'Must be majorVersion 4');
    body.meta.settingsChanged.setToNow();
    body.meta.headerHash.remove();
    header.upgrade(majorVersion);
  }

  int _revision = 0;

  bool get _canRefresh =>
      !isDirty &&
      !_saveLock.locked &&
      _merging == null &&
      !_dirtyObjectsChanged.isClosed;

  /// Decrypt a complete replacement for a clean, cached copy. The caller
  /// must verify that the source, accepted revision and editor are still
  /// current immediately before calling [KdbxRefresh.apply].
  Future<KdbxRefresh> prepareRefresh(Uint8List bytes) async {
    if (!_canRefresh) {
      throw StateError('Refresh requires a clean, idle, open file.');
    }
    final revision = _revision;
    final fresh = await kdbxFormat.read(bytes, credentials);
    // The temporary file never escapes. Keep the parsed data, not its
    // listeners. Only this file will own the data after publication.
    fresh.dispose();
    return KdbxRefresh._(this, fresh, revision);
  }

  /// Merges the given file into this file.
  /// Both files must have the same origin (ie. same root group UUID).
  ///
  /// Existing objects keep their identity. A failed merge leaves this file
  /// unchanged, including any unsaved edits. A [KdbxMergeException] means
  /// the result would violate the database's structural invariants.
  MergeContext merge(KdbxFile other) => body.merge(other.body);
}

extension KdbxInternal on KdbxFile {
  Lock get saveLock => _saveLock;

  @internal
  void internalInvalidateRefresh() {
    _revision++;
  }

  /// Imported nodes and changed objects become visible to listeners together,
  /// and only after validation. Existing unsaved objects remain dirty.
  @internal
  MergeContext internalRunMerge(MergeContext Function() merge) {
    if (_merging != null) {
      throw StateError('A merge is already in progress.');
    }
    internalInvalidateRefresh();
    final pending = _merging = <KdbxObject>{};
    try {
      final result = merge();
      _recycleBin = null;
      if (pending.isNotEmpty) {
        dirtyObjects.addAll(pending);
        _announceDirtyObjects();
      }
      return result;
    } finally {
      _merging = null;
    }
  }
}

/// A single-use refresh of an untouched cache from its authoritative source.
/// Live groups and entries keep their identity. Re-read metadata, history
/// and other snapshot-specific values from them after applying.
final class KdbxRefresh {
  KdbxRefresh._(this._file, this._fresh, this._revision);

  final KdbxFile _file;
  KdbxFile? _fresh;
  final int _revision;

  /// Returns the detached objects, or null if the refresh became stale.
  /// Publish the matching origin bytes and revision without awaiting again.
  List<KdbxObject>? apply() {
    final fresh = _fresh;
    _fresh = null;
    if (fresh == null || !_file._canRefresh || _file._revision != _revision) {
      return null;
    }

    final current = _file.body.internalRefreshIndex();
    final incoming = fresh.body.internalRefreshIndex();
    final root = _file.body.rootGroup;
    if (root.uuid != fresh.body.rootGroup.uuid) {
      throw KdbxUnsupportedException('Refresh would replace another database.');
    }
    // Resolve every reference before writing. A missing UUID is a removal
    // even if the authoritative file has no deletion record for it.
    final targets = Map<KdbxObject, KdbxObject>.identity();
    for (final MapEntry(key: id, value: source) in incoming.entries) {
      final target = current[id] ?? source;
      if ((source is KdbxGroup) != (target is KdbxGroup)) {
        throw KdbxMergeException('UUID changed object type', id);
      }
      targets[source] = target;
    }
    final removed = List<KdbxObject>.unmodifiable(
      current.values.where((object) => !incoming.containsKey(object.uuid)),
    );
    final install = <void Function()>[];
    for (final MapEntry(key: source, value: target) in targets.entries) {
      final parent = targets[source.parent] as KdbxGroup?;
      if (source is KdbxGroup) {
        final group = target as KdbxGroup;
        final groups = source.groups
            .map((g) => targets[g] as KdbxGroup)
            .toList();
        final entries = source.entries
            .map((e) => targets[e] as KdbxEntry)
            .toList();
        install.add(() {
          group.internalRefreshObject(source, _file, parent);
          group.internalRefreshChildren(groups, entries);
        });
      } else {
        final entry = target as KdbxEntry;
        final parsed = source as KdbxEntry;
        // History belongs to the new snapshot and is never matched by UUID.
        void bindHistory(KdbxEntry revision) {
          revision.internalRefreshObject(revision, _file, parent);
          revision.history.forEach(bindHistory);
        }

        parsed.history.forEach(bindHistory);
        install.add(() {
          entry.internalRefreshObject(parsed, _file, parent);
          entry.internalRefreshEntry(parsed);
        });
      }
    }
    final next = KdbxBody.read(fresh.body.node, fresh.body.meta, root);
    final listeners = _file._watchSettings(next);

    // No parsing, user edits, asynchronous work or notifications during
    // installation. Keep the header, binary pool and derived key together.
    _file.internalInvalidateRefresh();
    for (final applyState in install) {
      applyState();
    }
    for (final object in removed) {
      object.internalDetachOnRefresh();
      if (object is KdbxGroup) {
        object.internalRefreshChildren([], []);
      }
    }
    for (final subscription in _file._settingsSubscriptions) {
      unawaited(subscription.cancel());
    }
    _file
      .._body = next
      .._ctx = fresh.ctx
      .._header = fresh.header
      .._transformedKey = fresh._transformedKey
      .._settingsSubscriptions = listeners
      .._recycleBin = null;
    for (final object in current.values) {
      object.internalNotifyRefresh();
    }
    _file._announceDirtyObjects();
    return removed;
  }
}

class CachedValue<T> {
  CachedValue.withNull() : value = null;
  CachedValue.withValue(this.value) : assert(value != null);

  final T? value;
}
