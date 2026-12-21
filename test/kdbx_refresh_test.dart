import 'dart:typed_data';

import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_object.dart' show KdbxObjectInternal;
import 'package:test/test.dart';

import 'internal/test_utils.dart';

void main() {
  final util = TestUtil();
  late KdbxFile cache;
  late KdbxFile remote;
  late KdbxEntry held;
  late KdbxGroup root;

  setUp(() async {
    final base = util.createEmptyFile();
    final group = base.createGroup(parent: base.body.rootGroup, name: 'folder');
    util.createEntry(base, group, 'keep', 'old');
    util.createEntry(base, group, 'missing', 'removed');
    final bytes = await base.save();
    cache = await util.readKdbxFileBytes(bytes);
    remote = await util.readKdbxFileBytes(bytes);
    root = cache.body.rootGroup;
    held = root.groups.single.entries.first;
  });

  String? password(KdbxEntry entry) =>
      entry.getString(KdbxKeyCommon.PASSWORD)?.getText();

  test('adopts the exact remote tree even without deletion records', () async {
    final folder = root.groups.single;
    final removed = folder.entries.last;
    final source = remote.body.rootGroup.groups.single;
    remote.deletePermanently(source.entries.last);
    remote.body.deletedObjects.clear();
    final incoming = source.entries.single;
    incoming.setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString('origin'),
    );
    incoming.customData['plugin'] = 'updated';
    incoming.createBinary(
      isProtected: false,
      name: 'doc',
      bytes: Uint8List.fromList([1, 2]),
    );
    remote.body.meta.databaseName.set('origin');
    final parent = remote.createGroup(
      parent: remote.body.rootGroup,
      name: 'new',
    );
    remote.move(source, parent);
    remote.move(incoming, parent);
    util.createEntry(remote, parent, 'new', 'created');
    // Even an older timestamp must win on this path.
    incoming.times.lastModificationTime.set(DateTime.utc(2000));
    final bytes = await remote.save();
    final expected = await util.readKdbxFileBytes(bytes);

    final plan = await cache.prepareRefresh(bytes);
    expect(password(held), 'old');
    final cleanEvents = <bool>[];
    final changes = held.changes.listen((e) => cleanEvents.add(e.isDirty));
    addTearDown(changes.cancel);
    expect(plan.apply(), [removed]);
    expect(plan.apply(), isNull);
    await Future<void>.delayed(Duration.zero);
    expect(cleanEvents, [false]);
    expect(cache.body.rootGroup, same(root));
    final newParent = root.groups.single;
    expect(newParent.groups.single, same(folder));
    expect(newParent.entries.first, same(held));
    expect(held.parent, same(newParent));
    expect(held.file, same(cache));
    expect(held.history.single.parent, same(newParent));
    expect(held.history.single.file, same(cache));
    expect(newParent.entries.last.file, same(cache));
    expect(removed.parent, isNull);
    expect(removed.isRemovedByMerge, isTrue);
    expect(
      () => removed.label = 'lost',
      throwsA(isA<KdbxObjectRemovedException>()),
    );
    expect(() => cache.restore(removed), throwsStateError);
    expect(cache.body.deletedObjects, isEmpty);
    expect(cache.isDirty, isFalse);
    expect(
      cache.body.meta.toXml().toXmlString(),
      expected.body.meta.toXml().toXmlString(),
    );
    expect(
      root.toXml().toXmlString(),
      expected.body.rootGroup.toXml().toXmlString(),
    );
    expect(password(held), 'origin');
    expect(held.binaryEntries.single.value.value, [1, 2]);
    expect(cache.kdfFingerprint, expected.kdfFingerprint);
    final fromKey = await util.readKdbxFileBytes(
      bytes,
      credentials: cache.transformedKeyCredentials!,
    );
    expect(fromKey.body.rootGroup.getAllEntries(), hasLength(2));

    held.label = 'after refresh';
    expect(cache.isDirty, isTrue);
    final saved = await util.saveAndRead(cache);
    final kept = saved.body.rootGroup.groups.single.entries.first;
    expect(kept.label, 'after refresh');
    expect(kept.customData['plugin'], 'updated');
    expect(password(kept.history.last), 'origin');
    expect(kept.binaryEntries.single.value.value, [1, 2]);
    expect(saved.body.rootGroup.getAllEntries(), hasLength(2));
    expect(saved.body.deletedObjects, isEmpty);
  });

  group('rejected edits after a refresh', () {
    late KdbxGroup folder;
    final removed = throwsA(isA<KdbxObjectRemovedException>());

    setUp(() async {
      folder = root.groups.single;
      remote.deletePermanently(remote.body.rootGroup.groups.single);
      (await cache.prepareRefresh(await remote.save())).apply();
      expect(held.isRemovedByMerge, isTrue);
      expect(cache.isDirty, isFalse);
    });

    test('do not install a custom icon', () {
      final icon = KdbxCustomIcon(uuid: KdbxUuid.random(), data: Uint8List(1));
      expect(() => held.customIcon = icon, removed);
      expect(cache.body.meta.customIcons, isEmpty);
      expect(cache.isDirty, isFalse);
    });

    test('do not create a recycle bin', () {
      expect(() => cache.deleteEntry(held), removed);
      expect(() => cache.deleteGroup(folder), removed);
      expect(cache.recycleBin, isNull);
      expect(cache.isDirty, isFalse);
    });

    test('do not register unreachable children as dirty', () {
      expect(() => cache.createGroup(parent: folder, name: 'new'), removed);
      expect(() => KdbxEntry.create(cache, folder), removed);
      expect(cache.isDirty, isFalse);
    });
  });

  test('restoring an older snapshot discards cache-only data', () async {
    final backup = await remote.save();
    held.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString('newer'));
    held.customData['plugin'] = 'local';
    held.createBinary(
      isProtected: false,
      name: 'local',
      bytes: Uint8List.fromList([3, 4]),
    );
    final deleted = root.groups.single.entries.last;
    cache.deletePermanently(deleted);
    await cache.save();
    expect(held.history, isNotEmpty);
    expect(cache.ctx.binariesIterable, isNotEmpty);
    expect(cache.body.deletedObjects, isNotEmpty);

    expect((await cache.prepareRefresh(backup)).apply(), isEmpty);
    expect(root.groups.single.entries.first, same(held));
    expect(password(held), 'old');
    expect(held.history, isEmpty);
    expect(held.customData.entries, isEmpty);
    expect(held.binaryEntries, isEmpty);
    expect(cache.ctx.binariesIterable, isEmpty);
    expect(cache.body.deletedObjects, isEmpty);
    expect(root.groups.single.entries.last.uuid, deleted.uuid);
    expect(cache.isDirty, isFalse);
  });

  test('drops absent groups and adopts the remote bin and records', () async {
    expect(cache.recycleBin, isNull);
    final oldGroup = root.groups.single;
    final group = remote.body.rootGroup.groups.single;
    remote.deleteEntry(group.entries.first);
    remote.deletePermanently(group);
    final bytes = await remote.save();
    final removed = (await cache.prepareRefresh(bytes)).apply()!;
    expect(removed, contains(oldGroup));
    expect(oldGroup.entries, isEmpty);
    expect(oldGroup.parent, isNull);
    expect(cache.recycleBin!.entries.single, same(held));
    expect(held.isInRecycleBin(), isTrue);
    expect(
      cache.body.deletedObjects.map((e) => e.uuid),
      remote.body.deletedObjects.map((e) => e.uuid),
    );
    expect(cache.isDirty, isFalse);
    final changed = cache.dirtyObjectsChanged.first;
    cache.body.meta.databaseName.set('edited');
    expect(await changed, isEmpty);
    expect(cache.isDirty, isTrue);
  });

  test('a KDBX 3 vault upgraded elsewhere adopts the new header', () async {
    final old = await util.readKdbxFile('test/FooBar.kdbx', password: 'FooBar');
    final original = old.body.rootGroup;
    final updated = await util.readKdbxFile(
      'test/FooBar.kdbx',
      password: 'FooBar',
    );
    updated.upgrade(KdbxVersion.V4.major);
    final bytes = await updated.save();
    expect((await old.prepareRefresh(bytes)).apply(), isEmpty);
    expect(old.header.version, KdbxVersion.V4);
    expect(old.body.rootGroup, same(original));
    expect(old.isDirty, isFalse);
    expect(old.transformedKeyCredentials, isNotNull);
    for (final object in original.getAllGroupsAndEntries()) {
      expect(object.ctx, same(old.ctx));
      expect(object.file, same(old));
    }
    final saved = await util.saveAndRead(old);
    expect(saved.header.version, KdbxVersion.V4);
    expect(saved.body.rootGroup.uuid, original.uuid);
  });

  test('an edit while decrypting invalidates the plan', () async {
    final bytes = await remote.save();
    final pending = cache.prepareRefresh(bytes);
    held.label = 'local';
    expect((await pending).apply(), isNull);
    expect(held.label, 'local');
    await expectLater(cache.prepareRefresh(bytes), throwsStateError);
  });

  test('save, competing refresh and disposal invalidate the plan', () async {
    final bytes = await remote.save();
    final beforeSave = await cache.prepareRefresh(bytes);
    await cache.save();
    expect(beforeSave.apply(), isNull);
    final earlier = await cache.prepareRefresh(bytes);
    expect((await cache.prepareRefresh(bytes)).apply(), isEmpty);
    expect(earlier.apply(), isNull);
    final beforeClose = await cache.prepareRefresh(bytes);
    cache.dispose();
    expect(beforeClose.apply(), isNull);
  });

  test('ambiguous and unrelated snapshots leave the cache untouched', () async {
    final previous = cache.body;
    final unrelated = await cache.prepareRefresh(
      await util.createEmptyFile().save(),
    );
    expect(unrelated.apply, throwsA(isA<KdbxUnsupportedException>()));
    remote.body.rootGroup.groups.single.entries.last.forceSetUuid(held.uuid);
    final invalid = await cache.prepareRefresh(await remote.save());
    expect(invalid.apply, throwsA(isA<KdbxMergeException>()));
    expect(cache.body, same(previous));
    expect(root.groups.single.entries.first, same(held));
    expect(cache.isDirty, isFalse);
  });
}
