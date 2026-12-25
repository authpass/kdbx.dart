import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:test/test.dart';

import 'internal/test_utils.dart';

/// [KdbxGroup.addEntry] remembers the uuids of the entries in the group. These
/// tests change them in every other way there is, and add an entry afterwards.
void main() {
  final util = TestUtil();
  late KdbxFile file;
  late KdbxGroup root;
  late KdbxEntry first;
  late KdbxEntry second;

  setUp(() {
    file = util.createEmptyFile();
    root = file.body.rootGroup;
    first = util.createEntry(file, root, 'first', 'pass');
    second = util.createEntry(file, root, 'second', 'pass');
  });

  KdbxEntry add(KdbxGroup group, KdbxUuid uuid) {
    final entry = KdbxEntry.create(group.file, group)..forceSetUuid(uuid);
    group.addEntry(entry);
    return entry;
  }

  void expectRejected(KdbxGroup group, KdbxUuid uuid) {
    final before = group.entries;
    expect(
      () => add(group, uuid),
      throwsA(
        isA<KdbxDuplicateUuidException>().having((e) => e.uuid, 'uuid', uuid),
      ),
    );
    expect(group.entries, before);
  }

  void expectAccepted(KdbxGroup group, KdbxUuid uuid) {
    final entry = add(group, uuid);
    expect(group.entries.last, same(entry));
    expectRejected(group, uuid);
  }

  group('addEntry', () {
    test('rejects every uuid in the group, and only those', () async {
      final other = file.createGroup(parent: root, name: 'other');
      expectRejected(root, first.uuid);
      expectRejected(root, second.uuid);
      expectAccepted(other, first.uuid);
    });

    test('rejects a uuid read from a file', () async {
      final reread = await util.saveAndRead(file);
      expectRejected(reread.body.rootGroup, first.uuid);
      expectRejected(reread.body.rootGroup, second.uuid);
    });

    test('rejects the same entry twice', () {
      expect(
        () => root.addEntry(first),
        throwsA(isA<KdbxDuplicateUuidException>()),
      );
      expect(root.entries, [first, second]);
    });

    test('follows a changed uuid', () {
      final before = first.uuid;
      final after = KdbxUuid.random();
      first.forceSetUuid(after);
      expectRejected(root, after);
      expectAccepted(root, before);
    });

    test('follows a changed uuid of one of two duplicates', () {
      final shared = first.uuid;
      second.forceSetUuid(shared);
      expectRejected(root, shared);

      final after = KdbxUuid.random();
      second.forceSetUuid(after);
      expectRejected(root, shared);
      expectRejected(root, after);
    });

    test('follows an entry which had no uuid before', () {
      XmlUtils.removeChildrenByName(first.node, KdbxXml.NODE_UUID);
      // reads the uuids of the group again.
      second.forceSetUuid(KdbxUuid.random());
      expectRejected(root, second.uuid);

      first.forceSetUuid(KdbxUuid.random());
      expectRejected(root, first.uuid);
    });

    test('accepts the uuid of a removed entry', () {
      file.deletePermanently(first);
      expectRejected(root, second.uuid);
      expectAccepted(root, first.uuid);
    });

    test('rejects a uuid while a duplicate of the removed entry is left', () {
      second.forceSetUuid(first.uuid);
      expectRejected(root, first.uuid);
      file.deletePermanently(first);
      expect(root.entries, [second]);
      expectRejected(root, second.uuid);
    });

    test('follows an entry moved away and back', () {
      final other = file.createGroup(parent: root, name: 'other');
      util.createEntry(file, other, 'third', 'pass');

      file.move(first, other);
      expectRejected(other, first.uuid);
      file.move(first, root);
      expect(root.entries, [second, first]);
      expectRejected(root, first.uuid);
      expectAccepted(other, first.uuid);
    });
  });

  group('addEntry after a merge', () {
    late KdbxFile remote;
    late KdbxEntry incoming;

    setUp(() async {
      remote = await util.saveAndRead(file);
      incoming = util.createEntry(
        remote,
        remote.body.rootGroup,
        'incoming',
        'pass',
      );
    });

    test('rejects the uuid of an imported entry', () {
      file.merge(remote);
      expect(root.entries, hasLength(3));
      expectRejected(root, incoming.uuid);
      expectRejected(root, first.uuid);
    });

    test('accepts the uuid of an entry which a failed merge imported', () {
      // A group which is skipped as a duplicate, although it has an entry no
      // other group has, makes the check at the end of the merge fail.
      final otherRoot = remote.body.rootGroup;
      final group = remote.createGroup(parent: otherRoot, name: 'group');
      final twin = remote.createGroup(parent: otherRoot, name: 'twin');
      util.createEntry(remote, twin, 'lost', 'pass');
      twin.forceSetUuid(group.uuid);
      expect(() => file.merge(remote), throwsA(isA<KdbxMergeException>()));

      expect(root.entries, [first, second]);
      expectRejected(root, first.uuid);
      expectAccepted(root, incoming.uuid);
    });

    test('follows a refresh', () async {
      // Only a clean file can be refreshed.
      await file.save();
      remote.deletePermanently(
        remote.body.rootGroup.entries.firstWhere((e) => e.uuid == first.uuid),
      );
      final removed = first.uuid;
      final refresh = await file.prepareRefresh(await remote.save());
      expect(refresh.apply(), [first]);

      expect(root.entries, hasLength(2));
      expectRejected(root, second.uuid);
      expectRejected(root, incoming.uuid);
      expectAccepted(root, removed);
    });
  });

  group('dirtyObjectsChanged', () {
    test('has a copy which later changes do not alter', () async {
      await file.save();
      final events = <Set<KdbxObject>>[];
      final subscription = file.dirtyObjectsChanged.listen(events.add);
      addTearDown(subscription.cancel);

      first.setString(KdbxKeyCommon.TITLE, PlainValue('changed'));
      second.setString(KdbxKeyCommon.TITLE, PlainValue('changed'));
      await pumpEventQueue();

      expect(events.first, {first});
      expect(events.last, {first, second});
      expect(() => events.last.remove(first), throwsUnsupportedError);
      expect(file.dirtyObjects, {first, second});

      await file.save();
      await pumpEventQueue();
      expect(events.last, isEmpty);
      expect(events.first, {first});
    });

    test('tells a late listener about everything which is dirty', () async {
      await file.save();
      first.setString(KdbxKeyCommon.TITLE, PlainValue('changed'));
      final event = file.dirtyObjectsChanged.first;
      second.setString(KdbxKeyCommon.TITLE, PlainValue('changed'));
      expect(await event, {first, second});
    });

    test('allows changes after dispose, even with a listener', () async {
      final subscription = file.dirtyObjectsChanged.listen((_) {});
      addTearDown(subscription.cancel);
      file.dispose();
      first.setString(KdbxKeyCommon.TITLE, PlainValue('changed'));
      expect(file.dirtyObjects, contains(first));
    });
  });
}
