import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_object.dart' show KdbxObjectInternal;
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import '../internal/test_utils.dart';

void main() {
  final util = TestUtil();
  var now = DateTime.utc(2025);
  final time = Clock(() => now);
  void tick() {
    now = now.add(const Duration(seconds: 10));
  }

  Future<(KdbxFile, KdbxFile)> copies() async {
    final base = util.createEmptyFile();
    final root = base.body.rootGroup;
    final first = base.createGroup(parent: root, name: 'first');
    base.createGroup(parent: root, name: 'second');
    util.createEntry(base, first, 'edited', 'original');
    util.createEntry(base, root, 'victim', 'keep');
    final bytes = await base.save();
    tick();
    return (
      await util.readKdbxFileBytes(bytes),
      await util.readKdbxFileBytes(bytes),
    );
  }

  KdbxEntry edited(KdbxFile f) => f.body.rootGroup.groups.first.entries.single;
  String? password(KdbxEntry entry) =>
      entry.getString(KdbxKeyCommon.PASSWORD)?.getText();

  void change(KdbxEntry entry, String value) {
    entry.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value));
  }

  test(
    'an exception mid-merge restores a clean file without notifications',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final held = edited(local);
      final settings = local.body.meta;
      final before = local.body.rootGroup.toXml().toXmlString();
      final beforeMeta = settings.toXml().toXmlString();
      final changes = <Object>[];
      final fileEvents = local.dirtyObjectsChanged.listen(changes.add);
      final entryEvents = held.changes.listen(changes.add);
      final settingsEvents = settings.changes.listen(changes.add);
      addTearDown(fileEvents.cancel);
      addTearDown(entryEvents.cancel);
      addTearDown(settingsEvents.cancel);

      remote.body.meta.databaseName.set('remote');
      remote.body.meta.customData['plugin'] = 'remote';
      remote.body.meta.addCustomIcon(
        KdbxCustomIcon(
          uuid: KdbxUuid.random(),
          data: Uint8List.fromList([1, 2]),
        ),
      );
      final entry = edited(remote);
      change(entry, 'incoming');
      entry.customData['plugin'] = 'new';
      entry.createBinary(isProtected: false, name: 'test', bytes: Uint8List(3));
      remote.deletePermanently(remote.body.rootGroup.entries.single);
      // The second group's malformed setting is read after the first group
      // and the metadata, deletion records and binary pool have changed.
      final broken = remote.body.rootGroup.groups.last;
      broken.name.set('renamed');
      final bad = XmlDocument.parse(
        '<EnableSearching>bad</EnableSearching>',
      ).rootElement.copy();
      broken.node.children.add(bad);
      expect(
        () => local.merge(remote),
        throwsA(isA<KdbxCorruptedFileException>()),
      );
      await Future<void>.delayed(Duration.zero);

      expect(changes, isEmpty);
      expect(edited(local), same(held));
      expect(password(held), 'original');
      expect(held.history, isEmpty);
      expect(held.binaryEntries, isEmpty);
      expect(held.customData.entries, isEmpty);
      expect(local.ctx.binariesIterable, isEmpty);
      expect(local.body.deletedObjects, isEmpty);
      expect(local.body.rootGroup.toXml().toXmlString(), before);
      expect(settings.toXml().toXmlString(), beforeMeta);
      expect(local.isDirty, isFalse);
      expect(held.isDirty, isFalse);

      bad.remove();
      local.merge(remote);
      await Future<void>.delayed(Duration.zero);
      expect(changes, isNotEmpty);
      expect(edited(local), same(held));
      expect(password(held), 'incoming');
      expect(settings.databaseName.get(), 'remote');
      expect(held.history.map(password), ['original']);
      expect(local.isDirty, isTrue);
      expect(password(edited(await util.saveAndRead(local))), 'incoming');
    }),
  );

  test(
    'a failed postcondition restores moves, removals and unsaved work',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final root = local.body.rootGroup;
      final held = edited(local);
      final first = held.parent!;
      final victim = root.entries.single;
      change(held, 'unsaved');
      final revision = held.history.single;
      final dirty = local.dirtyObjects.toSet();
      final before = root.toXml().toXmlString();
      final modified = held.times.lastModificationTime.get();
      tick();
      final incoming = edited(remote);
      change(incoming, 'remote');
      final otherRoot = remote.body.rootGroup;
      remote.move(incoming, otherRoot.groups.last);
      remote.move(otherRoot.groups.last, otherRoot.groups.first);
      remote.deletePermanently(otherRoot.entries.single);
      // A duplicated group on the sending side is skipped. Its unique child
      // would disappear silently if we checked the merge index alone.
      final twin = remote.createGroup(parent: otherRoot, name: 'twin');
      final lost = util.createEntry(remote, twin, 'lost', 'missing');
      twin.forceSetUuid(otherRoot.groups.first.uuid);
      expect(
        () => local.body.merge(remote.body),
        throwsA(
          isA<KdbxMergeException>().having((e) => e.uuid, 'missing', lost.uuid),
        ),
      );

      expect(root.toXml().toXmlString(), before);
      expect(root.entries.single, same(victim));
      expect(victim.isRemovedByMerge, isFalse);
      expect(victim.parent, same(root));
      expect(held.parent, same(first));
      expect(first.entries.single, same(held));
      expect(root.groups.last.parent, same(root));
      expect(held.history.single, same(revision));
      expect(password(held), 'unsaved');
      expect(held.times.lastModificationTime.get(), modified);
      expect(local.dirtyObjects, dirty);
      expect(local.body.deletedObjects, isEmpty);
      final reopened = await util.saveAndRead(local);
      expect(password(edited(reopened)), 'unsaved');
      expect(edited(reopened).history.map(password), ['original']);
      expect(password(reopened.body.rootGroup.entries.single), 'keep');
    }),
  );

  test(
    'failure undoes history-only additions and a newer deletion time',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final held = edited(local);
      final id = KdbxUuid.random();
      local.ctx.addDeletedObject(id, now);
      final record = local.body.deletedObjects.single;
      final deletedAt = record.deletionTime.get();
      tick();
      remote.ctx.addDeletedObject(id, now);
      change(edited(remote), 'older remote');
      tick();
      change(held, 'newer local');
      final original = held.history.single;
      final broken = remote.body.rootGroup.groups.last;
      broken.name.set('changed');
      broken.node.children.add(
        XmlDocument.parse(
          '<EnableAutoType>invalid</EnableAutoType>',
        ).rootElement.copy(),
      );
      expect(
        () => local.merge(remote),
        throwsA(isA<KdbxCorruptedFileException>()),
      );
      expect(local.body.deletedObjects.single, same(record));
      expect(record.deletionTime.get(), deletedAt);
      expect(held.history.single, same(original));
      expect(password(held), 'newer local');
      change(held, 'still editing');
      expect(held.history, hasLength(1));
    }),
  );

  test(
    'a successful merge refreshes a cached missing recycle bin',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      expect(local.recycleBin, isNull);
      remote.deleteEntry(remote.body.rootGroup.entries.single);
      local.merge(remote);
      expect(local.recycleBin!.uuid, remote.recycleBin!.uuid);
      expect(local.recycleBin!.entries.single.isInRecycleBin(), isTrue);
    }),
  );

  test(
    'an entry and group cannot exchange identities between files',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final id = edited(local).uuid;
      remote.deletePermanently(edited(remote));
      remote.body.rootGroup.groups.last.forceSetUuid(id);
      expect(
        () => local.merge(remote),
        throwsA(isA<KdbxMergeException>().having((e) => e.uuid, 'uuid', id)),
      );
      expect(local.isDirty, isFalse);
      expect(password(edited(local)), 'original');
    }),
  );

  test(
    'a group cannot reuse the UUID of an ancestor',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final root = remote.body.rootGroup;
      final first = root.groups.first;
      final nested = remote.createGroup(parent: first, name: 'nested');
      for (final id in [root.uuid, first.uuid]) {
        nested.forceSetUuid(id);
        expect(
          () => local.merge(remote),
          throwsA(isA<KdbxMergeException>().having((e) => e.uuid, 'uuid', id)),
        );
        expect(local.isDirty, isFalse);
      }
    }),
  );

  test(
    'a root deletion cannot leave the root both live and deleted',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      // A void deletion of the live root should be dropped by normal merge.
      remote.ctx.addDeletedObject(remote.body.rootGroup.uuid, now);
      local.merge(remote);
      expect(local.body.deletedObjects, isEmpty);
      expect(local.body.rootGroup.parent, isNull);
    }),
  );

  test(
    'merge cannot write through an entry still owned by another file',
    () async => withClock(time, () async {
      final owner = util.createEmptyFile();
      final local = util.createEmptyFile();
      final held = util.createEntry(owner, owner.body.rootGroup, 'u', 'old');
      owner.move(held, local.body.rootGroup);
      await owner.save();
      final remote = await util.saveAndRead(local);
      tick();
      final entry = remote.body.rootGroup.entries.single;
      change(entry, 'incoming');
      entry.createBinary(isProtected: false, name: 'test', bytes: Uint8List(3));

      expect(
        () => local.merge(remote),
        throwsA(
          isA<KdbxMergeException>().having((e) => e.uuid, 'uuid', held.uuid),
        ),
      );
      expect(owner.ctx.binariesIterable, isEmpty);
      expect(owner.isDirty, isFalse);
      expect(local.isDirty, isFalse);
      expect(password(held), 'old');
    }),
  );

  test(
    'a broken parent link is rejected before touching the receiver',
    () async => withClock(time, () async {
      final (local, remote) = await copies();
      final entry = edited(remote);
      entry.internalChangeParent(remote.body.rootGroup);
      expect(() => local.merge(remote), throwsA(isA<KdbxMergeException>()));
      expect(local.isDirty, isFalse);
      expect(password(edited(local)), 'original');
    }),
  );
}
