import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import '../internal/test_utils.dart';

void main() {
  final util = TestUtil();
  final start = DateTime.utc(2025);

  Future<(KdbxFile, KdbxFile)> copies() async {
    final base = util.createEmptyFile();
    final root = base.body.rootGroup;
    util.createEntry(base, root, 'top', 'base');
    for (final name in ['A', 'B']) {
      final child = base.createGroup(parent: root, name: name);
      util.createEntry(base, child, name, 'base');
    }
    final bytes = await base.save();
    return (
      await util.readKdbxFileBytes(bytes),
      await util.readKdbxFileBytes(bytes),
    );
  }

  KdbxGroup named(KdbxFile f, String name) =>
      f.body.rootGroup.groups.singleWhere((g) => g.name.get() == name);

  test('rejects moving into self or a descendant before any change', () async {
    final (a, _) = await copies();
    final ancestor = named(a, 'A');
    final child = named(a, 'B');
    a.move(child, ancestor);
    await a.save();
    final before = ancestor.times.locationChanged.get();
    for (final target in [ancestor, child]) {
      expect(() => a.move(ancestor, target), throwsArgumentError);
      expect(ancestor.parent, same(a.body.rootGroup));
      expect(ancestor.times.locationChanged.get(), before);
      expect(a.body.rootGroup.groups, [ancestor]);
      expect(ancestor.groups, [child]);
      expect(a.isDirty, isFalse);
    }
    a.deletePermanently(ancestor);
    final records = a.body.deletedObjects.length;
    expect(() => a.restore(ancestor, into: child), throwsArgumentError);
    expect(ancestor.parent, isNull);
    expect(a.body.deletedObjects, hasLength(records));
  });

  test('refuses a stale destination before detaching or restoring', () async {
    final (local, remote) = await copies();
    final stale = named(local, 'A');
    final deleted = stale.entries.single;
    final root = local.body.rootGroup;
    final live = root.entries.single;
    final movedAt = live.times.locationChanged.get();
    remote.deletePermanently(named(remote, 'A'));
    local.merge(await util.saveAndRead(remote));
    await local.save();
    expect(stale.isRemovedByMerge, isTrue);
    final refused = throwsA(isA<KdbxObjectRemovedException>());

    expect(() => local.move(live, stale), refused);
    expect(root.entries.single, same(live));
    expect(live.parent, same(root));
    expect(live.times.locationChanged.get(), movedAt);
    expect(() => local.restore(deleted, into: stale), refused);
    expect(deleted.parent, isNull);
    expect(deleted.isRemovedByMerge, isTrue);
    expect(
      local.body.deletedObjects.map((d) => d.uuid),
      contains(deleted.uuid),
    );
    expect(local.isDirty, isFalse);
  });

  test('crossed moves keep both subtrees reachable (#25)', () async {
    var now = start;
    await withClock(Clock(() => now), () async {
      final (a, b) = await copies();
      final ids = a.body.rootGroup
          .getAllGroupsAndEntries()
          .map((o) => o.uuid)
          .toList();
      now = now.add(const Duration(seconds: 10));
      a.move(named(a, 'A'), named(a, 'B'));
      now = now.add(const Duration(seconds: 10));
      b.move(named(b, 'B'), named(b, 'A'));

      final left = await util.saveAndRead(a);
      final right = await util.saveAndRead(b);
      final intoLeft = left.merge(b);
      final intoRight = right.merge(a);
      expect(intoLeft.warnings, hasLength(1));
      expect(intoRight.warnings, hasLength(1));
      expect(intoLeft.events.whereType<MergeObjectMoved>(), hasLength(2));
      final l = await util.saveAndRead(left);
      final r = await util.saveAndRead(right);
      for (final saved in [l, r]) {
        expect(saved.body.deletedObjects, isEmpty);
        expect(
          saved.body.rootGroup.getAllGroupsAndEntries().map((o) => o.uuid),
          unorderedEquals(ids),
        );
        final outer = named(saved, 'A');
        expect(outer.groups.single.name.get(), 'B');
        expect(outer.groups.single.parent, same(outer));
        expect(outer.groups.single.times.locationChanged.get(), now);
      }
      expect(l.merge(r).totalChanges(), 0);
      expect(r.merge(l).totalChanges(), 0);
      expect(l.merge(a).totalChanges(), 0);
      expect(r.merge(b).totalChanges(), 0);
      expect(l.isDirty || r.isDirty, isFalse);
    });
  });

  test('a tied cycle keeps an undisputed nested group in place', () async {
    var now = start;
    await withClock(Clock(() => now), () async {
      final (base, _) = await copies();
      final child = base.createGroup(parent: named(base, 'A'), name: 'child');
      final a = await util.saveAndRead(base);
      final b = await util.saveAndRead(base);
      now = now.add(const Duration(seconds: 10));
      a.move(named(a, 'A'), named(a, 'B'));
      b.move(named(b, 'B'), b.findGroupByUuid(child.uuid));
      final left = await util.saveAndRead(a);
      final right = await util.saveAndRead(b);
      left.merge(b);
      right.merge(a);
      final l = await util.saveAndRead(left);
      final r = await util.saveAndRead(right);
      for (final saved in [l, r]) {
        expect(saved.body.rootGroup.getAllEntries(), hasLength(3));
        expect(saved.findGroupByUuid(child.uuid).parent!.name.get(), 'A');
        expect(saved.body.rootGroup.groups, hasLength(1));
      }
      expect(
        l.body.rootGroup.groups.single.uuid,
        r.body.rootGroup.groups.single.uuid,
      );
      expect(l.merge(r).totalChanges(), 0);
    });
  });

  test('moves in the same second agree on a parent', () async {
    var now = start;
    await withClock(Clock(() => now), () async {
      var (a, b) = await copies();
      final id = a.body.rootGroup.entries.single.uuid;
      final destinations = [named(a, 'A').uuid, named(b, 'B').uuid];
      now = now.add(const Duration(seconds: 10));
      a.move(a.body.rootGroup.entries.single, named(a, 'A'));
      b.move(b.body.rootGroup.entries.single, named(b, 'B'));
      a = await util.saveAndRead(a);
      b = await util.saveAndRead(b);
      for (var round = 0; round < 3; round++) {
        now = now.add(const Duration(seconds: 10));
        a.merge(b);
        a = await util.saveAndRead(a);
        b.merge(a);
        b = await util.saveAndRead(b);
      }
      KdbxUuid parent(KdbxFile f) => f.body.rootGroup
          .getAllEntries()
          .singleWhere((e) => e.uuid == id)
          .parent!
          .uuid;
      expect(parent(a), isIn(destinations));
      expect(parent(b), parent(a));
      expect(a.merge(b).totalChanges(), 0);
      expect(b.merge(a).totalChanges(), 0);
      expect(a.isDirty || b.isDirty, isFalse);
    });
  });

  test('tied moves of a group agree in both merge directions', () async {
    var now = start;
    await withClock(Clock(() => now), () async {
      final (base, _) = await copies();
      final id = base.createGroup(parent: base.body.rootGroup, name: 'C').uuid;
      final a = await util.saveAndRead(base);
      final b = await util.saveAndRead(base);
      now = now.add(const Duration(seconds: 10));
      a.move(a.findGroupByUuid(id), named(a, 'A'));
      b.move(b.findGroupByUuid(id), named(b, 'B'));
      final left = await util.saveAndRead(a);
      final right = await util.saveAndRead(b);
      final changes = [left.merge(b), right.merge(a)];
      expect(
        changes.expand((m) => m.events).whereType<MergeObjectMoved>(),
        hasLength(1),
      );
      final l = (await util.saveAndRead(left)).findGroupByUuid(id);
      final r = (await util.saveAndRead(right)).findGroupByUuid(id);
      expect(l.parent!.uuid, r.parent!.uuid);
      expect(l.parent!.name.get(), isIn(['A', 'B']));
      expect(l.times.locationChanged.get(), now);
      expect(r.times.locationChanged.get(), now);
    });
  });

  test('import preserves the KeePass AutoType subtree (#26)', () async {
    final remote = await util.readKdbxFile('test/keepass2test.kdbx');
    final target = remote.body.rootGroup.entries.first;
    KdbxEntry sample(KdbxFile f) => f.body.rootGroup
        .getAllEntries()
        .singleWhere((e) => e.uuid == target.uuid);
    String? autoType(KdbxEntry e) =>
        e.toXml().getElement('AutoType')?.toXmlString();
    final original = autoType(target);
    expect(original, isNotNull);
    expect(autoType(sample(await util.saveAndRead(remote))), original);

    // Reconstruct a copy from before the entry was added.
    final local = await util.readKdbxFile('test/keepass2test.kdbx');
    local.deletePermanently(sample(local));
    local.body.deletedObjects.clear();
    final clean = await util.saveAndRead(local);
    clean.merge(remote);
    expect(autoType(sample(await util.saveAndRead(clean))), original);
  });

  KdbxEntry top(KdbxFile file) => file.body.rootGroup.entries.single;
  String? sequence(KdbxEntry entry) => entry.node
      .getElement('AutoType')
      ?.getElement('DefaultSequence')
      ?.innerText;

  void setSequence(KdbxFile file, String? value) {
    final entry = top(file);
    entry.modify(() {
      entry.node.getElement('AutoType')?.remove();
      if (value != null) {
        entry.node.children.add(
          XmlDocument.parse(
            '<AutoType><DefaultSequence>$value</DefaultSequence></AutoType>',
          ).rootElement.copy(),
        );
      }
    });
  }

  test('tied AutoType edits converge and preserve both sequences', () async {
    await withClock(Clock.fixed(start), () async {
      final (a, b) = await copies();
      setSequence(a, 'first');
      setSequence(b, 'second');
      final left = await util.saveAndRead(a);
      final right = await util.saveAndRead(b);
      left.merge(b);
      right.merge(a);
      final l = await util.saveAndRead(left);
      final r = await util.saveAndRead(right);
      expect(sequence(top(l)), isNotNull);
      expect(sequence(top(l)), sequence(top(r)));
      for (final entry in [top(l), top(r)]) {
        expect(
          [entry, ...entry.history].map(sequence).nonNulls,
          unorderedEquals(['first', 'second']),
        );
      }
      expect(l.merge(r).totalChanges(), 0);
    });
  });

  test('AutoType follows an update, its history and removal', () async {
    final (local, remote) = await copies();
    setSequence(remote, '{USERNAME}');
    await remote.save();
    setSequence(remote, '{PASSWORD}');
    local.merge(await util.saveAndRead(remote));
    final saved = await util.saveAndRead(local);
    expect(sequence(top(saved)), '{PASSWORD}');
    expect(top(saved).history.map(sequence), contains('{USERNAME}'));

    setSequence(remote, null);
    saved.merge(await util.saveAndRead(remote));
    final cleared = top(await util.saveAndRead(saved));
    expect(sequence(cleared), isNull);
    expect(cleared.history.map(sequence), contains('{PASSWORD}'));
  });

  test(
    'a group keeps tags and custom data without duplicating children',
    () async {
      final (local, remote) = await copies();
      final group = named(remote, 'A');
      group.modify(() {
        group.node.children.addAll([
          XmlDocument.parse('<Tags>work</Tags>').rootElement.copy(),
          XmlDocument.parse(
            '<CustomData><Item><Key>plugin</Key><Value>x</Value></Item></CustomData>',
          ).rootElement.copy(),
        ]);
      });
      final incoming = await util.saveAndRead(remote);
      local.merge(incoming);
      final saved = await util.saveAndRead(local);
      final xml = named(saved, 'A').toXml();
      expect(xml.getElement('Tags')?.innerText, 'work');
      expect(
        xml.getElement('CustomData')?.findAllElements('Value').single.innerText,
        'x',
      );
      expect(xml.findElements('Entry'), hasLength(1));
      expect(saved.merge(incoming).totalChanges(), 0);
    },
  );
}
