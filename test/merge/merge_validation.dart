// Run explicitly with dart test test/merge/merge_validation.dart.
// These are desired outcomes for open bugs. Move each test into the default
// suite when fixing it, so it guards the fix from then on.
import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:test/test.dart';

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

      final local = await util.saveAndRead(a);
      local.merge(await util.saveAndRead(b));
      final saved = await util.saveAndRead(local);
      expect(saved.body.deletedObjects, isEmpty);
      expect(
        saved.body.rootGroup.getAllGroupsAndEntries().map((o) => o.uuid),
        unorderedEquals(ids),
      );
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
}
