import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:logging/logging.dart';
import 'package:test/test.dart';

import '../internal/test_utils.dart';

void main() {
  final util = TestUtil();
  Logger.root.level = Level.WARNING;
  final first = int.parse(Platform.environment['MERGE_SEED'] ?? '0');
  final count = int.parse(Platform.environment['MERGE_CASES'] ?? '3');
  if (count < 1) {
    throw ArgumentError('MERGE_CASES must be positive');
  }
  for (var seed = first; seed < first + count; seed++) {
    test('three replicas converge and stay settled (seed $seed)', () async {
      final scenario = _Scenario(util, Random(seed));
      await withClock(Clock(() => scenario.now), scenario.run);
    });
  }
}

enum _Action { edit, move, trash, delete }

class _Scenario {
  _Scenario(this.util, this.random);

  final TestUtil util;
  final Random random;
  DateTime now = DateTime.utc(2025);

  // The model is updated by the generated user actions, never by merge.
  // Time increases strictly, so the last edit and last move win independently.
  final parents = <KdbxUuid, KdbxUuid?>{};
  final passwords = <KdbxUuid, List<String>>{};
  final edited = <KdbxUuid, DateTime>{};
  final moved = <KdbxUuid, DateTime>{};
  final deleted = <KdbxUuid, DateTime>{};

  void tick() {
    now = now.add(Duration(seconds: random.nextInt(10) + 1));
  }

  void add(KdbxFile file, KdbxGroup group, String user) {
    final entry = util.createEntry(file, group, user, 'base-$user');
    parents[entry.uuid] = group.uuid;
    passwords[entry.uuid] = ['base-$user'];
  }

  Future<void> run() async {
    final base = util.createEmptyFile();
    final root = base.body.rootGroup;
    final a = base.createGroup(parent: root, name: 'A');
    final b = base.createGroup(parent: root, name: 'B');
    final child = base.createGroup(parent: a, name: 'child');
    base.getRecycleBinOrCreate();
    for (final group in root.getAllGroups()) {
      parents[group.uuid] = group.parent?.uuid;
    }
    final groups = [root, a, b, child];
    for (var i = 0; i < 8; i++) {
      add(base, groups[random.nextInt(groups.length)], 'user$i');
    }
    final bytes = await base.save();
    final replicas = <KdbxFile>[];
    for (var i = 0; i < 3; i++) {
      replicas.add(await util.readKdbxFileBytes(bytes));
    }

    // One operation per (replica, entry) means every generated edit was
    // actually saved, rather than overwritten by another unsaved edit.
    final actions = <(int, KdbxUuid, _Action)>[];
    for (var i = 0; i < replicas.length; i++) {
      final targets = passwords.keys.toList()..shuffle(random);
      for (final action in [
        _Action.edit,
        _Action.edit,
        _Action.move,
        _Action.trash,
        _Action.delete,
      ]) {
        actions.add((i, targets.removeLast(), action));
      }
    }
    actions.shuffle(random);
    // Let a later edit or move defeat a deletion. When all three devices
    // touch one entry, put deletion last: a peer that already discarded an
    // older edit cannot recover it from a third device's later move.
    bool deleteLast((int, KdbxUuid, _Action) op) =>
        op.$3 == _Action.delete &&
        actions.where((other) => other.$2 == op.$2).length == replicas.length;

    for (final (device, id, action) in [
      ...actions.where((op) => !deleteLast(op)),
      ...actions.where(deleteLast),
    ]) {
      tick();
      final file = replicas[device];
      final entry = file.body.rootGroup.getAllEntries().singleWhere(
        (e) => e.uuid == id,
      );
      printOnFailure(
        'device $device: $action ${entry.getString(KdbxKeyCommon.USER_NAME)?.getText()} at $now',
      );
      deleted.remove(id);
      switch (action) {
        case _Action.edit:
          final value = 'edit-$device-${passwords[id]!.first}';
          edited[id] = now;
          passwords[id]!.add(value);
          entry.setString(
            KdbxKeyCommon.PASSWORD,
            ProtectedValue.fromString(value),
          );
        case _Action.move:
          final options = groups
              .where((g) => g.uuid != entry.parent!.uuid)
              .toList();
          final to = options[random.nextInt(options.length)].uuid;
          file.move(entry, file.findGroupByUuid(to));
          moved[id] = now;
          parents[id] = to;
        case _Action.trash:
          file.deleteEntry(entry);
          moved[id] = now;
          parents[id] = base.recycleBin!.uuid;
        case _Action.delete:
          file.deletePermanently(entry);
          deleted[id] = now;
      }
    }
    for (final id in deleted.keys) {
      parents.remove(id);
      passwords.remove(id);
    }

    // Move a populated subtree between stable parents. Opposing moves
    // that can form cycles are covered separately in merge_validation.dart.
    tick();
    final mover = replicas[random.nextInt(replicas.length)];
    mover.move(
      mover.findGroupByUuid(child.uuid),
      mover.findGroupByUuid(b.uuid),
    );
    parents[child.uuid] = b.uuid;
    moved[child.uuid] = now;
    final snapshots = <Uint8List>[];
    for (var i = 0; i < replicas.length; i++) {
      tick();
      final file = replicas[i];
      add(file, file.findGroupByUuid(child.uuid), 'added-$i');
      snapshots.add(await file.save());
    }

    // Each device receives independent, pre-sync snapshots of both peers.
    // Reopen between deliveries so the next merge uses what was persisted.
    final settled = <KdbxFile>[];
    for (var i = 0; i < replicas.length; i++) {
      final order = [0, 1, 2]
        ..remove(i)
        ..shuffle(random);
      printOnFailure('device $i receives $order');
      var local = await util.readKdbxFileBytes(snapshots[i]);
      for (final peer in order) {
        tick();
        final remote = await util.readKdbxFileBytes(snapshots[peer]);
        final expectedIds = {..._ids(local), ..._ids(remote)};
        local.merge(remote);
        expect(_ids(local), expectedIds);
        local = await util.saveAndRead(local);
        expect(_ids(local), expectedIds);

        // A retry can deliver the same stale snapshot again. Checking
        // only settled peers would miss duplicate history on replay (#21).
        tick();
        final retry = await util.readKdbxFileBytes(snapshots[peer]);
        expect(local.merge(retry).totalChanges(), 0);
        expect(local.isDirty, isFalse);
        expect(_ids(local), expectedIds);
      }
      checkResult(local);
      settled.add(local);
    }

    for (var i = 0; i < settled.length; i++) {
      tick();
      final local = settled[i];
      final result = local.merge(settled[(i + 1) % settled.length]);
      expect(result.totalChanges(), 0);
      expect(local.isDirty, isFalse);
      expect(_ids(local), {...parents.keys, ...deleted.keys});
      checkResult(local);
    }
  }

  void checkResult(KdbxFile file) {
    final objects = file.body.rootGroup.getAllGroupsAndEntries();
    expect({
      for (final o in objects) ...{o.uuid: o.parent?.uuid},
    }, parents);
    for (final object in objects) {
      if (edited.containsKey(object.uuid)) {
        expect(object.times.lastModificationTime.get(), edited[object.uuid]);
      }
      if (moved.containsKey(object.uuid)) {
        expect(object.times.locationChanged.get(), moved[object.uuid]);
      }
    }
    expect({
      for (final d in file.body.deletedObjects) ...{
        d.uuid: d.deletionTime.get(),
      },
    }, deleted);
    String? password(KdbxEntry e) =>
        e.getString(KdbxKeyCommon.PASSWORD)?.getText();
    final entries = file.body.rootGroup.getAllEntries();
    expect(entries.map((e) => e.uuid), unorderedEquals(passwords.keys));
    for (final entry in entries) {
      final values = passwords[entry.uuid]!;
      expect(password(entry), values.last);
      expect(
        entry.history.map(password),
        unorderedEquals(values.take(values.length - 1)),
      );
    }
  }
}

// Check parent links while walking down, before recursing into a possible
// cycle. A detached subtree is detected by comparing against the input union.
Set<KdbxUuid> _ids(KdbxFile file) {
  final ids = <KdbxUuid>{};
  void visit(KdbxObject object, KdbxGroup? parent) {
    expect(object.parent, same(parent));
    expect(
      ids.add(object.uuid),
      isTrue,
      reason: 'duplicate or cycle: ${object.uuid}',
    );
    if (object is KdbxGroup) {
      for (final child in [...object.entries, ...object.groups]) {
        visit(child, object);
      }
    }
  }

  visit(file.body.rootGroup, null);
  for (final record in file.body.deletedObjects) {
    expect(
      ids.add(record.uuid),
      isTrue,
      reason: 'also deleted: ${record.uuid}',
    );
  }
  return ids;
}
