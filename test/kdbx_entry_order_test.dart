import 'package:kdbx/kdbx.dart';
import 'package:test/test.dart';

import 'internal/test_utils.dart';

void main() {
  TestUtil.setupLogging();
  final testUtil = TestUtil();

  late KdbxEntry entry;

  List<String> keys() => entry.stringEntries.map((e) => e.key.key).toList();

  setUp(() {
    final file = testUtil.createEmptyFile();
    entry = KdbxEntry.create(file, file.body.rootGroup);
    file.body.rootGroup.addEntry(entry);
    entry.setString(KdbxKey('Alpha'), PlainValue('a'));
    entry.setString(KdbxKey('Beta'), ProtectedValue.fromString('b'));
    entry.setString(KdbxKey('Gamma'), PlainValue('g'));
    entry.setString(KdbxKey('Delta'), PlainValue('d'));
  });

  group('reorderStrings', () {
    test('applies the given order and keeps the values', () {
      entry.reorderStrings([KdbxKey('Gamma'), KdbxKey('Alpha')]);
      expect(keys(), ['Gamma', 'Alpha', 'Beta', 'Delta']);
      expect(entry.getString(KdbxKey('Alpha'))!.getText(), 'a');
      expect(entry.getString(KdbxKey('Beta')), isA<ProtectedValue>());
      expect(entry.getString(KdbxKey('Beta'))!.getText(), 'b');
    });

    test('preserves the value instances and null-text fields', () {
      final plain = PlainValue('plain');
      final protected = ProtectedValue.fromString('secret');
      final empty = PlainValue(null);
      entry.setString(KdbxKey('Plain'), plain);
      entry.setString(KdbxKey('Protected'), protected);
      entry.setString(KdbxKey('Empty'), empty);

      entry.reorderStrings([
        KdbxKey('Empty'),
        KdbxKey('Protected'),
        KdbxKey('Plain'),
      ]);

      expect(keys(), [
        'Empty',
        'Protected',
        'Plain',
        'Alpha',
        'Beta',
        'Gamma',
        'Delta',
      ]);
      expect(entry.getString(KdbxKey('Plain')), same(plain));
      expect(entry.getString(KdbxKey('Protected')), same(protected));
      expect(entry.getString(KdbxKey('Empty')), same(empty));
      expect(entry.getString(KdbxKey('Empty'))!.getText(), isNull);
    });

    test('survives save and read', () async {
      entry.reorderStrings([
        KdbxKey('Delta'),
        KdbxKey('Beta'),
        KdbxKey('Alpha'),
        KdbxKey('Gamma'),
      ]);
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      expect(read.stringEntries.map((e) => e.key.key), [
        'Delta',
        'Beta',
        'Alpha',
        'Gamma',
      ]);
      expect(read.getString(KdbxKey('Beta'))!.getText(), 'b');
    });

    test('ignores unknown and duplicate keys', () {
      entry.reorderStrings([
        KdbxKey('Delta'),
        KdbxKey('Unknown'),
        KdbxKey('Delta'),
        KdbxKey('Beta'),
      ]);
      expect(keys(), ['Delta', 'Beta', 'Alpha', 'Gamma']);
    });

    test('an empty or all-unknown order changes nothing', () async {
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      read.reorderStrings(const []);
      read.reorderStrings([KdbxKey('Unknown'), KdbxKey('AlsoUnknown')]);
      expect(read.isDirty, isFalse);
      expect(read.stringEntries.map((e) => e.key.key), [
        'Alpha',
        'Beta',
        'Gamma',
        'Delta',
      ]);
    });

    test('matches keys by name and keeps the stored spelling', () {
      entry.reorderStrings([
        KdbxKey('DELTA'),
        KdbxKey('delta'),
        KdbxKey('beta'),
      ]);
      expect(keys(), ['Delta', 'Beta', 'Alpha', 'Gamma']);
    });

    test('records exactly one history revision with the old order', () async {
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      read.reorderStrings([KdbxKey('Delta'), KdbxKey('Alpha')]);
      expect(read.stringEntries.map((e) => e.key.key), [
        'Delta',
        'Alpha',
        'Beta',
        'Gamma',
      ]);
      expect(read.history, hasLength(1));
      expect(read.history.first.stringEntries.map((e) => e.key.key), [
        'Alpha',
        'Beta',
        'Gamma',
        'Delta',
      ]);
    });

    test('leaves an already matching order untouched', () async {
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      expect(read.isDirty, isFalse);
      read.reorderStrings(read.stringEntries.map((e) => e.key));
      expect(read.isDirty, isFalse);
    });
  });

  group('merge', () {
    test('same-second replicas converge on one field order', () async {
      final base = await testUtil.saveAndRead(entry.file);
      final a = await testUtil.saveAndRead(base);
      final b = await testUtil.saveAndRead(base);
      final entryA = a.body.rootGroup.entries.first;
      final entryB = b.body.rootGroup.entries.first;
      entryB.reorderStrings([
        KdbxKey('Delta'),
        KdbxKey('Gamma'),
        KdbxKey('Beta'),
        KdbxKey('Alpha'),
      ]);
      // The reorder alone, made in the same second on both devices.
      final sameTime = DateTime.utc(2026, 1, 1);
      entryA.times.lastModificationTime.set(sameTime);
      entryB.times.lastModificationTime.set(sameTime);
      final savedA = await testUtil.saveAndRead(a);
      final savedB = await testUtil.saveAndRead(b);

      final intoA = await testUtil.saveAndRead(savedA)
        ..merge(savedB);
      final intoB = await testUtil.saveAndRead(savedB)
        ..merge(savedA);

      List<String> orderOf(KdbxFile file) => file
          .body
          .rootGroup
          .entries
          .first
          .stringEntries
          .map((e) => e.key.key)
          .toList();
      expect(orderOf(intoA), orderOf(intoB));
      expect([
        'Alpha,Beta,Gamma,Delta',
        'Delta,Gamma,Beta,Alpha',
      ], contains(orderOf(intoA).join(',')));
    });

    test(
      'three same-second order-only replicas converge in any order',
      () async {
        final base = await testUtil.saveAndRead(entry.file);

        Future<KdbxFile> replica(List<String> order) async {
          final copy = await testUtil.saveAndRead(base);
          final replicaEntry = copy.body.rootGroup.entries.first;
          replicaEntry.reorderStrings(order.map(KdbxKey.new));
          replicaEntry.times.lastModificationTime.set(DateTime.utc(2026));
          return testUtil.saveAndRead(copy);
        }

        final a = await replica(['Alpha', 'Beta', 'Gamma', 'Delta']);
        final b = await replica(['Beta', 'Alpha', 'Delta', 'Gamma']);
        final c = await replica(['Delta', 'Gamma', 'Beta', 'Alpha']);

        Future<List<String>> mergeAll(List<KdbxFile> replicas) async {
          var result = await testUtil.saveAndRead(replicas.first);
          for (final other in replicas.skip(1)) {
            result.merge(await testUtil.saveAndRead(other));
            result = await testUtil.saveAndRead(result);
          }
          return result.body.rootGroup.entries.first.stringEntries
              .map((e) => e.key.key)
              .toList();
        }

        final deliveries = [
          [a, b, c],
          [a, c, b],
          [b, a, c],
          [b, c, a],
          [c, a, b],
          [c, b, a],
        ];
        List<String>? settled;
        for (final delivery in deliveries) {
          final order = await mergeAll(delivery);
          settled ??= order;
          expect(order, settled, reason: 'delivery $delivery diverged');
        }
      },
    );

    test(
      'a history revision laid out differently is still the same',
      () async {
        final clean = await testUtil.saveAndRead(entry.file);
        clean.body.rootGroup.entries.first.setString(
          KdbxKey('Alpha'),
          PlainValue('a2'),
        );
        final withHistory = await testUtil.saveAndRead(clean);
        expect(withHistory.body.rootGroup.entries.first.history, hasLength(1));

        final a = await testUtil.saveAndRead(withHistory);
        final b = await testUtil.saveAndRead(withHistory);
        final revision = b.body.rootGroup.entries.first.history.first;
        // Simulate a writer which lays fields out differently: the
        // revision's layout changes, its time and values do not.
        final revisionTime = revision.times.lastModificationTime.get();
        revision.reorderStrings(
          revision.stringEntries.map((e) => e.key).toList().reversed,
        );
        revision.times.lastModificationTime.set(revisionTime);
        final savedB = await testUtil.saveAndRead(b);

        a.merge(savedB);
        final merged = a.body.rootGroup.entries.first;
        expect(merged.history, hasLength(1));
        // The retained revision is the one we already held, in its
        // original layout, not the differently laid out copy.
        expect(merged.history.first.stringEntries.map((e) => e.key.key), [
          'Alpha',
          'Beta',
          'Gamma',
          'Delta',
        ]);
        expect(a.isDirty, isFalse);
      },
    );
  });

  group('renameKey', () {
    test('renaming onto an existing field replaces it at its place', () {
      entry.renameKey(KdbxKey('Alpha'), KdbxKey('Gamma'));
      expect(keys(), ['Beta', 'Gamma', 'Delta']);
      expect(entry.getString(KdbxKey('Gamma'))!.getText(), 'a');
    });

    test('renaming a missing field changes nothing', () async {
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      read.renameKey(KdbxKey('Missing'), KdbxKey('NewName'));
      expect(read.isDirty, isFalse);
      expect(read.getString(KdbxKey('NewName')), isNull);
      expect(read.stringEntries.map((e) => e.key.key), [
        'Alpha',
        'Beta',
        'Gamma',
        'Delta',
      ]);
    });

    test('keeps the field at its position', () {
      entry.renameKey(KdbxKey('Beta'), KdbxKey('BetaRenamed'));
      expect(keys(), ['Alpha', 'BetaRenamed', 'Gamma', 'Delta']);
      expect(entry.getString(KdbxKey('BetaRenamed'))!.getText(), 'b');
      expect(entry.getString(KdbxKey('BetaRenamed')), isA<ProtectedValue>());
    });

    test('a case-only rename keeps the position and updates spelling', () {
      entry.renameKey(KdbxKey('Beta'), KdbxKey('BETA'));
      expect(keys(), ['Alpha', 'BETA', 'Gamma', 'Delta']);
    });
  });
}
