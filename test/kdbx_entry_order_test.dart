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

    test('leaves an already matching order untouched', () async {
      final saved = await testUtil.saveAndRead(entry.file);
      final read = saved.body.rootGroup.entries.first;
      expect(read.isDirty, isFalse);
      read.reorderStrings(read.stringEntries.map((e) => e.key).toList());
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
  });

  group('renameKey', () {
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
