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
