@Tags(['kdbx3', 'kdbx4'])
library;

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/test_utils.dart';

/// Written by version 2.8.0, password `asdf`.
const _lowerCaseFile = 'test/test_files/lower_case_booleans.kdbx';

const _booleanNames = {
  'Expires',
  'RecycleBinEnabled',
  'IsExpanded',
  'EnableAutoType',
  'EnableSearching',
};

/// How [file] spelled its booleans when it was just read, by element name.
Map<String, Set<String>> _spellings(KdbxFile file) {
  final result = <String, Set<String>>{};
  final elements = file.body.node.descendants.whereType<XmlElement>().where(
    (el) => _booleanNames.contains(el.name.local),
  );
  for (final el in elements) {
    result.putIfAbsent(el.name.local, () => {}).add(el.innerText);
  }
  return result;
}

void main() {
  final testUtil = TestUtil();

  KdbxGroup groupNamed(KdbxFile file, String name) => file.body.rootGroup.groups
      .singleWhere((group) => group.name.get() == name);

  for (final (version, header) in [
    ('3.1', KdbxHeader.createV3),
    ('4', KdbxHeader.createV4),
  ]) {
    test('kdbx $version booleans are written like KeePass does', () async {
      final file = testUtil.kdbxFormat.create(
        Credentials(ProtectedValue.fromString('asdf')),
        'booleans',
        header: header(),
      );
      file.body.meta.recycleBinEnabled.set(false);
      final group = file.createGroup(
        parent: file.body.rootGroup,
        name: 'group',
      );
      group.expanded.set(false);
      group.enableAutoType.set(true);
      group.enableSearching.set(false);
      final entry = testUtil.createEntry(file, group, 'user', 'password');
      entry.times.expires.set(true);

      final saved = await testUtil.saveAndRead(file);

      expect(_spellings(saved), {
        'Expires': {'True', 'False'},
        'RecycleBinEnabled': {'False'},
        'IsExpanded': {'True', 'False'},
        'EnableAutoType': {'True'},
        'EnableSearching': {'False'},
      });
      final savedGroup = groupNamed(saved, 'group');
      expect(saved.body.meta.recycleBinEnabled.get(), isFalse);
      expect(savedGroup.expanded.get(), isFalse);
      expect(savedGroup.enableAutoType.get(), isTrue);
      expect(savedGroup.enableSearching.get(), isFalse);
      expect(savedGroup.entries.single.times.expires.get(), isTrue);
    });
  }

  group('a file with lower case booleans', () {
    test('is corrected by the next save, history included', () async {
      final file = await testUtil.readKdbxFile(_lowerCaseFile);
      expect(
        _spellings(file),
        {
          'Expires': {'true', 'false'},
          'RecycleBinEnabled': {'false'},
          'IsExpanded': {'true', 'false'},
          'EnableAutoType': {'false', ''},
          'EnableSearching': {'true'},
        },
        reason: 'the premise',
      );

      file.body.rootGroup.name.set('some other edit');
      final saved = await testUtil.saveAndRead(file);

      expect(_spellings(saved), {
        'Expires': {'True', 'False'},
        'RecycleBinEnabled': {'False'},
        'IsExpanded': {'True', 'False'},
        // Empty is how [BooleanNode.set] leaves null, and KeePass reads it
        // as null as well.
        'EnableAutoType': {'False', ''},
        'EnableSearching': {'True'},
      });
      expect(groupNamed(saved, 'inherits').enableAutoType.get(), isNull);
      final entry = groupNamed(saved, 'group').entries.single;
      expect(entry.times.expires.get(), isTrue);
      expect(entry.times.expiryTime.get(), DateTime.utc(2030, 1, 2, 3, 4, 5));
      expect(entry.history.single.times.expires.get(), isTrue);
      expect(
        entry.history.single.times.node.getElement('Expires')?.innerText,
        'True',
      );
    });

    test('is not marked as changed, by opening or by the correction', () async {
      final file = await testUtil.readKdbxFile(_lowerCaseFile);
      expect(file.isDirty, isFalse);
      final entry = groupNamed(file, 'group').entries.single;
      final modified = entry.times.lastModificationTime.get();
      expect(entry.times.expires.set(true), isFalse);
      expect(file.isDirty, isFalse);

      final saved = await testUtil.saveAndRead(file);

      expect(file.isDirty, isFalse);
      expect(saved.isDirty, isFalse);
      final savedEntry = groupNamed(saved, 'group').entries.single;
      expect(savedEntry.times.lastModificationTime.get(), modified);
      expect(savedEntry.history, hasLength(1));
    });

    test('keeps text of the user which looks the same', () async {
      final file = await testUtil.readKdbxFile(_lowerCaseFile);
      final saved = await testUtil.saveAndRead(file);
      final entry = groupNamed(saved, 'group').entries.single;
      expect(entry.getString(KdbxKey('Expires'))?.getText(), 'true');
      expect(entry.customData['Expires'], 'true');
    });

    test('keeps data of other tools which has the same names', () async {
      final base = await testUtil.readKdbxFile(_lowerCaseFile);
      final baseGroup = groupNamed(base, 'group');
      for (final object in [baseGroup, baseGroup.entries.single]) {
        object.node.children.add(
          XmlDocument.parse(
            '<Tool><Expires>true</Expires><IsExpanded>false</IsExpanded>'
            '</Tool>',
          ).rootElement.copy(),
        );
      }

      final saved = await testUtil.saveAndRead(base);

      final group = groupNamed(saved, 'group');
      for (final object in [group, group.entries.single]) {
        final tool = object.node.getElement('Tool')!;
        expect(tool.getElement('Expires')!.innerText, 'true');
        expect(tool.getElement('IsExpanded')!.innerText, 'false');
      }
      expect(base.merge(saved).totalChanges(), 0);
      expect(base.isDirty, isFalse);
    });

    test('is corrected from any casing', () async {
      final file = await testUtil.readKdbxFile(_lowerCaseFile);
      groupNamed(file, 'group').node.getElement('EnableSearching')!.innerText =
          'TRUE';
      final saved = await testUtil.saveAndRead(file);
      expect(_spellings(saved)['EnableSearching'], {'True'});
    });

    test('merges with its corrected copy without a change', () async {
      final corrected = await testUtil.saveAndRead(
        await testUtil.readKdbxFile(_lowerCaseFile),
      );
      for (final (into, from) in [
        (await testUtil.readKdbxFile(_lowerCaseFile), corrected),
        (corrected, await testUtil.readKdbxFile(_lowerCaseFile)),
      ]) {
        expect(into.merge(from).totalChanges(), 0);
        expect(into.isDirty, isFalse);
      }
    });
  });

  group('the form which content hashes use stays lower case', () {
    test('for either spelling in the file', () async {
      final lower = await testUtil.readKdbxFile(_lowerCaseFile);
      final upper = await testUtil.saveAndRead(lower);
      for (final file in [lower, upper]) {
        final group = groupNamed(file, 'group');
        expect(group.enableAutoType.contentText, 'false');
        expect(group.enableSearching.contentText, 'true');
        final inherits = groupNamed(file, 'inherits');
        expect(inherits.enableAutoType.contentText, '');
        expect(inherits.enableSearching.contentText, '');
      }
    });

    test('so same-second conflicts are settled as by version 2.8.0', () async {
      var now = DateTime.utc(2020);
      await withClock(Clock(() => now), () async {
        final names = [for (var i = 0; i < 24; i++) 'group $i'];
        final base = testUtil.createEmptyFile();
        for (final name in names) {
          base.createGroup(parent: base.body.rootGroup, name: name);
        }
        final bytes = await base.save();
        final a = await testUtil.readKdbxFileBytes(bytes);
        final b = await testUtil.readKdbxFileBytes(bytes);
        now = now.add(const Duration(seconds: 10));
        for (final name in names) {
          groupNamed(a, name).enableSearching.set(true);
          groupNamed(b, name).enableSearching.set(false);
        }
        a.merge(await testUtil.saveAndRead(b));

        // Recorded with version 2.8.0. Which side wins means nothing, but
        // devices with older versions have to come to the same answer.
        expect(
          [
            for (final name in names)
              groupNamed(a, name).enableSearching.get()! ? 'a' : 'b',
          ].join(),
          'bbbbbbabbabaaabaaabbbaaa',
        );
      });
    });
  });
}
