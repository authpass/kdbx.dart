import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/test_utils.dart';

void main() {
  final util = TestUtil();
  final protected = ProtectedValue.fromString('');
  final plain = PlainValue('');
  var now = DateTime.utc(2025);
  final clock = Clock(() => now);
  void tick() => now = now.add(const Duration(minutes: 1));

  setUp(() => now = DateTime.utc(2025));

  KdbxEntry entryOf(KdbxFile file) =>
      file.body.rootGroup.getAllEntries().single;

  for (final (version, header) in [
    ('3.1', KdbxHeader.createV3),
    ('4', KdbxHeader.createV4),
  ]) {
    test('kdbx $version keeps empty strings as they are', () async {
      var file = util.kdbxFormat.create(
        Credentials(ProtectedValue.fromString('asdf')),
        'synthetic',
        header: header(),
      );
      final entry = util.createEntry(file, file.body.rootGroup, '', '');
      entry.setString(KdbxKey('after'), ProtectedValue.fromString('secret'));
      for (var i = 0; i < 3; i++) {
        file = await util.saveAndRead(file);
        expect(file.isDirty, isFalse);
        final entry = entryOf(file);
        expect(entry.getString(KdbxKeyCommon.PASSWORD), protected);
        expect(entry.getString(KdbxKeyCommon.USER_NAME), plain);
        // the key stream goes on after an empty string.
        expect(entry.getString(KdbxKey('after'))!.getText(), 'secret');
        final password = entry.node
            .findElements('String')
            .singleWhere((el) => el.getElement('Key')!.innerText == 'Password')
            .getElement('Value')!;
        expect(password.getAttribute('Protected'), 'True');
        expect(password.innerText, isEmpty);
      }
    });
  }

  /// Two copies of a file, whose entry has [a] and [b] as its password but
  /// the same time, as if another program had written one of them.
  Future<List<KdbxFile>> copies(StringValue a, StringValue b) async {
    final file = util.createEmptyFile();
    final group = file.createGroup(parent: file.body.rootGroup, name: '1');
    util.createEntry(file, group, 'user', 'other');
    final bytes = await file.save();
    final result = <KdbxFile>[];
    for (final value in [a, b]) {
      final copy = await util.readKdbxFileBytes(bytes);
      final entry = entryOf(copy);
      entry.setString(KdbxKeyCommon.PASSWORD, value);
      entry.history.clear();
      entry.times.lastModificationTime.set(DateTime.utc(2024));
      result.add(await util.saveAndRead(copy));
    }
    return result;
  }

  /// Like [copies], but the password was changed since, on both alike.
  Future<List<KdbxFile>> changedCopies(StringValue a, StringValue b) async {
    final result = <KdbxFile>[];
    for (final file in await copies(a, b)) {
      entryOf(file).setString(
        KdbxKeyCommon.PASSWORD,
        ProtectedValue.fromString('changed'),
      );
      result.add(await util.saveAndRead(file));
    }
    return result;
  }

  StringValue? inRevision(KdbxFile file) =>
      entryOf(file).history.single.getString(KdbxKeyCommon.PASSWORD);

  for (final (name, a, b) in [
    ('protected into plain', plain, protected),
    ('plain into protected', protected, plain),
  ]) {
    test('merging an empty string, $name, is no change', () async {
      await withClock(clock, () async {
        final [into, from] = await copies(a, b);
        final result = into.merge(from);
        expect(result.totalChanges(), 0);
        expect(into.isDirty, isFalse);
        expect(entryOf(into).history, isEmpty);

        // The next save writes it like the other file, or version 2.9.0
        // would take it for another version of the entry.
        final saved = entryOf(await util.saveAndRead(into));
        expect(saved.getString(KdbxKeyCommon.PASSWORD), b);
      });
    });

    test('merging one in a revision, $name, is no change', () async {
      await withClock(clock, () async {
        final [into, from] = await changedCopies(a, b);
        expect([inRevision(into), inRevision(from)], [a, b]);
        final result = into.merge(from);
        expect(result.totalChanges(), 0);
        expect(into.isDirty, isFalse);
        expect(inRevision(await util.saveAndRead(into)), b);
      });
    });
  }

  test('a merge which fails leaves empty strings as they were', () async {
    await withClock(clock, () async {
      final [into, from] = await changedCopies(protected, plain);
      // merged after the group with the entry.
      final broken = from.createGroup(
        parent: from.body.rootGroup,
        name: 'broken',
      );
      broken.node.children.add(
        XmlDocument.parse(
          '<EnableSearching>bad</EnableSearching>',
        ).rootElement.copy(),
      );
      expect(
        () => into.merge(from),
        throwsA(isA<KdbxCorruptedFileException>()),
      );
      expect(inRevision(into), protected);
    });
  });

  test('an empty protected title is not used as the label', () async {
    final file = util.createEmptyFile();
    final entry = util.createEntry(file, file.body.rootGroup, 'user', '');
    entry.setString(KdbxKeyCommon.TITLE, protected);
    entry.setString(KdbxKeyCommon.URL, PlainValue('https://example.com'));
    expect(
      entryOf(await util.saveAndRead(file)).label,
      'https://example.com',
    );
  });

  test('an empty and another string of the same second differ', () async {
    await withClock(clock, () async {
      final passwords = <String?>{};
      for (final swap in [false, true]) {
        final files = await copies(
          protected,
          ProtectedValue.fromString('secret'),
        );
        final [into, from] = swap ? files.reversed.toList() : files;
        into.merge(from);
        final entry = entryOf(into);
        final values = [
          entry,
          ...entry.history,
        ].map((e) => e.getString(KdbxKeyCommon.PASSWORD)!.getText());
        expect(values, unorderedEquals(['', 'secret']));
        passwords.add(values.first);
      }
      expect(passwords, hasLength(1), reason: 'both ways alike');
    });
  });

  test('another program protecting it again adds no revisions', () async {
    await withClock(clock, () async {
      // Stays open, so each save writes the password protected.
      final other = util.createEmptyFile();
      util.createEntry(other, other.body.rootGroup, 'user', '');
      var ours = await other.save();
      for (var i = 0; i < 4; i++) {
        tick();
        other.body.rootGroup.notes.set('$i');
        final file = await util.readKdbxFileBytes(ours);
        file.merge(await util.saveAndRead(other));
        expect(entryOf(file).isDirty, isFalse);
        expect(entryOf(file).history, isEmpty);
        ours = await file.save();
      }
    });
  });

  // Recorded with version 2.9.0. Which side wins means nothing, but devices
  // with that version have to come to the same answer.
  test('same-second conflicts are settled as by version 2.9.0', () async {
    await withClock(clock, () async {
      now = DateTime.utc(2020);
      final file = util.createEmptyFile();
      for (var i = 0; i < 24; i++) {
        final group = file.createGroup(parent: file.body.rootGroup, name: '$i');
        util.createEntry(file, group, '$i', '');
      }
      // Both from the file in memory: version 2.9.0 writes the password of
      // entries it has read without protection.
      Future<KdbxFile> copy(String name) {
        for (final entry in file.body.rootGroup.getAllEntries()) {
          entry.setString(KdbxKeyCommon.URL, PlainValue(name));
          entry.history.clear();
          entry.times.lastModificationTime.set(DateTime.utc(2021));
        }
        return util.saveAndRead(file);
      }

      final a = await copy('a');
      final b = await copy('b');
      a.merge(b);
      expect(
        a.body.rootGroup.groups
            .map((group) => group.entries.single)
            .map((entry) => entry.getString(KdbxKeyCommon.URL)!.getText())
            .join(),
        'bbaabbabbabbbababbbababa',
      );
    });
  });
}
