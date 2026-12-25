import 'dart:async';
import 'dart:convert';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_group.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:logging/logging.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/test_utils.dart';

/// Applications write our log to files, which users attach to support mails.
/// Every name and value used here contains [_secret], and none may be logged.
/// The hyphen keeps it from being part of a random uuid.
const _secret = 'Hush-hush';

void main() {
  final util = TestUtil();
  final credentials = Credentials(ProtectedValue.fromString('$_secret master'));
  final custom = KdbxKey('$_secret field');
  final log = <String>[];
  late StreamSubscription<LogRecord> subscription;
  late Level level;

  setUp(() {
    log.clear();
    level = Logger.root.level;
    Logger.root.level = Level.ALL;
    subscription = Logger.root.onRecord.listen(
      (record) => log.add('${record.message} ${record.error}'),
    );
  });

  tearDown(() async {
    Logger.root.level = level;
    await subscription.cancel();
  });

  void expectPrivate(Iterable<Object?> texts) {
    for (final text in texts) {
      expect('$text'.toLowerCase(), isNot(contains(_secret.toLowerCase())));
    }
  }

  /// What [body] throws, which applications log as well.
  Object? errorOf(void Function() body) {
    try {
      body();
    } catch (e) {
      return e;
    }
    fail('Did not throw.');
  }

  KdbxFile create([KdbxHeader? header]) {
    final file = util.kdbxFormat.create(
      credentials,
      '$_secret database',
      header: header,
    );
    for (final name in ['one', 'two']) {
      final group = file.createGroup(
        parent: file.body.rootGroup,
        name: '$_secret group $name',
      );
      util.createEntry(file, group, '$_secret user', '$_secret password')
        ..label = '$_secret entry $name'
        ..setString(custom, PlainValue('$_secret value'))
        ..createBinary(
          isProtected: false,
          name: '$_secret.txt',
          bytes: utf8.encode('$_secret attachment'),
        );
    }
    return file;
  }

  Future<KdbxFile> copy(KdbxFile file) async =>
      util.kdbxFormat.read(await file.save(), credentials);

  for (final (version, header) in [
    ('3.1', KdbxHeader.createV3),
    ('4', KdbxHeader.createV4),
  ]) {
    test('kdbx $version saving, reading and merging', () async {
      var now = DateTime.utc(2025);
      await withClock(Clock(() => now), () async {
        final file = create(header());
        final other = await copy(file);
        final [one, two] = other.body.rootGroup.groups;
        final entry = one.entries.single;

        now = now.add(const Duration(minutes: 1));
        one.name.set('$_secret renamed');
        entry
          ..setString(custom, PlainValue('$_secret changed'))
          ..setString(KdbxKey('$_secret new'), PlainValue(_secret));
        other
          ..move(entry, two)
          ..deletePermanently(two.entries.first);
        util.createEntry(other, one, '$_secret added', _secret);

        now = now.add(const Duration(minutes: 1));
        final merge = file.merge(await copy(other));
        expect(merge.debugChanges(), contains('strings changed: 2'));
        expect(merge.events, isNotEmpty);
        expectPrivate([merge, merge.debugChanges(), ...merge.events]);
      });
      expect(log.join('\n'), contains('Finished merging'));
      expectPrivate(log);
    });
  }

  test('a missing recycle bin', () {
    final file = create();
    file.body.meta.recycleBinUUID.set(KdbxUuid.random());
    expect(file.recycleBin, isNull);
    expect(log.join('\n'), contains('not found in 3 groups'));
    expectPrivate(log);
  });

  test('a protected value which can not be read', () async {
    final file = create(KdbxHeader.createV3());
    final bytes = await file.save();
    // With another key, the values are no valid text.
    final key = file.header.fields[HeaderFields.ProtectedStreamKey]!.bytes;
    final start = Iterable<int>.generate(bytes.length).firstWhere(
      (i) => Iterable<int>.generate(
        key.length,
      ).every((j) => bytes[i + j] == key[j]),
    );
    bytes[start] ^= 1;
    Object? error;
    try {
      await util.kdbxFormat.read(bytes, credentials);
    } on FormatException catch (e) {
      error = e;
      expect(e.source, isNull);
    }
    expect(error, isNotNull);
    expect(log.join('\n'), contains('Error while decoding protected value'));
    expectPrivate([error, ...log]);
  });

  // Written as it is, after the end of a comment.
  for (final invalid in [
    '<V>$_secret</X>',
    '<V>one <$_secret> two</V>',
    '<V>one <$_secret',
    '<V $_secret>',
  ]) {
    test('a file with the invalid xml $invalid', () async {
      final file = create();
      file.body.rootGroup.getAllEntries().first.node.children.add(
        XmlComment('-->$invalid<!--'),
      );
      final bytes = await file.save();
      Object? error;
      try {
        await util.kdbxFormat.read(bytes, credentials);
      } on FormatException catch (e) {
        error = e;
        expect(e.source, isNull);
        expect(e.offset, isNotNull);
      }
      expect(error, isNotNull);
      expectPrivate([error, ...log]);
    });
  }

  test('a file which is not a KeePass database', () async {
    Object? error;
    try {
      await util.kdbxFormat.read(utf8.encode('$_secret, diary'), credentials);
    } on KdbxInvalidFileStructure catch (e) {
      error = e;
    }
    expect('$error', contains('Not a KeePass file'));
    // Neither as text nor as the numbers it was read as.
    expect('$error', isNot(contains('0x')));
    expectPrivate([error, ...log]);
  });

  test('a protected value which can not be saved', () async {
    final file = create();
    final entry = file.body.rootGroup.getAllEntries().first;
    entry.node.children.add(
      XmlDocument.parse(
        '<Other><Key>$_secret</Key>'
        '<Value Protected="True">$_secret</Value></Other>',
      ).rootElement.copy(),
    );
    Object? error;
    try {
      await file.save();
    } on StateError catch (e) {
      error = e;
    }
    expect('$error', contains('protected value'));
    expect('$error', contains(entry.uuid.uuid));
    expectPrivate([error, ...log]);
  });

  test('an invalid date or boolean', () {
    final entry = create().body.rootGroup.getAllEntries().first;
    final times = entry.times;
    for (final text in ['$_secret:', '$_secret!']) {
      times.node
          .findElements(times.creationTime.name)
          .single
          .children
          .single
          .replace(XmlText(text));
      expectPrivate([errorOf(times.creationTime.get)]);
    }
    times.node
        .findElements(times.expires.name)
        .single
        .children
        .single
        .replace(XmlText(_secret));
    expectPrivate([errorOf(times.expires.get)]);
    expect(log.join('\n'), contains('Error while parsing time'));
    expectPrivate(log);
  });

  test('a key file which can not be read', () {
    for (final content in [
      '${'ab' * 32} $_secret',
      '<KeyFile><Key><Data>$_secret!</Data></Key></KeyFile>',
      '<KeyFile><Version>2.0</Version><Key><Data>$_secret</Data></Key></KeyFile>',
      '$_secret <',
    ]) {
      log.clear();
      KeyFileCredentials(utf8.encode(content));
      expect(log.join('\n'), contains('Unable to parse key file'));
      expectPrivate(log);
      expect(log.join('\n'), isNot(contains('abab')));
    }
  });

  test('objects and errors about them', () {
    final file = create();
    final [one, two] = file.body.rootGroup.groups;
    final entry = one.entries.single;
    entry.setString(custom, entry.getString(custom));
    expectPrivate([
      one,
      one.name,
      file.body.meta.databaseName,
      entry,
      custom,
      errorOf(() => entry.removeBinary(custom)),
      errorOf(() => one.internalRemoveEntry(two.entries.single)),
      errorOf(() => file.restore(entry)),
      KdbxObjectRemovedException(entry),
      KdbxObjectRemovedException(one),
      ...log,
    ]);
    expect('$entry', contains(entry.uuid.uuid));
    expect('$one', contains(one.uuid.uuid));

    two.entries.single.forceSetUuid(entry.uuid);
    expectPrivate([errorOf(() => file.move(entry, two))]);
    file.mergeDuplicateUuidEntries();
    expect(log.join('\n'), contains('Repaired'));

    entry.forceSetUuid(two.uuid);
    file.mergeDuplicateUuidEntries();
    expect(log.join('\n'), contains('Not repairing'));
    expectPrivate(log);
  });
}
