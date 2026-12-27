@Tags(['kdbx3', 'kdbx4'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:kdbx/src/utils/byte_utils.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/test_utils.dart';

const _dateNames = {
  'CreationTime',
  'LastModificationTime',
  'LastAccessTime',
  'ExpiryTime',
  'LocationChanged',
  'DeletionTime',
  'SettingsChanged',
  'DatabaseNameChanged',
  'DatabaseDescriptionChanged',
  'DefaultUserNameChanged',
  'MasterKeyChanged',
  'RecycleBinChanged',
  'EntryTemplatesGroupChanged',
};

final _iso = RegExp(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$');

/// Date elements exactly as [file] spelled them, when it was just read.
List<XmlElement> _rawDates(KdbxFile file) => file.body.node.descendants
    .whereType<XmlElement>()
    .where((el) => _dateNames.contains(el.name.local))
    .toList();

/// Every date by where it is, decoded without the code under test. The
/// serializer reorders siblings, so the position is spelled with uuids.
Map<String, DateTime> _dateValues(KdbxFile file) {
  final values = <String, DateTime>{};
  for (final el in _rawDates(file)) {
    final path = <String>[el.name.local];
    for (
      XmlElement? parent = el.parentElement;
      parent != null;
      parent = parent.parentElement
    ) {
      final id =
          parent.getElement('UUID')?.innerText ??
          parent.getElement('Key')?.innerText ??
          '';
      final revision = parent.parentElement?.name.local == 'History'
          ? '#${parent.parentElement!.childElements.toList().indexOf(parent)}'
          : '';
      path.add('${parent.name.local}[$id]$revision');
    }
    final key = path.reversed.join('/');
    expect(values, isNot(contains(key)));
    values[key] = _iso.hasMatch(el.innerText)
        ? DateTime.parse(el.innerText)
        : _binaryDate(el.innerText);
  }
  return values;
}

DateTime _binaryDate(String text) {
  final bytes = base64.decode(text);
  expect(bytes, hasLength(8));
  final seconds = ByteData.sublistView(bytes).getUint64(0, Endian.little);
  return DateTime.utc(1).add(Duration(seconds: seconds));
}

void _expectOnlyBinaryDates(KdbxFile file) {
  final dates = _rawDates(file);
  expect(dates, isNotEmpty);
  expect(
    dates.where((el) => el.innerText.contains(':')).map((el) => '$el'),
    isEmpty,
  );
}

/// The dates an upgrade may change: it stamps the settings as changed.
Map<String, DateTime> _withoutSettingsChanged(Map<String, DateTime> dates) =>
    {...dates}..removeWhere((path, _) => path.endsWith('/SettingsChanged'));

void main() {
  final testUtil = TestUtil();

  /// A 3.1 file with a date in every place the format has one that this
  /// library keeps.
  Future<KdbxFile> syntheticV3() async {
    final file = await withClock(
      Clock.fixed(DateTime.utc(2020, 2, 3, 4, 5, 6)),
      () async {
        final file = testUtil.kdbxFormat.create(
          Credentials(ProtectedValue.fromString('asdf')),
          'synthetic',
          header: KdbxHeader.createV3(),
        );
        final group = file.createGroup(
          parent: file.body.rootGroup,
          name: 'group',
        );
        final entry = testUtil.createEntry(file, group, 'user', 'first');
        entry.setString(
          KdbxKey('Notes'),
          PlainValue('2001-02-03T04:05:06Z'),
        );
        entry.customData['when'] = '2001-02-03T04:05:06Z';
        final doomed = testUtil.createEntry(file, group, 'doomed', 'x');
        final meta = file.body.meta;
        meta.databaseDescription.set('description');
        meta.defaultUserName.set('user');
        meta.entryTemplatesGroup.set(group.uuid);
        meta.recycleBinUUID.set(KdbxUuid.NIL);
        final icon = KdbxCustomIcon(
          uuid: KdbxUuid.random(),
          data: Uint8List.fromList([1, 2, 3]),
        );
        entry.customIcon = icon;
        // Not interpreted by this library, only carried along.
        group.node.children.add(
          XmlDocument.parse(
            '<CustomData><Item><Key>k</Key><Value>v</Value>'
            '<LastModificationTime>2019-01-02T03:04:05Z'
            '</LastModificationTime></Item></CustomData>',
          ).rootElement.copy(),
        );
        await file.save();
        file.deletePermanently(doomed);
        return file;
      },
    );
    await withClock(Clock.fixed(DateTime.utc(2021, 3, 4, 5, 6, 7)), () async {
      file.body.rootGroup.getAllEntries().single.setString(
        KdbxKeyCommon.PASSWORD,
        ProtectedValue.fromString('second'),
      );
    });
    return testUtil.saveAndRead(file);
  }

  /// Gives [file], already in version 4, the text dates which an upgrade by
  /// version 2.8.0 left behind.
  void breakDates(KdbxFile file) {
    for (final el in _rawDates(file)) {
      final date = _binaryDate(el.innerText);
      el.innerText = DateTimeUtils.toIso8601StringSeconds(date);
    }
  }

  group('upgrading from 3.1 writes every date the way version 4 does', () {
    for (final (path, password) in [
      ('test/FooBar.kdbx', 'FooBar'),
      ('test/keepass2test.kdbx', 'asdf'),
      ('test/keepass2binaries.kdbx', 'asdf'),
    ]) {
      test(path, () async {
        final file = await testUtil.readKdbxFile(path, password: password);
        expect(file.header.version, KdbxVersion.V3_1);
        final before = _dateValues(file);

        file.upgrade(KdbxVersion.V4.major);
        final v4 = await testUtil.saveAndRead(file);

        _expectOnlyBinaryDates(v4);
        expect(
          _withoutSettingsChanged(_dateValues(v4)),
          _withoutSettingsChanged(before),
        );
      });
    }

    test('wherever a date can be', () async {
      final file = await syntheticV3();
      final before = _dateValues(file);
      expect(
        _rawDates(file).map((el) => el.name.local).toSet(),
        _dateNames,
        reason: 'the sample is meant to cover every kind of date',
      );
      for (final place in [
        'History',
        'DeletedObjects',
        'CustomData',
        'Meta',
      ]) {
        expect(before.keys.where((path) => path.contains(place)), isNotEmpty);
      }

      file.upgrade(KdbxVersion.V4.major);
      final v4 = await testUtil.saveAndRead(file);

      _expectOnlyBinaryDates(v4);
      expect(
        _withoutSettingsChanged(_dateValues(v4)),
        _withoutSettingsChanged(before),
      );
    });

    test('and leaves text which only looks like a date alone', () async {
      final file = await syntheticV3();
      file.upgrade(KdbxVersion.V4.major);
      final v4 = await testUtil.saveAndRead(file);

      final entry = v4.body.rootGroup.getAllEntries().single;
      expect(
        entry.getString(KdbxKey('Notes'))!.getText(),
        '2001-02-03T04:05:06Z',
      );
      expect(entry.customData['when'], '2001-02-03T04:05:06Z');
    });
  });

  test('a 3.1 file keeps its text dates', () async {
    final file = await testUtil.saveAndRead(await syntheticV3());
    expect(
      _rawDates(file).map((el) => el.innerText),
      everyElement(matches(_iso)),
    );
  });

  group('a version 4 file with text dates', () {
    // FooBar.kdbx, upgraded and saved by version 2.8.0.
    test('is not changed by opening it', () async {
      final file = await testUtil.readKdbxFile(
        'test/test_files/upgraded_text_dates.kdbx',
        password: 'FooBar',
      );
      expect(file.header.version, KdbxVersion.V4);
      expect(
        _rawDates(file).where((el) => _iso.hasMatch(el.innerText)),
        hasLength(greaterThan(100)),
      );
      expect(file.isDirty, isFalse);
    });

    test('is repaired by the next save, keeping every date', () async {
      final file = await testUtil.readKdbxFile(
        'test/test_files/upgraded_text_dates.kdbx',
        password: 'FooBar',
      );
      final before = _dateValues(file);

      final saved = await testUtil.saveAndRead(file);

      expect(file.isDirty, isFalse);
      _expectOnlyBinaryDates(saved);
      expect(_dateValues(saved), before);
    });

    test('merges with its repaired copy without a change', () async {
      final upgraded = await syntheticV3();
      upgraded.upgrade(KdbxVersion.V4.major);
      final bytes = await upgraded.save();
      final broken = await testUtil.readKdbxFileBytes(bytes);
      breakDates(broken);
      final repaired = await testUtil.readKdbxFileBytes(bytes);
      _expectOnlyBinaryDates(repaired);

      expect(broken.merge(repaired).debugChanges(), '');
      expect(broken.isDirty, isFalse);
      expect(repaired.merge(broken).debugChanges(), '');
      expect(repaired.isDirty, isFalse);
    });
  });

  test('a date this library cannot read does not stop a save', () async {
    final file = await syntheticV3();
    file.upgrade(KdbxVersion.V4.major);
    file.body.rootGroup.times.node.getElement('CreationTime')!.innerText =
        'not: a date';
    final v4 = await testUtil.saveAndRead(file);
    expect(
      v4.body.rootGroup.times.node.getElement('CreationTime')!.innerText,
      'not: a date',
    );
  });

  group('the rest of an upgraded file', () {
    test('has no 3.1 header fields and no header hash', () async {
      final file = await testUtil.readKdbxFile(
        'test/keepass2binaries.kdbx',
      );
      expect(file.body.meta.headerHash.get(), isNotNull);
      file.upgrade(KdbxVersion.V4.major);
      final header = KdbxHeader.read(ReaderHelper(await file.save()));
      expect(header.version, KdbxVersion.V4);
      expect(header.fields.keys, {
        HeaderFields.CipherID,
        HeaderFields.CompressionFlags,
        HeaderFields.MasterSeed,
        HeaderFields.EncryptionIV,
        HeaderFields.KdfParameters,
      });

      final v4 = await testUtil.saveAndRead(file);
      expect(v4.body.meta.headerHash.get(), isNull);
      expect(v4.body.meta.node.getElement('HeaderHash'), isNull);
    });

    test('keeps the attachments, in the header only', () async {
      Map<String, List<int>> attachments(KdbxFile file) => {
        for (final entry in file.body.rootGroup.getAllEntries())
          for (final (i, version) in [entry, ...entry.history].indexed)
            for (final binary in version.binaryEntries)
              '${entry.uuid} $i ${binary.key.key}': binary.value.value,
      };
      final file = await testUtil.readKdbxFile(
        'test/keepass2binaries.kdbx',
      );
      final before = attachments(file);
      expect(before, isNotEmpty);

      file.upgrade(KdbxVersion.V4.major);
      final v4 = await testUtil.saveAndRead(file);

      expect(attachments(v4), before);
      expect(v4.body.meta.node.getElement('Binaries'), isNull);
      expect(v4.header.innerHeader.binaries, isNotEmpty);
    });

    test('can be read again without compression', () async {
      final file = await syntheticV3();
      file.header.fields[HeaderFields.CompressionFlags] = HeaderField(
        HeaderFields.CompressionFlags,
        WriterHelper.singleUint32Bytes(0),
      );
      final v3 = await testUtil.saveAndRead(file);
      expect(v3.header.compression, Compression.none);

      v3.upgrade(KdbxVersion.V4.major);
      final v4 = await testUtil.saveAndRead(v3);

      expect(v4.header.compression, Compression.none);
      expect(
        v4.body.rootGroup
            .getAllEntries()
            .single
            .getString(KdbxKeyCommon.PASSWORD)!
            .getText(),
        'second',
      );
    });
  });
}
