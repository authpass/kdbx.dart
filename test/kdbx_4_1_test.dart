@Tags(['kdbx3', 'kdbx4'])
library;

import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/kdbx_4_1_utils.dart';
import 'internal/test_utils.dart';

void main() {
  final util = TestUtil();
  const uuid = KdbxUuid('AAECAwQFBgcICQoLDA0ODw==');
  const other = KdbxUuid('EBESExQVFhcYGRobHB0eHw==');
  final time = DateTime.utc(2024, 2, 3, 4, 5, 6);
  final later = DateTime.utc(2025, 3, 4, 5, 6, 7);

  T at<T>(DateTime now, T Function() body) => withClock(Clock.fixed(now), body);

  /// A 4.0 file with an entry in a group, right after opening it.
  Future<KdbxFile> plainFile({KdbxHeader? header}) async {
    final file = util.kdbxFormat.create(
      Credentials(ProtectedValue.fromString('asdf')),
      'synthetic',
      header: header,
    );
    final group = file.createGroup(parent: file.body.rootGroup, name: 'group');
    util.createEntry(file, group, 'user', 'password');
    file.body.meta.addCustomIcon(
      KdbxCustomIcon(uuid: uuid, data: Uint8List.fromList([1, 2, 3])),
    );
    file.body.meta.customData.setKeepingVersion('old', 'value');
    return at(DateTime.utc(2020), () => util.saveAndRead(file));
  }

  /// A file with everything kdbx 4.1 adds, right after opening it.
  Future<KdbxFile> fullFile({KdbxHeader? header}) async {
    final file = await plainFile(header: header);
    final group = file.body.rootGroup.groups.single;
    final entry = group.entries.single;
    group.tags.set('one;two');
    entry.qualityCheck = false;
    file.move(entry, file.body.rootGroup);
    final bytes = await rewriteSettings(await file.save(), (meta) {
      writeIcons(meta, [
        iconXml(uuid, extra: '<Name>A &amp; B</Name>${timeXml(time)}'),
        iconXml(other),
      ]);
      writeCustomData(meta, [
        itemXml('dated', 'a', extra: timeXml(time)),
        itemXml('undated', 'b'),
      ]);
    });
    return util.readKdbxFileBytes(bytes);
  }

  KdbxEntry entryOf(KdbxFile file) =>
      file.body.rootGroup.getAllEntries().single;
  KdbxGroup groupOf(KdbxFile file) => file.body.rootGroup.groups.single;

  void expectFullData(KdbxFile file) {
    expect(iconsIn(file), {
      uuid.uuid: ('AQID', 'A & B', time),
      other.uuid: ('AQID', null, null),
    });
    expect(customDataIn(file), {'dated': ('a', time), 'undated': ('b', null)});
    expect(objectIn(groupOf(file))['Tags'], 'one;two');
    expect(objectIn(entryOf(file))['QualityCheck'], 'False');
    expect(
      objectIn(entryOf(file))['PreviousParentGroup'],
      groupOf(file).uuid.uuid,
    );
  }

  group('a file with all data of 4.1', () {
    test('is read, and opening it is no change', () async {
      final file = await fullFile();

      expect(file.isDirty, isFalse);
      expect(file.header.version, KdbxVersion.V4_1);
      expectFullData(file);
      final icon = file.body.meta.customIcons[uuid]!;
      expect(icon.name, 'A & B');
      expect(icon.lastModificationTime, time);
      expect(file.body.meta.customIcons[other]!.name, isNull);
      expect(file.body.meta.customData['dated'], 'a');
      expect(file.body.meta.customData.lastModificationTime('dated'), time);
      expect(file.body.meta.customData.lastModificationTime('undated'), isNull);
      expect(groupOf(file).tags.get(), 'one;two');
      expect(entryOf(file).qualityCheck, isFalse);
    });

    test('keeps it over several saves', () async {
      var file = await fullFile();
      for (var i = 0; i < 2; i++) {
        entryOf(file).setString(KdbxKeyCommon.TITLE, PlainValue('$i'));
        file = await util.saveAndRead(file);
        expectFullData(file);
        expect(entryOf(file).history.last.qualityCheck, isFalse);
      }
    });

    test('keeps it as a 3.1 file, which stays one', () async {
      final file = await fullFile(header: KdbxHeader.createV3());

      expect(file.header.version, KdbxVersion.V3_1);
      expectFullData(file);
      expect(
        file.body.node
            .findAllElements('LastModificationTime')
            .map((el) => el.innerText),
        everyElement(contains(':')),
      );
    });

    test('keeps it in an upgrade from 3.1, which makes it 4.1', () async {
      final v3 = await fullFile(header: KdbxHeader.createV3());
      v3.upgrade(4);
      final file = await util.saveAndRead(v3);

      expect(file.header.version, KdbxVersion.V4_1);
      expectFullData(file);
      expect(
        file.body.node
            .findAllElements('LastModificationTime')
            .map((el) => el.innerText),
        everyElement(isNot(contains(':'))),
      );
    });

    test('replaces the data of a refreshed file', () async {
      final file = await plainFile();
      final entry = entryOf(file);
      final origin = await util.readKdbxFileBytes(await file.save());
      origin.body.meta
        ..setCustomIconName(uuid, 'new')
        ..addCustomIcon(KdbxCustomIcon(uuid: other, data: Uint8List(1)));
      await origin.save();
      origin.body.meta.customData['old'] = 'changed';
      groupOf(origin).tags.set('tag');
      entryOf(origin).qualityCheck = false;
      final bytes = await origin.save();
      final expected = await util.readKdbxFileBytes(bytes);

      expect((await file.prepareRefresh(bytes)).apply(), isEmpty);

      expect(file.isDirty, isFalse);
      expect(file.header.version, KdbxVersion.V4_1);
      expect(entryOf(file), same(entry));
      expect(entry.qualityCheck, isFalse);
      expect(groupOf(file).tags.get(), 'tag');
      expect(file.body.meta.customIcons[uuid]!.name, 'new');
      expect(file.body.meta.customData.lastModificationTime('old'), isNotNull);
      expect(stateOf(await util.saveAndRead(file)), stateOf(expected));

      // and back to a copy without any of it.
      final plain = await (await plainFile()).save();
      final fresh = await util.readKdbxFileBytes(plain);
      final cache = await util.readKdbxFileBytes(plain);
      fresh.body.meta.deleteCustomIcon(uuid);
      final deleted = await fresh.save();
      (await cache.prepareRefresh(deleted)).apply();
      expect(cache.body.meta.customIcons, isEmpty);
      expect(deletionsIn(await util.saveAndRead(cache)).keys, [uuid.uuid]);
    });
  });

  test('an invalid date or empty name does not stop a file', () async {
    final bytes = await rewriteSettings(await (await plainFile()).save(), (
      meta,
    ) {
      const invalid = '<LastModificationTime>x</LastModificationTime>';
      writeIcons(meta, [iconXml(uuid, extra: '<Name></Name>$invalid')]);
      writeCustomData(meta, [itemXml('key', 'value', extra: invalid)]);
    });
    final file = await util.readKdbxFileBytes(bytes);

    expect(file.isDirty, isFalse);
    expect(file.header.version, KdbxVersion.V4);
    expect(iconsIn(file), {uuid.uuid: ('AQID', null, null)});
    expect(customDataIn(file), {'key': ('value', null)});
  });

  test('a deletion record without uuid does not stop adding icons', () async {
    final file = await plainFile();
    file.ctx.addDeletedObject(other, time);
    file.body.deletedObjects.single.node.getElement('UUID')!.remove();
    final icon = KdbxCustomIcon(uuid: other, data: Uint8List(1));
    file.body.meta.addCustomIcon(icon);
    file.body.meta.deleteCustomIcon(other);
    expect(file.body.meta.customIcons.keys, [uuid]);
  });

  test('keeps the date of custom data of an entry', () async {
    final file = await plainFile();
    final xml = entryOf(file).toXml();
    xml
        .getElement('CustomData')!
        .children
        .add(
          parseXml(itemXml('key', 'value', extra: timeXml(time))),
        );
    final entry = KdbxEntry.read(file.ctx, groupOf(file), xml);
    final date = entry
        .toXml()
        .getElement('CustomData')!
        .findAllElements('LastModificationTime')
        .single;
    expect(date.innerText, isNot(contains(':')), reason: 'as in kdbx 4');
    expect(rawDate(date), time);
  });

  group('changing', () {
    test('the tags of a group', () async {
      final file = await plainFile();
      final group = groupOf(file);
      group.tags.set('a;b');
      expect(group.isDirty, isTrue);
      final saved = await util.saveAndRead(file);
      expect(objectIn(groupOf(saved))['Tags'], 'a;b');
    });

    test('the quality check, which is on by default', () async {
      var file = await plainFile();
      expect(entryOf(file).qualityCheck, isTrue);
      entryOf(file).qualityCheck = true;
      expect(file.isDirty, isFalse);

      entryOf(file).qualityCheck = false;
      expect(entryOf(file).history, hasLength(1));
      file = await util.saveAndRead(file);
      expect(entryOf(file).qualityCheck, isFalse);
      expect(objectIn(entryOf(file))['QualityCheck'], 'False');
      expect(entryOf(file).history.single.qualityCheck, isTrue);

      // never written empty, which KeePassXC takes for off.
      entryOf(file).qualityCheck = true;
      file = await util.saveAndRead(file);
      expect(entryOf(file).qualityCheck, isTrue);
      expect(objectIn(entryOf(file))['QualityCheck'], isNull);
    });

    test('the quality check another program spelled out', () async {
      final file = await plainFile();
      for (final (text, value) in [
        ('False', false),
        ('false', false),
        ('True', true),
        ('', true),
      ]) {
        final entry = entryOf(file);
        XmlElement? element() => entry.node.getElement('QualityCheck');
        element()?.remove();
        entry.node.children.add(
          parseXml('<QualityCheck>$text</QualityCheck>'),
        );
        expect(entry.qualityCheck, value, reason: text);
        entry.qualityCheck = !value;
        expect(entry.qualityCheck, !value, reason: text);
        expect(element()?.innerText, value ? 'False' : isNull);
      }
    });

    test('the name of a custom icon', () async {
      final file = await plainFile();
      final meta = file.body.meta;
      meta.setCustomIconName(uuid, null);
      meta.setCustomIconName(uuid, '');
      expect(file.isDirty, isFalse);

      at(time, () => meta.setCustomIconName(uuid, 'name'));
      expect(file.isDirty, isTrue);
      final named = await util.saveAndRead(file);
      expect(iconsIn(named)[uuid.uuid], ('AQID', 'name', time));

      // a clock which is behind must not date the change back.
      at(DateTime.utc(2000), () {
        named.body.meta.setCustomIconName(uuid, null);
      });
      final unnamed = await util.saveAndRead(named);
      expect(iconsIn(unnamed)[uuid.uuid], (
        'AQID',
        null,
        time.add(const Duration(seconds: 1)),
      ));

      expect(() => meta.setCustomIconName(other, 'x'), throwsStateError);
      expect(() => meta.deleteCustomIcon(other), throwsStateError);
    });

    test('a custom icon to deleted, and back', () async {
      var file = await plainFile();
      final icon = file.body.meta.customIcons[uuid]!;
      entryOf(file).customIcon = icon;
      file = await util.saveAndRead(file);
      final entry = entryOf(file);

      at(time, () => file.body.meta.deleteCustomIcon(uuid));

      expect(entry.customIcon, isNull);
      expect(entry.isDirty, isFalse, reason: 'using it is no edit');
      expect(file.isDirty, isTrue);
      final deleted = await util.saveAndRead(file);
      expect(iconsIn(deleted), isEmpty);
      expect(deletionsIn(deleted), {uuid.uuid: time});
      expect(deleted.header.version, KdbxVersion.V4);

      at(time, () => entryOf(deleted).customIcon = icon);
      final restored = await util.saveAndRead(deleted);
      expect(iconsIn(restored), {
        uuid.uuid: ('AQID', null, time.add(const Duration(seconds: 1))),
      });
      expect(deletionsIn(restored), isEmpty);
    });

    for (final (name, header, version) in [
      ('3.1', KdbxHeader.createV3, KdbxVersion.V3_1),
      ('4.0', KdbxHeader.createV4, KdbxVersion.V4_1),
    ]) {
      test('custom data in a $name file sets its date', () async {
        final file = await plainFile(header: header());
        at(later, () {
          file.body.meta.customData['old'] = 'changed';
          file.body.meta.customData['new'] = 'added';
        });
        final saved = await util.saveAndRead(file);
        expect(customDataIn(saved), {
          'old': ('changed', later),
          'new': ('added', later),
        });
        expect(saved.header.version, version);
      });
    }

    test('custom data to the same value is no change', () async {
      final file = await plainFile();
      file.body.meta.customData['old'] = 'value';
      expect(file.isDirty, isFalse);
      final saved = await util.saveAndRead(file);
      expect(customDataIn(saved), {'old': ('value', null)});
      expect(saved.header.version, KdbxVersion.V4);
    });

    test('custom data updates its date, whatever the clock says', () async {
      final file = await fullFile();
      at(later, () {
        final data = file.body.meta.customData;
        data['dated'] = 'a';
        data['undated'] = 'changed';
      });
      expect(customDataIn(await util.saveAndRead(file)), {
        'dated': ('a', time),
        'undated': ('changed', later),
      });
      at(DateTime.utc(2000), () {
        file.body.meta.customData['dated'] = 'changed';
      });
      expect(customDataIn(await util.saveAndRead(file))['dated'], (
        'changed',
        time.add(const Duration(seconds: 1)),
      ));
    });

    for (final (name, header, version) in [
      ('3.1', KdbxHeader.createV3, KdbxVersion.V3_1),
      ('4.0', KdbxHeader.createV4, KdbxVersion.V4),
    ]) {
      test('custom data can keep the version of a $name file', () async {
        final file = await plainFile(header: header());
        file.body.meta.customData
          ..setKeepingVersion('old', 'changed')
          ..setKeepingVersion('new', 'added');
        expect(file.isDirty, isTrue);
        final saved = await util.saveAndRead(file);
        expect(customDataIn(saved), {
          'old': ('changed', null),
          'new': ('added', null),
        });
        expect(saved.header.version, version);
      });
    }

    test('custom data with a date keeps one in a 3.1 file', () async {
      final file = await plainFile(header: KdbxHeader.createV3());
      final data = file.body.meta.customData;
      at(time, () => data['old'] = 'dated');
      at(later, () => data.setKeepingVersion('old', 'changed'));
      expect(customDataIn(await util.saveAndRead(file)), {
        'old': ('changed', later),
      });
    });

    test('custom data keeping the version has a date in 4.1', () async {
      final file = await fullFile();
      at(later, () {
        file.body.meta.customData
          ..setKeepingVersion('dated', 'changed')
          ..setKeepingVersion('undated', 'changed')
          ..setKeepingVersion('new', 'added');
      });
      expect(customDataIn(await util.saveAndRead(file)), {
        'dated': ('changed', later),
        'undated': ('changed', later),
        'new': ('added', later),
      });
    });

    test('custom data of an entry adds no date', () async {
      final file = await fullFile();
      entryOf(file).customData['key'] = 'value';
      final saved = await util.saveAndRead(file);
      final item = entryOf(
        saved,
      ).node.getElement('CustomData')!.childElements.single;
      expect(item.childElements.map((el) => el.name.local), ['Key', 'Value']);
    });
  });

  group('the version written', () {
    final changes = <String, (KdbxVersion, void Function(KdbxFile))>{
      'nothing': (KdbxVersion.V4, (file) {}),
      'a previous parent group': (
        KdbxVersion.V4,
        (file) => file.move(entryOf(file), file.body.rootGroup),
      ),
      'custom data of an entry': (
        KdbxVersion.V4,
        (file) => entryOf(file).customData['key'] = 'value',
      ),
      'the tags of an entry': (
        KdbxVersion.V4,
        (file) => entryOf(file).tags.set('tag'),
      ),
      'a tag which was removed again': (
        KdbxVersion.V4,
        (file) => groupOf(file).tags
          ..set('tag')
          ..set(null),
      ),
      'custom data': (
        KdbxVersion.V4_1,
        (file) => file.body.meta.customData['key'] = 'value',
      ),
      'custom data which keeps the version': (
        KdbxVersion.V4,
        (file) => file.body.meta.customData.setKeepingVersion('key', 'value'),
      ),
      'the tags of a group': (
        KdbxVersion.V4_1,
        (file) => groupOf(file).tags.set('tag'),
      ),
      'a quality check': (
        KdbxVersion.V4_1,
        (file) => entryOf(file).qualityCheck = false,
      ),
      'a named icon': (
        KdbxVersion.V4_1,
        (file) => file.body.meta.addCustomIcon(
          KdbxCustomIcon(uuid: other, data: Uint8List(1), name: 'name'),
        ),
      ),
      'a dated icon': (
        KdbxVersion.V4_1,
        (file) => file.body.meta.addCustomIcon(
          KdbxCustomIcon(
            uuid: other,
            data: Uint8List(1),
            lastModificationTime: time,
          ),
        ),
      ),
    };
    for (final MapEntry(key: name, value: (version, change))
        in changes.entries) {
      test('with $name', () async {
        final file = await plainFile();
        change(file);
        expect((await util.saveAndRead(file)).header.version, version);

        // the same after an upgrade, while 3.1 stays 3.1.
        final v3 = await plainFile(header: KdbxHeader.createV3());
        change(v3);
        final saved = await util.saveAndRead(v3);
        expect(saved.header.version, KdbxVersion.V3_1);
        saved.upgrade(4);
        expect((await util.saveAndRead(saved)).header.version, version);
      });
    }

    test('with dated custom data', () async {
      final bytes = await rewriteSettings(
        await (await plainFile()).save(),
        (meta) =>
            writeCustomData(meta, [itemXml('k', 'v', extra: timeXml(time))]),
      );
      final file = await util.readKdbxFileBytes(bytes);
      expect(file.header.version, KdbxVersion.V4_1);
    });

    test('with a quality check only in the history', () async {
      // 3.1, as a 4.0 file would be 4.1 since the first save.
      final file = await plainFile(header: KdbxHeader.createV3());
      entryOf(file).qualityCheck = false;
      await file.save();
      entryOf(file).qualityCheck = true;
      final saved = await util.saveAndRead(file);
      expect(entryOf(saved).qualityCheck, isTrue);
      expect(entryOf(saved).history.last.qualityCheck, isFalse);
      saved.upgrade(4);
      expect((await util.saveAndRead(saved)).header.version, KdbxVersion.V4_1);
    });

    test('is still 4.1 after a save which failed', () async {
      final file = await fullFile();
      expect(file.header.version, KdbxVersion.V4_1);
      await expectLater(
        file.saveTo<void>((_) => throw StateError('disk full')),
        throwsStateError,
      );
      expect(file.header.version, KdbxVersion.V4_1);
    });

    test('is still 4.0 after a save which failed', () async {
      final file = await plainFile();
      groupOf(file).tags.set('tag');
      await expectLater(
        file.saveTo<void>((_) => throw StateError('disk full')),
        throwsStateError,
      );
      expect(file.header.version, KdbxVersion.V4);
      expect(file.isDirty, isTrue);
      groupOf(file).tags.set(null);
      expect((await util.saveAndRead(file)).header.version, KdbxVersion.V4);
    });

    test('stays 4.1 once nothing needs it any more', () async {
      final file = await plainFile();
      groupOf(file).tags.set('tag');
      final v41 = await util.saveAndRead(file);
      groupOf(v41).tags.set(null);
      v41.upgrade(4);
      expect(
        (await util.saveAndRead(v41)).header.version,
        KdbxVersion.V4_1,
      );
    });
  });
}
