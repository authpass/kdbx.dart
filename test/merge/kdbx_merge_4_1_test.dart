import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_object.dart' show KdbxObjectInternal;
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import '../internal/kdbx_4_1_utils.dart';
import '../internal/test_utils.dart';

void main() {
  final util = TestUtil();
  const uuid = KdbxUuid('AAECAwQFBgcICQoLDA0ODw==');
  var now = DateTime.utc(2025);
  final clock = Clock(() => now);
  final early = DateTime.utc(2025, 1, 2);
  final late = DateTime.utc(2025, 1, 3);
  void tick() => now = now.add(const Duration(minutes: 1));

  setUp(() => now = DateTime.utc(2025, 2));

  /// Groups 1, 2 and 3 below the root, with an entry in the first.
  Future<Uint8List> baseFile({KdbxHeader? header}) => withClock(clock, () {
    final file = util.kdbxFormat.create(
      Credentials(ProtectedValue.fromString('asdf')),
      'synthetic',
      header: header,
    );
    for (final name in ['1', '2', '3']) {
      file.createGroup(parent: file.body.rootGroup, name: name);
    }
    util.createEntry(file, file.body.rootGroup.groups.first, 'user', 'pass');
    return file.save();
  });

  KdbxGroup groupOf(KdbxFile file, String name) => file.body.rootGroup
      .getAllGroups()
      .singleWhere((group) => group.name.get() == name);
  KdbxEntry entryOf(KdbxFile file) =>
      file.body.rootGroup.getAllEntries().single;

  /// Merges each file into the other and checks that both write the same,
  /// and that there is nothing left to merge afterwards. Returns the result.
  Future<KdbxFile> mergeBothWays(Uint8List a, Uint8List b) =>
      withClock(clock, () async {
        Future<Uint8List> merged(Uint8List into, Uint8List from) async {
          final file = await util.readKdbxFileBytes(into);
          final before = stateOf(file);
          file.merge(await util.readKdbxFileBytes(from));
          final dirty = file.isDirty;
          final bytes = await file.save();
          if (!dirty) {
            // otherwise the change would never be saved.
            expect(stateOf(await util.readKdbxFileBytes(bytes)), before);
          }
          return bytes;
        }

        final ab = await merged(a, b);
        tick();
        final ba = await merged(b, a);
        final result = await util.readKdbxFileBytes(ab);
        expect(stateOf(await util.readKdbxFileBytes(ba)), stateOf(result));
        for (final (into, from) in [(ab, ba), (ba, ab), (ab, a), (ab, b)]) {
          final file = await util.readKdbxFileBytes(into);
          file.merge(await util.readKdbxFileBytes(from));
          expect(file.isDirty, isFalse, reason: 'merging again is no change');
        }
        return result;
      });

  /// Two copies of [base] with [a] and [b] applied to them.
  Future<(Uint8List, Uint8List)> edited(
    Uint8List base,
    void Function(KdbxFile file) a,
    void Function(KdbxFile file) b,
  ) => withClock(clock, () async {
    final copies = <Uint8List>[];
    for (final edit in [a, b]) {
      tick();
      final file = await util.readKdbxFileBytes(base);
      edit(file);
      copies.add(await file.save());
    }
    return (copies.first, copies.last);
  });

  group('custom icons:', () {
    // each version as (data, name, date), null if the file has no such icon.
    final cases = <String, (List<_Icon?>, _Icon?)>{
      'an icon only one has': (
        [null, ('AQ==', 'n', early)],
        ('AQ==', 'n', early),
      ),
      'the newer name': (
        [('AQ==', 'old', early), ('AQ==', 'new', late)],
        ('AQ==', 'new', late),
      ),
      'a newer version without a name': (
        [('AQ==', 'old', early), ('AQ==', null, late)],
        ('AQ==', null, late),
      ),
      'a date over none': (
        [('AQ==', 'undated', null), ('Ag==', null, early)],
        ('Ag==', null, early),
      ),
      'a date over none for the same content': (
        [('AQ==', null, null), ('AQ==', null, early)],
        ('AQ==', null, early),
      ),
      'one of two names from the same second': (
        [('AQ==', 'a', early), ('AQ==', 'b', early)],
        ('AQ==', 'b', early),
      ),
      'one of two names without dates': (
        [('AQ==', 'a', null), ('AQ==', 'b', null)],
        ('AQ==', 'b', null),
      ),
      'one of two images without dates': (
        [('AQ==', null, null), ('Ag==', null, null)],
        ('Ag==', null, null),
      ),
    };
    for (final MapEntry(key: name, value: (versions, expected))
        in cases.entries) {
      test('keeps $name', () async {
        final base = await baseFile();
        final [a, b] = [
          for (final version in versions) ...[
            await rewriteSettings(base, (meta) {
              writeIcons(meta, [
                if (version != null) ...[
                  version.xml(uuid),
                ],
              ]);
            }),
          ],
        ];
        final result = await mergeBothWays(a, b);
        expect(iconsIn(result), {uuid.uuid: expected});
      });
    }

    // the date of the icon, and whether a deletion at [early] removes it.
    for (final (date, stays) in [
      (null, false),
      (DateTime.utc(2025), false),
      (early, false),
      (late, true),
    ]) {
      test('deleted, and elsewhere dated $date', () async {
        final base = await rewriteSettings(
          await baseFile(),
          (meta) => writeIcons(meta, [
            ('AQ==', null, date).xml(uuid),
          ]),
        );
        // By a program which does not look at the date, or did not know it.
        final deleted = await util.readKdbxFileBytes(
          await rewriteSettings(base, (meta) => writeIcons(meta, [])),
        );
        deleted.ctx.addDeletedObject(uuid, early);

        final result = await mergeBothWays(await deleted.save(), base);

        expect(iconsIn(result).keys, stays ? [uuid.uuid] : isEmpty);
        expect(deletionsIn(result), stays ? isEmpty : {uuid.uuid: early});
      });
    }

    test('deleted here is deleted everywhere', () async {
      final base = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [('AQ==', 'n', late).xml(uuid)]),
      );
      final (a, b) = await edited(
        base,
        (file) => file.body.meta.deleteCustomIcon(uuid),
        (file) => entryOf(file).customIcon = file.body.meta.customIcons[uuid],
      );
      final result = await mergeBothWays(a, b);
      expect(iconsIn(result), isEmpty);
      expect(entryOf(result).customIcon, isNull);
      expect(entryOf(result).customIconUuid.get(), uuid);
    });

    test('renamed after it was deleted is kept', () async {
      final base = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [('AQ==', null, null).xml(uuid)]),
      );
      final (a, b) = await edited(
        base,
        (file) => file.body.meta.deleteCustomIcon(uuid),
        (file) => file.body.meta.setCustomIconName(uuid, 'kept'),
      );
      final result = await mergeBothWays(a, b);
      expect(iconsIn(result)[uuid.uuid]!.$2, 'kept');
      expect(deletionsIn(result), isEmpty);
    });

    test('newer than a record of its deletion drops that record', () async {
      final base = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [('AQ==', null, late).xml(uuid)]),
      );
      final both = await util.readKdbxFileBytes(base);
      both.ctx.addDeletedObject(uuid, early);
      final result = await mergeBothWays(await both.save(), base);
      expect(iconsIn(result).keys, [uuid.uuid]);
      expect(deletionsIn(result), isEmpty);
    });

    test('with two records of its deletion goes by the later one', () async {
      final icon = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [
          ('AQ==', null, early.add(const Duration(hours: 1))).xml(uuid),
        ]),
      );
      for (final times in [
        [early, late],
        [late, early],
      ]) {
        final deleted = await util.readKdbxFileBytes(icon);
        deleted.body.meta.deleteCustomIcon(uuid);
        deleted.ctx.removeDeletedObject(uuid);
        for (final time in times) {
          deleted.ctx.addDeletedObject(uuid, time);
        }
        final file = await util.readKdbxFileBytes(icon);
        file.merge(await util.saveAndRead(deleted));
        final result = await util.saveAndRead(file);
        expect(iconsIn(result), isEmpty, reason: '$times');
      }
    });

    test('deleted on a clock which is behind stays deleted', () async {
      final base = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [('AQ==', 'n', late).xml(uuid)]),
      );
      now = early;
      final (a, b) = await edited(
        base,
        (file) => file.body.meta.deleteCustomIcon(uuid),
        (file) {},
      );
      expect(iconsIn(await mergeBothWays(a, b)), isEmpty);
    });

    test('which version 2.9.0 brought back is deleted again', () async {
      final base = await rewriteSettings(
        await baseFile(),
        (meta) => writeIcons(meta, [('AQ==', null, null).xml(uuid)]),
      );
      // the icon, next to the record of its deletion.
      final both = await util.readKdbxFileBytes(base);
      both.ctx.addDeletedObject(uuid, early);
      final result = await mergeBothWays(await both.save(), base);
      expect(iconsIn(result), isEmpty);
      expect(deletionsIn(result), {uuid.uuid: early});
    });
  });

  group('custom data:', () {
    final settingsEarly = _settingsChanged(early);
    final settingsLate = _settingsChanged(late);
    // each version as (value, date, when the settings changed).
    final cases = <String, (List<_Data>, (String, DateTime?))>{
      'the newer value': (
        [('new', late, settingsEarly), ('old', early, settingsLate)],
        ('new', late),
      ),
      'a date over none': (
        [('dated', early, settingsEarly), ('undated', null, settingsLate)],
        ('dated', early),
      ),
      'one of two values from the same second': (
        [('a', early, settingsLate), ('b', early, settingsEarly)],
        ('b', early),
      ),
      'the value of the newer settings without dates': (
        [('a', null, settingsLate), ('b', null, settingsEarly)],
        ('a', null),
      ),
      'one of two values without any dates': (
        [('a', null, settingsEarly), ('b', null, settingsEarly)],
        ('b', null),
      ),
    };
    for (final MapEntry(key: name, value: (versions, expected))
        in cases.entries) {
      test('keeps $name', () async {
        final base = await baseFile();
        final [a, b] = [
          for (final (i, (value, date, settings)) in versions.indexed) ...[
            await rewriteSettings(base, (meta) {
              settings(meta);
              writeCustomData(meta, [
                itemXml('key', value, extra: timeXml(date)),
                itemXml('only $i', 'x', extra: timeXml(date)),
              ]);
            }),
          ],
        ];
        final result = await mergeBothWays(a, b);
        expect(customDataIn(result), {
          'key': expected,
          'only 0': ('x', versions.first.$2),
          'only 1': ('x', versions.last.$2),
        });
      });
    }
  });

  test('an edit of custom data wins over an untouched copy', () async {
    final base = await rewriteSettings(
      await baseFile(),
      // the greater value, and it could be from any program.
      (meta) => writeCustomData(meta, [itemXml('key', 'z-old')]),
    );
    final (a, b) = await edited(
      base,
      (file) => file.body.meta.customData['key'] = 'a-new',
      (file) => entryOf(file).setString(KdbxKeyCommon.URL, PlainValue('url')),
    );
    final result = await mergeBothWays(a, b);
    expect(customDataIn(result)['key']!.$1, 'a-new');
    expect(result.header.version, KdbxVersion.V4_1);
  });

  test('a date with a fraction of a second is merged only once', () async {
    final base = await baseFile();
    final a = await rewriteSettings(base, (meta) {
      writeCustomData(meta, [itemXml('key', 'a', extra: timeXml(early))]);
    });
    final meta = (await util.readKdbxFileBytes(a)).body.meta;
    final fraction = KdbxCustomData.read(
      parseXml(
        '<CustomData>${itemXml('key', 'a', extra: timeXml(early.add(const Duration(milliseconds: 500))))}</CustomData>',
      ),
    );
    expect(fraction.lastModificationTime('key'), early);
    meta.customData.merge(fraction, true);
    expect(meta.hasUnsavedChanges, isFalse);
  });

  test('takes over tags and quality check, both ways', () async {
    final (a, b) = await edited(await baseFile(), (file) {
      groupOf(file, '1').tags.set('one');
      entryOf(file).qualityCheck = false;
    }, (file) => groupOf(file, '2').tags.set('two'));
    final result = await mergeBothWays(a, b);
    expect(objectIn(groupOf(result, '1'))['Tags'], 'one');
    expect(objectIn(groupOf(result, '2'))['Tags'], 'two');
    expect(objectIn(entryOf(result))['QualityCheck'], 'False');
    expect(result.header.version, KdbxVersion.V4_1);
  });

  test('a default which is spelled out is no difference', () async {
    final base = await baseFile();
    final spelled = await util.readKdbxFileBytes(base);
    entryOf(spelled).node.children.add(
      parseXml('<QualityCheck>True</QualityCheck>'),
    );
    groupOf(spelled, '1').node.children.add(parseXml('<Tags/>'));
    final bytes = await spelled.save();
    for (final (into, from) in [(bytes, base), (base, bytes)]) {
      final file = await util.readKdbxFileBytes(into);
      file.merge(await util.readKdbxFileBytes(from));
      expect(file.isDirty, isFalse);
      expect(entryOf(file).history, isEmpty);
    }
  });

  // Recorded with version 2.9.0. Which side wins means nothing, but devices
  // with that version have to come to the same answer.
  for (final (extra, entries, groups) in [
    ('', 'bbaaaaaabbaaaababbbaaaba', 'babaabbaaaaaabaaaabbbaab'),
    (
      '<QualityCheck>True</QualityCheck>',
      'abbaaababaabbbaaabababab',
      'babaabbaaaaaabaaaabbbaab',
    ),
    ('<Tags/>', 'bbaaaaaabbaaaababbbaaaba', 'bbbaaabaaabaaaaaaaabaaaa'),
  ]) {
    test('same-second conflicts are settled as by 2.9.0: "$extra"', () async {
      await withClock(clock, () async {
        now = DateTime.utc(2020);
        final base = util.createEmptyFile();
        final root = base.body.rootGroup;
        for (var i = 0; i < 24; i++) {
          final group = base.createGroup(parent: root, name: '$i');
          final entry = util.createEntry(base, group, '$i', 'pass');
          if (extra.isNotEmpty) {
            // An entry's own tags are no news.
            (extra.contains('Tags') ? group : entry).node.children.add(
              parseXml(extra),
            );
          }
        }
        final bytes = await base.save();
        now = now.add(const Duration(seconds: 10));
        final a = await util.readKdbxFileBytes(bytes);
        final b = await util.readKdbxFileBytes(bytes);
        for (final (file, name) in [(a, 'a'), (b, 'b')]) {
          for (final group in file.body.rootGroup.groups) {
            group.notes.set(name);
            group.entries.single.setString(KdbxKeyCommon.URL, PlainValue(name));
          }
        }
        a.merge(await util.saveAndRead(b));
        final merged = a.body.rootGroup.groups;
        expect(
          [
            merged
                .map((g) => g.entries.single.getString(KdbxKeyCommon.URL)!)
                .map((url) => url.getText())
                .join(),
            merged.map((group) => group.notes.get()).join(),
          ],
          [entries, groups],
        );
      });
    });
  }

  group('the previous parent group', () {
    for (final (kind, find) in [
      ('entry', entryOf),
      ('group', (KdbxFile file) => groupOf(file, '3')),
    ]) {
      test('follows the newer move of an $kind', () async {
        final (a, b) = await edited(
          await baseFile(),
          (file) => file.move(find(file), groupOf(file, '2')),
          (file) {
            // from a group the other file never had it in.
            final stop = file.createGroup(
              parent: file.body.rootGroup,
              name: 'stop',
            );
            file.move(find(file), stop);
            tick();
            file.move(find(file), groupOf(file, '1'));
          },
        );
        final result = await mergeBothWays(a, b);
        final moved = find(result);
        expect(moved.parent, groupOf(result, '1'));
        expect(
          objectIn(moved)['PreviousParentGroup'],
          groupOf(result, 'stop').uuid.uuid,
        );
      });

      test('follows a newer move of an $kind to the same group', () async {
        final (a, b) = await edited(
          await baseFile(),
          (file) => file.move(find(file), groupOf(file, '2')),
          (file) {
            final stop = file.createGroup(
              parent: file.body.rootGroup,
              name: 'stop',
            );
            file.move(find(file), stop);
            tick();
            file.move(find(file), groupOf(file, '2'));
          },
        );
        final result = await mergeBothWays(a, b);
        expect(
          objectIn(find(result))['PreviousParentGroup'],
          groupOf(result, 'stop').uuid.uuid,
        );
      });

      if (kind == 'entry') {
        test('is kept in the revisions of an imported entry', () async {
          final a = await baseFile();
          final file = await util.readKdbxFileBytes(a);
          final from = groupOf(file, '3');
          final entry = util.createEntry(file, from, 'new', 'pass');
          file.move(entry, groupOf(file, '2'));
          await withClock(clock, file.save);
          tick();
          withClock(clock, () {
            entry.setString(KdbxKeyCommon.URL, PlainValue('url'));
          });
          final b = await file.save();
          final result = await mergeBothWays(a, b);
          final revision = groupOf(result, '2').entries.single.history.single;
          expect(
            objectIn(revision)['PreviousParentGroup'],
            from.uuid.uuid,
          );
        });
      }

      test('comes with an $kind only one file has', () async {
        final base = await baseFile();
        final (a, b) = await edited(base, (file) {}, (file) {
          final KdbxObject added = kind == 'entry'
              ? KdbxEntry.create(file, groupOf(file, '1'))
              : KdbxGroup.create(
                  ctx: file.ctx,
                  parent: groupOf(file, '1'),
                  name: 'added',
                );
          added.forceSetUuid(uuid);
          if (added is KdbxEntry) {
            groupOf(file, '1').addEntry(added);
          } else if (added is KdbxGroup) {
            groupOf(file, '1').addGroup(added);
          }
          file.move(added, groupOf(file, '2'));
        });
        final result = await mergeBothWays(a, b);
        final added = groupOf(result, '2').getAllGroupsAndEntries().singleWhere(
          (object) => object.uuid == uuid,
        );
        expect(
          objectIn(added)['PreviousParentGroup'],
          groupOf(result, '1').uuid.uuid,
        );
      });

      test('is the same after moves of an $kind in one second', () async {
        final base = await baseFile();
        final second = now.add(const Duration(minutes: 5));
        final (a, b) = await edited(
          base,
          (file) {
            now = second;
            file.move(find(file), groupOf(file, '2'));
          },
          (file) {
            now = second.subtract(const Duration(seconds: 5));
            file.move(find(file), groupOf(file, '2'));
            now = second;
            file.move(find(file), groupOf(file, '1'));
          },
        );
        await mergeBothWays(a, b);
      });

      test('which version 2.9.0 lost for an $kind comes back', () async {
        final base = await baseFile();
        final (a, _) = await edited(
          base,
          (file) => file.move(find(file), groupOf(file, '2')),
          (file) {},
        );
        final lost = await util.readKdbxFileBytes(a);
        find(lost).node.getElement('PreviousParentGroup')!.remove();
        final result = await mergeBothWays(a, await lost.save());
        expect(
          objectIn(find(result))['PreviousParentGroup'],
          kind == 'entry'
              ? groupOf(result, '1').uuid.uuid
              : result.body.rootGroup.uuid.uuid,
        );
      });
    }

    test('is the same when two devices move groups into each other', () async {
      final (a, b) = await edited(
        await baseFile(),
        (file) => file.move(groupOf(file, '1'), groupOf(file, '2')),
        (file) => file.move(groupOf(file, '2'), groupOf(file, '1')),
      );
      await mergeBothWays(a, b);
    });
  });

  test('a failed merge leaves everything as it was', () async {
    final base = await rewriteSettings(await baseFile(), (meta) {
      writeIcons(meta, [('AQ==', 'old', early).xml(uuid)]);
      writeCustomData(meta, [itemXml('key', 'old', extra: timeXml(early))]);
    });
    final second = const KdbxUuid('EBESExQVFhcYGRobHB0eHw==');
    await withClock(clock, () async {
      final local = await util.readKdbxFileBytes(base);
      final remote = await util.readKdbxFileBytes(base);
      local.body.meta.addCustomIcon(
        KdbxCustomIcon(uuid: second, data: Uint8List(1)),
      );
      await local.save();
      local.ctx.addDeletedObject(second, early);
      final before = stateOf(await util.saveAndRead(local));
      tick();
      remote.body.meta
        ..setCustomIconName(uuid, 'new')
        ..customData['key'] = 'new';
      remote.move(entryOf(remote), groupOf(remote, '2'));
      final bad = parseXml('<EnableSearching>bad</EnableSearching>');
      final broken = groupOf(remote, '3');
      broken.name.set('renamed');
      broken.node.children.add(bad);

      expect(
        () => local.merge(remote),
        throwsA(isA<KdbxCorruptedFileException>()),
      );

      expect(local.isDirty, isFalse);
      expect(stateOf(await util.saveAndRead(local)), before);
      bad.remove();
      local.merge(remote);
      final merged = await util.saveAndRead(local);
      expect(iconsIn(merged).keys, [uuid.uuid]);
      expect(iconsIn(merged)[uuid.uuid]!.$2, 'new');
      expect(customDataIn(merged)['key']!.$1, 'new');
    });
  });

  group('the version written after merging a 4.1 file into', () {
    Future<Uint8List> v41(Uint8List base) async {
      final file = await util.readKdbxFileBytes(base);
      if (file.header.version.major == 3) {
        file.upgrade(4);
      }
      withClock(clock, () {
        tick();
        groupOf(file, '1').tags.set('tag');
        file.move(entryOf(file), groupOf(file, '2'));
      });
      return file.save();
    }

    test('a 4.0 file is 4.1', () async {
      final base = await baseFile();
      final file = await util.readKdbxFileBytes(base);
      expect(file.header.version, KdbxVersion.V4);
      file.merge(await util.readKdbxFileBytes(await v41(base)));
      final saved = await util.saveAndRead(file);
      expect(saved.header.version, KdbxVersion.V4_1);
      expect(objectIn(groupOf(saved, '1'))['Tags'], 'tag');
    });

    test('a 3.1 file is 3.1, and 4.1 after an upgrade', () async {
      final base = await baseFile(header: KdbxHeader.createV3());
      final file = await util.readKdbxFileBytes(base);
      file.merge(await util.readKdbxFileBytes(await v41(base)));
      final saved = await util.saveAndRead(file);
      expect(saved.header.version, KdbxVersion.V3_1);
      expect(objectIn(groupOf(saved, '1'))['Tags'], 'tag');

      saved.upgrade(4);
      final upgraded = await util.saveAndRead(saved);
      expect(upgraded.header.version, KdbxVersion.V4_1);
      expect(objectIn(groupOf(upgraded, '1'))['Tags'], 'tag');
      expect(
        objectIn(entryOf(upgraded))['PreviousParentGroup'],
        groupOf(upgraded, '1').uuid.uuid,
      );
    }, tags: 'kdbx3');
  });
}

typedef _Icon = (String data, String? name, DateTime? time);
typedef _Data = (String value, DateTime? time, void Function(XmlElement));

extension on _Icon {
  String xml(KdbxUuid uuid) => iconXml(
    uuid,
    data: $1,
    extra: '${$2 == null ? '' : '<Name>${$2}</Name>'}${timeXml($3)}',
  );
}

void Function(XmlElement meta) _settingsChanged(DateTime time) =>
    (meta) =>
        meta.getElement('SettingsChanged')!.innerText = time.toIso8601String();
