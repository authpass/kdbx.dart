import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/internal/line_endings.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:test/test.dart';
import 'package:xml/xml.dart';

import 'internal/test_utils.dart';

/// package:xml 7.2 turns `\r\n` and `\r` into `\n` when it parses a file,
/// earlier versions do not. What we read must not depend on it.
void main() {
  final util = TestUtil();
  final notes = KdbxKey('Notes');
  const text = 'one\r\ntwo\rthree\nfour & <five>\r\n';

  test('reads the notes KeePass wrote on Windows as they are', () async {
    final file = await util.readKdbxFile('test/keepass2kdbx4binaries.kdbx');
    final values = file.body.rootGroup.getAllEntries().map(
      (entry) => entry.getString(notes)?.getText(),
    );
    expect(values, contains('Notes\r\n'));
  });

  for (final (version, header) in [
    ('3.1', KdbxHeader.createV3),
    ('4', KdbxHeader.createV4),
  ]) {
    test('kdbx $version keeps line endings', () async {
      final file = util.kdbxFormat.create(
        Credentials(ProtectedValue.fromString('asdf')),
        'synthetic',
        header: header(),
      );
      final entry = util.createEntry(file, file.body.rootGroup, 'user', text);
      entry.setString(notes, PlainValue(text));

      var saved = file;
      for (var i = 0; i < 2; i++) {
        saved = await util.saveAndRead(saved);
        final entry = saved.body.rootGroup.getAllEntries().single;
        expect(entry.getString(notes)!.getText(), text);
        expect(entry.getString(KdbxKeyCommon.PASSWORD)!.getText(), text);
      }

      // Both hold the same, so there is nothing to merge.
      expect(file.merge(saved).totalChanges(), 0);
      expect(saved.merge(file).totalChanges(), 0);
      expect(entry.history, isEmpty);
    });
  }

  test('a save of the same second is not a change on both sides', () async {
    await withClock(Clock.fixed(DateTime.utc(2025)), () async {
      final file = util.createEmptyFile();
      util
          .createEntry(file, file.body.rootGroup, 'user', 'secret')
          .setString(notes, PlainValue(text));
      final other = await util.saveAndRead(file);
      final merge = file.merge(other);
      expect(merge.events, isEmpty);
      expect(merge.changes, isEmpty);
    });
  });

  group('keepCarriageReturns', () {
    String keep(String xml) => keepCarriageReturns(xml, root: 'Root');

    test('only touches text in the root element', () {
      const before = '<?xml version="1.0"?>\r\n<!-- a\r\n -->\r\n';
      const comment = '<!-- <b>\r\n -->';
      const instruction = '<?x don\'t >\r\n?>';
      final result = keep(
        '$before<Root\r\n a="1">\r\n$comment<V>x\r\ny</V>$instruction\r</Root>'
        '\r\n',
      );
      expect(
        result,
        '$before<Root\r\n a="1">&#xD;\n$comment<V>x&#xD;\ny</V>$instruction'
        '&#xD;</Root>\r\n',
      );
      expect(
        XmlDocument.parse(
          result,
        ).rootElement.findElements('V').single.innerText,
        'x\r\ny',
      );
    });

    test('keeps them in a CDATA section', () {
      final result = keep('<Root><![CDATA[<c>\r\n&\r]]></Root>');
      expect(XmlDocument.parse(result).rootElement.innerText, '<c>\r\n&\r');
    });

    test('an attribute may contain the end of a tag', () {
      const tag = '<Root a="p>\'q"\r\n b=\'">\'>';
      final result = keep('$tag\r\n</Root>');
      expect(result, '$tag&#xD;\n</Root>');
      expect(XmlDocument.parse(result).rootElement.innerText, '\r\n');
    });

    test('leaves everything else alone', () {
      for (final xml in [
        '',
        '\r\n',
        '<Root>a\nb</Root>',
        '<Root/>\r\n',
        '<Root>\r\n',
        '<Root>\r\n<!-- </Root>',
        '<Root>\r\n<V a="></V></Root>',
        '<Other>\r\n</Other>',
      ]) {
        expect(keep(xml), xml);
      }
    });
  });
}
