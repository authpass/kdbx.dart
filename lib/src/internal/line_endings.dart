/// Writes every carriage return in the text of the [root] element of [xml]
/// as a character reference, so that parsing keeps it.
///
/// A parser has to turn `\r\n` and `\r` into `\n`, unless they are written
/// as `&#xD;`. package:xml does so since 7.2.0, but did not before. KeePass
/// writes `\r\n` on Windows, and this library writes the text as it is. So
/// two devices with different versions would see different notes in the same
/// file, and an entry would differ from the copy of it that was just saved.
/// Each merge would then take it for changed on both sides.
///
/// Only text inside of [root] is touched, as a reference is not allowed
/// anywhere else. It is not one in a CDATA section either, so the section is
/// split around it. Tags, comments and processing instructions stay as they
/// are.
String keepCarriageReturns(String xml, {required String root}) {
  if (!xml.contains('\r')) {
    return xml;
  }
  final start = xml.indexOf('<$root');
  final end = xml.lastIndexOf('</$root');
  if (start < 0 || end < start) {
    return xml;
  }
  final ret = StringBuffer(xml.substring(0, start));
  var pos = start;
  while (pos < end) {
    final markup = xml.indexOf('<', pos);
    ret.write(xml.substring(pos, markup).replaceAll('\r', '&#xD;'));
    final next = _endOfMarkup(xml, markup);
    if (next == null) {
      // Not valid. The parser has the better error message.
      return xml;
    }
    final content = xml.substring(markup, next);
    ret.write(
      content.startsWith(_cdata)
          ? content.replaceAll('\r', ']]>&#xD;$_cdata')
          : content,
    );
    pos = next;
  }
  ret.write(xml.substring(pos));
  return ret.toString();
}

const _cdata = '<![CDATA[';

final _quoteOrEndOfTag = RegExp('["\'>]');

int? _endOfMarkup(String xml, int start) {
  for (final (prefix, terminator) in const [
    ('<!--', '-->'),
    (_cdata, ']]>'),
    ('<?', '?>'),
  ]) {
    if (xml.startsWith(prefix, start)) {
      final end = xml.indexOf(terminator, start + prefix.length);
      return end < 0 ? null : end + terminator.length;
    }
  }
  // The value of an attribute may contain a `>`.
  var pos = xml.indexOf(_quoteOrEndOfTag, start);
  while (pos >= 0 && xml[pos] != '>') {
    final closingQuote = xml.indexOf(xml[pos], pos + 1);
    if (closingQuote < 0) {
      return null;
    }
    pos = xml.indexOf(_quoteOrEndOfTag, closingQuote + 1);
  }
  return pos < 0 ? null : pos + 1;
}
