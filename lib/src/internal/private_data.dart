import 'package:xml/xml.dart';

/// [error] in a form which is safe to log.
///
/// A [FormatException] quotes the input it could not parse, which here is
/// part of the user's database or key file. What went wrong and where is
/// kept. Everything else is returned as it is.
Object withoutSource(Object error) => error is FormatException
    ? FormatException(_messageOf(error), null, error.offset)
    : error;

/// Other exceptions of package:xml than [XmlParserException] have the names
/// of tags in their message. In a broken file, a value can look like a tag.
String _messageOf(FormatException error) =>
    error is XmlException && error is! XmlParserException
    ? 'Invalid XML, its tags do not match'
    : error.message;
