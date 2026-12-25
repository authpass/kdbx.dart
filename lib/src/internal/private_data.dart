/// [error] in a form which is safe to log.
///
/// A [FormatException] quotes the input it could not parse, which here is
/// part of the user's database or key file. What went wrong and where is
/// kept. Everything else is returned as it is.
Object withoutSource(Object error) => error is FormatException
    ? FormatException(error.message, null, error.offset)
    : error;
