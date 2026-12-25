import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:kdbx/src/kdbx_format.dart';

/// Gzip for the content of a file and for the attachments of kdbx 3.
///
/// `dart:io` can be imported on the web, but throws once it is used.
class GzipUtils {
  GzipUtils._();

  static Uint8List encode(Uint8List bytes) {
    if (KdbxFormat.dartWebWorkaround) {
      return GZipEncoder().encode(bytes) as Uint8List;
    }
    return gzip.encode(bytes) as Uint8List;
  }

  static Uint8List decode(Uint8List bytes) {
    if (KdbxFormat.dartWebWorkaround) {
      if (bytes.isEmpty) {
        // Not an error for dart:io either.
        return bytes;
      }
      // Without this, damaged data is no error, but gives wrong bytes. The
      // next save would then store those.
      return GZipDecoder().decodeBytes(bytes, verify: true);
    }
    return gzip.decode(bytes) as Uint8List;
  }
}
