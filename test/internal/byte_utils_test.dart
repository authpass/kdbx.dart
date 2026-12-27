import 'dart:typed_data';

import 'package:kdbx/kdbx.dart' show KdbxFormat;
import 'package:kdbx/src/utils/byte_utils.dart';
import 'package:test/test.dart';

void main() {
  group('WriteHelper', () {
    test('writing bytes', () {
      final bytesBuilder = BytesBuilder();
      final writer = WriterHelper(bytesBuilder);
      writer.writeUint32(1);
      print('result: ${ByteUtils.toHexList(writer.output.toBytes())}');
      expect(writer.output.toBytes(), hasLength(4));
    });
    test('uint64', () {
      final bytes = WriterHelper.singleUint64Bytes(6000);
      final read = ReaderHelper.singleUint64(bytes);
      print('read: $read');
      expect(read, 6000);
      print('bytes: ${ByteUtils.toHexList(bytes)}');
    });
    // Shifts are 32 bit in JavaScript only, so a mistake there does not show
    // in the default run, but with
    // `dart test -p node --name web test/internal/byte_utils_test.dart`.
    test('uint64 above 32 bit, as on the web', () {
      addTearDown(() => KdbxFormat.dartWebWorkaround = false);
      KdbxFormat.dartWebWorkaround = true;
      // a date in 2026, as kdbx 4 counts: seconds since the year 1.
      const seconds = 63933722713;
      final bytes = WriterHelper.singleUint64Bytes(seconds);
      expect(bytes, [89, 48, 191, 226, 14, 0, 0, 0]);
      expect(ReaderHelper.singleUint64(bytes), seconds);
    });
  });
}
