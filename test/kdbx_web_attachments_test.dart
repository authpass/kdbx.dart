import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/utils/gzip_utils.dart';
import 'package:test/test.dart';

// `dart:io` only fails in JavaScript, so a mistake does not show in the default
// run, but with `dart test -p node test/kdbx_web_attachments_test.dart`.
void main() {
  setUp(() => KdbxFormat.dartWebWorkaround = true);
  tearDown(() => KdbxFormat.dartWebWorkaround = false);

  final credentials = Credentials(ProtectedValue.fromString('synthetic'));
  final random = Random(1);
  final attachments = {
    'note.txt': utf8.encode('a note'),
    'empty.txt': Uint8List(0),
    'large.bin': Uint8List(100000),
    // Cannot be compressed.
    'random.bin': Uint8List.fromList(
      List.generate(100000, (_) => random.nextInt(256)),
    ),
  };

  Map<String, Uint8List> read(KdbxFile file) => {
    for (final binary
        in file.body.rootGroup.getAllEntries().single.binaryEntries) ...{
      binary.key.key: binary.value.value,
    },
  };

  test('kdbx 3 attachments can be saved and read on the web', () async {
    final file = KdbxFormat().create(
      credentials,
      'Synthetic',
      header: KdbxHeader.createV3(),
    );
    final entry = KdbxEntry.create(file, file.body.rootGroup);
    file.body.rootGroup.addEntry(entry);
    for (final MapEntry(:key, :value) in attachments.entries) {
      entry.createBinary(
        isProtected: key == 'random.bin',
        name: key,
        bytes: value,
      );
    }

    final saved = await KdbxFormat().read(await file.save(), credentials);
    expect(read(saved), attachments);

    // An attachment nobody touched has to survive another save.
    final again = await KdbxFormat().read(await saved.save(), credentials);
    expect(read(again), attachments);
  });

  test('kdbx 3 attachments of KeePassXC can be read on the web', () async {
    final file = await KdbxFormat().read(
      base64.decode(_keepassxc),
      Credentials(ProtectedValue.fromString('asdf')),
    );
    expect(
      read(
        file,
      ).map((name, bytes) => MapEntry(name, utf8.decode(bytes).trim())),
      {
        for (final name in ['a', 'b', 'c', 'd', 'e']) ...{'$name.txt': name},
      },
    );
  });

  test('damaged data is an error', () {
    final compressed = GzipUtils.encode(utf8.encode('some text'));
    // The last eight bytes are the checksum and the size.
    for (final position in [0, compressed.length - 8, compressed.length - 1]) {
      final damaged = Uint8List.fromList(compressed)..[position] ^= 1;
      expect(() => GzipUtils.decode(damaged), throwsA(anything));
    }
    expect(GzipUtils.decode(Uint8List(0)), isEmpty);
  });
}

// test/test_files/binarytest-keepassxc.kdbx, because Node has no dart:io.
const _keepassxc =
    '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';
