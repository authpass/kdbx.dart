import 'dart:convert';
import 'dart:typed_data';

import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:test/test.dart';

// `dart:io` only fails in JavaScript, so a mistake does not show in the default
// run, but with `dart test -p node test/kdbx_web_attachments_test.dart`.
void main() {
  setUp(() => KdbxFormat.dartWebWorkaround = true);
  tearDown(() => KdbxFormat.dartWebWorkaround = false);

  final credentials = Credentials(ProtectedValue.fromString('synthetic'));
  final attachments = {
    'note.txt': utf8.encode('a note'),
    'empty.txt': Uint8List(0),
    'large.bin': Uint8List.fromList(
      List.generate(100000, (i) => (i * i) & 0xff),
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
      entry.createBinary(isProtected: false, name: key, bytes: value);
    }

    final saved = await KdbxFormat().read(await file.save(), credentials);
    expect(read(saved), attachments);

    // An attachment nobody touched has to survive another save.
    final again = await KdbxFormat().read(await saved.save(), credentials);
    expect(read(again), attachments);
  });
}
