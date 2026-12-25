import 'package:kdbx/kdbx.dart';

/// Measures adding many entries to one group, like an import does.
///
///     dart run benchmark/add_entries.dart [--listen] [number of entries]...
///
/// With `--listen` something listens to `KdbxFile.dirtyObjectsChanged`. Every
/// event then holds a copy of all dirty objects, and none is delivered before
/// the loop is done, so use small numbers.
void main(List<String> args) {
  final listen = args.contains('--listen');
  final counts = args.where((arg) => arg != '--listen').map(int.parse).toList();
  // Not measured, so that the first result does not include the compiler.
  _addEntries(500, listen: listen);
  for (final count in counts.isEmpty ? [2000, 10000, 20000] : counts) {
    final elapsed = _addEntries(count, listen: listen);
    print('$count entries: ${elapsed.inMilliseconds} ms');
  }
}

Duration _addEntries(int count, {required bool listen}) {
  final file = KdbxFormat().create(
    Credentials(ProtectedValue.fromString('benchmark')),
    'benchmark',
  );
  if (listen) {
    file.dirtyObjectsChanged.listen((_) {});
  }
  final group = file.body.rootGroup;
  final stopwatch = Stopwatch()..start();
  for (var i = 0; i < count; i++) {
    final entry = KdbxEntry.create(file, group);
    group.addEntry(entry);
    entry.setString(KdbxKeyCommon.TITLE, PlainValue('entry $i'));
    entry.setString(KdbxKeyCommon.USER_NAME, PlainValue('user $i'));
    entry.setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString('password $i'),
    );
  }
  stopwatch.stop();
  file.dispose();
  return stopwatch.elapsed;
}
