import 'package:clock/clock.dart';
import 'package:kdbx/kdbx.dart';
import 'package:kdbx/src/kdbx_object.dart';

/// Measures merging two files with many entries in one group.
///
///     dart run benchmark/merge.dart [number of entries]...
void main(List<String> args) {
  final counts = args.isEmpty ? [2000, 10000, 20000] : args.map(int.parse);
  // Not measured, so that the first result does not include the compiler.
  _merge(500);
  for (final count in counts) {
    print('$count entries: ${_merge(count)}');
  }
}

String _merge(int count) {
  final credentials = Credentials(ProtectedValue.fromString('benchmark'));
  final local = KdbxFormat().create(credentials, 'benchmark');
  final other = KdbxFormat().create(credentials, 'benchmark');
  final root = other.body.rootGroup;
  // Only copies of the same file can be merged.
  root.forceSetUuid(local.body.rootGroup.uuid);
  final group = other.createGroup(parent: root, name: 'group');
  for (var i = 0; i < count; i++) {
    final entry = KdbxEntry.create(other, root);
    root.addEntry(entry);
    entry.setString(KdbxKeyCommon.TITLE, PlainValue('entry $i'));
    entry.setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString('password $i'),
    );
  }

  final stopwatch = Stopwatch()..start();
  String measure(String name, void Function() run) {
    stopwatch.reset();
    run();
    return '$name ${stopwatch.elapsedMilliseconds} ms';
  }

  // Dates only have seconds, and a merge only takes over a later move.
  final later = Clock.fixed(clock.now().add(const Duration(minutes: 1)));
  final results = [
    measure('import', () => local.merge(other)),
    measure('no change', () => local.merge(other)),
    measure('move', () {
      withClock(later, () {
        for (final entry in root.entries) {
          other.move(entry, group);
        }
      });
    }),
    measure('merge moves', () => local.merge(other)),
  ];
  if (local.body.rootGroup.groups.single.entries.length != count) {
    throw StateError('The merge did not move all entries.');
  }
  local.dispose();
  other.dispose();
  return results.join(', ');
}
