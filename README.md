# kdbx.dart

KeepassX format implementation in pure dart.

Check out [AuthPass Password Manager](https://authpass.app/) for an app
which uses this library.

## Resources

* Code is very much based on https://github.com/keeweb/kdbxweb/
* https://gist.github.com/msmuenchen/9318327

## Usage

```dart
import 'package:kdbx/kdbx.dart';

Future<void> main() async {
  final credentials = Credentials(ProtectedValue.fromString('Lorem Ipsum'));
  final kdbx = KdbxFormat().create(credentials, 'Example');

  final entry = KdbxEntry.create(kdbx, kdbx.body.rootGroup);
  kdbx.body.rootGroup.addEntry(entry);
  entry.setString(KdbxKeyCommon.USER_NAME, PlainValue('example user'));
  entry.setString(
    KdbxKeyCommon.PASSWORD,
    ProtectedValue.fromString('password'),
  );

  final bytes = await kdbx.save();
  final reopened = await KdbxFormat().read(bytes, credentials);
  print(reopened.body.rootGroup.entries.single.getString(KdbxKeyCommon.PASSWORD)
      ?.getText());
}
```

`save()` returns the file as bytes and is asynchronous — await it, or the
write may not have happened. See `example/kdbx_example.dart`.

## Behaviour worth knowing

* **Entry history is bounded** by the `HistoryMaxItems` and `HistoryMaxSize`
  the database itself declares. Revisions are dropped oldest-first when a new
  one is taken and at the end of a merge, never on a plain save, so a file
  that is already over its limits keeps the history of every entry nobody
  touches. A negative limit means unlimited; zero keeps nothing; a limit the
  file does not declare at all is treated as unlimited.
* **Unreferenced attachments are dropped** from the binary pool on save, once
  neither an entry nor any of its revisions points at them.
* **A move is not a modification.** Moving an entry between groups, including
  into the recycle bin, updates `LocationChanged`, leaves
  `LastModificationTime` alone and records no history revision.
* **`KdbxGroup.addEntry` and `KdbxDao.move` can throw**
  `KdbxDuplicateUuidException`, which means `move`, `deleteEntry` and
  `deleteGroup` can too. It only happens on a file which already carries two
  live entries with one uuid — the residue of a merge bug fixed after 2.5.0.
  `KdbxFile.duplicateUuidsOnOpen` reports such a file on read, and
  `KdbxDao.mergeDuplicateUuidEntries()` repairs it.
* **New files are kdbx 4.0, and become 4.1 when they need it**: once a group
  has a tag, an entry has `qualityCheck` off, a custom icon has a name or
  date, or an item of `KdbxMeta.customData` has a date. A 4.1 file stays 4.1.
  `KdbxFile.header.version` is updated by the next save.
* **`meta.customData[key] = value` makes a 4.0 file 4.1**, because it dates the
  item, like KeePass does. For a value which is no reason for that, like a
  counter, use `setKeepingVersion(key, value)`: it adds no date to older
  files. The price is that merge then cannot tell which value is newer. It
  picks one which is the same on all devices, but may be the older one. A
  value with a date wins over one without.
* **A 3.1 file stays 3.1** until `KdbxFile.upgrade(4)`, even if it holds data
  of 4.1, for example after a merge. The data is written all the same.
* **Deleting a custom icon does not change the entries and groups using it.**
  `customIcon` is null for them, and `icon` applies. An icon without a date is
  deleted by a merge even if another device has started to use it since.
* **Merge checks the resulting tree before publishing changes.** If merge
  throws, the open file keeps its objects and unsaved edits. A
  `KdbxMergeException` reports a structural problem, such as a missing
  subtree or duplicate live UUIDs. Inspect both inputs before retrying.
  Saving the merged file is still a separate operation.
* **A clean cache can follow an authoritative snapshot.** Call
  `await file.prepareRefresh(bytes)` only for a complete copy of the same
  database. Check the source revision, open session and pending UI edits
  again after the await. Then call `apply()` synchronously. A null result
  means the refresh expired. Otherwise, publish the matching bytes and
  revision immediately, and retire views for the returned removed objects.
  The file, surviving live groups and entries retain their identity.
  Read history, settings and other snapshot values again. Anything absent
  from the origin disappears even without a deletion record, so this is
  unsuitable for reconciling divergent local work.

## Features and bugs

* Supports kdbx v3 with native dart implementation
* Supports kdbx v4 (4.0 and 4.1) with combination with [argon2 ffi](https://github.com/authpass/argon2_ffi)
* Merging two copies of the same database, for sync

## Checking merge behaviour

`dart test` runs the regression suite and three reproducible randomized
cases. Each case edits three copies of a KDBX 4 database, delivers the
other two copies in shuffled order and saves and reopens after each merge.
It checks the tree, passwords, history and deletion records against the
generated actions. Once the copies agree, another sync must leave them clean.

For a longer run, choose **Actions → Merge validation → Run workflow** or
run the following from the package root. The test name includes the seed.
Use the same Dart SDK to replay a failure.

```sh
MERGE_CASES=100 dart test -r expanded test/merge/kdbx_merge_properties_test.dart
MERGE_SEED=42 MERGE_CASES=1 dart test -r expanded test/merge/kdbx_merge_properties_test.dart
```

The generator advances the clock between operations and moves a subgroup
between stable parents. Where all three devices change the same entry,
permanent deletion comes last so the expected history is unambiguous.

The default suite also covers crossed group moves (#25), simultaneous
moves to different groups and KeePass AutoType (#26). To run just these
regressions use `dart test test/merge/kdbx_merge_regression_test.dart`.

# Argon2 support

root directory contains shared libraries (libargon2*) which are built from
https://github.com/authpass/argon2_ffi

* MacOS:
  * argon2_ffi/ios/Classes
  * `cmake . && cmake --build .`
  * `cp libargon2_ffi.dylib kdbx.dart/`
  * Might need to run: `codesign --remove-signature /usr/local/bin/dart`
    https://github.com/dart-lang/sdk/issues/39231#issuecomment-579743656
* Linux:
  * argon2_ffi/ios/Classes
  * `cmake . && cmake --build .`
  * `cp libargon2_ffi.so kdbx.dart/`
* Windows:
  * Install Visual Studio Community Edition with C++ Development environment
  * Start "Developer Command Prompt for VS 2019"
  * argon2_ffi/ios/Classes:
    ```
    cmake .
    cmake --build .
    cp Debug\argon2_ffi.dll C:\kdbx.dart\argon2_ffi_plugin.dll
    ```
