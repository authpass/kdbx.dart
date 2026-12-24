import 'package:collection/collection.dart'
    show IterableComparableExtension, IterableExtension;
import 'package:kdbx/src/kdbx_entry.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_file.dart';
import 'package:kdbx/src/kdbx_group.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_times.dart';
import 'package:logging/logging.dart';

final _logger = Logger('kdbx_dao');

/// Helper object for accessing and modifying data inside
/// a kdbx file.
extension KdbxDao on KdbxFile {
  KdbxGroup createGroup({
    required KdbxGroup parent,
    required String name,
  }) {
    final newGroup = KdbxGroup.create(ctx: ctx, parent: parent, name: name);
    parent.addGroup(newGroup);
    return newGroup;
  }

  KdbxGroup findGroupByUuid(KdbxUuid? uuid) =>
      body.rootGroup.getAllGroups().firstWhere(
        (group) => group.uuid == uuid,
        orElse: (() =>
            throw StateError('Unable to find group with uuid $uuid')),
      );

  /// Brings back an entry or group that a merge removed because the other
  /// file had deleted it - for a screen that was showing it, say, and caught
  /// a [KdbxObjectRemovedException].
  ///
  /// It goes into [into], or else the group it was removed from if that is
  /// still in the tree, or else the root group. Its deletion record is
  /// dropped and its location time set after the deletion, so the next merge
  /// keeps it on both sides rather than removing it again.
  ///
  /// A group comes back with whatever is still in it, all of which is
  /// restored alike. That is nothing for a group a merge removed - what was
  /// in it was removed separately, and each can be restored in turn - and
  /// everything for one removed by [deletePermanently].
  ///
  /// Throws [KdbxDuplicateUuidException], and changes nothing, when the file
  /// holds a live object with the same uuid again: a merge since then has
  /// brought it back as a new object, and that is the one to show.
  void restore(KdbxObject object, {KdbxGroup? into}) {
    if (!identical(object.ctx, ctx)) {
      throw StateError('Cannot restore an object from a different snapshot.');
    }
    if (object.parent != null) {
      throw StateError('Unable to restore $object, it is still in the tree.');
    }
    // A later merge can have brought the object back already, as a new
    // object: the other file restored it, or a third one had changed it.
    // Putting this one back as well would leave two live objects with one
    // uuid, see [KdbxFile.duplicateUuidsOnOpen]. Checked before anything is
    // changed, like in [move].
    final restoring = object is KdbxGroup
        ? object.getAllGroupsAndEntries().toList()
        : [object];
    final restoringUuids = restoring.map((o) => o.uuid).toSet();
    if (body.rootGroup.getAllGroupsAndEntries().any(
      (live) => restoringUuids.contains(live.uuidOrNull),
    )) {
      throw KdbxDuplicateUuidException(
        uuid: object.uuid,
        message:
            'Unable to restore $object, the file holds a live object with '
            'this uuid again - a later merge brought it back.',
      );
    }
    final previousParent = object.previousParentGroup.get();
    final target =
        into ??
        body.rootGroup.getAllGroups().firstWhereOrNull(
          (group) => group.uuid == previousParent,
        ) ??
        body.rootGroup;
    _checkParent(object, target);
    // A deletion only wins when it is newer than the last change, so a
    // restore in the very second of the deletion - or on a clock behind the
    // one that deleted it - must not be dated before it.
    final restoredAt = KdbxTimes.nowAfter(
      restoring
          .map((o) => ctx.findDeletedObject(o.uuid)?.deletionTime.get())
          .nonNulls
          .maxOrNull,
    );
    for (final restored in restoring) {
      ctx.removeDeletedObject(restored.uuid);
      restored.internalClearRemovedByMerge();
    }
    object.internalChangeParent(target);
    if (object is KdbxGroup) {
      target.addGroup(object);
    } else if (object is KdbxEntry) {
      target.addEntry(object);
    } else {
      throw StateError('Invalid object type. ${object.runtimeType}');
    }
    for (final restored in restoring) {
      // through [KdbxObject.modifyStructural], so the object is dirty and
      // the restore is saved, without stamping a modification.
      restored.modifyStructural(
        () => restored.times.locationChanged.set(restoredAt),
      );
    }
  }

  void deleteGroup(KdbxGroup group) => _recycle(group);

  void deleteEntry(KdbxEntry entry) => _recycle(entry);

  void _recycle(KdbxObject object) {
    // Creating the bin would change the file even if move then failed.
    if (object.isRemovedByMerge) {
      throw KdbxObjectRemovedException(object);
    }
    move(object, getRecycleBinOrCreate());
  }

  void _checkParent(KdbxObject object, KdbxGroup target) {
    // A caller can still hold a group a merge removed. Waiting for addEntry
    // or addGroup to reject it would detach the object or erase its record.
    if (target.isRemovedByMerge) {
      throw KdbxObjectRemovedException(target);
    }
    if (object is KdbxGroup &&
        (identical(object, target) || target.isInGroup(object))) {
      throw ArgumentError('A group cannot contain itself or an ancestor.');
    }
  }

  void move(KdbxObject kdbxObject, KdbxGroup toGroup) {
    // An object which is not in the tree any more has nowhere to move from:
    // say so, rather than failing on `parent!` below. A merge which applied
    // an incoming deletion leaves callers holding exactly such an object.
    if (kdbxObject.parent == null) {
      throw StateError(
        'Unable to move object. Object has no parent, already deleted?',
      );
    }
    _checkParent(kdbxObject, toGroup);
    // Checked before anything is mutated. [KdbxGroup.addEntry] is the *last*
    // step of the move and throws on a uuid which [toGroup] already holds - by
    // then the object is out of its old group, so the throw would leave it in
    // no group at all: unreachable from the root group, not written by
    // [KdbxGroup.toXml], and gone on the next save without so much as a
    // deleted object. Only a file which already carries duplicate uuids can
    // get here (see [KdbxFile.duplicateUuidsOnOpen]), which is exactly the
    // file we must not lose entries from.
    if (kdbxObject is KdbxEntry) {
      // Every other holder of the uuid counts, not just the first one found:
      // moving an entry inside a group which also holds its twin would
      // otherwise match the entry itself, read as a move that changes
      // nothing, and start mutating anyway.
      final collision = toGroup.entries.any(
        (entry) =>
            !identical(entry, kdbxObject) && entry.uuid == kdbxObject.uuid,
      );
      if (collision) {
        throw KdbxDuplicateUuidException(
          uuid: kdbxObject.uuid,
          message:
              'Unable to move the entry into "${toGroup.name.get()}", which '
              'already holds another entry with this uuid. Repair the file '
              'first, see KdbxDao.mergeDuplicateUuidEntries.',
        );
      }
    }
    kdbxObject.times.movedNow();
    if (kdbxObject is KdbxGroup) {
      kdbxObject.parent!.internalRemoveGroup(kdbxObject);
      kdbxObject.internalChangeParent(toGroup);
      toGroup.addGroup(kdbxObject);
    } else if (kdbxObject is KdbxEntry) {
      kdbxObject.parent!.internalRemoveEntry(kdbxObject);
      kdbxObject.internalChangeParent(toGroup);
      toGroup.addEntry(kdbxObject);
    }
  }

  /// Repairs a file which carries more than one live entry with the same uuid
  /// - the residue of the merge bug fixed after 2.5.0, see
  /// [KdbxFile.duplicateUuidsOnOpen].
  ///
  /// For each affected uuid one entry survives - the one with the newest last
  /// modification time among those *not* in the recycle bin - and every other
  /// copy is folded into its history and removed from whichever group held it.
  /// The survivor stays in its own group, so where the copies were spread over
  /// several groups the entry disappears from all but one of them; its content
  /// is kept as history either way.
  ///
  /// Those absorbed revisions are held back from the history limits, which
  /// would otherwise reach for them first - they are stamped older than the
  /// survivor's own revisions - and delete the last copy of that content on
  /// the user's next unrelated edit. The exemption lasts until the save that
  /// writes them out, after which they are ordinary history and bounded like
  /// the rest; by then they are on disk rather than only in the copy this
  /// repair consumed.
  ///
  /// No [KdbxDeletedObject] is recorded, because the uuid lives on in the
  /// surviving entry - a deletion marker would tell the next merge to delete
  /// the survivor as well.
  ///
  /// This rewrites the user's database and cannot be undone, so only call it
  /// after telling them. The file is left dirty, saving it is up to the
  /// caller.
  ///
  /// The repair does not travel. It records no deletion, so a replica which
  /// still carries the duplicates keeps them; merging that replica back brings
  /// no copies in (they are skipped with a warning) but does not clean it up
  /// either. Every device has to be repaired on its own, which is what
  /// [KdbxFile.duplicateUuidsOnOpen] is for.
  ///
  /// Returns the repaired uuids. A uuid which is not shared between entries
  /// only (a group and an entry, say) is logged and left alone - the merge bug
  /// could not produce that, so there is no known-good way to merge them.
  List<KdbxUuid> mergeDuplicateUuidEntries() {
    final repaired = <KdbxUuid>[];
    for (final duplicate in findDuplicateUuidObjects().entries) {
      final objects = duplicate.value;
      final entries = objects.whereType<KdbxEntry>().toList();
      if (entries.length != objects.length) {
        _logger.severe(
          'Not repairing ${duplicate.key}, it is not shared between '
          'entries only: $objects',
        );
        continue;
      }
      // A copy the user threw away must not be elected. Recycle-binning one
      // no longer bumps its lastModificationTime - a move is a change of
      // location, not of the entry - but the trashed copy can still be the
      // newest, by having been the newer one when it was thrown away or by
      // being edited afterwards. And with equal timestamps the reduce below
      // keeps the first, which is just as likely to be the trashed one.
      // Either way the user would be left with their visible entry folded
      // into the history of an entry sitting in the bin.
      final live = entries.where((e) => !e.isInRecycleBin()).toList();
      final survivor = (live.isEmpty ? entries : live).reduce(
        (a, b) => b.wasModifiedAfter(a) ? b : a,
      );
      for (final other in entries) {
        if (other == survivor) {
          continue;
        }
        survivor.absorbDuplicate(other);
        other.parent!.internalRemoveEntry(other);
        other.internalChangeParent(null);
      }
      // What the fold spared from the history limits is spared only until the
      // save that writes it out, and that window is closed by `clean()` -
      // which runs for dirty objects alone. The fold deliberately appends
      // outside `modify`, to leave the survivor's modification time where it
      // is, and so leaves it clean: without this the rescue stays exempt for
      // the rest of the session and the limits start evicting the user's own
      // revisions instead. `modifyStructural` is what marks it dirty without
      // stamping a modification or taking a revision of its own.
      survivor.modifyStructural(() {});
      _logger.info(
        'Repaired ${duplicate.key}: folded ${entries.length - 1} duplicate(s) '
        'into the history of $survivor.',
      );
      repaired.add(duplicate.key);
    }
    return repaired;
  }

  /// Removes [kdbxObject] from the file for good, and records a
  /// [KdbxDeletedObject] so that every other copy of the database removes it
  /// too on the next merge.
  ///
  /// No record is written for an object that only this program's memory holds
  /// - one created here and removed again before a save, see
  /// [KdbxObject.isKnownOutsideThisSession]. Its uuid exists nowhere else, so
  /// there is nothing for another copy to delete, and the record would be junk
  /// that every later merge carries along and every replica stores for good.
  /// For a group this is decided for each object it holds on its own, so
  /// deleting a group that other copies know about still records it, and skips
  /// only the entries added to it since the last save.
  ///
  /// This leaves the file dirty but does not save it, and nothing here undoes
  /// the unsaved state that adding the object created. An application that
  /// removes a newly added object to abandon it, rather than to delete
  /// something, wants [KdbxFile.markClean] as well.
  void deletePermanently(KdbxObject kdbxObject) {
    final parent = kdbxObject.parent;
    if (parent == null) {
      throw StateError(
        'Unable to delete object. Object as no parent, already deleted?',
      );
    }
    // After the last change to anything deleted: a deletion only wins a
    // merge when it is newer than that, and a change can carry the time of a
    // device whose clock is ahead of ours. One time for the whole group, so
    // its records agree.
    final deleting = kdbxObject is KdbxGroup
        ? kdbxObject.getAllGroupsAndEntries()
        : [kdbxObject];
    final now = KdbxTimes.nowAfter(
      deleting
          .expand(
            (object) => [
              object.times.lastModificationTime.get(),
              object.times.locationChanged.get(),
            ],
          )
          .nonNulls
          .maxOrNull,
    );
    if (kdbxObject is KdbxGroup) {
      for (final object in kdbxObject.getAllGroupsAndEntries()) {
        if (object.isKnownOutsideThisSession) {
          ctx.addDeletedObject(object.uuid, now);
        }
      }
      parent.internalRemoveGroup(kdbxObject);
    } else if (kdbxObject is KdbxEntry) {
      if (kdbxObject.isKnownOutsideThisSession) {
        ctx.addDeletedObject(kdbxObject.uuid, now);
      }
      parent.internalRemoveEntry(kdbxObject);
    } else {
      throw StateError('Invalid object type. ${kdbxObject.runtimeType}');
    }
    kdbxObject.times.locationChanged.set(now);
    kdbxObject.internalChangeParent(null);
  }
}
