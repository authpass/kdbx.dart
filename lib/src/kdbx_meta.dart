import 'dart:convert';
import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:kdbx/src/internal/content_hash.dart';
import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_binary.dart';
import 'package:kdbx/src/kdbx_custom_data.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_times.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:kdbx/src/utils/sequence.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:quiver/iterables.dart';
import 'package:xml/xml.dart' as xml;
import 'package:xml/xml.dart';

final _logger = Logger('kdbx_meta');

class KdbxMeta extends KdbxNode implements KdbxNodeContext {
  KdbxMeta.create({
    required String databaseName,
    required this.ctx,
    String? generator,
  }) : customData = KdbxCustomData.create(),
       binaries = [],
       _customIcons = {},
       super.create('Meta') {
    customData.metaContext = ctx;
    this.databaseName.set(databaseName);
    databaseDescription.set(null, force: true);
    defaultUserName.set(null, force: true);
    this.generator.set(generator ?? 'kdbx.dart');
    settingsChanged.setToNow();
    masterKeyChanged.setToNow();
    recycleBinChanged.setToNow();
    historyMaxItems.set(Consts.DefaultHistoryMaxItems);
    historyMaxSize.set(Consts.DefaultHistoryMaxSize);
  }

  KdbxMeta.read(super.node, this.ctx)
    : customData =
          node
              .singleElement(KdbxXml.NODE_CUSTOM_DATA)
              ?.let((e) => KdbxCustomData.read(e)) ??
          // read rather than create, which would start out as an unsaved
          // change: a file without the element is not dirty for it.
          KdbxCustomData.read(XmlElement(XmlName(KdbxCustomData.TAG_NAME))),
      binaries = node
          .singleElement(KdbxXml.NODE_BINARIES)
          ?.let((el) sync* {
            for (final binaryNode in el.findElements(KdbxXml.NODE_BINARY)) {
              final id = int.parse(binaryNode.getAttribute(KdbxXml.ATTR_ID)!);
              yield MapEntry(
                id,
                KdbxBinary.readBinaryXml(binaryNode, isInline: false),
              );
            }
          })
          .toList()
          .let((binaries) {
            binaries.sort((a, b) => a.key.compareTo(b.key));
            for (var i = 0; i < binaries.length; i++) {
              if (i != binaries[i].key) {
                throw KdbxCorruptedFileException(
                  'Invalid ID for binary. expected $i,'
                  ' but was ${binaries[i].key}',
                );
              }
            }
            return binaries.map((e) => e.value).toList();
          }),
      _customIcons =
          node
              .singleElement(KdbxXml.NODE_CUSTOM_ICONS)
              ?.let((el) sync* {
                for (final iconNode in el.findElements(KdbxXml.NODE_ICON)) {
                  yield KdbxCustomIcon(
                    uuid: KdbxUuid(iconNode.singleTextNode(KdbxXml.NODE_UUID)),
                    data: base64.decode(
                      iconNode.singleTextNode(KdbxXml.NODE_DATA),
                    ),
                    name: iconNode
                        .findElements(KdbxXml.NODE_NAME)
                        .firstOrNull
                        ?.innerText,
                    lastModificationTime: DateTimeUtcNode.tryReadFrom(
                      iconNode,
                      KdbxXml.NODE_LAST_MODIFICATION_TIME,
                    ),
                  );
                }
              })
              .map((e) => MapEntry(e.uuid, e))
              .let((that) => Map.fromEntries(that)) ??
          {},
      super.read() {
    customData.metaContext = ctx;
  }

  @override
  final KdbxReadWriteContext ctx;

  final KdbxCustomData customData;

  /// only used in Kdbx 3
  final List<KdbxBinary>? binaries;

  final Map<KdbxUuid?, KdbxCustomIcon> _customIcons;

  Map<KdbxUuid?, KdbxCustomIcon> get customIcons =>
      UnmodifiableMapView(_customIcons);

  @override
  void Function() captureMergeState() {
    final restore = super.captureMergeState();
    final icons = Map.of(_customIcons);
    return () {
      restore();
      _customIcons
        ..clear()
        ..addAll(icons);
    };
  }

  /// Adds [customIcon], unless the file has an icon with its uuid already.
  ///
  /// An icon which was deleted before gets a date after its deletion, so that
  /// a merge keeps it.
  void addCustomIcon(KdbxCustomIcon customIcon) {
    final uuid = customIcon.uuid;
    if (_customIcons.containsKey(uuid)) {
      return;
    }
    final deletedAt = ctx.deletionTimes[uuid];
    modify(() {
      ctx.removeDeletedObject(uuid);
      _customIcons[uuid] = deletedAt == null || customIcon._isAfter(deletedAt)
          ? customIcon
          : customIcon._changed(name: customIcon.name, after: deletedAt);
    });
  }

  /// Names the custom icon [uuid], or removes its name if [name] is null or
  /// empty, and updates its date. The file will be written as kdbx 4.1, unless
  /// it is 3.1.
  void setCustomIconName(KdbxUuid uuid, String? name) {
    final icon = _requireCustomIcon(uuid);
    if (icon.name == name.nullIfBlank()) {
      return;
    }
    modify(
      () => _customIcons[uuid] = icon._changed(
        name: name,
        after: icon.lastModificationTime,
      ),
    );
  }

  /// Deletes the custom icon [uuid], and records it so that a merge deletes
  /// it from other copies of the file as well.
  ///
  /// Entries and groups which use the icon are not changed, since that would
  /// win over changes made to them on other devices. They keep its uuid in
  /// `customIconUuid`, while `customIcon` is null and `icon` applies.
  void deleteCustomIcon(KdbxUuid uuid) {
    final icon = _requireCustomIcon(uuid);
    modify(() {
      _customIcons.remove(uuid);
      ctx.removeDeletedObject(uuid);
      ctx.addDeletedObject(
        uuid,
        KdbxTimes.nowAfter(icon.lastModificationTime),
      );
    });
  }

  KdbxCustomIcon _requireCustomIcon(KdbxUuid uuid) =>
      _customIcons[uuid] ??
      (throw StateError('There is no custom icon with uuid $uuid'));

  /// Whether the settings hold data which only kdbx 4.1 has.
  @internal
  bool get requiresVersion4_1 =>
      customData.hasDates ||
      _customIcons.values.any(
        (icon) => icon.name != null || icon.lastModificationTime != null,
      );

  /// Whether the settings changed since the file was read or last saved -
  /// part of `KdbxFile.isDirty`. They are no [KdbxObject], so they do not
  /// show up in `KdbxFile.dirtyObjects`.
  @internal
  bool get hasUnsavedChanges => isDirty || customData.isDirty;

  /// Marks the settings saved, unless they changed after [savedAt].
  @internal
  void internalOnSaved(TimeSequence savedAt) {
    for (final node in [this, customData]) {
      if (node.isDirty) {
        node.clean(savedAt);
      }
    }
  }

  /// Writes the hash of the header that is being saved, which a kdbx 3 file
  /// keeps in its settings. Part of writing the file rather than a change
  /// to the database, so unlike [headerHash]`.set` it does not make the
  /// file dirty - which it would, being written after saving began.
  @internal
  void internalWriteHeaderHash(ByteBuffer hash) {
    final text = XmlText(base64.encode(hash.asUint8List()));
    // in place, where `set` would have written it: other readers may expect
    // the element where KeePass puts it.
    final existing = node.findElements(_headerHashName).firstOrNull;
    if (existing == null) {
      node.children.add(XmlUtils.createNode(_headerHashName, [text]));
    } else {
      existing.children
        ..clear()
        ..add(text);
    }
  }

  static const _headerHashName = 'HeaderHash';

  StringNode get generator => StringNode(this, 'Generator');

  StringNode get databaseName =>
      StringNode(this, 'DatabaseName')
        ..setOnModifyListener(() => databaseNameChanged.setToNow());
  DateTimeUtcNode get databaseNameChanged =>
      DateTimeUtcNode(this, 'DatabaseNameChanged');

  StringNode get databaseDescription =>
      StringNode(this, 'DatabaseDescription')
        ..setOnModifyListener(() => databaseDescriptionChanged.setToNow());
  DateTimeUtcNode get databaseDescriptionChanged =>
      DateTimeUtcNode(this, 'DatabaseDescriptionChanged');

  StringNode get defaultUserName =>
      StringNode(this, 'DefaultUserName')
        ..setOnModifyListener(() => defaultUserNameChanged.setToNow());
  DateTimeUtcNode get defaultUserNameChanged =>
      DateTimeUtcNode(this, 'DefaultUserNameChanged');

  DateTimeUtcNode get masterKeyChanged =>
      DateTimeUtcNode(this, 'MasterKeyChanged');

  Base64Node get headerHash => Base64Node(this, _headerHashName);

  BooleanNode get recycleBinEnabled => BooleanNode(this, 'RecycleBinEnabled');

  UuidNode get recycleBinUUID =>
      UuidNode(this, 'RecycleBinUUID')
        ..setOnModifyListener(() => recycleBinChanged.setToNow());

  DateTimeUtcNode get settingsChanged =>
      DateTimeUtcNode(this, 'SettingsChanged');

  DateTimeUtcNode get recycleBinChanged =>
      DateTimeUtcNode(this, 'RecycleBinChanged');

  UuidNode get entryTemplatesGroup =>
      UuidNode(this, 'EntryTemplatesGroup')
        ..setOnModifyListener(() => entryTemplatesGroupChanged.setToNow());
  DateTimeUtcNode get entryTemplatesGroupChanged =>
      DateTimeUtcNode(this, 'EntryTemplatesGroupChanged');

  IntNode get historyMaxItems => IntNode(this, 'HistoryMaxItems');

  /// max size of history in bytes.
  IntNode get historyMaxSize => IntNode(this, 'HistoryMaxSize');

  /// not sure what this node is supposed to do actually.
  IntNode get maintenanceHistoryDays => IntNode(this, 'MaintenanceHistoryDays');

  //  void addCustomIcon

  @override
  xml.XmlElement toXml() {
    final ret = super.toXml()..replaceSingle(customData.toXml());
    XmlUtils.removeChildrenByName(ret, KdbxXml.NODE_BINARIES);
    // with kdbx >= 4 we assume the binaries were already written in the header.
    if (ctx.versionMajor < 4) {
      ret.children.add(
        XmlElement(XmlName(KdbxXml.NODE_BINARIES))
          ..children.addAll(
            enumerate(ctx.binariesIterable).map((indexed) {
              final xmlBinary = XmlUtils.createNode(KdbxXml.NODE_BINARY)
                ..addAttribute(KdbxXml.ATTR_ID, indexed.index.toString());
              indexed.value.saveToXml(xmlBinary);
              return xmlBinary;
            }),
          ),
      );
    }
    XmlUtils.removeChildrenByName(ret, KdbxXml.NODE_CUSTOM_ICONS);
    ret.children.add(
      XmlElement(XmlName(KdbxXml.NODE_CUSTOM_ICONS))
        ..children.addAll(
          customIcons.values.map(
            (e) => XmlUtils.createNode(KdbxXml.NODE_ICON, [
              XmlUtils.createTextNode(KdbxXml.NODE_UUID, e.uuid.uuid),
              XmlUtils.createTextNode(KdbxXml.NODE_DATA, base64.encode(e.data)),
              if (e.name case final name?) ...[
                XmlUtils.createTextNode(KdbxXml.NODE_NAME, name),
              ],
              if (e.lastModificationTime case final time?) ...[
                XmlUtils.createTextNode(
                  KdbxXml.NODE_LAST_MODIFICATION_TIME,
                  DateTimeUtcNode.encodeFor(ctx, time),
                ),
              ],
            ]),
          ),
        ),
    );
    return ret;
  }

  // Merge in changes in [other] into this meta data.
  void merge(KdbxMeta other) {
    // FIXME make sure this is finished
    if (other.databaseNameChanged.isAfter(databaseNameChanged)) {
      databaseName.set(other.databaseName.get());
      databaseNameChanged.set(other.databaseNameChanged.get());
    }
    if (other.databaseDescriptionChanged.isAfter(databaseDescriptionChanged)) {
      databaseDescription.set(other.databaseDescription.get());
      databaseDescriptionChanged.set(other.databaseDescriptionChanged.get());
    }
    if (other.defaultUserNameChanged.isAfter(defaultUserNameChanged)) {
      defaultUserName.set(other.defaultUserName.get());
      defaultUserNameChanged.set(other.defaultUserNameChanged.get());
    }
    if (other.masterKeyChanged.isAfter(masterKeyChanged)) {
      // throw UnimplementedError(
      //     'Other database changed master key. not supported.');
      _logger.shout('MasterKey was changed? We will not merge this (yet).');
    }
    if (other.recycleBinChanged.isAfter(recycleBinChanged)) {
      recycleBinEnabled.set(other.recycleBinEnabled.get());
      recycleBinUUID.set(other.recycleBinUUID.get());
      recycleBinChanged.set(other.recycleBinChanged.get());
    }
    final otherIsNewer = other.settingsChanged.isAfter(settingsChanged);
    // merge custom data
    customData.merge(
      other.customData,
      otherIsNewer,
      sameAge: !otherIsNewer && !settingsChanged.isAfter(other.settingsChanged),
    );
    _mergeCustomIcons(other);

    if (otherIsNewer) {
      settingsChanged.set(other.settingsChanged.get());
    }
  }

  /// Keeps the newer version of each icon, unless either file deleted it
  /// after that. Like KeePass, an icon without a date is the oldest there is,
  /// and a deletion in the same second wins.
  ///
  /// Has to run before the deletion records of [other] are taken over.
  void _mergeCustomIcons(KdbxMeta other) {
    final ourDeletions = ctx.deletionTimes;
    final theirDeletions = other.ctx.deletionTimes;
    for (final uuid in {
      ..._customIcons.keys.nonNulls,
      ...other._customIcons.keys.nonNulls,
    }) {
      final ours = _customIcons[uuid];
      final theirs = other._customIcons[uuid];
      final newest = ours == null || (theirs != null && theirs._winsOver(ours))
          ? theirs!
          : ours;
      final deletedAt = [
        ourDeletions[uuid],
        theirDeletions[uuid],
      ].nonNulls.maxOrNull;
      if (deletedAt != null && !newest._isAfter(deletedAt)) {
        if (ours != null) {
          modify(() => _customIcons.remove(uuid));
        }
        continue;
      }
      if (!identical(newest, ours) || ourDeletions.containsKey(uuid)) {
        modify(() {
          _customIcons[uuid] = newest;
          ctx.removeDeletedObject(uuid);
        });
      }
    }
  }
}

class KdbxCustomIcon {
  KdbxCustomIcon({
    required this.uuid,
    required this.data,
    String? name,
    DateTime? lastModificationTime,
  }) : name = name.nullIfBlank(),
       lastModificationTime = lastModificationTime?.let(KdbxTimes.wholeSecond);

  /// uuid of the icon, must be unique within each file.
  final KdbxUuid uuid;

  /// Encoded png data of the image. will be base64 encoded into the kdbx file.
  final Uint8List data;

  /// Name of the icon, never empty. To change it use
  /// [KdbxMeta.setCustomIconName].
  final String? name;

  /// When the icon was last changed, to the second and in UTC. Null if the
  /// file does not say. A file with a named or dated icon is kdbx 4.1.
  final DateTime? lastModificationTime;

  KdbxCustomIcon _changed({required String? name, required DateTime? after}) =>
      KdbxCustomIcon(
        uuid: uuid,
        data: data,
        name: name,
        lastModificationTime: KdbxTimes.nowAfter(after),
      );

  bool _isAfter(DateTime time) => lastModificationTime?.isAfter(time) ?? false;

  /// Whether a merge takes this version rather than [other]. The content
  /// decides if neither is newer. That order means nothing, but both devices
  /// choose alike.
  bool _winsOver(KdbxCustomIcon other) {
    final ours = lastModificationTime;
    final theirs = other.lastModificationTime;
    if (ours != theirs) {
      return ours != null && (theirs == null || ours.isAfter(theirs));
    }
    return compareContentHashes(_content, other._content) > 0;
  }

  Uint8List get _content =>
      (ContentHashBuilder()
            ..addString(name)
            ..addBytes(data))
          .takeBytes();
}
