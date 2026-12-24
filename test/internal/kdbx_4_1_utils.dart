import 'dart:convert';
import 'dart:typed_data';

import 'package:kdbx/kdbx.dart';
import 'package:xml/xml.dart';

import 'test_utils.dart';

/// Saves [bytes] again with the settings changed by [change], which gets
/// their XML. For settings another program could have written, but this
/// library has no API for.
Future<Uint8List> rewriteSettings(
  Uint8List bytes,
  void Function(XmlElement meta) change,
) async {
  final file = await TestUtil().readKdbxFileBytes(bytes);
  final xml = file.body.meta.toXml();
  change(xml);
  return KdbxFile(
    file.ctx,
    file.kdbxFormat,
    file.credentials,
    file.header,
    KdbxBody.read(
      file.body.node,
      KdbxMeta.read(xml, file.ctx),
      file.body.rootGroup,
    ),
  ).save();
}

XmlElement parseXml(String xml) => XmlDocument.parse(xml).rootElement.copy();

/// Replaces the custom icons in the XML of the settings.
void writeIcons(XmlElement meta, List<String> icons) {
  meta
      .getElement('CustomIcons')!
      .replace(
        parseXml('<CustomIcons>${icons.join()}</CustomIcons>'),
      );
}

String iconXml(KdbxUuid uuid, {String data = 'AQID', String extra = ''}) =>
    '<Icon><UUID>${uuid.uuid}</UUID><Data>$data</Data>$extra</Icon>';

/// Replaces the custom data in the XML of the settings.
void writeCustomData(XmlElement meta, List<String> items) {
  meta
      .getElement('CustomData')!
      .replace(
        parseXml('<CustomData>${items.join()}</CustomData>'),
      );
}

String itemXml(String key, String value, {String extra = ''}) =>
    '<Item><Key>$key</Key><Value>$value</Value>$extra</Item>';

String timeXml(DateTime? time) => time == null
    ? ''
    : '<LastModificationTime>${time.toIso8601String()}'
          '</LastModificationTime>';

/// A date as a file of either version spells it, read without the code
/// under test.
DateTime? rawDate(XmlElement? element) {
  final text = element?.innerText ?? '';
  if (text.isEmpty) {
    return null;
  }
  if (text.contains(':')) {
    return DateTime.parse(text);
  }
  final seconds = ByteData.sublistView(
    base64.decode(text),
  ).getUint64(0, Endian.little);
  return DateTime.utc(1).add(Duration(seconds: seconds));
}

/// What the XML of [file], which was just read, says about its icons.
Map<String, (String data, String? name, DateTime? time)> iconsIn(
  KdbxFile file,
) => {
  for (final icon in file.body.node.findAllElements('Icon')) ...{
    icon.getElement('UUID')!.innerText: (
      icon.getElement('Data')!.innerText,
      icon.getElement('Name')?.innerText,
      rawDate(icon.getElement('LastModificationTime')),
    ),
  },
};

/// What the XML of [file] says about the custom data of the database.
Map<String, (String value, DateTime? time)> customDataIn(KdbxFile file) => {
  for (final item
      in file.body.node
          .getElement('Meta')!
          .getElement('CustomData')!
          .findElements('Item')) ...{
    item.getElement('Key')!.innerText: (
      item.getElement('Value')!.innerText,
      rawDate(item.getElement('LastModificationTime')),
    ),
  },
};

/// The deletion records in the XML of [file].
Map<String, DateTime?> deletionsIn(KdbxFile file) => {
  for (final record in file.body.node.findAllElements('DeletedObject')) ...{
    record.getElement('UUID')!.innerText: rawDate(
      record.getElement('DeletionTime'),
    ),
  },
};

/// Everything kdbx 4.1 is about in one entry or group, and where it is.
Map<String, String?> objectIn(KdbxObject object) => {
  'parent': object.parent?.uuid.uuid,
  'moved': '${rawDate(object.times.node.getElement('LocationChanged'))}',
  for (final name in ['PreviousParentGroup', 'Tags', 'QualityCheck']) ...{
    name: object.node.getElement(name)?.innerText,
  },
};

/// The above for the whole file, to compare two copies with.
Map<String, Object> stateOf(KdbxFile file) => {
  'icons': iconsIn(file),
  'data': customDataIn(file),
  'deletions': deletionsIn(file),
  'objects': {
    for (final object in file.body.rootGroup.getAllGroupsAndEntries()) ...{
      object.uuidOrNull!.uuid: objectIn(object),
    },
  },
};
