import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:meta/meta.dart';
import 'package:xml/xml.dart' as xml;

class KdbxCustomData extends KdbxNode {
  KdbxCustomData.create() : _data = {}, super.create(TAG_NAME);

  KdbxCustomData.read(super.node)
    : _data = Map.fromEntries(
        node.findElements(KdbxXml.NODE_CUSTOM_DATA_ITEM).map((el) {
          final key = el.singleTextNode(KdbxXml.NODE_KEY);
          final value = el.singleTextNode(KdbxXml.NODE_VALUE);
          return MapEntry(key, value);
        }),
      ),
      super.read();

  static const String TAG_NAME = KdbxXml.NODE_CUSTOM_DATA;

  final Map<String, String> _data;

  // An entry owns its custom data, so an edit must snapshot the old entry
  // and mark it dirty. Metadata tracks custom data separately. Merge uses
  // overwriteFrom inside the entry's own change and bypasses this hook.
  @internal
  KdbxObject? entry;

  @override
  T modify<T>(T Function() modify) {
    final owner = entry;
    if (owner == null) {
      return super.modify(modify);
    }
    return owner.modify(() => super.modify(modify));
  }

  Iterable<MapEntry<String, String>> get entries => _data.entries;

  String? operator [](String key) => _data[key];
  void operator []=(String key, String value) {
    if (_data[key] == value) {
      return;
    }
    modify(() => _data[key] = value);
  }

  bool containsKey(String key) => _data.containsKey(key);

  @override
  xml.XmlElement toXml() {
    final el = super.toXml();
    el.children.clear();
    el.children.addAll(
      _data.entries.map(
        (e) => XmlUtils.createNode(KdbxXml.NODE_CUSTOM_DATA_ITEM, [
          XmlUtils.createTextNode(KdbxXml.NODE_KEY, e.key),
          XmlUtils.createTextNode(KdbxXml.NODE_VALUE, e.value),
        ]),
      ),
    );
    return el;
  }

  void merge(KdbxCustomData other, bool otherIsNewer) {
    // merge custom data
    for (final otherCustomDataEntry in other.entries) {
      if (otherIsNewer || !containsKey(otherCustomDataEntry.key)) {
        this[otherCustomDataEntry.key] = otherCustomDataEntry.value;
      }
    }
  }

  @override
  void Function() captureMergeState() {
    final restore = super.captureMergeState();
    final data = Map.of(_data);
    return () {
      restore();
      _data
        ..clear()
        ..addAll(data);
    };
  }

  void overwriteFrom(KdbxCustomData other) {
    internalBeforeMergeWrite();
    _data.clear();
    _data.addAll(other._data);
  }
}
