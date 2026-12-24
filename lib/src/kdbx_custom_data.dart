import 'package:kdbx/src/internal/extension_utils.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_header.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_times.dart';
import 'package:kdbx/src/kdbx_xml.dart';
import 'package:meta/meta.dart';
import 'package:xml/xml.dart' as xml;

typedef _Item = ({String value, DateTime? lastModificationTime});

class KdbxCustomData extends KdbxNode {
  KdbxCustomData.create() : _data = {}, super.create(TAG_NAME);

  KdbxCustomData.read(super.node)
    : _data = Map.fromEntries(
        node.findElements(KdbxXml.NODE_CUSTOM_DATA_ITEM).map((el) {
          final key = el.singleTextNode(KdbxXml.NODE_KEY);
          return MapEntry(key, (
            value: el.singleTextNode(KdbxXml.NODE_VALUE),
            lastModificationTime: DateTimeUtcNode.tryReadFrom(
              el,
              KdbxXml.NODE_LAST_MODIFICATION_TIME,
            ),
          ));
        }),
      ),
      super.read();

  static const String TAG_NAME = KdbxXml.NODE_CUSTOM_DATA;

  final Map<String, _Item> _data;

  // An entry owns its custom data, so an edit must snapshot the old entry
  // and mark it dirty. Metadata tracks custom data separately. Merge uses
  // overwriteFrom inside the entry's own change and bypasses this hook.
  @internal
  KdbxObject? entry;

  /// Set for the custom data of the database, the only one which kdbx 4.1
  /// gives dates.
  @internal
  KdbxReadWriteContext? metaContext;

  @override
  T modify<T>(T Function() modify) {
    final owner = entry;
    if (owner == null) {
      return super.modify(modify);
    }
    return owner.modify(() => super.modify(modify));
  }

  Iterable<MapEntry<String, String>> get entries =>
      _data.entries.map((e) => MapEntry(e.key, e.value.value));

  String? operator [](String key) => _data[key]?.value;

  /// Sets the value of [key]. In the custom data of the database this also
  /// sets its date, like in KeePass, so that a merge keeps the newer value.
  /// Setting the value it already has changes nothing.
  ///
  /// A date makes a kdbx 4.0 file 4.1 when it is saved, see
  /// [setKeepingVersion].
  void operator []=(String key, String value) =>
      _set(key, value, dated: metaContext != null);

  /// Sets the value of [key], but adds no date to a file older than kdbx 4.1,
  /// as that would make it 4.1, a 3.1 file once it is upgraded. In a 4.1 file,
  /// or if the item has a date already, this is the same as
  /// `customData[key] = value`.
  ///
  /// For values an application writes on its own, like a counter, which are
  /// no reason to change the version. A merge cannot tell which of two values
  /// without a date is newer and may bring back the old one, see [merge].
  void setKeepingVersion(String key, String value) {
    final version = metaContext?.header.version;
    _set(key, value, dated: version != null && version >= KdbxVersion.V4_1);
  }

  void _set(String key, String value, {required bool dated}) {
    final previous = _data[key];
    if (previous?.value == value) {
      return;
    }
    final previousTime = previous?.lastModificationTime;
    modify(
      () => _data[key] = (
        value: value,
        lastModificationTime: dated || previousTime != null
            ? KdbxTimes.wholeSecond(KdbxTimes.nowAfter(previousTime))
            : null,
      ),
    );
  }

  bool containsKey(String key) => _data.containsKey(key);

  /// When the item [key] was last changed, or null if the file does not say.
  /// Only the custom data of the database (`KdbxMeta.customData`) has dates.
  DateTime? lastModificationTime(String key) =>
      _data[key]?.lastModificationTime;

  @internal
  bool get hasDates =>
      _data.values.any((item) => item.lastModificationTime != null);

  @override
  xml.XmlElement toXml() {
    final ctx = metaContext ?? entry?.ctx;
    final el = super.toXml();
    el.children.clear();
    el.children.addAll(
      _data.entries.map((e) {
        final time = e.value.lastModificationTime;
        return XmlUtils.createNode(KdbxXml.NODE_CUSTOM_DATA_ITEM, [
          XmlUtils.createTextNode(KdbxXml.NODE_KEY, e.key),
          XmlUtils.createTextNode(KdbxXml.NODE_VALUE, e.value.value),
          if (time != null) ...[
            XmlUtils.createTextNode(
              KdbxXml.NODE_LAST_MODIFICATION_TIME,
              DateTimeUtcNode.encodeFor(ctx, time),
            ),
          ],
        ]);
      }),
    );
    return el;
  }

  /// Takes over the items of [other] which are newer, by their dates. An
  /// item without a date is older than one with a date.
  ///
  /// If neither has one, [otherIsNewer] decides, which says whose settings
  /// changed last. With equal dates, or with [sameAge] if there are none,
  /// the greater value wins: it means nothing, but both devices choose alike.
  void merge(
    KdbxCustomData other,
    bool otherIsNewer, {
    bool sameAge = false,
  }) {
    bool theirsWins(_Item ours, _Item theirs) {
      final ourTime = ours.lastModificationTime;
      final theirTime = theirs.lastModificationTime;
      if (ourTime == null && theirTime == null && !sameAge) {
        return otherIsNewer;
      }
      if (ourTime != theirTime) {
        return ourTime == null ||
            (theirTime != null && theirTime.isAfter(ourTime));
      }
      return theirs.value.compareTo(ours.value) > 0;
    }

    for (final MapEntry(:key, value: theirs) in other._data.entries) {
      final ours = _data[key];
      if (ours != theirs && (ours == null || theirsWins(ours, theirs))) {
        modify(() => _data[key] = theirs);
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
