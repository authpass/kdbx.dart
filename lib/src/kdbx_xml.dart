import 'dart:convert';
import 'dart:typed_data';

import 'package:clock/clock.dart';
import 'package:collection/collection.dart' show IterableExtension;
import 'package:kdbx/src/internal/private_data.dart';
import 'package:kdbx/src/kdbx_consts.dart';
import 'package:kdbx/src/kdbx_exceptions.dart';
import 'package:kdbx/src/kdbx_format.dart';
import 'package:kdbx/src/kdbx_object.dart';
import 'package:kdbx/src/kdbx_times.dart';
import 'package:kdbx/src/utils/byte_utils.dart';
import 'package:logging/logging.dart';
import 'package:meta/meta.dart';
import 'package:xml/xml.dart';

final _logger = Logger('kdbx_xml');

class KdbxXml {
  static const NODE_STRING = 'String';
  static const NODE_KEY = 'Key';
  static const NODE_VALUE = 'Value';
  static const ATTR_PROTECTED = 'Protected';
  static const ATTR_COMPRESSED = 'Compressed';
  static const NODE_GROUP = 'Group';
  static const NODE_DELETED_OBJECT = 'DeletedObject';
  static const NODE_DELETED_OBJECTS = 'DeletedObjects';
  static const NODE_HISTORY = 'History';
  static const NODE_BINARIES = 'Binaries';
  static const ATTR_ID = 'ID';
  static const NODE_BINARY = 'Binary';
  static const ATTR_REF = 'Ref';
  static const NODE_PREVIOUS_PARENT_GROUP = 'PreviousParentGroup';
  static const NODE_CUSTOM_ICONS = 'CustomIcons';
  static const NODE_CUSTOM_DATA = 'CustomData';
  static const NODE_TAGS = 'Tags';
  static const NODE_QUALITY_CHECK = 'QualityCheck';

  /// Used in Times, and since kdbx 4.1 in CustomIcons >> Icon and
  /// Meta >> CustomData >> Item
  static const NODE_LAST_MODIFICATION_TIME = 'LastModificationTime';

  /// CustomIcons >> Icon
  static const NODE_ICON = 'Icon';

  /// CustomIcons >> Icon >> Data
  static const NODE_DATA = 'Data';

  /// CustomIcons >> Icon >> Name
  static const NODE_NAME = 'Name';

  /// Used for objects UUID and CustomIcons
  static const NODE_UUID = 'UUID';

  static const NODE_CUSTOM_DATA_ITEM = 'Item';

  static const String VALUE_TRUE = 'True';
  static const String VALUE_FALSE = 'False';
}

extension XmlElementKdbx on XmlElement {
  bool getAttributeBool(String name) =>
      getAttribute(name)?.toLowerCase() == 'true';

  void addAttribute(String name, String value) =>
      attributes.add(XmlAttribute(XmlName(name), value));

  void addAttributeBool(String name, bool value) =>
      addAttribute(name, value ? KdbxXml.VALUE_TRUE : KdbxXml.VALUE_FALSE);
}

abstract class KdbxSubNode<T> {
  KdbxSubNode(this.node, this.name);

  final KdbxNode node;
  final String name;

  T get();

  bool set(T value);

  /// The value in the one spelling a content hash may use, see
  /// [KdbxSubTextNode.contentText].
  @internal
  String get contentText => get()?.toString() ?? '';

  void remove() {
    node.modify(() {
      node.node.children.removeElementsByName(name);
    });
  }
}

extension on List<XmlNode> {
  void removeElementsByName(String name) {
    removeWhere(
      (element) => element is XmlElement && element.name.local == name,
    );
  }
}

abstract class KdbxSubTextNode<T> extends KdbxSubNode<T?> {
  KdbxSubTextNode(super.node, super.name);

  void Function()? _onModify;

  @protected
  String? encode(T value);

  @protected
  T decode(String value);

  XmlElement? _opt(String nodeName) =>
      node.node.findElements(nodeName).singleWhereOrNull((x) => true);

  void setOnModifyListener(void Function() onModify) {
    _onModify = onModify;
  }

  @override
  T? get() {
    final textValue = _opt(name)?.text;
    if (textValue == null) {
      return null;
    }
    return decode(textValue);
  }

  /// The value as [set] would write it, and an absent value as an empty one.
  /// Only [BooleanNode] spells it differently.
  ///
  /// This is what a content hash has to read, rather than [get] or the text
  /// in the file, because it is the only form a merge carries over exactly.
  /// [set] with `null` empties the element but leaves it there, so a copy
  /// that took over a version without the element holds an empty one, and
  /// [get] then answers an empty value on one device and `null` on the
  /// other for the same content. The text in the file differs the other way
  /// round: the same value can be spelled `True` or `true`.
  /// And not every value has a `toString` that says what it holds.
  @override
  @internal
  String get contentText {
    final value = get();
    if (value == null) {
      return '';
    }
    return encode(value) ?? '';
  }

  @override
  bool set(T? value, {bool force = false}) {
    if (get() == value && force != true) {
      return false;
    }
    node.modify(() {
      final el = node.node
          .findElements(name)
          .singleWhere(
            (x) => true,
            orElse: () {
              final el = XmlElement(XmlName(name));
              node.node.children.add(el);
              return el;
            },
          );
      node.internalBeforeXmlWrite(el);
      el.children.clear();
      if (value == null) {
        return;
      }
      final stringValue = encode(value);
      if (stringValue == null) {
        return;
      }
      el.children.add(XmlText(stringValue));
    });
    _onModify?.call();
    return true;
  }

  /// Without the value, because this ends up in logs.
  @override
  String toString() => '$runtimeType{$name}';
}

class IntNode extends KdbxSubTextNode<int?> {
  IntNode(super.node, super.name);

  @override
  int? decode(String value) => int.tryParse(value);

  @override
  String encode(int? value) => value.toString();
}

class StringNode extends KdbxSubTextNode<String?> {
  StringNode(super.node, super.name);

  @override
  String decode(String value) => value;

  @override
  String? encode(String? value) => value;
}

class Base64Node extends KdbxSubTextNode<ByteBuffer> {
  Base64Node(super.node, super.name);

  @override
  ByteBuffer decode(String value) => base64.decode(value).buffer;

  @override
  String encode(ByteBuffer value) => base64.encode(value.asUint8List());
}

class UuidNode extends KdbxSubTextNode<KdbxUuid?> {
  UuidNode(super.node, super.name);

  @override
  KdbxUuid decode(String value) => KdbxUuid(value);

  @override
  String encode(KdbxUuid? value) => value!.uuid;
}

class IconNode extends KdbxSubTextNode<KdbxIcon> {
  IconNode(super.node, super.name);

  @override
  KdbxIcon decode(String value) => KdbxIcon.values[int.tryParse(value)!];

  @override
  String encode(KdbxIcon value) => value.index.toString();
}

class KdbxColor {
  const KdbxColor._fromRgbCode(this._rgb) : assert(_rgb != '');
  const KdbxColor._nullColor() : _rgb = '';

  factory KdbxColor.parse(String rgb) =>
      rgb.isEmpty ? nullColor : KdbxColor._fromRgbCode(rgb);

  static const nullColor = KdbxColor._nullColor();

  final String _rgb;

  bool get isNull => this == nullColor;
}

class ColorNode extends KdbxSubTextNode<KdbxColor> {
  ColorNode(super.node, super.name);

  @override
  KdbxColor decode(String value) => KdbxColor.parse(value);

  @override
  String encode(KdbxColor value) => value.isNull ? '' : value._rgb;
}

class BooleanNode extends KdbxSubTextNode<bool?> {
  BooleanNode(super.node, super.name);

  @override
  bool? decode(String value) {
    switch (value.toLowerCase()) {
      // An empty element is what [set] leaves behind for `null`, which a
      // merge writes when it takes over a version that has no such element.
      // Refusing it made every later read of the value throw - and a merge
      // reads it for the content hash, so that file could not merge again.
      case '':
      case 'null':
        return null;
      case 'true':
        return true;
      case 'false':
        return false;
    }
    throw KdbxCorruptedFileException('Invalid boolean value for $name');
  }

  @override
  String encode(bool? value) =>
      value! ? KdbxXml.VALUE_TRUE : KdbxXml.VALUE_FALSE;

  /// Lower case, which is how [encode] spelled it up to version 2.8.0. It
  /// must stay that way: content hashes decide between two versions from the
  /// same second, and devices with older versions have to decide alike.
  @override
  @internal
  String get contentText => get()?.toString() ?? '';

  // TODO: Delete by 2027-12-24 at the latest: [_parentNames],
  // [convertToKeePassSpelling], its call in `KdbxBody.generateXml` and the
  // tests for files with lower case booleans. It only repairs files written
  // by version 2.8.0 and older. [encode] and [contentText] have to stay.

  /// All elements version 2.8.0 wrote as a [BooleanNode], with the name of
  /// the element they are in.
  static const _parentNames = {
    'Expires': 'Times',
    'RecycleBinEnabled': 'Meta',
    'IsExpanded': KdbxXml.NODE_GROUP,
    'EnableAutoType': KdbxXml.NODE_GROUP,
    'EnableSearching': KdbxXml.NODE_GROUP,
  };

  /// Rewrites the booleans below [element] to the spelling KeePass expects.
  /// Versions up to 2.8.0 wrote them in lower case, for which KeePass falls
  /// back to the default of most settings. Elements of the same name which
  /// other tools put elsewhere are left alone.
  ///
  /// Only for copies about to be written: this is no change to the database,
  /// and marks nothing dirty.
  @internal
  static void convertToKeePassSpelling(XmlElement element) {
    final booleans = element.descendants.whereType<XmlElement>().where((el) {
      final parentName = _parentNames[el.name.local];
      return parentName != null && el.parentElement?.name.local == parentName;
    });
    for (final el in booleans.toList()) {
      final spelling = switch (el.innerText.toLowerCase()) {
        'true' => KdbxXml.VALUE_TRUE,
        'false' => KdbxXml.VALUE_FALSE,
        _ => null,
      };
      if (spelling != null && spelling != el.innerText) {
        el.children
          ..clear()
          ..add(XmlText(spelling));
      }
    }
  }
}

class DateTimeUtcNode extends KdbxSubTextNode<DateTime?> {
  DateTimeUtcNode(KdbxNodeContext super.node, super.name);

  static const EpochSeconds = 62135596800;

  /// The names of all elements which hold a date, here and in the parts of
  /// a file this library only carries along.
  static const _elementNames = {
    'CreationTime',
    'LastModificationTime',
    'LastAccessTime',
    'ExpiryTime',
    'LocationChanged',
    'DeletionTime',
    'SettingsChanged',
    'DatabaseNameChanged',
    'DatabaseDescriptionChanged',
    'DefaultUserNameChanged',
    'MasterKeyChanged',
    'RecycleBinChanged',
    'EntryTemplatesGroupChanged',
  };

  /// Rewrites the dates in and below [element] which are ISO 8601 text, as
  /// in kdbx 3, to the binary form kdbx 4 requires.
  ///
  /// [set] only encodes the dates it changes. The others keep the text they
  /// were read with, through an upgrade as well - KeePass cannot open such a
  /// file. Goes by the name of the element, so that text of the user's which
  /// looks like a date is left alone.
  ///
  /// Only for copies about to be written or compared: this is no change to
  /// the database, and marks nothing dirty.
  @internal
  static void convertToKdbx4(XmlElement element) {
    final dates = [element, ...element.descendants]
        .whereType<XmlElement>()
        .where(
          (el) =>
              _elementNames.contains(el.name.local) &&
              el.innerText.contains(':'),
        );
    for (final el in dates.toList()) {
      final date = DateTime.tryParse(el.innerText.trim());
      if (date == null) {
        // Refusing to save the database over it would be worse.
        _logger.warning('Leaving invalid date in ${el.name.local}.');
        continue;
      }
      el.children
        ..clear()
        ..add(XmlText(_encodeKdbx4(date)));
    }
  }

  static String _encodeKdbx4(DateTime value) {
    final secondsFrom00 = (value.millisecondsSinceEpoch ~/ 1000) + EpochSeconds;
    return base64.encode(
      (WriterHelper()..writeUint64(secondsFrom00)).output.toBytes(),
    );
  }

  KdbxReadWriteContext get _ctx => (node as KdbxNodeContext).ctx;
  static final minDate = DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);

  bool isAfter(DateTimeUtcNode other) =>
      (get() ?? minDate).isAfter(other.get() ?? minDate);

  void setToNow() {
    set(clock.now().toUtc());
  }

  @override
  DateTime? decode(String value) {
    if (value.isEmpty) {
      _logger.warning('time contains empty string. $name');
      return null;
    }
    try {
      return _parse(value);
    } catch (e, stackTrace) {
      final error = withoutSource(e);
      _logger.severe(
        'Error while parsing time for {$name}, ${value.length} characters.',
        error,
        stackTrace,
      );
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  static DateTime _parse(String value) {
    if (value.contains(':')) {
      return DateTime.parse(value).toUtc();
    }
    // kdbx 4.x uses base64 encoded date.
    final decoded = base64.decode(value);

    final secondsFrom00 = ReaderHelper(decoded).readUint64();

    return DateTime.fromMillisecondsSinceEpoch(
      (secondsFrom00 - EpochSeconds) * 1000,
      isUtc: true,
    );
  }

  /// The date in the child [name] of [parent], or null if there is none. Nor
  /// if it is invalid: an optional date must not stop a file from opening.
  @internal
  static DateTime? tryReadFrom(XmlElement parent, String name) {
    final text = parent.findElements(name).firstOrNull?.innerText.trim() ?? '';
    if (text.isEmpty) {
      return null;
    }
    try {
      return KdbxTimes.wholeSecond(_parse(text));
    } catch (e) {
      _logger.warning('Ignoring invalid date in ${parent.name.local}.');
      return null;
    }
  }

  /// [value] the way the version of [ctx] spells it, or as text without one.
  @internal
  static String encodeFor(KdbxReadWriteContext? ctx, DateTime value) {
    assert(value.isUtc);
    if (ctx != null && ctx.versionMajor >= 4) {
      // for kdbx v4 we need to support binary/base64
      return _encodeKdbx4(value);
    }
    return DateTimeUtils.toIso8601StringSeconds(value);
  }

  @override
  String encode(DateTime? value) => encodeFor(_ctx, value!);
}

class XmlUtils {
  static void removeChildrenByName(XmlNode node, String name) {
    node.children.removeWhere(
      (node) => node is XmlElement && node.name.local == name,
    );
  }

  /// Whether [element] spells the boolean false. Unlike [BooleanNode] it
  /// takes anything else for the default, true, like KeePass does.
  static bool isFalse(XmlElement element) =>
      element.innerText.trim().toLowerCase() == 'false';

  static XmlElement createTextNode(String localName, String value) =>
      createNode(localName, [XmlText(value)]);

  static XmlElement createNode(
    String localName, [
    List<XmlNode> children = const [],
  ]) => XmlElement(XmlName(localName))..children.addAll(children);
}

class DateTimeUtils {
  static String toIso8601StringSeconds(DateTime dateTime) {
    final y = _fourDigits(dateTime.year);
    final m = _twoDigits(dateTime.month);
    final d = _twoDigits(dateTime.day);
    final h = _twoDigits(dateTime.hour);
    final min = _twoDigits(dateTime.minute);
    final sec = _twoDigits(dateTime.second);
    return '$y-$m-${d}T$h:$min:${sec}Z';
  }

  static String _fourDigits(int n) {
    final absN = n.abs();
    final sign = n < 0 ? '-' : '';
    // ignore: prefer_single_quotes
    if (absN >= 1000) {
      return '$n';
    }
    if (absN >= 100) {
      return '${sign}0$absN';
    }
    if (absN >= 10) {
      return '${sign}00$absN';
    }
    return '${sign}000$absN';
  }

  static String _twoDigits(int n) {
    if (n >= 10) {
      return '$n';
    }
    return '0$n';
  }
}
