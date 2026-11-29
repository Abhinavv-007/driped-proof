import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';

const int _logSignature = 1;
const int _cosignature = 4;
const int _maxReceiptIndex = 9007199254740991;
final BigInt _maxCheckpointSize = BigInt.parse('9223372036854775807');

class VerificationResult {
  const VerificationResult({
    required this.ok,
    required this.origin,
    required this.signature,
    required this.inclusion,
    required this.consistency,
    required this.cosignatureCount,
    required this.cosignaturesEvaluated,
    required this.pinnedWitnessCount,
    required this.errors,
    this.entry,
  });

  final bool ok;
  final bool origin;
  final bool signature;
  final bool? inclusion;
  final bool? consistency;
  final int cosignatureCount;
  final bool cosignaturesEvaluated;
  final int pinnedWitnessCount;
  final List<String> errors;
  final Map<String, Object?>? entry;

  bool get isFinal =>
      ok &&
      pinnedWitnessCount == 3 &&
      cosignaturesEvaluated &&
      cosignatureCount >= 2;
}

class _Key {
  const _Key(this.name, this.id, this.type, this.publicKey);

  final String name;
  final Uint8List id;
  final int type;
  final Uint8List publicKey;

  String get identity => '$name:${_hex(id)}';
}

class _NoteSignature {
  const _NoteSignature(this.name, this.id, this.value);

  final String name;
  final Uint8List id;
  final Uint8List value;
}

class _Note {
  const _Note(this.body, this.signatures);

  final String body;
  final List<_NoteSignature> signatures;
}

class _Checkpoint {
  const _Checkpoint(this.origin, this.size, this.root, this.body);

  final String origin;
  final BigInt size;
  final Uint8List root;
  final String body;
}

Uint8List _bytes(List<int> values) => Uint8List.fromList(values);

Uint8List _hash(List<int> bytes) => _bytes(crypto.sha256.convert(bytes).bytes);

Uint8List _concat(Iterable<List<int>> parts) =>
    _bytes(parts.expand((part) => part).toList());

String _hex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

bool _equal(List<int> left, List<int> right) {
  if (left.length != right.length) return false;
  var difference = 0;
  for (var index = 0; index < left.length; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}

Uint8List _decodeBase64(Object? value) {
  if (value is! String) throw const FormatException('Invalid base64 value');
  final decoded = base64.decode(value);
  if (base64.encode(decoded) != value) {
    throw const FormatException('Non-canonical base64');
  }
  return _bytes(decoded);
}

String _canonical(Object? value) {
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return '{${keys.map((key) => '${jsonEncode(key)}:${_canonical(value[key])}').join(',')}}';
  }
  if (value is List) return '[${value.map(_canonical).join(',')}]';
  return jsonEncode(value);
}

bool _validName(String name) {
  if (name.isEmpty ||
      utf8.encode(name).length > 255 ||
      name.contains('+') ||
      RegExp(r'\s').hasMatch(name)) {
    return false;
  }
  return !name.runes
      .any((rune) => rune <= 0x20 || (rune >= 0x7f && rune <= 0x9f));
}

Uint8List _keyId(String name, int type, List<int> publicKey) {
  return _hash(_concat([
    utf8.encode(name),
    [10, type],
    publicKey
  ])).sublist(0, 4);
}

_Key _parseKey(String value) {
  final firstSeparator = value.indexOf('+');
  final secondSeparator = value.indexOf('+', firstSeparator + 1);
  if (firstSeparator <= 0 ||
      secondSeparator <= firstSeparator + 1 ||
      secondSeparator == value.length - 1) {
    throw const FormatException('Invalid verifier key');
  }
  final name = value.substring(0, firstSeparator);
  if (!_validName(name)) throw const FormatException('Invalid verifier key');
  final idText = value.substring(firstSeparator + 1, secondSeparator);
  if (!RegExp(r'^[0-9a-f]{8}$').hasMatch(idText)) {
    throw const FormatException('Invalid verifier key ID');
  }
  final material = _decodeBase64(value.substring(secondSeparator + 1));
  if (material.length != 33 ||
      (material[0] != _logSignature && material[0] != _cosignature)) {
    throw const FormatException('Unsupported verifier key');
  }
  final type = material[0];
  final publicKey = material.sublist(1);
  final id = _bytes(List.generate(
      4,
      (index) =>
          int.parse(idText.substring(index * 2, index * 2 + 2), radix: 16)));
  if (!_equal(id, _keyId(name, type, publicKey))) {
    throw const FormatException('Verifier key ID mismatch');
  }
  return _Key(name, id, type, publicKey);
}

_Note _parseNote(String text) {
  final encodedText = utf8.encode(text);
  if (text.isEmpty ||
      !text.endsWith('\n') ||
      text.contains('\r') ||
      encodedText.length > 1048576 ||
      utf8.decode(encodedText) != text ||
      text.runes.any((rune) => rune < 0x20 && rune != 0x0a)) {
    throw const FormatException('Invalid signed note');
  }
  final separator = text.lastIndexOf('\n\n');
  if (separator <= 0)
    throw const FormatException('Signed note separator missing');
  final body = text.substring(0, separator + 1);
  final lines = text.substring(separator + 2, text.length - 1).split('\n');
  if (lines.isEmpty || lines.length > 100)
    throw const FormatException('Invalid signature count');
  final signatures = <_NoteSignature>[];
  final seen = <String>{};
  for (final line in lines) {
    final match =
        RegExp(r'^— ([^ ]+) ([A-Za-z0-9+/]+={0,2})$').firstMatch(line);
    if (match == null || !_validName(match[1]!)) {
      throw const FormatException('Malformed signed-note signature');
    }
    final encoded = _decodeBase64(match[2]!);
    if (encoded.length < 4) throw const FormatException('Truncated signature');
    final id = encoded.sublist(0, 4);
    final identity = '${match[1]}:${_hex(id)}';
    if (!seen.add(identity))
      throw const FormatException('Duplicate signed-note signature');
    signatures.add(_NoteSignature(match[1]!, id, encoded.sublist(4)));
  }
  return _Note(body, signatures);
}

_Checkpoint _parseCheckpoint(String body) {
  if (!body.endsWith('\n') || body.contains('\r')) {
    throw const FormatException('Invalid checkpoint body');
  }
  final lines = body.substring(0, body.length - 1).split('\n');
  if (lines.length < 3 ||
      !_validName(lines[0]) ||
      !RegExp(r'^(0|[1-9][0-9]*)$').hasMatch(lines[1]) ||
      lines[1].length > 19) {
    throw const FormatException('Invalid checkpoint fields');
  }
  final size = BigInt.parse(lines[1]);
  if (size > _maxCheckpointSize) {
    throw const FormatException('Checkpoint size exceeds limit');
  }
  final root = _decodeBase64(lines[2]);
  if (root.length != 32 ||
      lines.length > 103 ||
      lines.skip(3).any(
            (line) =>
                line.isEmpty ||
                line.runes.any(
                    (rune) => rune <= 0x1f || (rune >= 0x7f && rune <= 0x9f)),
          )) {
    throw const FormatException('Invalid checkpoint root or extensions');
  }
  return _Checkpoint(lines[0], size, root, body);
}

BigInt? _treeSize(Object? value) {
  if (value is BigInt && value >= BigInt.zero) return value;
  if (value is int && value >= 0) return BigInt.from(value);
  return null;
}

Future<bool> _verifySignature(
    List<int> signature, List<int> message, _Key key) async {
  if (key.type == _logSignature) {
    if (signature.length != 64) return false;
    return Ed25519().verify(
      message,
      signature: Signature(
        signature,
        publicKey: SimplePublicKey(key.publicKey, type: KeyPairType.ed25519),
      ),
    );
  }
  if (signature.length != 72) return false;
  final timestamp = _readUint64(signature.sublist(0, 8));
  final cosignText = 'cosignature/v1\ntime $timestamp\n${utf8.decode(message)}';
  return Ed25519().verify(
    utf8.encode(cosignText),
    signature: Signature(
      signature.sublist(8),
      publicKey: SimplePublicKey(key.publicKey, type: KeyPairType.ed25519),
    ),
  );
}

BigInt _readUint64(List<int> bytes) {
  var value = BigInt.zero;
  for (final byte in bytes) {
    value = (value << 8) | BigInt.from(byte);
  }
  return value;
}

Uint8List _node(List<int> left, List<int> right) => _hash(_concat([
      [1],
      left,
      right
    ]));

bool verifyInclusion(
  List<int> leaf,
  int index,
  int size,
  List<Uint8List> proof,
  List<int> root,
) {
  if (leaf.length != 32 ||
      root.length != 32 ||
      size < 1 ||
      BigInt.from(size) > _maxCheckpointSize ||
      index < 0 ||
      index >= size) {
    return false;
  }
  return _verifyInclusionBigInt(
      leaf, BigInt.from(index), BigInt.from(size), proof, root);
}

bool _verifyInclusionBigInt(
  List<int> leaf,
  BigInt index,
  BigInt size,
  List<Uint8List> proof,
  List<int> root,
) {
  if (leaf.length != 32 ||
      root.length != 32 ||
      size < BigInt.one ||
      size > _maxCheckpointSize ||
      index < BigInt.zero ||
      index >= size) {
    return false;
  }
  var expectedLength = 0;
  var position = index;
  var count = size;
  while (count > BigInt.one) {
    final split = _largestPowerOfTwoLessThan(count);
    expectedLength++;
    if (expectedLength > 63) return false;
    if (position < split) {
      count = split;
    } else {
      position -= split;
      count -= split;
    }
  }
  if (proof.length != expectedLength || proof.any((item) => item.length != 32))
    return false;
  var fn = index;
  var sn = size - BigInt.one;
  var computed = _bytes(leaf);
  for (final sibling in proof) {
    if (fn.isOdd || fn == sn) {
      computed = _node(sibling, computed);
      while (fn != BigInt.zero && fn.isEven) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      computed = _node(computed, sibling);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn == BigInt.zero && _equal(computed, root);
}

BigInt _largestPowerOfTwoLessThan(BigInt value) {
  if (value <= BigInt.one || value > _maxCheckpointSize) {
    throw const FormatException('Invalid tree size');
  }
  return BigInt.one << ((value - BigInt.one).bitLength - 1);
}

bool verifyConsistency(
  int oldSize,
  int newSize,
  List<int> oldRoot,
  List<int> newRoot,
  List<Uint8List> proof,
) {
  if (oldSize < 0 ||
      newSize < oldSize ||
      BigInt.from(newSize) > _maxCheckpointSize ||
      oldRoot.length != 32 ||
      newRoot.length != 32 ||
      proof.any((item) => item.length != 32)) {
    return false;
  }
  return _verifyConsistencyBigInt(
    BigInt.from(oldSize),
    BigInt.from(newSize),
    oldRoot,
    newRoot,
    proof,
  );
}

bool _verifyConsistencyBigInt(
  BigInt oldSize,
  BigInt newSize,
  List<int> oldRoot,
  List<int> newRoot,
  List<Uint8List> proof,
) {
  if (oldSize < BigInt.zero ||
      newSize < oldSize ||
      newSize > _maxCheckpointSize ||
      oldRoot.length != 32 ||
      newRoot.length != 32 ||
      proof.any((item) => item.length != 32)) {
    return false;
  }
  if (oldSize == BigInt.zero) {
    return proof.isEmpty && _equal(oldRoot, _hash([]));
  }
  if (oldSize == newSize) return proof.isEmpty && _equal(oldRoot, newRoot);
  if (proof.isEmpty) return false;
  final path = List<Uint8List>.from(proof);
  if ((oldSize & (oldSize - BigInt.one)) == BigInt.zero) {
    path.insert(0, _bytes(oldRoot));
  }
  var fn = oldSize - BigInt.one;
  var sn = newSize - BigInt.one;
  while (fn.isOdd) {
    fn >>= 1;
    sn >>= 1;
  }
  var first = path.first;
  var second = path.first;
  for (final item in path.skip(1)) {
    if (sn == BigInt.zero) return false;
    if (fn.isOdd || fn == sn) {
      first = _node(item, first);
      second = _node(item, second);
      while (fn.isEven && fn != BigInt.zero) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      second = _node(second, item);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn == BigInt.zero && _equal(first, oldRoot) && _equal(second, newRoot);
}

Future<VerificationResult> verifyReceipt(
  Object? input,
  String logVerifierKey, {
  List<String> witnessKeys = const [],
  String? expectedOrigin,
  Map<String, Object?>? previousCheckpoint,
  List<String>? consistencyProof,
  int? nowSeconds,
}) async {
  var originOk = false;
  var signatureOk = false;
  bool? inclusionOk;
  bool? consistencyOk;
  var cosignatureCount = 0;
  var cosignaturesEvaluated = false;
  var pinnedWitnessCount = 0;
  Map<String, Object?>? entry;
  final errors = <String>[];
  try {
    if (input is! Map<String, Object?>) {
      throw const FormatException('Invalid receipt shape');
    }
    if (input.keys.toSet().difference({
          'v',
          'origin',
          'index',
          'entry',
          'checkpoint',
          'proof'
        }).isNotEmpty ||
        input.keys.length != 6) {
      throw const FormatException('Invalid receipt shape');
    }
    final indexValue = input['index'];
    if (input['v'] != 1 ||
        input['origin'] is! String ||
        indexValue is! int ||
        indexValue < 0 ||
        indexValue > _maxReceiptIndex ||
        input['entry'] is! String ||
        input['checkpoint'] is! String ||
        input['proof'] is! List) {
      throw const FormatException('Invalid receipt shape');
    }
    final receiptOrigin = input['origin']! as String;
    final note = _parseNote(input['checkpoint']! as String);
    final checkpoint = _parseCheckpoint(note.body);
    originOk = checkpoint.origin == receiptOrigin &&
        (expectedOrigin == null || expectedOrigin == receiptOrigin);
    if (!originOk) errors.add('Receipt origin does not match checkpoint');
    final logKey = _parseKey(logVerifierKey);
    final parsedWitnessKeys = witnessKeys.map(_parseKey).toList();
    if (parsedWitnessKeys.length > 3 ||
        parsedWitnessKeys.map((key) => key.identity).toSet().length !=
            parsedWitnessKeys.length) {
      throw const FormatException(
          'Pinned witness keys must be distinct and no more than three');
    }
    pinnedWitnessCount = parsedWitnessKeys.length;
    if (logKey.type != _logSignature ||
        parsedWitnessKeys.any((key) => key.type != _cosignature)) {
      throw const FormatException('Verifier key has the wrong signature type');
    }
    for (final signed in note.signatures) {
      if (signed.name == logKey.name && _equal(signed.id, logKey.id)) {
        signatureOk = await _verifySignature(
            signed.value, utf8.encode(note.body), logKey);
        if (!signatureOk) errors.add('Log signature did not verify');
        break;
      }
    }
    if (!signatureOk) {
      errors.add('No trusted log signature verified');
    } else {
      cosignaturesEvaluated = true;
      final seenWitnesses = <String>{};
      for (final signed in note.signatures) {
        for (final key in parsedWitnessKeys) {
          if (signed.name != key.name || !_equal(signed.id, key.id)) continue;
          final timestamp = _readUint64(signed.value.take(8).toList());
          final now = BigInt.from(nowSeconds ??
              DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000);
          if (timestamp <= now + BigInt.from(600) &&
              await _verifySignature(
                  signed.value, utf8.encode(note.body), key)) {
            seenWitnesses.add(key.identity);
          }
          break;
        }
      }
      cosignatureCount = seenWitnesses.length;
      final rawEntry = _decodeBase64(input['entry']);
      final decoded = jsonDecode(utf8.decode(rawEntry));
      if (decoded is! Map<String, Object?> ||
          decoded.keys.toSet().difference({'v', 'kind', 't', 'c'}).isNotEmpty ||
          decoded.keys.length != 4 ||
          decoded['v'] != 1 ||
          decoded['kind'] is! String ||
          decoded['kind'] == '' ||
          decoded['t'] is! int ||
          (decoded['t'] as int).abs() > 9007199254740991 ||
          decoded['c'] is! String ||
          !RegExp(r'^[0-9a-f]{64}$').hasMatch(decoded['c']! as String) ||
          _canonical(decoded) != utf8.decode(rawEntry)) {
        throw const FormatException('Invalid or noncanonical log entry');
      }
      entry = decoded;
      final index = input['index']! as int;
      final hashes = (input['proof']! as List).map(_decodeBase64).toList();
      final leaf = _hash(_concat([
        [0],
        rawEntry
      ]));
      inclusionOk = _verifyInclusionBigInt(
          leaf, BigInt.from(index), checkpoint.size, hashes, checkpoint.root);
      if (inclusionOk != true)
        errors.add('Receipt inclusion proof does not verify');
      if (previousCheckpoint != null && consistencyProof != null) {
        final previousSize = _treeSize(previousCheckpoint['size']);
        final previousRoot = previousCheckpoint['root'];
        if (previousSize != null && previousRoot is String) {
          consistencyOk = _verifyConsistencyBigInt(
            previousSize,
            checkpoint.size,
            _decodeBase64(previousRoot),
            checkpoint.root,
            consistencyProof.map(_decodeBase64).toList(),
          );
        } else {
          consistencyOk = false;
        }
      }
    }
  } catch (error) {
    errors.add(error is FormatException
        ? error.message
        : 'Receipt verification failed');
  }
  return VerificationResult(
    ok: originOk &&
        signatureOk &&
        inclusionOk == true &&
        consistencyOk != false &&
        errors.isEmpty,
    origin: originOk,
    signature: signatureOk,
    inclusion: inclusionOk,
    consistency: consistencyOk,
    cosignatureCount: cosignatureCount,
    cosignaturesEvaluated: cosignaturesEvaluated,
    pinnedWitnessCount: pinnedWitnessCount,
    errors: errors,
    entry: entry,
  );
}
