import 'dart:convert';
import 'dart:io';

import 'package:archive/archive.dart';
import 'package:driped_proof/driped_proof.dart';
import 'package:test/test.dart';

Map<String, dynamic> readVector(String name) => jsonDecode(
      File('../../spec/vectors/$name').readAsStringSync(),
    ) as Map<String, dynamic>;

Map<String, Object?> _compactReceipt(Map<String, dynamic> compact) => {
      'v': 1,
      'origin': 'proof.driped.in/root',
      'index': 0,
      'entry': compact['receiptEntry'],
      'checkpoint': compact['checkpoint'],
      'proof': compact['receiptProof'],
    };

void main() {
  test('verifies the Rights receipt from the shared Board-pack vector',
      () async {
    final vector = readVector('rights.json');
    final archive =
        ZipDecoder().decodeBytes(base64Decode(vector['packBase64'] as String));
    final receiptFile = archive.findFile('receipts/01.json')!;
    final receiptFileValue =
        jsonDecode(utf8.decode(receiptFile.content as List<int>))
            as Map<String, Object?>;
    final receipt = receiptFileValue['receipt'] as Map<String, Object?>;
    final result = await verifyReceipt(
      receipt,
      vector['logKey'] as String,
      expectedOrigin: 'proof.driped.in/rights',
      nowSeconds: 1900000000,
    );
    expect(result.ok, isTrue, reason: result.errors.join('; '));
    expect(result.origin, isTrue);
    expect(result.signature, isTrue);
    expect(result.inclusion, isTrue);
    expect(result.consistency, isNull);
    expect(result.cosignaturesEvaluated, isTrue);
  });

  test('consumes compact, differential and TypeScript cosignature vectors',
      () async {
    final compact = readVector('compact.json');
    final compactReceipt = _compactReceipt(compact)
      ..['checkpoint'] = compact['cosignedCheckpoint'];
    final compactResult = await verifyReceipt(
      compactReceipt,
      compact['verifierKey'] as String,
      witnessKeys: [compact['cosignerKey'] as String],
      nowSeconds: 1900000000,
    );
    expect(compactResult.ok, isTrue, reason: compactResult.errors.join('; '));
    expect(compactResult.cosignatureCount, 1);
    expect(compactResult.isFinal, isFalse);

    final differential = readVector('differential.json');
    final firstTree =
        (differential['trees'] as List).first as Map<String, dynamic>;
    final consistency = differential['consistency'] as Map<String, dynamic>;
    expect(
      verifyConsistency(
        consistency['oldSize'] as int,
        consistency['newSize'] as int,
        base64Decode(consistency['oldRoot'] as String),
        base64Decode(consistency['newRoot'] as String),
        (consistency['proof'] as List)
            .map((hash) => base64Decode(hash as String))
            .toList(),
      ),
      isTrue,
    );
    expect(firstTree['size'], consistency['newSize']);
    expect(firstTree['root'], consistency['newRoot']);

    final tsVector = readVector('ts-cosignature.json');
    final signedNote = tsVector['signedNote'] as String;
    final tsReceipt = Map<String, Object?>.from(compactReceipt)
      ..['origin'] = signedNote.split('\n').first
      ..['checkpoint'] = signedNote;
    final tsResult = await verifyReceipt(
      tsReceipt,
      tsVector['logVerifierKey'] as String,
      witnessKeys: [tsVector['cosignerVerifierKey'] as String],
      nowSeconds: 1900000000,
    );
    expect(tsResult.signature, isTrue);
    expect(tsResult.cosignatureCount, 1);
  });

  test('reports origin, signature and inclusion failures separately', () async {
    final compact = readVector('compact.json');
    final receipt = <String, Object?>{
      'v': 1,
      'origin': 'wrong.example',
      'index': 0,
      'entry': compact['receiptEntry'],
      'checkpoint': compact['checkpoint'],
      'proof': compact['receiptProof'],
    };
    final wrongOrigin = await verifyReceipt(
      receipt,
      compact['verifierKey'] as String,
      nowSeconds: 1900000000,
    );
    expect(wrongOrigin.origin, isFalse);
    expect(wrongOrigin.inclusion, isTrue);
    final badPath = await verifyReceipt(
      {...receipt, 'origin': 'proof.driped.in/root', 'proof': <String>[]},
      compact['verifierKey'] as String,
      nowSeconds: 1900000000,
    );
    expect(badPath.inclusion, isFalse);
  });

  test('bounds inclusion traversal for tree sizes above 2^62', () {
    expect(
      verifyInclusion(
        List<int>.filled(32, 0),
        0,
        4611686018427387905,
        const [],
        List<int>.filled(32, 0),
      ),
      isFalse,
    );
  });

  test('rejects checkpoint sizes outside TypeScript bounds', () async {
    final compact = readVector('compact.json');
    for (final size in ['9223372036854775808', '18446744073709551615']) {
      final checkpointLines = (compact['checkpoint'] as String).split('\n')
        ..[1] = size;
      final result = await verifyReceipt(
        {
          ..._compactReceipt(compact),
          'checkpoint': checkpointLines.join('\n'),
        },
        compact['verifierKey'] as String,
        nowSeconds: 1900000000,
      );

      expect(result.ok, isFalse);
      expect(result.signature, isFalse);
      expect(result.inclusion, isNull);
      expect(result.cosignaturesEvaluated, isFalse);
      expect(result.errors, isNotEmpty);
    }
  });

  test('rejects receipt indexes outside the JavaScript safe-integer range',
      () async {
    final compact = readVector('compact.json');
    final result = await verifyReceipt(
      {..._compactReceipt(compact), 'index': 9007199254740992},
      compact['verifierKey'] as String,
      nowSeconds: 1900000000,
    );

    expect(result.ok, isFalse);
    expect(result.inclusion, isNull);
    expect(result.errors, contains('Invalid receipt shape'));
  });

  test('leaves proof checks pending after a bad signature on a giant tree',
      () async {
    final compact = readVector('compact.json');
    final checkpointLines = (compact['checkpoint'] as String).split('\n')
      ..[1] = '9223372036854775807';
    final result = await verifyReceipt(
      {
        ..._compactReceipt(compact),
        'checkpoint': checkpointLines.join('\n'),
      },
      compact['verifierKey'] as String,
      witnessKeys: [compact['cosignerKey'] as String],
      previousCheckpoint: {
        'size': 1,
        'root': base64Encode(List<int>.filled(32, 0)),
      },
      consistencyProof: const [],
      nowSeconds: 1900000000,
    );

    expect(result.ok, isFalse);
    expect(result.signature, isFalse);
    expect(result.inclusion, isNull);
    expect(result.consistency, isNull);
    expect(result.cosignatureCount, 0);
    expect(result.cosignaturesEvaluated, isFalse);
  });

  test('matches valid and tampered receipt verdict vectors', () async {
    final vectors =
        readVector('rights.json')['receiptVectors'] as Map<String, dynamic>;
    for (final vector in vectors.values.cast<Map<String, dynamic>>()) {
      final result = await verifyReceipt(
        vector['receipt'],
        vector['logKey'] as String,
        witnessKeys: (vector['witnessKeys'] as List).cast<String>(),
        nowSeconds: 1900000000,
      );
      final expected = vector['expected'] as Map<String, dynamic>;
      expect(result.ok, expected['ok'], reason: result.errors.join('; '));
      expect(result.pinnedWitnessCount, 3);
      if (expected.containsKey('final'))
        expect(result.isFinal, expected['final']);
      if (expected.containsKey('cosignatures')) {
        expect(result.cosignatureCount, expected['cosignatures']);
      }
      if (expected.containsKey('signature'))
        expect(result.signature, expected['signature']);
      if (expected.containsKey('origin'))
        expect(result.origin, expected['origin']);
      if (expected.containsKey('inclusion'))
        expect(result.inclusion, expected['inclusion']);
    }
  });
}
