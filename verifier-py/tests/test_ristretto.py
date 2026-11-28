from __future__ import annotations

import re
from pathlib import Path

import pytest

from driped_verify.ristretto import (
    BASE_POINT,
    IDENTITY,
    L,
    P,
    add,
    decode,
    decode_nonidentity,
    decode_scalar,
    encode,
    encode_scalar,
    equal,
    negate,
    reduce_wide,
    scalar_mult,
    scalar_mult_base,
    subtract,
)

RFC_VECTORS = Path(__file__).with_name("rfc9496_ristretto.txt").read_text()
_A1_START = RFC_VECTORS.index("A.1.  Multiples of the Generator")
_A2_START = RFC_VECTORS.index("A.2.  Invalid Encodings")
_A1_TEXT = RFC_VECTORS[_A1_START:_A2_START]
_A2_TEXT = RFC_VECTORS[_A2_START:]


def _rfc_a1_vectors() -> list[bytes]:
    matches = list(re.finditer(r"B\[\s*(\d+)\]:", _A1_TEXT))
    vectors = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(_A1_TEXT)
        groups = re.findall(r"\b[0-9a-f]{8}\b", _A1_TEXT[match.start() : end])
        assert len(groups) == 8
        vectors.append(bytes.fromhex("".join(groups)))
    return vectors


def _rfc_a2_vectors() -> list[bytes]:
    groups = re.findall(r"\b[0-9a-f]{8}\b", _A2_TEXT)
    assert len(groups) % 8 == 0
    return [
        bytes.fromhex("".join(groups[offset : offset + 8]))
        for offset in range(0, len(groups), 8)
    ]


RFC_A1 = _rfc_a1_vectors()
RFC_A2_INVALID = _rfc_a2_vectors()


@pytest.mark.parametrize(("index", "expected"), enumerate(RFC_A1))
def test_rfc_a1_scalar_base_encoding(index: int, expected: bytes) -> None:
    point = scalar_mult_base(index)
    assert encode(point) == expected
    assert encode(decode(expected)) == expected
    assert equal(point, decode(expected))


def test_rfc_a1_successive_additions_match_generator_vectors() -> None:
    point = IDENTITY
    for expected in RFC_A1:
        assert encode(point) == expected
        point = add(point, BASE_POINT)


@pytest.mark.parametrize("encoded", RFC_A2_INVALID)
def test_rfc_a2_invalid_encodings_are_rejected(encoded: bytes) -> None:
    with pytest.raises(ValueError):
        decode(encoded)


def test_decode_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        decode(b"\x00" * 31)


def test_decode_nonidentity_rejects_identity() -> None:
    with pytest.raises(ValueError, match="identity"):
        decode_nonidentity(encode(IDENTITY))


def test_identity_is_a_valid_group_encoding() -> None:
    identity_encoding = b"\x00" * 32
    assert equal(decode(identity_encoding), IDENTITY)
    assert encode(decode(identity_encoding)) == identity_encoding


def test_group_negation_and_subtraction() -> None:
    point = scalar_mult_base(13)
    assert equal(add(point, negate(point)), IDENTITY)
    assert equal(subtract(point, point), IDENTITY)
    assert equal(subtract(add(point, BASE_POINT), BASE_POINT), point)


def test_generic_and_fixed_base_multiplication_agree() -> None:
    for scalar in range(32):
        assert equal(
            scalar_mult(scalar, BASE_POINT),
            scalar_mult_base(scalar),
        )
    assert equal(scalar_mult_base(L - 1), negate(BASE_POINT))


def test_scalar_decode_accepts_canonical_values() -> None:
    for scalar in (0, 1, L - 1):
        assert decode_scalar(encode_scalar(scalar)) == scalar


@pytest.mark.parametrize("scalar", [L, L + 1, 2**256 - 1])
def test_scalar_decode_rejects_noncanonical_values(scalar: int) -> None:
    with pytest.raises(ValueError, match="non-canonical"):
        decode_scalar(scalar.to_bytes(32, "little"))


def test_scalar_decode_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        decode_scalar(b"\x00" * 31)


def test_wide_reduction_uses_little_endian_modulo_l() -> None:
    wide = bytes(range(64))
    assert reduce_wide(wide) == int.from_bytes(wide, "little") % L


def test_wide_reduction_rejects_wrong_length() -> None:
    with pytest.raises(ValueError, match="64 bytes"):
        reduce_wide(b"\x00" * 63)


def test_field_modulus_is_the_rfc25519_prime() -> None:
    assert P == 2**255 - 19
