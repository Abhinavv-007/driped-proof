from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import time
import unicodedata
from dataclasses import dataclass
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from . import ristretto

MAX_SAFE_INTEGER = 2**53 - 1
ERROR_CODES = (
    "BUNDLE_INVALID",
    "CHECKPOINT_INVALID",
    "CHECKPOINT_UNTRUSTED",
    "CHECKPOINT_ORIGIN",
    "COSIGNER_THRESHOLD",
    "ENTRY_COUNT",
    "ENTRY_INDEX",
    "ENTRY_INVALID",
    "BODY_COMMITMENT",
    "ROOT_MISMATCH",
    "MANIFEST_INVALID",
    "EVENT_ORDER",
    "CEREMONY_INVALID",
    "DKG_DEGENERATE_KEY",
    "CREDENTIALS_INVALID",
    "BALLOT_INVALID",
    "TALLY_INVALID",
)


class VerificationFailure(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def _fail(code: str, message: str = "") -> None:
    raise VerificationFailure(code, message)


def _duplicates_rejected(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_float(_: str) -> None:
    raise ValueError("floating point JSON numbers are not supported")


def _parse_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("non-finite JSON numbers are not supported")
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite JSON numbers are not supported")


def strict_json_loads(text: str, *, allow_floats: bool = False) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_duplicates_rejected,
        parse_float=_parse_float if allow_floats else _reject_float,
        parse_constant=_reject_constant,
    )


def _valid_unicode(value: str) -> None:
    value.encode("utf-8", "strict")


def _ecmascript_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError("non-finite JSON numbers are not supported")
    if value == 0:
        return "0"

    negative = value < 0
    number = repr(abs(value)).lower()
    if "e" in number:
        mantissa, exponent_text = number.split("e", 1)
        exponent = int(exponent_text)
    else:
        mantissa = number
        exponent = 0
    whole, separator, fraction = mantissa.partition(".")
    digits = whole + (fraction if separator else "")
    decimal_position = len(whole) + exponent
    leading_zeroes = len(digits) - len(digits.lstrip("0"))
    digits = digits[leading_zeroes:]
    decimal_position -= leading_zeroes
    digits = digits.rstrip("0") or "0"
    digit_count = len(digits)

    if digit_count <= decimal_position <= 21:
        result = digits + "0" * (decimal_position - digit_count)
    elif 0 < decimal_position <= 21:
        result = digits[:decimal_position] + "." + digits[decimal_position:]
    elif -6 < decimal_position <= 0:
        result = "0." + "0" * -decimal_position + digits
    else:
        number_exponent = decimal_position - 1
        result = digits[0]
        if digit_count > 1:
            result += "." + digits[1:]
        result += "e"
        if number_exponent >= 0:
            result += "+"
        result += str(number_exponent)

    return "-" + result if negative else result


def _jcs(value: Any, *, allow_floats: bool = False) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            if not allow_floats:
                raise ValueError("non-safe JSON integer")
            try:
                as_float = float(value)
            except OverflowError as exc:
                raise ValueError("JSON integer is not representable as a double") from exc
            if not math.isfinite(as_float) or int(as_float) != value:
                raise ValueError("JSON integer is not representable as a double")
            return _ecmascript_float(as_float)
        return str(value)
    if isinstance(value, float):
        if not allow_floats:
            raise ValueError("floating point JSON numbers are not supported")
        return _ecmascript_float(value)
    if isinstance(value, str):
        _valid_unicode(value)
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(_jcs(item, allow_floats=allow_floats) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        for key in value:
            _valid_unicode(key)
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(
            json.dumps(key, ensure_ascii=False)
            + ":"
            + _jcs(value[key], allow_floats=allow_floats)
            for key in keys
        ) + "}"
    raise ValueError("value is not JSON-compatible")


def jcs(value: Any, *, allow_floats: bool = False) -> bytes:
    return _jcs(value, allow_floats=allow_floats).encode("utf-8", "strict")


def _object(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError(f"{label} has missing or unknown fields")
    return value


def _safe_int(value: Any, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer")
    if value < minimum or value > MAX_SAFE_INTEGER:
        raise ValueError(f"{label} is outside the safe integer range")
    return value


def _string(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    _valid_unicode(value)
    return value


def _maximum_body_sizes(
    election_id: str,
    questions: list[tuple[str, int, int, list[str]]],
    trustee_count: int,
) -> tuple[int, int]:
    encoded = "0" * 64

    def proof() -> dict[str, str]:
        return {"c": encoded, "u": encoded}

    cast = {
        "v": 1,
        "election": election_id,
        "credential": encoded,
        "prev": encoded,
        "answers": [
            {
                "q": question_id,
                "choices": [
                    {
                        "o": option_id,
                        "alpha": encoded,
                        "beta": encoded,
                        "proof": [proof(), proof()],
                    }
                    for option_id in option_ids
                ],
                "sumProof": [proof() for _ in range(maximum - minimum + 1)],
            }
            for question_id, minimum, maximum, option_ids in questions
        ],
        "sig": "0" * 128,
    }
    partial_decrypt = {
        "index": trustee_count,
        "decryptions": [
            {
                "q": question_id,
                "o": option_id,
                "D": encoded,
                "proof": proof(),
            }
            for question_id, _, _, option_ids in questions
            for option_id in option_ids
        ],
    }
    return len(jcs(cast)), len(jcs(partial_decrypt))


def _validate_manifest(value: Any) -> dict[str, Any]:
    m = _object(
        value,
        {
            "v", "id", "title", "org", "questions", "opens", "closes",
            "trustees", "trusteeNames", "voters", "clientBundleHash",
        },
        "manifest",
    )
    if type(m["v"]) is not int or m["v"] != 1 or not isinstance(m["id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,62}", m["id"]):
        raise ValueError("invalid manifest version or id")
    if not 1 <= len(_string(m["title"], "title")) <= 200:
        raise ValueError("invalid manifest title")
    if not 0 <= len(_string(m["org"], "org")) <= 200:
        raise ValueError("invalid manifest org")
    if not isinstance(m["clientBundleHash"], str) or not re.fullmatch(r"[0-9a-f]{64}", m["clientBundleHash"]):
        raise ValueError("invalid client bundle hash")
    opens = _safe_int(m["opens"], "opens")
    closes = _safe_int(m["closes"], "closes")
    if opens >= closes:
        raise ValueError("opens must precede closes")
    _safe_int(m["voters"], "voters", 1)
    trustees = _object(m["trustees"], {"n", "k"}, "trustees")
    n = _safe_int(trustees["n"], "trustee count", 1)
    k = _safe_int(trustees["k"], "trustee threshold", 1)
    if n > 7 or k > n:
        raise ValueError("invalid trustee threshold")
    names = m["trusteeNames"]
    if not isinstance(names, list) or len(names) != n or any(not isinstance(item, str) for item in names):
        raise ValueError("invalid trustee names")
    questions = m["questions"]
    if not isinstance(questions, list) or not 1 <= len(questions) <= 20:
        raise ValueError("invalid question count")
    ids: set[str] = set()
    question_shapes: list[tuple[str, int, int, list[str]]] = []
    for q_index, raw_q in enumerate(questions):
        q = _object(raw_q, {"id", "title", "min", "max", "options"}, f"question {q_index}")
        qid = q["id"]
        if not isinstance(qid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", qid) or qid in ids:
            raise ValueError("invalid or duplicate question id")
        ids.add(qid)
        _string(q["title"], "question title")
        minimum = _safe_int(q["min"], "question min")
        maximum = _safe_int(q["max"], "question max")
        options = q["options"]
        if not isinstance(options, list) or not 2 <= len(options) <= 50:
            raise ValueError("invalid option count")
        if minimum > maximum or maximum > len(options):
            raise ValueError("invalid question bounds")
        option_ids: list[str] = []
        for o_index, raw_o in enumerate(options):
            option = _object(raw_o, {"id", "label"}, f"option {q_index}:{o_index}")
            oid = option["id"]
            if not isinstance(oid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", oid) or oid in ids:
                raise ValueError("invalid or duplicate option id")
            ids.add(oid)
            option_ids.append(oid)
            _string(option["label"], "option label")
        question_shapes.append((qid, minimum, maximum, option_ids))
    cast_size, partial_decrypt_size = _maximum_body_sizes(m["id"], question_shapes, n)
    if cast_size >= 65_536 or partial_decrypt_size >= 65_536:
        raise ValueError("maximum cast or partial-decrypt body reaches 64 KiB")
    return m


def _b64decode(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("base64 value must be a string")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("non-canonical base64")
    return raw


def _hex_bytes(value: Any, size: int, label: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{size * 2}}}", value):
        raise ValueError(f"invalid {label} encoding")
    return bytes.fromhex(value)


def _decode_scalar(value: Any) -> int:
    return ristretto.decode_scalar(_hex_bytes(value, 32, "scalar"))


def _decode_element(value: Any, nonidentity: bool = False) -> ristretto.Point:
    point = ristretto.decode(_hex_bytes(value, 32, "element"))
    if ristretto.encode(point).hex() != value:
        raise ValueError("non-canonical element")
    if nonidentity and ristretto.equal(point, ristretto.IDENTITY):
        raise ValueError("identity element is not allowed")
    return point


def _element_hex(point: ristretto.Point) -> str:
    return ristretto.encode(point).hex()


def _scalar_hex(value: int) -> str:
    return ristretto.encode_scalar(value).hex()


def _scalar_add(a: int, b: int) -> int:
    return (a + b) % ristretto.L


def _scalar_mul(a: int, b: int) -> int:
    return (a * b) % ristretto.L


def _mul(point: ristretto.Point, scalar: int) -> ristretto.Point:
    return ristretto.scalar_mult(scalar % ristretto.L, point)


def _mul_base(scalar: int) -> ristretto.Point:
    return ristretto.scalar_mult_base(scalar % ristretto.L)


def _h(tag: str, items: list[tuple[str, Any]]) -> bytes:
    tag_bytes = tag.encode("utf-8")
    output = bytearray(len(tag_bytes).to_bytes(4, "big") + tag_bytes)
    for kind, value in items:
        if kind == "element":
            output.extend(b"\x01" + ristretto.encode(value))
        elif kind == "scalar":
            output.extend(b"\x02" + ristretto.encode_scalar(value))
        elif kind == "bytes":
            output.extend(b"\x03" + len(value).to_bytes(4, "big") + value)
        elif kind == "string":
            data = value.encode("utf-8")
            output.extend(b"\x04" + len(data).to_bytes(4, "big") + data)
        elif kind == "uint":
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**64:
                raise ValueError("transcript integer out of range")
            output.extend(b"\x05" + value.to_bytes(8, "big"))
        else:
            raise ValueError("unknown transcript item")
    return hashlib.sha512(output).digest()


def _hs(tag: str, items: list[tuple[str, Any]]) -> int:
    return ristretto.reduce_wide(_h(tag, items))


@dataclass(frozen=True)
class _VerifierKey:
    name: str
    key_id: bytes
    sig_type: int
    public_key: bytes


def _parse_vkey(value: str, expected_type: int | None = None) -> _VerifierKey:
    parts = value.split("+", 2)
    if len(parts) != 3 or not parts[0] or not re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        raise ValueError("invalid verifier key")
    name, key_id_text, encoded = parts
    if not _valid_name(name):
        raise ValueError("invalid verifier key name")
    material = _b64decode(encoded)
    if len(material) != 33 or material[0] not in (1, 4):
        raise ValueError("invalid verifier key material")
    sig_type, public_key = material[0], material[1:]
    if expected_type is not None and sig_type != expected_type:
        raise ValueError("unexpected verifier key type")
    key_id = bytes.fromhex(key_id_text)
    derived = hashlib.sha256(name.encode() + b"\n" + bytes([sig_type]) + public_key).digest()[:4]
    if key_id != derived:
        raise ValueError("verifier key id mismatch")
    return _VerifierKey(name, key_id, sig_type, public_key)


def _valid_name(name: str) -> bool:
    try:
        if not name or len(name.encode("utf-8")) > 255 or "+" in name:
            return False
        for character in name:
            code = ord(character)
            if code <= 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(character).startswith("Z"):
                return False
        return True
    except UnicodeError:
        return False


def _signed_note(text: str) -> tuple[str, list[tuple[str, bytes]]]:
    if not isinstance(text, str) or not text or "\r" in text or not text.endswith("\n"):
        raise ValueError("invalid signed note text")
    encoded_text = text.encode("utf-8", "strict")
    if len(encoded_text) > 1_048_576 or any(
        ord(character) < 0x20 and character != "\n" for character in text
    ):
        raise ValueError("invalid signed note text")
    separator = text.rfind("\n\n")
    if separator <= 0:
        raise ValueError("missing signed note separator")
    body = text[: separator + 1]
    lines = text[separator + 2 : -1].split("\n")
    if not 1 <= len(lines) <= 100:
        raise ValueError("invalid signature count")
    signatures: list[tuple[str, bytes]] = []
    seen: set[tuple[str, bytes]] = set()
    for line in lines:
        match = re.fullmatch(r"— ([^ ]+) ([A-Za-z0-9+/]+={0,2})", line)
        if match is None:
            raise ValueError("invalid signature line")
        name = match.group(1)
        if not _valid_name(name):
            raise ValueError("invalid signature name")
        value = _b64decode(match.group(2))
        if len(value) < 4:
            raise ValueError("truncated signature")
        key_id = value[:4]
        pair = (name, key_id)
        if pair in seen:
            raise ValueError("duplicate note signature")
        seen.add(pair)
        signatures.append((name, value))
    return body, signatures


def _checkpoint(body: str) -> dict[str, Any]:
    lines = body[:-1].split("\n") if body.endswith("\n") else []
    if len(lines) < 3:
        raise ValueError("invalid checkpoint body")
    origin, size_text, encoded_root = lines[:3]
    if (
        not origin
        or len(origin.encode("utf-8")) > 255
        or "+" in origin
        or any(
            ord(character) <= 0x20
            or 0x7F <= ord(character) <= 0x9F
            or unicodedata.category(character).startswith("Z")
            for character in origin
        )
    ):
        raise ValueError("invalid checkpoint origin")
    if not re.fullmatch(r"(0|[1-9][0-9]*)", size_text):
        raise ValueError("invalid checkpoint size")
    size = int(size_text)
    if size > 2**63 - 1:
        raise ValueError("checkpoint size too large")
    root = _b64decode(encoded_root)
    if len(root) != 32:
        raise ValueError("invalid checkpoint root")
    extensions = lines[3:]
    if len(extensions) > 100 or any(
        not line
        or any(ord(character) <= 0x1F or 0x7F <= ord(character) <= 0x9F for character in line)
        for line in extensions
    ):
        raise ValueError("invalid checkpoint extensions")
    return {"origin": origin, "size": size, "root": root, "extensions": extensions}


def _verify_checkpoint(
    text: str,
    log_key_text: str,
    witness_key_texts: list[str],
    min_cosigners: int,
    now: int,
) -> tuple[dict[str, Any], int]:
    try:
        body, signatures = _signed_note(text)
        checkpoint = _checkpoint(body)
    except Exception as exc:
        raise VerificationFailure("CHECKPOINT_INVALID") from exc
    try:
        log_key = _parse_vkey(log_key_text, 1)
        witness_keys = [_parse_vkey(key, 4) for key in witness_key_texts]
    except Exception as exc:
        raise VerificationFailure("CHECKPOINT_UNTRUSTED") from exc

    trusted = [log_key, *witness_keys]
    verified_log = False
    cosigners: set[tuple[str, bytes]] = set()
    for name, payload in signatures:
        key_id = payload[:4]
        for key in trusted:
            if key.name != name or key.key_id != key_id:
                continue
            try:
                if key.sig_type == 1:
                    if len(payload) != 4 + 64:
                        raise ValueError("invalid log signature length")
                    VerifyKey(key.public_key).verify(body.encode("utf-8"), payload[4:])
                    verified_log = True
                else:
                    if len(payload) != 4 + 8 + 64:
                        raise ValueError("invalid cosignature length")
                    timestamp = int.from_bytes(payload[4:12], "big")
                    if timestamp > now + 600:
                        raise ValueError("future cosignature")
                    message = f"cosignature/v1\ntime {timestamp}\n{body}".encode("utf-8")
                    VerifyKey(key.public_key).verify(message, payload[12:])
                    cosigners.add((key.name, key.key_id))
            except (BadSignatureError, ValueError) as exc:
                raise VerificationFailure("CHECKPOINT_UNTRUSTED") from exc
            break
    if not verified_log:
        raise VerificationFailure("CHECKPOINT_UNTRUSTED")
    if len(cosigners) < min_cosigners:
        raise VerificationFailure("COSIGNER_THRESHOLD")
    return checkpoint, len(cosigners)


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + _merkle_root(leaves[:split]) + _merkle_root(leaves[split:])).digest()


def _decode_entry(encoded: str) -> tuple[dict[str, Any], bytes]:
    raw = _b64decode(encoded)
    if len(raw) >= 65_536:
        raise ValueError("entry too large")
    text = raw.decode("utf-8", "strict")
    item = strict_json_loads(text)
    if not isinstance(item, dict) or set(item) != {"v", "kind", "t", "c"}:
        raise ValueError("invalid entry shape")
    if type(item["v"]) is not int or item["v"] != 1 or not isinstance(item["kind"], str) or not item["kind"]:
        raise ValueError("invalid entry fields")
    _safe_int(item["t"], "entry timestamp")
    if not isinstance(item["c"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["c"]):
        raise ValueError("invalid entry commitment")
    if jcs(item).decode("utf-8") != text:
        raise ValueError("non-canonical entry")
    return item, raw


def _pok(manifest_hash: bytes, index: int, j: int, public: ristretto.Point, proof: Any) -> bool:
    if not isinstance(proof, dict) or set(proof) != {"c", "u"}:
        return False
    c = _decode_scalar(proof["c"])
    u = _decode_scalar(proof["u"])
    h = ristretto.add(_mul_base(u), ristretto.negate(_mul(public, c)))
    expected = _hs(
        "glass-ballot/v1/keygen-pok",
        [
            ("bytes", manifest_hash),
            ("uint", index),
            ("uint", j),
            ("element", public),
            ("element", h),
        ],
    )
    return c == expected


def _verify_commit(manifest: dict[str, Any], body: Any) -> bool:
    try:
        b = _object(body, {"index", "E", "Epok", "K", "pok"}, "trustee commit")
        index = _safe_int(b["index"], "trustee index", 1)
        n, k = manifest["trustees"]["n"], manifest["trustees"]["k"]
        if index > n or not isinstance(b["K"], list) or len(b["K"]) != k:
            return False
        if not isinstance(b["pok"], list) or len(b["pok"]) != k:
            return False
        e = _decode_element(b["E"], True)
        if not _pok(hashlib.sha256(jcs(manifest)).digest(), index, 255, e, b["Epok"]):
            return False
        for j, encoded in enumerate(b["K"]):
            public = _decode_element(encoded, True)
            if not _pok(hashlib.sha256(jcs(manifest)).digest(), index, j, public, b["pok"][j]):
                return False
        return True
    except Exception:
        return False


def _evaluate_commitment(commit: dict[str, Any], index: int) -> ristretto.Point:
    total = ristretto.IDENTITY
    power = 1
    for encoded in commit["K"]:
        total = ristretto.add(total, _mul(_decode_element(encoded), power))
        power = _scalar_mul(power, index)
    return total


def _joint_key(commits: list[dict[str, Any]]) -> ristretto.Point:
    return ristretto_point_sum([_decode_element(commit["K"][0], True) for commit in commits])


def ristretto_point_sum(points: list[ristretto.Point]) -> ristretto.Point:
    total = ristretto.IDENTITY
    for point in points:
        total = ristretto.add(total, point)
    return total


def _proof_challenge(
    tag: str,
    manifest_hash: bytes,
    public_key: ristretto.Point,
    credential: bytes,
    question: str,
    option: str,
    alpha: ristretto.Point,
    beta: ristretto.Point,
    values: list[int],
    commitments: list[tuple[ristretto.Point, ristretto.Point]],
) -> int:
    items: list[tuple[str, Any]] = [
        ("bytes", manifest_hash),
        ("element", public_key),
        ("bytes", credential),
        ("string", question),
        ("string", option),
        ("element", alpha),
        ("element", beta),
    ]
    for value, (a, b) in zip(values, commitments, strict=True):
        items.extend([("uint", value), ("element", a), ("element", b)])
    return _hs(tag, items)


def _verify_range_proof(
    tag: str,
    manifest_hash: bytes,
    public_key: ristretto.Point,
    credential: bytes,
    question: str,
    option: str,
    alpha: ristretto.Point,
    beta: ristretto.Point,
    proof: Any,
    values: list[int],
) -> bool:
    if not isinstance(proof, list) or len(proof) != len(values):
        return False
    try:
        commitments = []
        challenge_sum = 0
        for value, item in zip(values, proof, strict=True):
            if not isinstance(item, dict) or set(item) != {"c", "u"}:
                return False
            c, u = _decode_scalar(item["c"]), _decode_scalar(item["u"])
            a = ristretto.add(_mul_base(u), ristretto.negate(_mul(alpha, c)))
            beta_minus = ristretto.add(beta, _mul_base(-value))
            b = ristretto.add(
                _mul(public_key, u),
                ristretto.negate(_mul(beta_minus, c)),
            )
            commitments.append((a, b))
            challenge_sum = _scalar_add(challenge_sum, c)
        return challenge_sum == _proof_challenge(
            tag, manifest_hash, public_key, credential, question, option,
            alpha, beta, values, commitments,
        )
    except Exception:
        return False


def _verify_ballot(
    manifest: dict[str, Any],
    public_key: ristretto.Point,
    ballot: Any,
    credentials: set[str],
) -> bool:
    try:
        ballot = _object(ballot, {"v", "election", "credential", "prev", "answers", "sig"}, "ballot")
        if type(ballot["v"]) is not int or ballot["v"] != 1 or ballot["election"] != manifest["id"]:
            return False
        credential_hex = ballot["credential"]
        if not isinstance(credential_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", credential_hex):
            return False
        if not isinstance(ballot["prev"], str) or (
            ballot["prev"] != "" and not re.fullmatch(r"[0-9a-f]{64}", ballot["prev"])
        ):
            return False
        if credential_hex not in credentials:
            return False
        signature = _hex_bytes(ballot["sig"], 64, "signature")
        answers = ballot["answers"]
        if not isinstance(answers, list) or len(answers) != len(manifest["questions"]):
            return False
        for question, answer in zip(manifest["questions"], answers, strict=True):
            answer = _object(answer, {"q", "choices", "sumProof"}, "answer")
            if answer["q"] != question["id"] or not isinstance(answer["choices"], list):
                return False
            if len(answer["choices"]) != len(question["options"]):
                return False
            alpha_points = []
            beta_points = []
            for option, choice in zip(question["options"], answer["choices"], strict=True):
                choice = _object(choice, {"o", "alpha", "beta", "proof"}, "choice")
                if choice["o"] != option["id"]:
                    return False
                alpha = _decode_element(choice["alpha"], True)
                beta = _decode_element(choice["beta"])
                alpha_points.append(alpha)
                beta_points.append(beta)
                if not _verify_range_proof(
                    "glass-ballot/v1/ballot-range",
                    hashlib.sha256(jcs(manifest)).digest(),
                    public_key,
                    bytes.fromhex(credential_hex),
                    question["id"],
                    option["id"],
                    alpha,
                    beta,
                    choice["proof"],
                    [0, 1],
                ):
                    return False
            sum_alpha = ristretto_point_sum(alpha_points)
            sum_beta = ristretto_point_sum(beta_points)
            values = list(range(question["min"], question["max"] + 1))
            if not _verify_range_proof(
                "glass-ballot/v1/ballot-sum",
                hashlib.sha256(jcs(manifest)).digest(),
                public_key,
                bytes.fromhex(credential_hex),
                question["id"],
                "__sum__",
                sum_alpha,
                sum_beta,
                answer["sumProof"],
                values,
            ):
                return False
        unsigned = {
            key: ballot[key] for key in ("v", "election", "credential", "prev", "answers")
        }
        message = (
            b"glass-ballot/v1/ballot\n"
            + hashlib.sha256(jcs(manifest)).digest()
            + hashlib.sha256(jcs(unsigned)).digest()
        )
        VerifyKey(bytes.fromhex(credential_hex)).verify(message, signature)
        return True
    except (ValueError, BadSignatureError, KeyError, TypeError):
        return False


def _ballot_tracker_digest(ballot: dict[str, Any]) -> str:
    return hashlib.sha256(b"glass-ballot/v1/tracker" + jcs(ballot)).hexdigest()


def _lagrange(index: int, subset: list[int]) -> int:
    numerator = 1
    denominator = 1
    for other in subset:
        if other == index:
            continue
        numerator = _scalar_mul(numerator, other)
        denominator = _scalar_mul(denominator, other - index)
    if denominator == 0:
        raise ValueError("invalid Lagrange subset")
    return numerator * pow(denominator, ristretto.L - 2, ristretto.L) % ristretto.L


def _dlog_bounded(target: ristretto.Point, maximum: int) -> int | None:
    width = math.isqrt(maximum) + 1
    baby: dict[bytes, int] = {}
    point = ristretto.IDENTITY
    for j in range(width):
        baby[ristretto.encode(point)] = j
        point = ristretto.add(point, ristretto.BASE_POINT)
    negative_giant = ristretto.negate(_mul_base(width))
    candidate = target
    for i in range(width + 1):
        j = baby.get(ristretto.encode(candidate))
        if j is not None:
            value = i * width + j
            if value <= maximum and ristretto.equal(_mul_base(value), target):
                return value
        candidate = ristretto.add(candidate, negative_giant)
    return None


def _recover(B: ristretto.Point, partials: dict[int, ristretto.Point], subset: list[int], maximum: int) -> int | None:
    decrypted = ristretto.IDENTITY
    for index in subset:
        if index not in partials:
            return None
        decrypted = ristretto.add(decrypted, _mul(partials[index], _lagrange(index, subset)))
    return _dlog_bounded(ristretto.subtract(B, decrypted), maximum)


def _verify_partial(
    manifest_hash: bytes,
    public_key: ristretto.Point,
    index: int,
    verification_key: ristretto.Point,
    question: str,
    option: str,
    A: ristretto.Point,
    value: Any,
) -> ristretto.Point | None:
    try:
        value = _object(value, {"q", "o", "D", "proof"}, "partial decryption")
        if value["q"] != question or value["o"] != option:
            return None
        proof = _object(value["proof"], {"c", "u"}, "decryption proof")
        D = _decode_element(value["D"])
        c, u = _decode_scalar(proof["c"]), _decode_scalar(proof["u"])
        a = ristretto.add(_mul_base(u), ristretto.negate(_mul(verification_key, c)))
        b = ristretto.add(_mul(A, u), ristretto.negate(_mul(D, c)))
        challenge = _hs(
            "glass-ballot/v1/decrypt",
            [
                ("bytes", manifest_hash), ("element", public_key), ("uint", index),
                ("string", question), ("string", option), ("element", verification_key),
                ("element", A), ("element", D), ("element", a), ("element", b),
            ],
        )
        return D if c == challenge else None
    except Exception:
        return None


def _body(entry: dict[str, Any], keys: set[str]) -> dict[str, Any]:
    try:
        return _object(entry["body"], keys, f"{entry['kind']} body")
    except Exception as exc:
        raise VerificationFailure("ENTRY_INVALID") from exc


def _verify_order(entries: list[dict[str, Any]], manifest: dict[str, Any]) -> tuple[dict[str, Any], list[Ballot], dict[str, Any]]:
    cursor = 1

    def take(kind: str) -> dict[str, Any]:
        nonlocal cursor
        if cursor >= len(entries) or entries[cursor]["kind"] != kind:
            _fail("EVENT_ORDER")
        entry = entries[cursor]
        cursor += 1
        return entry

    commits: list[dict[str, Any]] = []
    seen = set()
    for _ in range(manifest["trustees"]["n"]):
        entry = take("ballot.trustee-commit")
        if not _verify_commit(manifest, entry["body"]):
            _fail("CEREMONY_INVALID")
        index = entry["body"]["index"]
        if index in seen:
            _fail("CEREMONY_INVALID")
        seen.add(index)
        commits.append(entry["body"])
    if seen != set(range(1, manifest["trustees"]["n"] + 1)):
        _fail("CEREMONY_INVALID")
    public_key = _joint_key(commits)
    if ristretto.equal(public_key, ristretto.IDENTITY):
        _fail("DKG_DEGENERATE_KEY")

    seen.clear()
    for _ in range(manifest["trustees"]["n"]):
        entry = take("ballot.trustee-shares")
        body = _body(entry, {"index", "shares"})
        index = _safe_int(body["index"], "trustee index", 1)
        if index > manifest["trustees"]["n"] or index in seen:
            _fail("CEREMONY_INVALID")
        shares = body["shares"]
        if not isinstance(shares, list) or len(shares) != manifest["trustees"]["n"] - 1:
            _fail("CEREMONY_INVALID")
        previous = 0
        for share in shares:
            try:
                share = _object(share, {"to", "R", "ct"}, "share")
                to = _safe_int(share["to"], "share target", 1)
                if to > manifest["trustees"]["n"] or to == index or to <= previous:
                    _fail("CEREMONY_INVALID")
                _decode_element(share["R"], True)
                if len(_b64decode(share["ct"])) != 48:
                    _fail("CEREMONY_INVALID")
                previous = to
            except Exception as exc:
                if isinstance(exc, VerificationFailure):
                    raise
                _fail("CEREMONY_INVALID")
        seen.add(index)
    if seen != set(range(1, manifest["trustees"]["n"] + 1)):
        _fail("CEREMONY_INVALID")

    credential_keys: list[str] = []
    expected_chunk = 0
    total_chunks: int | None = None
    while cursor < len(entries) and entries[cursor]["kind"] == "ballot.credentials":
        body = _body(take("ballot.credentials"), {"chunk", "of", "keys"})
        if (
            body["chunk"] != expected_chunk
            or isinstance(body["chunk"], bool)
            or not isinstance(body["chunk"], int)
            or not isinstance(body["of"], int)
            or isinstance(body["of"], bool)
            or body["of"] < 1
            or (total_chunks is not None and body["of"] != total_chunks)
            or not isinstance(body["keys"], list)
            or not 1 <= len(body["keys"]) <= 1000
        ):
            _fail("CREDENTIALS_INVALID")
        total_chunks = body["of"]
        if any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key) for key in body["keys"]):
            _fail("CREDENTIALS_INVALID")
        credential_keys.extend(body["keys"])
        expected_chunk += 1
    if total_chunks is None or expected_chunk != total_chunks or len(credential_keys) != manifest["voters"]:
        _fail("CREDENTIALS_INVALID")
    if any(a >= b for a, b in zip(credential_keys, credential_keys[1:])):
        _fail("CREDENTIALS_INVALID")

    open_body = _body(take("ballot.open"), {"election"})
    if open_body["election"] != manifest["id"]:
        _fail("EVENT_ORDER")
    credentials = set(credential_keys)
    ballots: list[Ballot] = []
    last_tracker_by_credential: dict[str, str] = {}
    accepted_trackers: set[str] = set()
    while cursor < len(entries) and entries[cursor]["kind"] == "ballot.cast":
        entry = take("ballot.cast")
        if not manifest["opens"] <= entry["t"] < manifest["closes"]:
            _fail("EVENT_ORDER")
        if not _verify_ballot(manifest, public_key, entry["body"], credentials):
            _fail("BALLOT_INVALID")
        ballot = entry["body"]
        tracker = _ballot_tracker_digest(ballot)
        if tracker in accepted_trackers:
            _fail("BALLOT_INVALID")
        if ballot["prev"] != last_tracker_by_credential.get(ballot["credential"], ""):
            _fail("BALLOT_INVALID")
        accepted_trackers.add(tracker)
        last_tracker_by_credential[ballot["credential"]] = tracker
        ballots.append(ballot)
    close_body = _body(take("ballot.close"), {"election"})
    if close_body["election"] != manifest["id"]:
        _fail("EVENT_ORDER")

    last: dict[str, dict[str, Any]] = {}
    for ballot in ballots:
        last[ballot["credential"]] = ballot
    aggregate: dict[str, dict[str, tuple[ristretto.Point, ristretto.Point]]] = {}
    for question in manifest["questions"]:
        aggregate[question["id"]] = {
            option["id"]: (ristretto.IDENTITY, ristretto.IDENTITY)
            for option in question["options"]
        }
    for ballot in last.values():
        for answer in ballot["answers"]:
            for choice in answer["choices"]:
                a, b = aggregate[answer["q"]][choice["o"]]
                aggregate[answer["q"]][choice["o"]] = (
                    ristretto.add(a, _decode_element(choice["alpha"])),
                    ristretto.add(b, _decode_element(choice["beta"])),
                )

    partial_events: list[tuple[int, list[Any]]] = []
    seen.clear()
    partial_map: dict[str, dict[str, dict[int, ristretto.Point]]] = {
        q["id"]: {o["id"]: {} for o in q["options"]} for q in manifest["questions"]
    }
    expected_decryptions = sum(len(q["options"]) for q in manifest["questions"])
    digest = hashlib.sha256(jcs(manifest)).digest()
    while cursor < len(entries) and entries[cursor]["kind"] == "ballot.partial-decrypt":
        body = _body(take("ballot.partial-decrypt"), {"index", "decryptions"})
        index = _safe_int(body["index"], "partial trustee", 1)
        if index > manifest["trustees"]["n"] or index in seen:
            _fail("TALLY_INVALID")
        if not isinstance(body["decryptions"], list) or len(body["decryptions"]) != expected_decryptions:
            _fail("TALLY_INVALID")
        verification_key = ristretto_point_sum(
            [_evaluate_commitment(commit, index) for commit in commits]
        )
        if ristretto.equal(verification_key, ristretto.IDENTITY):
            _fail("CEREMONY_INVALID")
        item_index = 0
        for question in manifest["questions"]:
            for option in question["options"]:
                A, _ = aggregate[question["id"]][option["id"]]
                decrypted = _verify_partial(
                    digest,
                    public_key,
                    index,
                    verification_key,
                    question["id"],
                    option["id"],
                    A,
                    body["decryptions"][item_index],
                )
                if decrypted is None:
                    _fail("TALLY_INVALID")
                partial_map[question["id"]][option["id"]][index] = decrypted
                item_index += 1
        seen.add(index)
        partial_events.append((index, body["decryptions"]))
    if len(partial_events) < manifest["trustees"]["k"]:
        _fail("TALLY_INVALID")
    result_body = entries[cursor]["body"] if cursor < len(entries) else None
    take("ballot.result")
    if cursor != len(entries):
        _fail("EVENT_ORDER")
    return (
        {"counted": len(last), "totals": aggregate, "partial_map": partial_map},
        ballots,
        result_body,
    )


def verify_election_bundle(
    bundle: Any,
    log_key: str,
    witness_keys: list[str] | None = None,
    min_cosigners: int = 0,
    now: int | None = None,
) -> dict[str, Any]:
    try:
        try:
            jcs(bundle)
            if not isinstance(bundle, dict) or set(bundle) != {"v", "origin", "checkpoint", "entries"}:
                _fail("BUNDLE_INVALID")
            if type(bundle["v"]) is not int or bundle["v"] != 1 or not isinstance(bundle["origin"], str) or not isinstance(bundle["entries"], list):
                _fail("BUNDLE_INVALID")
            match = re.fullmatch(r"proof\.driped\.in/ballot/([a-z0-9][a-z0-9-]{7,62})", bundle["origin"])
            if match is None or not isinstance(bundle["checkpoint"], str):
                _fail("BUNDLE_INVALID")
            if (
                not isinstance(log_key, str)
                or (witness_keys is not None and not isinstance(witness_keys, list))
                or isinstance(min_cosigners, bool)
                or not isinstance(min_cosigners, int)
                or not 0 <= min_cosigners <= MAX_SAFE_INTEGER
                or (
                    now is not None
                    and (
                        isinstance(now, bool)
                        or not isinstance(now, int)
                        or not 0 <= now <= MAX_SAFE_INTEGER
                    )
                )
            ):
                _fail("BUNDLE_INVALID")
        except VerificationFailure:
            raise
        except Exception as exc:
            raise VerificationFailure("BUNDLE_INVALID") from exc

        checkpoint, _ = _verify_checkpoint(
            bundle["checkpoint"],
            log_key,
            witness_keys or [],
            min_cosigners,
            int(time.time()) if now is None else now,
        )
        if checkpoint["origin"] != bundle["origin"]:
            _fail("CHECKPOINT_ORIGIN")
        if len(bundle["entries"]) != checkpoint["size"]:
            _fail("ENTRY_COUNT")

        entries: list[dict[str, Any]] = []
        exact_bytes: list[bytes] = []
        for index, wrapped in enumerate(bundle["entries"]):
            if (
                not isinstance(wrapped, dict)
                or set(wrapped) != {"index", "entry", "body"}
                or isinstance(wrapped.get("index"), bool)
                or not isinstance(wrapped.get("index"), int)
                or not isinstance(wrapped.get("entry"), str)
            ):
                _fail("ENTRY_INVALID")
            if wrapped["index"] != index:
                _fail("ENTRY_INDEX")
            try:
                entry, raw = _decode_entry(wrapped["entry"])
            except Exception as exc:
                raise VerificationFailure("ENTRY_INVALID") from exc
            try:
                body_bytes = jcs(wrapped["body"])
                if len(body_bytes) >= 65_536:
                    _fail("BODY_COMMITMENT")
                body_hash = hashlib.sha256(body_bytes).hexdigest()
            except VerificationFailure:
                raise
            except Exception as exc:
                raise VerificationFailure("BODY_COMMITMENT") from exc
            if entry["c"] != body_hash:
                _fail("BODY_COMMITMENT")
            entries.append({**entry, "body": wrapped["body"], "index": index})
            exact_bytes.append(raw)
        if not entries or entries[0]["kind"] != "ballot.manifest":
            _fail("MANIFEST_INVALID")
        leaves = [_leaf(raw) for raw in exact_bytes]
        if _merkle_root(leaves) != checkpoint["root"]:
            _fail("ROOT_MISMATCH")
        try:
            manifest = _validate_manifest(entries[0]["body"])
        except Exception as exc:
            raise VerificationFailure("MANIFEST_INVALID") from exc
        if manifest["id"] != match.group(1):
            _fail("CHECKPOINT_ORIGIN")
        replay, _, result = _verify_order(entries, manifest)

        result = _object(result, {"counted", "totals", "trustees"}, "result")
        if (
            isinstance(result["counted"], bool)
            or not isinstance(result["counted"], int)
            or result["counted"] != replay["counted"]
            or not isinstance(result["trustees"], list)
        ):
            _fail("TALLY_INVALID")
        trustees = result["trustees"]
        k, n = manifest["trustees"]["k"], manifest["trustees"]["n"]
        if (
            len(trustees) != k
            or any(isinstance(index, bool) or not isinstance(index, int) or not 1 <= index <= n for index in trustees)
            or any(left >= right for left, right in zip(trustees, trustees[1:]))
        ):
            _fail("TALLY_INVALID")
        totals = result["totals"]
        if not isinstance(totals, dict) or set(totals) != {q["id"] for q in manifest["questions"]}:
            _fail("TALLY_INVALID")
        output: dict[str, dict[str, int]] = {}
        for question in manifest["questions"]:
            qid = question["id"]
            row = totals[qid]
            if not isinstance(row, dict) or set(row) != {option["id"] for option in question["options"]}:
                _fail("TALLY_INVALID")
            output[qid] = {}
            for option in question["options"]:
                oid = option["id"]
                claimed = _safe_int(row[oid], "tally")
                B = replay["totals"][qid][oid][1]
                recovered = _recover(B, replay["partial_map"][qid][oid], trustees, replay["counted"])
                if recovered is None or claimed != recovered:
                    _fail("TALLY_INVALID")
                output[qid][oid] = recovered
        return {"ok": True, "errors": [], "totals": output}
    except VerificationFailure as exc:
        return {"ok": False, "errors": [exc.code], "totals": None}
    except Exception:
        return {"ok": False, "errors": ["BUNDLE_INVALID"], "totals": None}
