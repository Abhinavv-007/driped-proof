from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from driped_verify import jcs, strict_json_loads, verify_election_bundle
from driped_verify.ballot import (
    _decode_element,
    _parse_vkey,
    _validate_manifest,
    _verify_ballot,
)
from driped_verify.ristretto import decode_scalar, encode, scalar_mult_base

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads((ROOT / "spec/vectors/ballot.json").read_text(encoding="utf-8"))
OPTIONS = {"now": 1_800_000_000}


def test_verifier_key_base64_may_contain_plus() -> None:
    name = "proof.abhnv.in/ballot/creation-recovery-0"
    encoded = "ATR1jdHmPi/+9HTJmXzoHP6Ym2LfpIdDzAbRV+X09BiW"
    material = base64.b64decode(encoded)
    key_id = hashlib.sha256(name.encode() + b"\n" + material).digest()[:4].hex()
    key = f"{name}+{key_id}+{encoded}"
    parsed = _parse_vkey(key, 1)
    assert parsed.name == "proof.abhnv.in/ballot/creation-recovery-0"
    assert len(parsed.public_key) == 32


def test_valid_bundle_matches_typescript_vector() -> None:
    result = verify_election_bundle(VECTORS["valid"], VECTORS["logKey"], **OPTIONS)
    assert result["ok"] is True
    assert result["errors"] == []
    assert result["totals"] == VECTORS["valid"]["entries"][-1]["body"]["totals"]


def test_audit_float_jcs_matches_rfc_8785_number_vectors() -> None:
    vectors = [
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (9007199254740992, "9007199254740992"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1e-7, "1e-7"),
        (1e-6, "0.000001"),
        (1.5e-6, "0.0000015"),
        (333333333.3333333, "333333333.3333333"),
        (-0.0, "0"),
    ]
    for value, expected in vectors:
        assert jcs(value, allow_floats=True) == expected.encode()

    # node -e 'console.log(JSON.stringify(100000000000000000000)); console.log(JSON.stringify(12345678901234567890))'
    large_integer_vectors = [
        (100000000000000000000, "100000000000000000000"),
        (12345678901234567890, "12345678901234567000"),
    ]
    for value, expected in large_integer_vectors:
        assert jcs(value, allow_floats=True) == expected.encode()

    assert strict_json_loads('{"flag":true,"value":1.5}', allow_floats=True) == {
        "flag": True,
        "value": 1.5,
    }
    assert jcs({"flag": True, "value": 1.5}, allow_floats=True) == b'{"flag":true,"value":1.5}'
    with pytest.raises(ValueError, match="floating point"):
        jcs(1.5)
    with pytest.raises(ValueError, match="floating point"):
        strict_json_loads('{"value":1.5}')
    with pytest.raises(ValueError, match="non-safe"):
        jcs(100000000000000000000)
    for value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="non-finite"):
            jcs(value, allow_floats=True)


def test_valid_revote_changes_the_winning_option() -> None:
    base = verify_election_bundle(VECTORS["valid"], VECTORS["logKey"], **OPTIONS)
    revote = verify_election_bundle(VECTORS["validRevote"], VECTORS["logKey"], **OPTIONS)
    assert base["ok"] is True
    assert base["totals"]["mayor"] == {"alice": 0, "bob": 1, "carol": 0}
    assert revote["ok"] is True
    assert revote["totals"]["mayor"] == {"alice": 1, "bob": 0, "carol": 0}


def test_prototype_sensitive_identifiers_are_preserved() -> None:
    bundle = VECTORS["prototypeSafeIds"]
    assert bundle["entries"][0]["body"]["questions"][0]["id"] == "__proto__"
    assert bundle["entries"][0]["body"]["questions"][0]["options"][0]["id"] == "constructor"
    result = verify_election_bundle(bundle, VECTORS["logKey"], **OPTIONS)
    assert result["ok"] is True
    assert result["totals"] == {"__proto__": {"constructor": 1, "other": 0}}


def test_manifest_body_size_boundary_and_cast_verification() -> None:
    boundary = VECTORS["bodySizeBoundary"]
    _validate_manifest(boundary["manifest"])
    assert len(jcs(boundary["ballot"])) < 65_536
    assert 65_536 - len(jcs(boundary["ballot"])) < 1_000
    assert _verify_ballot(
        boundary["manifest"],
        _decode_element(boundary["publicKey"]),
        boundary["ballot"],
        {boundary["credential"]},
    )
    short_id_case = boundary["shortIdCase"]
    _validate_manifest(short_id_case["manifest"])
    assert len(jcs(short_id_case["ballot"])) < 65_536
    assert _verify_ballot(
        short_id_case["manifest"],
        _decode_element(short_id_case["publicKey"]),
        short_id_case["ballot"],
        {short_id_case["credential"]},
    )
    with pytest.raises(ValueError, match="body reaches 64 KiB"):
        _validate_manifest(boundary["oversizedManifest"])


def test_election_id_grammar_matches_proof_core() -> None:
    manifest = json.loads(json.dumps(VECTORS["valid"]["entries"][0]["body"]))
    for election_id in ("a" * 8, "a" * 63):
        manifest["id"] = election_id
        _validate_manifest(manifest)
    for election_id in ("a" * 7, "a" * 64, "-" + "a" * 7, "A" + "a" * 7):
        manifest["id"] = election_id
        with pytest.raises(ValueError):
            _validate_manifest(manifest)

    for election_id in ("a" * 7, "a" * 64):
        bundle = json.loads(json.dumps(VECTORS["valid"]))
        bundle["origin"] = f"proof.abhnv.in/ballot/{election_id}"
        result = verify_election_bundle(bundle, VECTORS["logKey"], **OPTIONS)
        assert result["errors"] == ["BUNDLE_INVALID"]


@pytest.mark.parametrize(
    ("name", "bundle", "expected"),
    [
        (item["name"], item["bundle"], item["expected"])
        for item in VECTORS["mutations"]
    ],
)
def test_mutated_bundles_match_typescript_first_error(
    name: str, bundle: dict, expected: str
) -> None:
    del name
    result = verify_election_bundle(bundle, VECTORS["logKey"], **OPTIONS)
    assert result["ok"] is False
    assert result["errors"] == [expected]
    assert result["totals"] is None


def test_two_hundred_ristretto_fixed_base_vectors() -> None:
    vectors = VECTORS["ristrettoMultiplications"]
    assert len(vectors) == 200
    for item in vectors:
        point = scalar_mult_base(decode_scalar(bytes.fromhex(item["scalar"])))
        assert encode(point).hex() == item["element"]


def test_jcs_subset_and_duplicate_rejection() -> None:
    assert jcs({"é": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"\xc3\xa9":1}'
    with pytest.raises(ValueError):
        jcs({"float": 1.25})
    with pytest.raises(ValueError):
        jcs({"unsafe": 2**53})
    with pytest.raises(ValueError):
        strict_json_loads('{"x":1,"x":2}')

def test_body_size_limit_uses_shared_error_code() -> None:
    bundle = json.loads(json.dumps(VECTORS["valid"]))
    bundle["entries"][0]["body"] = "x" * 65_536
    result = verify_election_bundle(bundle, VECTORS["logKey"], **OPTIONS)
    assert result["ok"] is False
    assert result["errors"] == ["BODY_COMMITMENT"]


def test_ballot_cli_exit_codes(tmp_path: Path) -> None:
    valid_file = tmp_path / "valid.json"
    valid_file.write_text(json.dumps(VECTORS["valid"]), encoding="utf-8")
    command = [
        sys.executable,
        "-m",
        "driped_verify",
        "ballot",
        str(valid_file),
        "--log-key",
        VECTORS["logKey"],
    ]
    valid = subprocess.run(command, capture_output=True, text=True, check=False)
    assert valid.returncode == 0
    assert json.loads(valid.stdout)["ok"] is True

    stdin_result = subprocess.run(
        [*command[:4], "-", *command[5:]],
        input=json.dumps(VECTORS["valid"]),
        capture_output=True,
        text=True,
        check=False,
    )
    assert stdin_result.returncode == 0
    assert json.loads(stdin_result.stdout)["ok"] is True

    failure_file = tmp_path / "failed-verification.json"
    failure_file.write_text(
        json.dumps(VECTORS["mutations"][0]["bundle"]),
        encoding="utf-8",
    )
    failed_verification = subprocess.run(
        [*command[:4], str(failure_file), *command[5:]],
        capture_output=True,
        text=True,
        check=False,
    )
    assert failed_verification.returncode == 1
    assert json.loads(failed_verification.stdout)["ok"] is False

    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_text("{", encoding="utf-8")
    invalid = subprocess.run(
        [*command[:4], str(invalid_file), *command[5:]],
        capture_output=True,
        text=True,
        check=False,
    )
    assert invalid.returncode == 2
