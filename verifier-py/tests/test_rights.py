from __future__ import annotations

import base64
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

from driped_verify.ballot import jcs
from driped_verify.cli import main
from driped_verify.rights import MAX_ARCHIVE_SIZE, verify_board_pack

ROOT = Path(__file__).resolve().parents[2]
VECTOR = json.loads((ROOT / "spec/vectors/rights.json").read_text(encoding="utf-8"))


def _archive(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    return output.getvalue()


def _unpack(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _update_manifest(files: dict[str, bytes]) -> None:
    files["manifest.json"] = jcs(
        {
            "v": 1,
            "files": {
                path: __import__("hashlib").sha256(content).hexdigest()
                for path, content in sorted(files.items())
                if path != "manifest.json"
            },
        }
    )


def test_valid_board_pack_vector() -> None:
    pack = base64.b64decode(VECTOR["packBase64"], validate=True)
    result = verify_board_pack(pack, VECTOR["logKey"], now=1_900_000_000)
    assert result["ok"] is True
    assert result["errors"] == []
    assert result["messages"] == [
        {
            "name": "Initial access request",
            "path": "messages/01-rights.sent.eml",
            "kind": "rights.sent",
            "ok": True,
        }
    ]

def test_received_at_state_vectors() -> None:
    for vector in VECTOR["stateVectors"]:
        received_at = vector["receivedAt"]
        no_reply_at = vector.get("noReplyAt")
        if no_reply_at is not None:
            assert no_reply_at >= vector["sentAt"]
            assert vector["at"] > no_reply_at
        if (
            type(received_at) is not int
            or received_at < vector["sentAt"]
            or received_at > vector["at"]
        ):
            result = {"error": "EVENT_INVALID"}
        else:
            result = {
                "status": "replied",
                "late": True if received_at > vector["replyBy"] else None,
            }
        assert result == vector["expected"]


def test_rejects_tampered_files_and_message_salt() -> None:
    pack = base64.b64decode(VECTOR["packBase64"], validate=True)
    changed_message = _unpack(pack)
    changed_message["messages/01-rights.sent.eml"] = b"tampered"
    assert not verify_board_pack(_archive(changed_message), VECTOR["logKey"])["ok"]

    changed_salt = _unpack(pack)
    receipt_path = "receipts/01.json"
    receipt_file = json.loads(changed_salt[receipt_path])
    receipt_file["salt"] = "00" * 32
    changed_salt[receipt_path] = jcs(receipt_file)
    _update_manifest(changed_salt)
    result = verify_board_pack(_archive(changed_salt), VECTOR["logKey"])
    assert result["ok"] is False
    assert result["messages"][0]["ok"] is False


def test_rejects_fractional_timeline_metadata() -> None:
    pack = base64.b64decode(VECTOR["packBase64"], validate=True)
    files = _unpack(pack)
    timeline = json.loads(files["timeline.json"])
    timeline["request"] = {"openedAt": 1.5}
    files["timeline.json"] = json.dumps(
        timeline, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    _update_manifest(files)
    assert verify_board_pack(_archive(files), VECTOR["logKey"])["ok"] is False


def test_rights_cli_exit_codes(tmp_path: Path) -> None:
    valid_path = tmp_path / "board-pack.zip"
    valid_path.write_bytes(base64.b64decode(VECTOR["packBase64"], validate=True))
    command = [
        sys.executable,
        "-m",
        "driped_verify",
        "rights",
        str(valid_path),
        "--log-key",
        VECTOR["logKey"],
    ]
    valid = subprocess.run(command, capture_output=True, text=True, check=False)
    assert valid.returncode == 0
    assert json.loads(valid.stdout)["ok"] is True

    valid_path.write_bytes(b"not a zip")
    invalid = subprocess.run(command, capture_output=True, text=True, check=False)
    assert invalid.returncode == 1
    assert json.loads(invalid.stdout)["ok"] is False


def test_rights_cli_rejects_oversized_file_before_reading(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    path = tmp_path / "oversized.zip"
    with path.open("wb") as file:
        file.truncate(MAX_ARCHIVE_SIZE + 1)

    def reject_read(_self: Path) -> bytes:
        raise AssertionError("oversized file must not be read")

    monkeypatch.setattr(Path, "read_bytes", reject_read)
    assert main(["rights", str(path), "--log-key", VECTOR["logKey"]]) == 2
    assert "size limit" in capsys.readouterr().err
