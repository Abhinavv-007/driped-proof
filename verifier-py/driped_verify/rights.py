from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile
from typing import Any

from .ballot import (
    _b64decode,
    _decode_entry,
    _verify_checkpoint,
    jcs,
    strict_json_loads,
)
from .origins import PROOF_HOST

RIGHTS_ORIGIN = f"{PROOF_HOST}/rights"
RIGHTS_KINDS = {
    "rights.sent",
    "rights.reply",
    "rights.grievance",
    "rights.form",
    "rights.closed",
}
MAX_ARCHIVE_SIZE = 50 * 1024 * 1024
MAX_FILE_SIZE = 10 * 1024 * 1024
MAX_FILES = 2_000


def _object(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError(f"{label} has missing or unknown fields")
    return value


def _canonical_json(data: bytes) -> Any:
    value = strict_json_loads(data.decode("utf-8", "strict"))
    if jcs(value) != data:
        raise ValueError("JSON is not canonical")
    return value


def _reject_fractional_numbers(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("fractional Board-pack metadata number")
    if isinstance(value, dict):
        for item in value.values():
            _reject_fractional_numbers(item)
    elif isinstance(value, list):
        for item in value:
            _reject_fractional_numbers(item)


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _inclusion_root(leaf: bytes, index: int, size: int, proof: list[bytes]) -> bytes:
    if size < 1 or index < 0 or index >= size:
        raise ValueError("invalid inclusion index")

    def rebuild(position: int, tree_size: int, path: list[bytes]) -> bytes:
        if tree_size == 1:
            if path:
                raise ValueError("noncanonical inclusion proof")
            return leaf
        if not path:
            raise ValueError("inclusion proof is truncated")
        split = 1 << ((tree_size - 1).bit_length() - 1)
        sibling = path[-1]
        if position < split:
            return _node(rebuild(position, split, path[:-1]), sibling)
        return _node(sibling, rebuild(position - split, tree_size - split, path[:-1]))

    return rebuild(index, size, proof)


def _verify_receipt(
    raw: bytes,
    salt_hex: str,
    receipt_value: Any,
    log_key: str,
    now: int,
) -> tuple[str, int]:
    receipt = _object(
        receipt_value,
        {"v", "origin", "index", "entry", "checkpoint", "proof"},
        "receipt",
    )
    if type(receipt["v"]) is not int or receipt["v"] != 1 or receipt["origin"] != RIGHTS_ORIGIN:
        raise ValueError("invalid rights receipt origin or version")
    if type(receipt["index"]) is not int or receipt["index"] < 0:
        raise ValueError("invalid receipt index")
    if not isinstance(receipt["checkpoint"], str) or not isinstance(receipt["entry"], str):
        raise ValueError("invalid receipt fields")
    if not isinstance(receipt["proof"], list) or not all(
        isinstance(item, str) for item in receipt["proof"]
    ):
        raise ValueError("invalid inclusion path")
    if not re.fullmatch(r"[0-9a-f]{64}", salt_hex):
        raise ValueError("invalid message salt")
    salt = bytes.fromhex(salt_hex)
    entry, entry_bytes = _decode_entry(receipt["entry"])
    if entry["kind"] not in RIGHTS_KINDS:
        raise ValueError("unsupported rights entry kind")
    if hashlib.sha256(salt + raw).hexdigest() != entry["c"]:
        raise ValueError("message commitment mismatch")
    checkpoint, _ = _verify_checkpoint(
        receipt["checkpoint"], log_key, [], 0, now
    )
    if checkpoint["origin"] != RIGHTS_ORIGIN:
        raise ValueError("checkpoint origin mismatch")
    if receipt["index"] >= checkpoint["size"]:
        raise ValueError("receipt index is outside the checkpoint")
    proof = [_b64decode(item) for item in receipt["proof"]]
    if any(len(item) != 32 for item in proof):
        raise ValueError("invalid inclusion hash")
    leaf = hashlib.sha256(b"\x00" + entry_bytes).digest()
    if _inclusion_root(leaf, receipt["index"], checkpoint["size"], proof) != checkpoint["root"]:
        raise ValueError("inclusion proof mismatch")
    return entry["kind"], entry["t"]


def verify_board_pack(data: bytes, log_key: str, *, now: int | None = None) -> dict[str, Any]:
    errors: list[str] = []
    file_results: list[dict[str, Any]] = []
    message_results: list[dict[str, Any]] = []
    try:
        if not isinstance(data, bytes) or len(data) > MAX_ARCHIVE_SIZE:
            raise ValueError("archive size invalid")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > MAX_FILES:
                raise ValueError("archive entry count invalid")
            names = [item.filename for item in infos]
            if len(set(names)) != len(names):
                raise ValueError("duplicate archive path")
            total = 0
            files: dict[str, bytes] = {}
            for info in infos:
                path = info.filename
                if (
                    path.startswith("/")
                    or "\\" in path
                    or any(part in {"", ".", ".."} for part in path.split("/"))
                    or not (
                        path in {"VERIFY.md", "timeline.json", "manifest.json"}
                        or re.fullmatch(
                            r"messages/[0-9]{2,}-rights\.(?:sent|reply|grievance|form|closed)\.eml",
                            path,
                        )
                        or re.fullmatch(r"receipts/[0-9]{2,}\.json", path)
                    )
                    or info.flag_bits & 1
                    or info.file_size > MAX_FILE_SIZE
                ):
                    raise ValueError("unsafe or unsupported archive path")
                total += info.file_size
                if total > MAX_ARCHIVE_SIZE:
                    raise ValueError("archive expands beyond size limit")
                files[path] = archive.read(info)
        manifest_raw = files.get("manifest.json")
        if manifest_raw is None:
            raise ValueError("manifest missing")
        manifest = _object(_canonical_json(manifest_raw), {"v", "files"}, "manifest")
        if type(manifest["v"]) is not int or manifest["v"] != 1 or not isinstance(manifest["files"], dict):
            raise ValueError("manifest invalid")
        expected_paths = sorted(manifest["files"])
        actual_paths = sorted(path for path in files if path != "manifest.json")
        if expected_paths != actual_paths:
            raise ValueError("manifest file set mismatch")
        for path in expected_paths:
            expected = manifest["files"][path]
            ok = isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected) is not None
            if ok:
                ok = hashlib.sha256(files[path]).hexdigest() == expected
            file_results.append(
                {"path": path, "ok": ok, **({} if ok else {"reason": "file_hash_mismatch"})}
            )
        if any(not item["ok"] for item in file_results):
            raise ValueError("file hash mismatch")
        timeline_raw = files.get("timeline.json")
        if timeline_raw is None:
            raise ValueError("timeline missing")
        timeline = _object(
            _canonical_json(timeline_raw),
            {"v", "request", "timeline", "messages"},
            "timeline",
        )
        if type(timeline["v"]) is not int or timeline["v"] != 1 or not isinstance(timeline["messages"], list):
            raise ValueError("timeline invalid")
        _reject_fractional_numbers(timeline)
        referenced = {"manifest.json", "timeline.json", "VERIFY.md"}
        for item in timeline["messages"]:
            metadata = _object(item, {"name", "message", "receipt", "kind", "t"}, "message")
            name, message_path, receipt_path, kind = (
                metadata["name"],
                metadata["message"],
                metadata["receipt"],
                metadata["kind"],
            )
            if not all(isinstance(value, str) for value in (name, message_path, receipt_path, kind)):
                raise ValueError("invalid message metadata")
            message_match = re.fullmatch(
                r"messages/([0-9]{2,})-rights\.(sent|reply|grievance|form|closed)\.eml",
                message_path,
            )
            receipt_match = re.fullmatch(r"receipts/([0-9]{2,})\.json", receipt_path)
            if (
                message_match is None
                or receipt_match is None
                or message_match.group(1) != receipt_match.group(1)
                or f"rights.{message_match.group(2)}" != kind
                or message_path not in files
                or receipt_path not in files
            ):
                raise ValueError("message path invalid")
            referenced.update({message_path, receipt_path})
            receipt_file = _object(
                _canonical_json(files[receipt_path]),
                {"salt", "receipt", "checkpoint"},
                "receipt file",
            )
            if (
                not isinstance(receipt_file["checkpoint"], str)
                or not isinstance(receipt_file["receipt"], dict)
                or receipt_file["receipt"].get("checkpoint") != receipt_file["checkpoint"]
            ):
                raise ValueError("receipt checkpoint mismatch")
            try:
                actual_kind, timestamp = _verify_receipt(
                    files[message_path],
                    receipt_file["salt"],
                    receipt_file["receipt"],
                    log_key,
                    int(time.time()) if now is None else now,
                )
                ok = (
                    actual_kind == kind
                    and type(metadata["t"]) is int
                    and metadata["t"] == timestamp
                )
                message_results.append(
                    {
                        "name": name,
                        "path": message_path,
                        "kind": kind,
                        "ok": ok,
                        **({} if ok else {"reason": "receipt metadata mismatch"}),
                    }
                )
            except Exception as exc:
                message_results.append(
                    {
                        "name": name,
                        "path": message_path,
                        "kind": kind,
                        "ok": False,
                        "reason": str(exc) or "receipt verification failed",
                    }
                )
        if sorted(referenced) != sorted(files):
            raise ValueError("unreferenced archive file")
        return {
            "ok": bool(message_results) and all(item["ok"] for item in message_results),
            "errors": errors,
            "files": file_results,
            "messages": message_results,
        }
    except Exception as exc:
        errors.append(str(exc) or "BOARD_PACK_INVALID")
        return {"ok": False, "errors": errors, "files": file_results, "messages": message_results}
