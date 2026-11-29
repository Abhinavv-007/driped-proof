from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Any

from .ballot import _b64decode, _decode_entry, _verify_checkpoint, jcs, strict_json_loads

MAX_AUDIT_ARCHIVE_SIZE = 50 * 1024 * 1024
MAX_AUDIT_FILES = 200_000
AUDIT_PREFIX = "proof.driped.in/audit/"


def _object(value: Any, required: set[str], optional: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not required.issubset(value) or set(value) - required - optional:
        raise ValueError(f"{label} has missing or unknown fields")
    return value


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


def _verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes, proof: list[bytes]) -> bool:
    if old_size < 0 or new_size < old_size or len(old_root) != 32 or len(new_root) != 32:
        return False
    if old_size == 0:
        return old_root == hashlib.sha256(b"").digest() and not proof
    if old_size == new_size:
        return old_root == new_root and not proof
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)
    if not path:
        return False
    fn = old_size - 1
    sn = new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = path[0]
    sr = path[0]
    for item in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = _node(item, fr)
            sr = _node(item, sr)
            while fn != 0 and fn & 1 == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, item)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


def verify_audit_receipt(
    receipt: dict[str, Any],
    log_key: str,
    *,
    expected_origin: str,
    expected_commitment: str | None = None,
    now: int | None = None,
) -> bool:
    try:
        _object(receipt, {"v", "origin", "index", "entry", "checkpoint", "proof"}, set(), "receipt")
        if receipt["v"] != 1 or receipt["origin"] != expected_origin:
            return False
        entry, entry_bytes = _decode_entry(receipt["entry"])
        if entry["kind"] != "audit.event":
            return False
        if expected_commitment is not None and entry["c"] != expected_commitment:
            return False
        checkpoint, _ = _verify_checkpoint(
            receipt["checkpoint"], log_key, [], 0, now or 1_900_000_000
        )
        if checkpoint["origin"] != expected_origin or receipt["index"] >= checkpoint["size"]:
            return False
        proof = [_b64decode(item) for item in receipt["proof"]]
        if any(len(item) != 32 for item in proof):
            return False
        leaf = hashlib.sha256(b"\x00" + entry_bytes).digest()
        return _inclusion_root(leaf, receipt["index"], checkpoint["size"], proof) == checkpoint["root"]
    except (ValueError, TypeError, KeyError, UnicodeError):
        return False


def verify_audit_bundle(data: bytes, log_key: str, *, now: int | None = None) -> dict[str, Any]:
    errors: list[str] = []
    try:
        if not isinstance(data, bytes) or len(data) > MAX_AUDIT_ARCHIVE_SIZE:
            raise ValueError("Audit bundle size invalid")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > MAX_AUDIT_FILES:
                raise ValueError("Audit bundle file count invalid")
            names = [item.filename for item in infos]
            if len(names) != len(set(names)):
                raise ValueError("duplicate archive path")
            files: dict[str, bytes] = {}
            expanded = 0
            for info in infos:
                if (
                    info.filename.startswith("/")
                    or "\\" in info.filename
                    or any(part in {"", ".", ".."} for part in info.filename.split("/"))
                    or info.flag_bits & 1
                ):
                    raise ValueError("unsafe archive path")
                expanded += info.file_size
                if expanded > MAX_AUDIT_ARCHIVE_SIZE:
                    raise ValueError("Audit bundle expands beyond the size limit")
                files[info.filename] = archive.read(info)
        raw_manifest = files.get("manifest.json")
        if raw_manifest is None:
            raise ValueError("manifest missing")
        manifest = _object(strict_json_loads(raw_manifest.decode("utf-8")), {"v", "logId", "origin", "mode", "files"}, set(), "manifest")
        if type(manifest["v"]) is not int or manifest["v"] != 1:
            raise ValueError("manifest version invalid")
        if manifest["mode"] not in {"hosted", "commit"}:
            raise ValueError("manifest mode invalid")
        if not isinstance(manifest["logId"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,62}", manifest["logId"]):
            raise ValueError("manifest log ID invalid")
        if manifest["origin"] != AUDIT_PREFIX + manifest["logId"]:
            raise ValueError("manifest origin mismatch")
        if not isinstance(manifest["files"], dict):
            raise ValueError("manifest files invalid")
        expected_paths = sorted(manifest["files"])
        actual_paths = sorted(path for path in files if path != "manifest.json")
        if expected_paths != actual_paths:
            raise ValueError("manifest file set mismatch")
        for path, expected in manifest["files"].items():
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("manifest hash invalid")
            if hashlib.sha256(files[path]).hexdigest() != expected:
                raise ValueError("file hash mismatch")
        if files.get("VERIFY.md") is None or files.get("consistency.json") is None:
            raise ValueError("verification metadata missing")
        consistency = strict_json_loads(files["consistency.json"].decode("utf-8"))
        if (
            not isinstance(consistency, dict)
            or type(consistency.get("fromSize")) is not int
            or consistency["fromSize"] != 0
            or _b64decode(consistency.get("fromRoot")) != hashlib.sha256(b"").digest()
        ):
            raise ValueError("consistency metadata invalid")
        receipts = sorted(path for path in files if re.fullmatch(r"receipts/[0-9]{6}\.json", path))
        event_files = sorted(path for path in files if re.fullmatch(r"events/[0-9]{6}\.json", path))
        if (
            receipts != [f"receipts/{index:06}.json" for index in range(len(receipts))]
            or event_files != [f"events/{index:06}.json" for index in range(len(event_files))]
            or len(receipts) != len(event_files)
        ):
            raise ValueError("event and receipt chunk sets differ")
        timestamp = now if now is not None else 1_900_000_000
        verified_checkpoints: dict[str, dict[str, Any]] = {}
        event_count = 0
        for event_path, receipt_path in zip(event_files, receipts, strict=True):
            event_records = strict_json_loads(files[event_path].decode("utf-8"))
            receipt_records = strict_json_loads(files[receipt_path].decode("utf-8"))
            if (
                not isinstance(event_records, list)
                or not isinstance(receipt_records, list)
                or not event_records
                or len(event_records) > 1000
                or len(event_records) != len(receipt_records)
            ):
                raise ValueError("invalid event or receipt chunk")
            for event_record, receipt_value in zip(event_records, receipt_records, strict=True):
                receipt = _object(
                    receipt_value,
                    {"v", "origin", "index", "entry", "checkpoint", "proof"},
                    set(),
                    "receipt",
                )
                if type(receipt["v"]) is not int or receipt["v"] != 1 or receipt["origin"] != manifest["origin"]:
                    raise ValueError("receipt origin or version invalid")
                if type(receipt["index"]) is not int or receipt["index"] < 0:
                    raise ValueError("receipt index invalid")
                if not isinstance(receipt["checkpoint"], str) or not isinstance(receipt["proof"], list):
                    raise ValueError("receipt fields invalid")
                entry, entry_bytes = _decode_entry(receipt["entry"])
                if entry["kind"] != "audit.event":
                    raise ValueError("receipt entry kind invalid")
                checkpoint, _ = _verify_checkpoint(receipt["checkpoint"], log_key, [], 0, timestamp)
                if checkpoint["origin"] != manifest["origin"] or receipt["index"] >= checkpoint["size"]:
                    raise ValueError("receipt checkpoint origin or index invalid")
                inclusion = [_b64decode(item) for item in receipt["proof"]]
                if any(len(item) != 32 for item in inclusion):
                    raise ValueError("receipt inclusion path invalid")
                leaf = hashlib.sha256(b"\x00" + entry_bytes).digest()
                if _inclusion_root(leaf, receipt["index"], checkpoint["size"], inclusion) != checkpoint["root"]:
                    raise ValueError("receipt inclusion proof mismatch")
                verified_checkpoints[receipt["checkpoint"]] = checkpoint
                if manifest["mode"] == "hosted":
                    record = _object(event_record, {"id"}, {"event", "salt", "erased", "c", "t"}, "hosted event")
                    if not isinstance(record["id"], str):
                        raise ValueError("hosted event ID invalid")
                    if record.get("erased") is True:
                        if (
                            record.get("c") != entry["c"]
                            or type(record.get("t")) is not int
                            or record["t"] < 0
                            or entry["t"] != record["t"] // 1000
                        ):
                            raise ValueError("erased event commitment mismatch")
                    else:
                        event = record.get("event")
                        salt_text = record.get("salt")
                        if (
                            not isinstance(event, dict)
                            or not isinstance(salt_text, str)
                            or not re.fullmatch(r"[0-9a-f]{64}", salt_text)
                            or type(event.get("ts")) is not int
                            or event["ts"] < 0
                        ):
                            raise ValueError("hosted event payload invalid")
                        if hashlib.sha256(bytes.fromhex(salt_text) + jcs(event)).hexdigest() != entry["c"]:
                            raise ValueError("hosted event commitment mismatch")
                        if entry["t"] != event["ts"] // 1000:
                            raise ValueError("hosted event timestamp mismatch")
                else:
                    record = _object(event_record, {"id", "c", "t"}, {"source", "seq"}, "commit event")
                    if not isinstance(record["id"], str):
                        raise ValueError("commit event ID invalid")
                    if "source" in record and not isinstance(record["source"], str):
                        raise ValueError("commit event source invalid")
                    if "seq" in record and (type(record["seq"]) is not int or record["seq"] < 0):
                        raise ValueError("commit event sequence invalid")
                    if (
                        record["c"] != entry["c"]
                        or type(record["t"]) is not int
                        or record["t"] < 0
                        or entry["t"] != record["t"] // 1000
                    ):
                        raise ValueError("commit event metadata mismatch")
                event_count += 1
        latest_text = consistency.get("checkpoint")
        if latest_text is not None:
            if (
                not isinstance(latest_text, str)
                or set(consistency) != {"checkpoint", "fromSize", "fromRoot", "proof", "paths"}
            ):
                raise ValueError("latest checkpoint invalid")
            latest, _ = _verify_checkpoint(latest_text, log_key, [], 0, timestamp)
            if latest["origin"] != manifest["origin"]:
                raise ValueError("latest checkpoint origin mismatch")
            hashes = consistency.get("proof")
            if not isinstance(hashes, list):
                raise ValueError("latest consistency path invalid")
            proof = [_b64decode(item) for item in hashes]
            if not _verify_consistency(
                0,
                latest["size"],
                hashlib.sha256(b"").digest(),
                latest["root"],
                proof,
            ):
                raise ValueError("latest consistency proof mismatch")
            paths = consistency.get("paths", [])
            if not isinstance(paths, list):
                raise ValueError("checkpoint consistency paths invalid")
            path_checkpoints: set[tuple[int, bytes]] = set()
            for path in paths:
                item = _object(path, {"size", "root", "proof"}, set(), "consistency path")
                old_size = item["size"]
                if type(old_size) is not int or old_size < 0 or not isinstance(item["root"], str):
                    raise ValueError("consistency path metadata invalid")
                old_root = _b64decode(item["root"])
                older = next(
                    (checkpoint for checkpoint in verified_checkpoints.values()
                     if checkpoint["size"] == old_size and checkpoint["root"] == old_root),
                    None,
                )
                if older is None or not isinstance(item["proof"], list):
                    raise ValueError("consistency path checkpoint missing")
                branch = [_b64decode(value) for value in item["proof"]]
                if not _verify_consistency(old_size, latest["size"], old_root, latest["root"], branch):
                    raise ValueError("checkpoint consistency proof mismatch")
                path_checkpoints.add((old_size, old_root))
            expected_checkpoints = {
                (checkpoint["size"], checkpoint["root"])
                for checkpoint in verified_checkpoints.values()
            }
            if path_checkpoints != expected_checkpoints:
                raise ValueError("receipt checkpoint consistency paths are incomplete")
        elif (
            event_count
            or set(consistency) != {"checkpoint", "fromSize", "fromRoot", "paths"}
            or not isinstance(consistency.get("paths"), list)
            or consistency["paths"]
        ):
            raise ValueError("empty-export consistency metadata invalid")
        return {"ok": True, "events": event_count, "errors": []}
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        errors.append(str(error))
        return {"ok": False, "events": 0, "errors": errors}
