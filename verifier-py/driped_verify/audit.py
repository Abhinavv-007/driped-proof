from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any

from .ballot import _b64decode, _decode_entry, _verify_checkpoint, jcs, strict_json_loads
from .origins import PROOF_HOST

MAX_AUDIT_ARCHIVE_SIZE = 250 * 1024 * 1024
MAX_AUDIT_FILES = 200_000
MAX_AUDIT_EVENTS = 100_000
MAX_CHECKPOINT_ENTRIES = 2_000_000
MAX_SAFE_INTEGER = 9_007_199_254_740_991
AUDIT_PREFIX = f"{PROOF_HOST}/audit/"


def _object(value: Any, required: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != required:
        raise ValueError(f"{label} has missing or unknown fields")
    return value


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _append_leaf(stack: list[bytes | None], data: bytes) -> None:
    level = 0
    digest = hashlib.sha256(b"\x00" + data).digest()
    while level < len(stack) and stack[level] is not None:
        digest = _node(stack[level] or b"", digest)
        stack[level] = None
        level += 1
    while len(stack) <= level:
        stack.append(None)
    stack[level] = digest


def _root(stack: list[bytes | None]) -> bytes:
    result: bytes | None = None
    for part in stack:
        if part is not None:
            result = part if result is None else _node(part, result)
    return result if result is not None else hashlib.sha256(b"").digest()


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


def _verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: list[bytes],
) -> bool:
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


def _lines(data: bytes, label: str) -> list[Any]:
    if not data:
        return []
    text = data.decode("utf-8", "strict")
    lines = text[:-1].split("\n") if text.endswith("\n") else text.split("\n")
    if any(not line for line in lines):
        raise ValueError(f"invalid {label} JSONL")
    values = [strict_json_loads(line, allow_floats=True) for line in lines]
    if any(
        jcs(value, allow_floats=True).decode("utf-8") != line
        for value, line in zip(values, lines, strict=True)
    ):
        raise ValueError(f"non-canonical {label} JSONL")
    return values


def verify_audit_receipt(
    receipt: dict[str, Any],
    log_key: str,
    *,
    expected_origin: str,
    expected_commitment: str | None = None,
    now: int | None = None,
) -> bool:
    try:
        required = {"v", "origin", "index", "entry", "checkpoint", "proof"}
        if not isinstance(receipt, dict) or set(receipt) != required:
            return False
        if type(receipt["v"]) is not int or receipt["v"] != 1 or receipt["origin"] != expected_origin:
            return False
        if type(receipt["index"]) is not int or receipt["index"] < 0:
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
        if not isinstance(receipt["proof"], list):
            return False
        proof = [_b64decode(item) for item in receipt["proof"]]
        if any(len(item) != 32 for item in proof):
            return False
        leaf = hashlib.sha256(b"\x00" + entry_bytes).digest()
        return _inclusion_root(leaf, receipt["index"], checkpoint["size"], proof) == checkpoint["root"]
    except (ValueError, TypeError, KeyError, UnicodeError):
        return False


def verify_audit_bundle(data: bytes, log_key: str, *, now: int | None = None) -> dict[str, Any]:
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
        manifest_keys = {
            "format",
            "logId",
            "mode",
            "origin",
            "checkpoint",
            "checkpointSize",
            "checkpointRoot",
            "verifierKey",
            "consistency",
            "files",
            "from",
            "to",
        }
        manifest = _object(
            strict_json_loads(raw_manifest.decode("utf-8"), allow_floats=True), manifest_keys, "manifest"
        )
        log_id = manifest["logId"]
        if (
            manifest["format"] != "driped-audit-export-v2"
            or not isinstance(log_id, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,62}", log_id)
            or manifest["origin"] != AUDIT_PREFIX + log_id
            or manifest["mode"] not in {"hosted", "commit"}
            or manifest["verifierKey"] != log_key
            or not isinstance(manifest["checkpoint"], str)
            or type(manifest["checkpointSize"]) is not int
            or not 0 <= manifest["checkpointSize"] <= MAX_CHECKPOINT_ENTRIES
            or not isinstance(manifest["checkpointRoot"], str)
            or (manifest["from"] is not None and (type(manifest["from"]) is not int or manifest["from"] < 0))
            or (manifest["to"] is not None and (type(manifest["to"]) is not int or manifest["to"] < 0))
            or (
                type(manifest["from"]) is int
                and type(manifest["to"]) is int
                and manifest["from"] > manifest["to"]
            )
        ):
            raise ValueError("manifest fields invalid")
        timestamp = now if now is not None else 1_900_000_000
        checkpoint, _ = _verify_checkpoint(manifest["checkpoint"], log_key, [], 0, timestamp)
        if (
            checkpoint["origin"] != manifest["origin"]
            or checkpoint["size"] != manifest["checkpointSize"]
            or _b64decode(manifest["checkpointRoot"]) != checkpoint["root"]
        ):
            raise ValueError("checkpoint mismatch")

        declared = manifest["files"]
        if not isinstance(declared, dict):
            raise ValueError("manifest file hashes invalid")
        expected_paths = sorted(declared)
        if any(
            path not in {"VERIFY.md", "entries.jsonl"}
            and re.fullmatch(r"parts/part-[0-9]+\.jsonl", path) is None
            for path in expected_paths
        ):
            raise ValueError("manifest contains an unsupported file path")
        actual_paths = sorted(path for path in files if path != "manifest.json")
        if expected_paths != actual_paths:
            raise ValueError("manifest file set mismatch")
        for path, expected in declared.items():
            if (
                not isinstance(expected, str)
                or not re.fullmatch(r"[0-9a-f]{64}", expected)
                or hashlib.sha256(files[path]).hexdigest() != expected
            ):
                raise ValueError("file hash mismatch")
        if files.get("VERIFY.md") is None or files.get("entries.jsonl") is None:
            raise ValueError("verification files missing")

        part_names = sorted(
            (path for path in files if re.fullmatch(r"parts/part-[0-9]+\.jsonl", path)),
            key=lambda path: int(re.search(r"[0-9]+", path).group(0)),  # type: ignore[union-attr]
        )
        if part_names != [f"parts/part-{index}.jsonl" for index in range(len(part_names))]:
            raise ValueError("export part sequence invalid")
        event_records: list[dict[str, Any]] = []
        event_indexes: set[int] = set()
        previous_index = -1
        for path in part_names:
            records = _lines(files[path], "event part")
            if len(records) > 400:
                raise ValueError("export part exceeds its event limit")
            for value in records:
                hosted = manifest["mode"] == "hosted"
                erased = (
                    hosted
                    and isinstance(value, dict)
                    and set(value) == {"index", "erased"}
                    and value["erased"] is True
                )
                record = value if erased else _object(
                    value, {"index", "event", "salt"} if hosted else {"index"}, "event"
                )
                index = record["index"]
                if (
                    type(index) is not int
                    or index <= previous_index
                    or index < 0
                    or index >= checkpoint["size"]
                ):
                    raise ValueError("event index invalid")
                previous_index = index
                event_indexes.add(index)
                event_records.append(record)
                if len(event_records) > MAX_AUDIT_EVENTS:
                    raise ValueError("export event count exceeds its limit")

        entries = _lines(files["entries.jsonl"], "entries")
        if len(entries) != checkpoint["size"]:
            raise ValueError("checkpoint entry count mismatch")
        stack: list[bytes | None] = []
        commitments: dict[int, str] = {}
        from_seconds = manifest["from"] // 1000 if manifest["from"] is not None else 0
        to_seconds = manifest["to"] // 1000 if manifest["to"] is not None else MAX_SAFE_INTEGER
        erased_event_count = 0
        for index, value in enumerate(entries):
            entry = _object(value, {"index", "t", "c"}, "checkpoint entry")
            if (
                type(entry["index"]) is not int
                or entry["index"] != index
                or type(entry["t"]) is not int
                or not 0 <= entry["t"] <= MAX_SAFE_INTEGER
                or not isinstance(entry["c"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["c"])
            ):
                raise ValueError("checkpoint entry line invalid")
            in_range = from_seconds <= entry["t"] <= to_seconds
            if in_range != (index in event_indexes):
                raise ValueError("export events do not cover the requested range")
            if index in event_indexes:
                commitments[index] = entry["c"]
            encoded = jcs(
                {"v": 1, "kind": "audit.event", "t": entry["t"], "c": entry["c"]},
                allow_floats=True,
            )
            _append_leaf(stack, encoded)
        if _root(stack) != checkpoint["root"]:
            raise ValueError("entries do not match checkpoint root")

        consistency = _object(manifest["consistency"], {"fromSize", "proof"}, "consistency")
        if type(consistency["fromSize"]) is not int or consistency["fromSize"] != 0:
            raise ValueError("consistency start invalid")
        if not isinstance(consistency["proof"], list):
            raise ValueError("consistency proof invalid")
        proof = [_b64decode(item) for item in consistency["proof"]]
        if not _verify_consistency(
            0,
            checkpoint["size"],
            hashlib.sha256(b"").digest(),
            checkpoint["root"],
            proof,
        ):
            raise ValueError("consistency proof mismatch")

        for record in event_records:
            index = record["index"]
            commitment = commitments.get(index)
            if commitment is None:
                raise ValueError("event has no checkpoint entry")
            if manifest["mode"] == "hosted":
                if record.get("erased") is True:
                    erased_event_count += 1
                    continue
                event = record["event"]
                salt = record["salt"]
                if (
                    not isinstance(event, dict)
                    or type(event.get("ts")) is not int
                    or not 0 <= event["ts"] <= MAX_SAFE_INTEGER
                    or not isinstance(salt, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", salt)
                    or hashlib.sha256(bytes.fromhex(salt) + jcs(event, allow_floats=True)).hexdigest()
                    != commitment
                    or entries[index]["t"] != event["ts"] // 1000
                ):
                    raise ValueError("hosted event commitment mismatch")
        return {
            "ok": True,
            "eventCount": len(event_records),
            "erasedEventCount": erased_event_count,
            "checkpointSize": checkpoint["size"],
            "errors": [],
        }
    except (ValueError, TypeError, KeyError, UnicodeError, OSError, zipfile.BadZipFile) as exc:
        return {
            "ok": False,
            "eventCount": 0,
            "erasedEventCount": 0,
            "checkpointSize": 0,
            "errors": [str(exc)],
        }
