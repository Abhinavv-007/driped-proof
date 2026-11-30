from __future__ import annotations

import base64
import concurrent.futures
import copy
import email.utils
import hashlib
import json
import random
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote

from driped_verify.audit import verify_audit_receipt
from driped_verify.ballot import jcs

MAX_BATCH_SIZE = 100
MAX_BATCH_BYTES = 900 * 1024
MAX_SAFE_INTEGER = 2**53 - 1
EVENT_KEYS = {"id", "actor", "action", "resource", "ts", "subject", "source", "seq", "meta"}
UUID_V4 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
    re.IGNORECASE,
)


class BufferFullError(RuntimeError):
    pass


class _PermanentRequestError(RuntimeError):
    pass


def _api_key_valid(value: str) -> bool:
    match = re.fullmatch(r"drp_(live|test)_([0-9abcdefghjkmnpqrstvwxyz]{26})_([0-9abcdefghjkmnpqrstvwxyz]{6})", value)
    if not match:
        return False
    alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
    digest = hashlib.sha256(f"drp_{match.group(1)}_{match.group(2)}".encode()).digest()
    bits = 0
    accumulator = 0
    result = ""
    for byte in digest:
        accumulator = (accumulator << 8) | byte
        bits += 8
        while bits >= 5 and len(result) < 6:
            bits -= 5
            result += alphabet[(accumulator >> bits) & 31]
    return result == match.group(3)


def _valid_string(value: Any, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value.encode("utf-16-le")) // 2 <= maximum
    )


def _contains_unsafe_integer(value: Any) -> bool:
    pending = [value]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if isinstance(current, bool):
            continue
        if isinstance(current, int):
            if not -MAX_SAFE_INTEGER <= current <= MAX_SAFE_INTEGER:
                return True
        elif isinstance(current, dict):
            identity = id(current)
            if identity in seen:
                continue
            seen.add(identity)
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, (list, tuple)):
            identity = id(current)
            if identity in seen:
                continue
            seen.add(identity)
            pending.extend(current)
    return False


def _validate_event(event: Any) -> None:
    if not isinstance(event, dict) or set(event) - EVENT_KEYS:
        raise ValueError("Invalid Audit event")
    if (
        not _valid_string(event.get("actor"), 256)
        or not _valid_string(event.get("action"), 128)
        or not _valid_string(event.get("resource"), 512)
    ):
        raise ValueError("Invalid Audit event")
    timestamp = event.get("ts")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or not 0 <= timestamp <= MAX_SAFE_INTEGER
    ):
        raise ValueError("Invalid Audit event")
    for key, maximum in (("subject", 256), ("source", 64)):
        if key in event and not _valid_string(event[key], maximum):
            raise ValueError("Invalid Audit event")
    if "seq" in event:
        sequence = event["seq"]
        if (
            isinstance(sequence, bool)
            or not isinstance(sequence, int)
            or not 0 <= sequence <= MAX_SAFE_INTEGER
        ):
            raise ValueError("Invalid Audit event")
    if "id" in event and (
        not isinstance(event["id"], str) or UUID_V4.fullmatch(event["id"]) is None
    ):
        raise ValueError("Invalid Audit event")
    if "meta" in event:
        metadata = event["meta"]
        if (
            not isinstance(metadata, dict)
            or len(jcs(metadata, allow_floats=True)) > 8192
        ):
            raise ValueError("Invalid Audit event")


@dataclass
class AuditHandle:
    id: str
    _client: "AuditClient"
    _event: dict[str, Any]
    _commitment: str | None
    _appended: concurrent.futures.Future[None]

    def final(self, timeout: float | None = None) -> dict[str, Any]:
        deadline = None if timeout is None else time.monotonic() + timeout

        def remaining() -> float | None:
            return None if deadline is None else max(0, deadline - time.monotonic())

        self._client.flush(timeout=remaining())
        self._appended.result(timeout=remaining())
        return self._client._receipt(self.id, self._commitment, remaining())


class AuditClient:
    def __init__(
        self,
        *,
        api_key: str,
        log: str,
        mode: str,
        base_url: str = "https://audit-api.abhnv.in",
        source: str | None = None,
        heartbeat_seconds: int = 300,
        max_buffer: int = 10_000,
        on_commit: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[Exception], None] | None = None,
        opener: Any = urllib.request.urlopen,
        random_value: Callable[[], float] = random.random,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not _api_key_valid(api_key):
            raise ValueError("Invalid Driped Audit API key")
        if mode not in ("hosted", "commit"):
            raise ValueError("mode must be hosted or commit")
        if not 1 <= max_buffer or not 1 <= heartbeat_seconds:
            raise ValueError("buffer and heartbeat limits must be positive")
        self._api_key = api_key
        self._log = log
        self._mode = mode
        self._base = base_url.rstrip("/")
        self._source = source
        self._max = max_buffer
        self._on_commit = on_commit
        self._on_error = on_error
        self._opener = opener
        self._random = random_value
        self._sleep = sleep
        self._condition = threading.Condition()
        self._buffer: list[AuditHandle] = []
        self._active_batch: list[AuditHandle] = []
        self._in_flight = 0
        self._pending_count = 0
        self._flush_at: float | None = None
        self._flush_requested = False
        self._sequence = 0
        self._closed = False
        self._stop = False
        self._heartbeat_seconds = heartbeat_seconds
        self._thread = threading.Thread(target=self._run, name="driped-audit-flush", daemon=True)
        self._thread.start()
        if source is not None:
            self.log({
                "actor": "driped-audit-sdk",
                "action": "audit.heartbeat",
                "resource": source,
                "ts": int(time.time() * 1000),
            })

    def log(self, event: dict[str, Any]) -> AuditHandle:
        with self._condition:
            if self._closed:
                raise RuntimeError("Driped Audit client is closed")
            if self._pending_count >= self._max:
                raise BufferFullError("Driped Audit buffer is full")
            if not isinstance(event, dict):
                raise ValueError("Invalid Audit event")
            event_id = event["id"] if "id" in event else str(uuid.uuid4())
            normalized = dict(event)
            normalized["id"] = event_id
            next_sequence = self._sequence + 1 if self._source is not None else None
            if self._source is not None:
                normalized["source"] = self._source
                normalized["seq"] = next_sequence
            try:
                normalized = copy.deepcopy(normalized)
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError("Invalid Audit event") from error
            if "meta" in normalized and _contains_unsafe_integer(normalized["meta"]):
                raise ValueError(
                    "integer exceeds the JSON safe range; send large identifiers as strings"
                )
            try:
                normalized = json.loads(jcs(normalized, allow_floats=True))
                _validate_event(normalized)
            except (TypeError, ValueError, OverflowError) as error:
                raise ValueError("Invalid Audit event") from error
            commitment = None
            if self._mode == "commit":
                salt = secrets.token_bytes(32)
                commitment = hashlib.sha256(
                    salt + jcs(normalized, allow_floats=True)
                ).hexdigest()
                if re.fullmatch(r"[0-9a-f]{64}", commitment) is None:
                    raise ValueError("Invalid Audit commitment")
                if self._on_commit is not None:
                    self._on_commit({
                        "event": normalized,
                        "salt": salt,
                        "c": commitment,
                        "id": event_id,
                    })
            if next_sequence is not None:
                self._sequence = next_sequence
            future: concurrent.futures.Future[None] = concurrent.futures.Future()
            handle = AuditHandle(event_id, self, normalized, commitment, future)
            if not self._buffer:
                self._flush_at = time.monotonic() + 1
            self._buffer.append(handle)
            self._pending_count += 1
            self._condition.notify_all()
            return handle

    def _request(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        timeout: float = 30,
    ) -> tuple[int, dict[str, str], bytes]:
        request = urllib.request.Request(
            url,
            data=body,
            method=method,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                **({"Content-Type": "application/json"} if body is not None else {}),
            },
        )
        try:
            with self._opener(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as error:
            return error.code, dict(error.headers), error.read()

    def _append(self, batch: list[AuditHandle]) -> None:
        body = self._serialize_batch(batch)
        url = f"{self._base}/v1/logs/{quote(self._log, safe='')}/events"
        last: Exception = RuntimeError("append failed")
        for attempt in range(6):
            try:
                status, headers, _ = self._request(url, method="POST", body=body)
                if status == 202:
                    return
                if status != 429 and status < 500:
                    raise _PermanentRequestError(f"append failed with status {status}")
                retry_after = headers.get("Retry-After")
                if retry_after and retry_after.replace(".", "", 1).isdigit():
                    wait = min(float(retry_after), 60)
                elif retry_after:
                    try:
                        target = email.utils.parsedate_to_datetime(retry_after).timestamp()
                        wait = max(0.0, min(60.0, target - time.time()))
                    except (TypeError, ValueError, OverflowError):
                        wait = self._random() * min(30, 0.25 * 2**attempt)
                else:
                    wait = self._random() * min(30, 0.25 * 2**attempt)
                last = RuntimeError(f"append failed with status {status}")
            except _PermanentRequestError:
                raise
            except Exception as error:
                last = error
                wait = self._random() * min(30, 0.25 * 2**attempt)
            if attempt < 5:
                self._sleep(wait)
        raise last

    def _serialize_batch(self, batch: list[AuditHandle]) -> bytes:
        if self._mode == "hosted":
            events = [item._event for item in batch]
        else:
            events = [{
                "id": item.id,
                "c": item._commitment,
                "t": item._event["ts"],
                **({"source": item._event["source"]} if "source" in item._event else {}),
                **({"seq": item._event["seq"]} if "seq" in item._event else {}),
            } for item in batch]
        return json.dumps({"events": events}, separators=(",", ":"), ensure_ascii=False).encode()

    def _report_error(self, error: Exception) -> None:
        if self._on_error is not None:
            try:
                self._on_error(error)
            except Exception:
                pass

    def _run(self) -> None:
        heartbeat_at = time.monotonic() + self._heartbeat_seconds
        while True:
            batch: list[AuditHandle] = []
            oversized: list[AuditHandle] = []
            try:
                with self._condition:
                    while True:
                        current = time.monotonic()
                        run_heartbeat = self._source is not None and current >= heartbeat_at
                        should_flush = bool(self._buffer) and (
                            self._flush_requested
                            or len(self._buffer) >= MAX_BATCH_SIZE
                            or (self._flush_at is not None and current >= self._flush_at)
                            or self._stop
                        )
                        if should_flush or run_heartbeat or (self._stop and not self._buffer):
                            break
                        deadlines = [current + 1]
                        if self._source is not None:
                            deadlines.append(heartbeat_at)
                        if self._buffer and self._flush_at is not None:
                            deadlines.append(self._flush_at)
                        self._condition.wait(timeout=max(0.01, min(deadlines) - current))
                    if self._stop and not self._buffer:
                        return
                    if run_heartbeat:
                        heartbeat_at = time.monotonic() + self._heartbeat_seconds
                    if should_flush:
                        while self._buffer and len(batch) < MAX_BATCH_SIZE:
                            candidate = self._buffer[0]
                            if len(self._serialize_batch([*batch, candidate])) > MAX_BATCH_BYTES:
                                if batch:
                                    break
                                oversized.append(self._buffer.pop(0))
                                continue
                            batch.append(self._buffer.pop(0))
                        self._active_batch = batch
                        self._in_flight += int(bool(batch))
                        self._flush_requested = bool(self._buffer)
                        self._flush_at = time.monotonic() + 1 if self._buffer else None
                for item in oversized:
                    error = ValueError("Audit event exceeds the maximum request body size")
                    if not item._appended.done():
                        item._appended.set_exception(error)
                    self._report_error(error)
                if oversized:
                    with self._condition:
                        self._pending_count -= len(oversized)
                        self._condition.notify_all()
                    oversized.clear()
                if batch:
                    try:
                        self._append(batch)
                    except Exception as error:
                        for item in batch:
                            if not item._appended.done():
                                item._appended.set_exception(error)
                        self._report_error(error)
                    else:
                        for item in batch:
                            if not item._appended.done():
                                item._appended.set_result(None)
                    finally:
                        with self._condition:
                            self._in_flight -= 1
                            self._pending_count -= len(batch)
                            self._active_batch = []
                            self._condition.notify_all()
                if run_heartbeat and not self._stop:
                    try:
                        self.log({
                            "actor": "driped-audit-sdk",
                            "action": "audit.heartbeat",
                            "resource": self._source,
                            "ts": int(time.time() * 1000),
                        })
                    except Exception as error:
                        self._report_error(error)
            except Exception as error:
                self._report_error(error)
                with self._condition:
                    stranded = [*self._active_batch, *oversized, *self._buffer]
                    self._active_batch = []
                    self._buffer.clear()
                    self._pending_count = 0
                    self._in_flight = 0
                    self._flush_requested = False
                    self._flush_at = None
                    self._condition.notify_all()
                for item in stranded:
                    if not item._appended.done():
                        item._appended.set_exception(error)

    def flush(self, timeout: float | None = None) -> None:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            self._flush_requested = True
            self._condition.notify_all()
            while self._buffer or self._in_flight:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError("Audit flush did not finish before timeout")
                self._condition.wait(timeout=0.05 if remaining is None else min(0.05, remaining))

    def _receipt(
        self,
        event_id: str,
        commitment: str | None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        deadline = None if timeout is None else time.monotonic() + timeout
        prefix = f"{self._base}/v1/logs/{quote(self._log, safe='')}"
        request_timeout = 30 if deadline is None else max(0.1, min(30, deadline - time.monotonic()))
        status, _, body = self._request(f"{prefix}/key", timeout=request_timeout)
        if status != 200:
            raise RuntimeError(f"log key lookup failed: {status}")
        key = json.loads(body)
        for attempt in range(100_000):
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Audit receipt did not arrive before timeout")
            request_timeout = 30 if deadline is None else max(0.1, min(30, deadline - time.monotonic()))
            status, _, body = self._request(
                f"{prefix}/events/{quote(event_id, safe='')}/receipt",
                timeout=request_timeout,
            )
            if status == 202:
                self._sleep(min(30, 0.25 * 2**min(attempt, 7)))
                continue
            if status != 200:
                raise RuntimeError(f"receipt lookup failed: {status}")
            receipt = json.loads(body)
            if not verify_audit_receipt(
                receipt,
                key["key"],
                expected_origin=key["origin"],
                expected_commitment=commitment,
            ):
                raise RuntimeError("receipt verification failed")
            return receipt
        raise RuntimeError("receipt polling limit exceeded")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with self._condition:
            self._stop = True
            self._condition.notify_all()
        self._thread.join()

    def __enter__(self) -> "AuditClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
