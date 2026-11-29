import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from driped_audit import AuditClient, BufferFullError
from driped_verify.ballot import jcs, strict_json_loads


def _base32(data: bytes, length: int) -> str:
    alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
    accumulator = 0
    bits = 0
    result = ""
    for byte in data:
        accumulator = (accumulator << 8) | byte
        bits += 8
        while bits >= 5 and len(result) < length:
            bits -= 5
            result += alphabet[(accumulator >> bits) & 31]
    return result[:length]


def _api_key() -> str:
    prefix = "drp_live_"
    body = "0123456789abcdefghjkmnpqrs"
    checksum = _base32(hashlib.sha256(f"{prefix}{body}".encode()).digest(), 6)
    return f"{prefix}{body}_{checksum}"


def test_flush_posts_buffered_events_to_local_server():
    seen: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["content-length"])
            seen.append(json.loads(self.rfile.read(length)))
            self.send_response(202)
            self.end_headers()
            self.wfile.write(b'{"ids":[]}')

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="hosted",
        base_url=f"http://127.0.0.1:{server.server_port}",
    )
    item = client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1000})
    client.flush()
    assert item._appended.result(timeout=2) is None
    client.close()
    server.shutdown()
    thread.join()
    assert seen[0]["events"][0]["action"] == "read"
    assert seen[0]["events"][0]["id"] == item.id


def test_flush_never_sends_more_than_100_events_per_request():
    seen: list[dict] = []
    seen_sizes: list[int] = []

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(request, **_kwargs):
        seen_sizes.append(len(request.data))
        seen.append(json.loads(request.data))
        return Response()

    client = AuditClient(
        api_key=_api_key(), log="test-log-1234", mode="hosted", opener=opener
    )
    for index in range(201):
        client.log(
            {"actor": "app", "action": "read", "resource": "/items", "ts": index}
        )
    client.flush()
    client.close()
    assert all(len(batch["events"]) <= 100 for batch in seen)
    assert all(size <= 900 * 1024 for size in seen_sizes)
    assert sum(len(batch["events"]) for batch in seen) == 201


def test_log_rejects_invalid_events_immediately_and_keeps_buffer_usable():
    for mode in ("hosted", "commit"):
        sent: list[dict] = []

        class Response:
            status = 202
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return b"{}"

        def opener(request, **_kwargs):
            sent.append(json.loads(request.data))
            return Response()

        client = AuditClient(
            api_key=_api_key(),
            log="test-log-1234",
            mode=mode,
            opener=opener,
        )
        valid = {"actor": "app", "action": "read", "resource": "/items", "ts": 1}
        invalid_events = [
            {"ts": 1.5},
            {"seq": 1.5},
            {"seq": True},
            {"actor": "a" * 257},
        ]
        try:
            for invalid in invalid_events:
                try:
                    client.log({**valid, **invalid})
                except ValueError:
                    pass
                else:
                    raise AssertionError("expected invalid Audit event to be rejected")
            handle = client.log(valid)
            client.flush()
            assert len(sent) == 1
            submitted = sent[0]["events"][0]
            if mode == "hosted":
                assert submitted["ts"] == 1
            else:
                assert submitted["t"] == 1
                assert len(submitted["c"]) == 64
                assert all(char in "0123456789abcdef" for char in submitted["c"])
            assert submitted["id"] == handle.id
        finally:
            client.close()


def test_log_rejects_unsafe_metadata_integers_and_delivers_safe_events():
    for mode in ("hosted", "commit"):
        sent: list[dict] = []
        notices: list[dict] = []

        class Response:
            status = 202
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self):
                return b"{}"

        def opener(request, **_kwargs):
            sent.append(json.loads(request.data))
            return Response()

        client = AuditClient(
            api_key=_api_key(),
            log="test-log-1234",
            mode=mode,
            on_commit=notices.append,
            opener=opener,
        )
        base_event = {
            "actor": "app",
            "action": "read",
            "resource": "/items",
            "ts": 1,
        }
        try:
            try:
                client.log({
                    **base_event,
                    "meta": {"nested": [{"identifier": 2**53}]},
                })
            except ValueError as error:
                assert str(error) == (
                    "integer exceeds the JSON safe range; send large identifiers as strings"
                )
            else:
                raise AssertionError("expected unsafe metadata integer to be rejected")

            handle = client.log({
                **base_event,
                "meta": {"nested": [{"identifier": 2**53 - 1}]},
            })
            client.flush()
            assert len(sent) == 1
            if mode == "hosted":
                assert sent[0]["events"][0]["meta"]["nested"][0]["identifier"] == 2**53 - 1
            else:
                assert len(notices) == 1
                assert (
                    notices[0]["event"]["meta"]["nested"][0]["identifier"]
                    == 2**53 - 1
                )
                assert sent[0]["events"][0]["c"] == notices[0]["c"]
            assert sent[0]["events"][0]["id"] == handle.id
        finally:
            client.close()


def test_oversized_metadata_is_rejected_without_blocking_later_events():
    seen: list[dict] = []
    errors: list[Exception] = []

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(request, **_kwargs):
        assert len(request.data) <= 900 * 1024
        seen.append(json.loads(request.data))
        return Response()

    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="hosted",
        opener=opener,
        on_error=errors.append,
    )
    try:
        client.log({
            "actor": "app",
            "action": "read",
            "resource": "/items",
            "ts": 1,
            "meta": {"body": "x" * 8192},
        })
    except ValueError:
        pass
    else:
        raise AssertionError("expected oversized metadata to be rejected")
    accepted = client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 2})
    client.flush()
    assert accepted._appended.result(timeout=2) is None
    assert len(seen) == 1
    assert seen[0]["events"][0]["ts"] == 2
    assert errors == []
    client.close()


def test_log_snapshots_nested_metadata_before_mutation():
    seen: list[dict] = []

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(request, **_kwargs):
        seen.append(json.loads(request.data))
        return Response()

    client = AuditClient(api_key=_api_key(), log="test-log-1234", mode="hosted", opener=opener)
    meta = {"nested": {"value": "before"}, "ratio": 1.5e-6}
    client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1, "meta": meta})
    meta["nested"]["value"] = "after"
    client.flush()
    client.close()
    assert seen[0]["events"][0]["meta"] == {
        "nested": {"value": "before"},
        "ratio": 1.5e-6,
    }


def test_log_rejects_unencodable_unicode_immediately():
    client = AuditClient(api_key=_api_key(), log="test-log-1234", mode="hosted")
    try:
        client.log({
            "actor": "app",
            "action": "read",
            "resource": "\ud800",
            "ts": 1,
        })
    except ValueError:
        pass
    else:
        raise AssertionError("expected JCS to reject a lone surrogate")
    client.close()


def test_flush_worker_reports_unexpected_errors_and_keeps_running():
    errors: list[Exception] = []
    sent: list[dict] = []

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(request, **_kwargs):
        sent.append(json.loads(request.data))
        return Response()

    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="hosted",
        opener=opener,
        on_error=errors.append,
    )
    original = client._serialize_batch
    failures = 1

    def fail_once(batch):
        nonlocal failures
        if failures:
            failures -= 1
            raise RuntimeError("serialization failed")
        return original(batch)

    client._serialize_batch = fail_once
    first = client.log({"actor": "app", "action": "read", "resource": "/one", "ts": 1})
    client.flush(timeout=2)
    try:
        first._appended.result(timeout=2)
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected the first append to fail")
    assert errors and str(errors[0]) == "serialization failed"
    assert client._thread.is_alive()
    second = client.log({"actor": "app", "action": "read", "resource": "/two", "ts": 2})
    client.flush(timeout=2)
    assert second._appended.result(timeout=2) is None
    assert len(sent) == 1
    client.close()


def test_flush_waits_for_threshold_or_one_second_before_sending():
    started = threading.Event()

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(*_args, **_kwargs):
        started.set()
        return Response()

    client = AuditClient(api_key=_api_key(), log="test-log-1234", mode="hosted", opener=opener)
    item = client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1000})
    assert not started.wait(timeout=0.05)
    client.flush()
    assert started.is_set()
    assert item._appended.result(timeout=2) is None
    client.close()


def test_commit_mode_calls_on_commit_and_full_buffer_raises():
    notices: list[dict] = []
    started = threading.Event()
    release = threading.Event()

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b'{"ids":[]}'

    def opener(*_args, **_kwargs):
        started.set()
        release.wait(timeout=2)
        return Response()

    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="commit",
        max_buffer=1,
        on_commit=notices.append,
        opener=opener,
        sleep=lambda _seconds: None,
    )
    first = client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1000})
    assert len(notices) == 1
    assert len(notices[0]["salt"]) == 32
    assert started.wait(timeout=2)
    try:
        client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1001})
    except BufferFullError:
        pass
    else:
        raise AssertionError("expected BufferFullError")
    release.set()
    client.close()
    assert first.id == notices[0]["id"]


def test_commit_mode_round_trips_metadata_in_jcs():
    notices: list[dict] = []
    sent: list[dict] = []

    class Response:
        status = 202
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return b"{}"

    def opener(request, **_kwargs):
        sent.append(json.loads(request.data))
        return Response()

    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="commit",
        on_commit=notices.append,
        opener=opener,
    )
    try:
        handle = client.log({
            "actor": "app",
            "action": "read",
            "resource": "/items",
            "ts": 1000,
            "meta": {
                "wide": 2**53 - 1,
                "rounded": 1234567890123456,
            },
        })
        client.flush()
        notice = notices[0]
        canonical = jcs(notice["event"], allow_floats=True)
        round_trip = strict_json_loads(canonical.decode(), allow_floats=True)
        assert jcs(round_trip, allow_floats=True) == canonical
        assert notice["c"] == hashlib.sha256(notice["salt"] + canonical).hexdigest()
        assert sent[0]["events"][0]["c"] == notice["c"]
        assert sent[0]["events"][0]["id"] == handle.id
    finally:
        client.close()


def test_final_polls_and_verifies_the_receipt(monkeypatch):
    calls: list[str] = []
    origin = "proof.driped.in/audit/test-log-1234"
    receipt = {
        "v": 1,
        "origin": origin,
        "index": 0,
        "entry": "entry",
        "checkpoint": "checkpoint",
        "proof": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.path)
            self.send_response(202)
            self.end_headers()
            self.wfile.write(b'{"ids":[]}')

        def do_GET(self):
            calls.append(self.path)
            if self.path.endswith("/key"):
                body = json.dumps({"origin": origin, "key": "vkey-test"}).encode()
            else:
                body = json.dumps(receipt).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    monkeypatch.setattr(
        "driped_audit.client.verify_audit_receipt",
        lambda *_args, **_kwargs: True,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = AuditClient(
        api_key=_api_key(),
        log="test-log-1234",
        mode="hosted",
        base_url=f"http://127.0.0.1:{server.server_port}",
    )
    try:
        handle = client.log({"actor": "app", "action": "read", "resource": "/items", "ts": 1000})
        assert handle.final(timeout=2) == receipt
        assert calls == [
            "/v1/logs/test-log-1234/events",
            "/v1/logs/test-log-1234/key",
            f"/v1/logs/test-log-1234/events/{handle.id}/receipt",
        ]
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        thread.join()
