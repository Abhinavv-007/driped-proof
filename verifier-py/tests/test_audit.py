import json
import sys
from pathlib import Path

from driped_verify.audit import MAX_AUDIT_ARCHIVE_SIZE, verify_audit_bundle

ROOT = Path(__file__).parents[2]
VECTORS = ROOT / "spec" / "vectors"


def test_audit_vectors_verify_and_tampered_variants_fail():
    values = json.loads((VECTORS / "audit-vectors.json").read_text())
    for filename, event_count in (
        ("audit-hosted.zip", 2),
        ("audit-hosted-float.zip", 1),
        ("audit-commit-only.zip", 2),
        ("audit-export-snapshot.zip", 1),
    ):
        result = verify_audit_bundle((VECTORS / filename).read_bytes(), values["logKey"])
        assert result["ok"], result["errors"]
        assert result["eventCount"] == event_count
        assert result["erasedEventCount"] == 0
    for filename in (
        "audit-hosted-tampered-event.zip",
        "audit-hosted-tampered-dropped-event.zip",
        "audit-hosted-tampered-entry.zip",
        "audit-hosted-tampered-dropped-entry.zip",
        "audit-hosted-tampered-root.zip",
    ):
        assert not verify_audit_bundle((VECTORS / filename).read_bytes(), values["logKey"])["ok"]
    erased = verify_audit_bundle((VECTORS / "audit-hosted-erased.zip").read_bytes(), values["logKey"])
    assert erased["ok"]
    assert erased["erasedEventCount"] == 1


def test_1000_event_export_vector_verifies():
    values = json.loads((VECTORS / "audit-vectors.json").read_text())
    result = verify_audit_bundle(
        (VECTORS / "audit-1000-commit-only.zip").read_bytes(), values["logKey"]
    )
    assert result["ok"], result["errors"]
    assert result["eventCount"] == 1000


def test_cli_rejects_oversized_bundle_before_reading(monkeypatch, tmp_path, capsys):
    path = tmp_path / "oversized.zip"
    with path.open("wb") as file:
        file.truncate(MAX_AUDIT_ARCHIVE_SIZE + 1)
    monkeypatch.setattr(sys, "argv", ["driped-verify", "audit", str(path), "--log-key", "unused"])
    monkeypatch.setattr(
        Path,
        "read_bytes",
        lambda _self: (_ for _ in ()).throw(AssertionError("read attempted")),
    )
    from driped_verify.cli import main

    assert main() == 2
    assert "size limit" in capsys.readouterr().err.lower()
