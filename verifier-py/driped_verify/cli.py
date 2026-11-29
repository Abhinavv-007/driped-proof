from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from .ballot import strict_json_loads, verify_election_bundle
from .rights import MAX_ARCHIVE_SIZE, verify_board_pack
from .audit import MAX_AUDIT_ARCHIVE_SIZE, verify_audit_bundle


def _nonnegative_int(value: str) -> int:
    try:
        result = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if result < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m driped_verify")
    commands = parser.add_subparsers(dest="command", required=True)
    ballot = commands.add_parser("ballot")
    ballot.add_argument("file", help="local election bundle JSON file or - for stdin")
    ballot.add_argument("--log-key", required=True)
    ballot.add_argument("--witness-key", action="append", default=[])
    ballot.add_argument("--min-cosigners", type=_nonnegative_int, default=0)
    rights = commands.add_parser("rights")
    rights.add_argument("file", help="local Board-pack ZIP file")
    rights.add_argument("--log-key", required=True)
    audit = commands.add_parser("audit")
    audit.add_argument("file", help="local Audit export ZIP file")
    audit.add_argument("--log-key", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "rights":
            if os.stat(args.file).st_size > MAX_ARCHIVE_SIZE:
                raise ValueError("Rights Board pack exceeds the size limit")
            pack = Path(args.file).read_bytes()
            report = verify_board_pack(pack, args.log_key)
            print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
            return 0 if report["ok"] else 1
        if args.command == "audit":
            if os.stat(args.file).st_size > MAX_AUDIT_ARCHIVE_SIZE:
                raise ValueError("Audit bundle exceeds the size limit")
            report = verify_audit_bundle(Path(args.file).read_bytes(), args.log_key)
            print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
            return 0 if report["ok"] else 1
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        bundle = strict_json_loads(text)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    report = verify_election_bundle(
        bundle,
        args.log_key,
        args.witness_key,
        args.min_cosigners,
    )
    print(json.dumps(report, ensure_ascii=False, separators=(",", ":")))
    return 0 if report["ok"] else 1
