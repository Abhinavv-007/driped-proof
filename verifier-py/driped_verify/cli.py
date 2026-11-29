from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .ballot import strict_json_loads, verify_election_bundle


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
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
