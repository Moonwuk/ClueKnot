"""Local ClueKnot diagnostics shared with the original moonmcp command."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import __version__


def add_commands(sub: argparse._SubParsersAction) -> None:
    ci = sub.add_parser("ci-status", help="Evaluate a local ClueKnot CI snapshot from JSON stdin.")
    ci.set_defaults(diagnostic=_ci_status)
    config = sub.add_parser("validate-config", help="Check configuration without opening the journal.")
    config.set_defaults(diagnostic=_validate)
    doctor = sub.add_parser("doctor", help="Identify the installation and compare observed builds.")
    doctor.add_argument("--checkout", action="append", type=Path, default=[])
    doctor.add_argument("--running-fingerprint", help="Fingerprint from the running MCP server.")
    doctor.add_argument("--history", type=Path, help="Local JSON file in a private directory.")
    doctor.add_argument("--record", action="store_true", help="Record the observed build in --history.")
    doctor.set_defaults(diagnostic=_doctor, doctor_parser=doctor)


def _ci_status(args: argparse.Namespace) -> int:
    import sys

    from .ci_status import MAX_BYTES, evaluate

    result = evaluate(sys.stdin.buffer.read(MAX_BYTES + 1))
    print(json.dumps(result, indent=2))
    return {"passed": 0, "failed": 1, "unknown": 2}[result["result"]]


def _validate(args: argparse.Namespace) -> int:
    from .config import validate_config

    validation = validate_config()
    print(json.dumps(validation, indent=2))
    return 0 if validation["ok"] else 2


def _doctor(args: argparse.Namespace) -> int:
    from .doctor import run

    if args.record and args.history is None:
        args.doctor_parser.error("--record requires --history")
    return run(args)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clueknot",
        description="Local installation diagnostics for ClueKnot (formerly MoonMCP).",
    )
    parser.add_argument("--version", action="version", version=f"ClueKnot {__version__}")
    add_commands(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(argv)
    if args.cmd is None:
        parser.print_help()
        return 0
    return args.diagnostic(args)
