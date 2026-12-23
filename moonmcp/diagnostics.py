"""Local ClueKnot diagnostics shared with the original moonmcp command."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import __version__


def add_commands(sub: argparse._SubParsersAction) -> None:
    dashboard = sub.add_parser("dashboard", help="Local journal dashboard on 127.0.0.1.")
    dashboard.add_argument("--demo", action="store_true", help="Disposable synthetic journal.")
    dashboard.add_argument("--port", type=int, default=0, help="Local port, default automatic.")
    dashboard.set_defaults(diagnostic=_dashboard)
    ci = sub.add_parser("ci-status", help="Evaluate a local ClueKnot CI snapshot from JSON stdin.")
    ci.set_defaults(diagnostic=_ci_status)
    config = sub.add_parser("validate-config", help="Check configuration without opening the journal.")
    config.add_argument("--file", type=Path, help="Check a TOML draft only. Never apply it.")
    config.set_defaults(diagnostic=_validate)
    draft = sub.add_parser("config-init", help="Create a private commented TOML draft without overwriting.")
    draft.add_argument("file", type=Path, nargs="?", default=Path("clueknot.toml"))
    draft.add_argument("--from-current", action="store_true", help="Migrate supported legacy settings.")
    draft.set_defaults(diagnostic=_init)
    doctor = sub.add_parser("doctor", help="Identify the installation and compare observed builds.")
    doctor.add_argument("--checkout", action="append", type=Path, default=[])
    doctor.add_argument("--running-fingerprint", help="Fingerprint from the running MCP server.")
    doctor.add_argument("--history", type=Path, help="Local JSON file in a private directory.")
    doctor.add_argument("--record", action="store_true", help="Record the observed build in --history.")
    doctor.set_defaults(diagnostic=_doctor, doctor_parser=doctor)


def _dashboard(args: argparse.Namespace) -> int:
    from .dashboard import main

    return main(args)


def _ci_status(args: argparse.Namespace) -> int:
    import sys

    from .ci_status import MAX_BYTES, evaluate

    result = evaluate(sys.stdin.buffer.read(MAX_BYTES + 1))
    print(json.dumps(result, indent=2))
    return {"passed": 0, "failed": 1, "unknown": 2}[result["result"]]


def _validate(args: argparse.Namespace) -> int:
    from .config import validate_config
    from .config_draft import check_draft
    from .owner_config import ConfigError, configured

    try:
        if args.file is not None:
            check_draft(args.file)
            validation = {"ok": True, "source": "draft", "invalid": [], "warnings": []}
        else:
            with configured() as snapshot:
                validation = validate_config()
                validation["source"] = "clueknot.toml" if snapshot else "legacy"
    except (OSError, ConfigError) as exc:
        error = str(exc) if isinstance(exc, ConfigError) else "file_error"
        validation = {"ok": False, "invalid": [error], "warnings": [],
                      "source": "draft" if args.file is not None else "clueknot.toml"}
    print(json.dumps(validation, indent=2))
    return 0 if validation["ok"] else 2


def _init(args: argparse.Namespace) -> int:
    from .config_draft import create_draft
    from .owner_config import ConfigError

    try:
        create_draft(args.file, migrate=args.from_current)
    except (OSError, ConfigError) as exc:
        error = str(exc) if isinstance(exc, ConfigError) else "file_error"
        print(json.dumps({"ok": False, "error": "file_exists" if isinstance(exc, FileExistsError) else error}))
        return 2
    print(json.dumps({"ok": True, "source": "draft", "installed": False}))
    return 0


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
