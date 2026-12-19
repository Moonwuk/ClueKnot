"""``python -m moonmcp`` / ``moonmcp`` console entry point.

Besides serving over stdio (the default), this exposes two subcommands so a
**shell-based agent** (e.g. Strix's command-execution tool, a CI step, or any
tool without an MCP client) can drive MoonMCP's tools and get JSON back:

* ``moonmcp tools``            — list the exposed tools (respects MOONMCP_PROFILE).
* ``moonmcp call <tool> …``    — invoke one tool non-interactively, print JSON.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, sdk


def _coerce(v: str) -> object:
    """Best-effort scalar coercion for ``--arg k=v`` values."""

    import json

    low = v.strip().lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "none"):
        return None
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        pass
    if v[:1] in "[{":  # inline JSON list/object
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            pass
    return v


def _cmd_tools(as_json: bool) -> int:
    import json

    from .server import mcp

    tools = sorted(sdk.list_registered(mcp), key=lambda t: t.name)
    if as_json:
        print(json.dumps([{"name": t.name,
                           "description": " ".join((t.description or "").split())[:200]}
                          for t in tools], indent=2))
    else:
        for t in tools:
            first = " ".join((t.description or "").split())[:96]
            print(f"{t.name:28} {first}")
        print(f"\n{len(tools)} tools exposed.", file=sys.stderr)
    return 0


def _cmd_call(tool: str, json_args: str | None, kv_args: list[str], *,
              with_envelope: bool = False) -> int:
    import asyncio
    import json

    from pydantic import ValidationError

    from .outcomes import envelope, failure
    from .server import mcp

    def emit(value: object) -> None:
        print(json.dumps(envelope(value) if with_envelope else value, default=str, indent=2))

    registry = sdk.registered_tools(mcp)
    if tool not in registry:
        emit({"error": "unknown_tool",
              "detail": "Unknown tool (check MOONMCP_PROFILE)",
              "known": sorted(registry)})
        return 2

    kwargs: dict = {}
    if json_args:
        try:
            parsed = json.loads(json_args)
        except json.JSONDecodeError as exc:
            emit({"error": "bad_json", "detail": str(exc)})
            return 2
        if not isinstance(parsed, dict):
            emit({"error": "bad_json", "detail": "--json must be a JSON object"})
            return 2
        kwargs.update(parsed)
    for kv in kv_args:
        if "=" not in kv:
            emit({"error": "bad_arg", "detail": "Expected K=V."})
            return 2
        k, v = kv.split("=", 1)
        kwargs[k] = _coerce(v)

    try:
        result = asyncio.run(sdk.call_registered(mcp, tool, kwargs))
    except sdk.ToolError as exc:
        invalid = isinstance(exc.__cause__, (ValidationError, sdk.ArgumentError))
        emit({"error": "invalid_input" if invalid else "internal_error", "detail": sdk.rejection_detail(exc)})
        return 2 if invalid else 1
    except Exception:
        emit({"error": "internal_error", "detail": "Tool call failed."})
        return 1
    emit(result)
    return 1 if failure(result) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="moonmcp",
        description="MoonMCP — a scope-aware bug-bounty & reconnaissance MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"MoonMCP {__version__}")
    parser.add_argument(
        "--check", action="store_true",
        help="Print detected capabilities and exit (does not start the server).",
    )
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("validate-config", help="Check configuration without opening the journal.")
    p_tools = sub.add_parser("tools", help="List the exposed MCP tools (respects MOONMCP_PROFILE).")
    p_tools.add_argument("--json", action="store_true", help="Emit JSON.")
    p_call = sub.add_parser("call", help="Invoke one tool non-interactively and print JSON.")
    p_call.add_argument("--envelope", action="store_true",
                        help="Emit versioned execution status, error and original data.")
    p_call.add_argument("tool", help="Tool name (see `moonmcp tools`).")
    p_call.add_argument("--json", dest="json_args", metavar="OBJ",
                        help="JSON object of arguments, e.g. '{\"target\":\"x\"}'.")
    p_call.add_argument("--arg", action="append", default=[], metavar="K=V",
                        help="A single argument as key=value (repeatable).")
    doctor = sub.add_parser("doctor", help="Identify the installation and compare observed builds.")
    doctor.add_argument("--checkout", action="append", type=Path, default=[])
    doctor.add_argument("--running-fingerprint", help="Fingerprint from the running MCP server.")
    doctor.add_argument("--history", type=Path, help="Local JSON file in a private directory.")
    doctor.add_argument("--record", action="store_true", help="Record the observed build in --history.")
    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        from .doctor import run as run_doctor

        if args.record and args.history is None:
            doctor.error("--record requires --history")
        return run_doctor(args)

    if args.cmd == "validate-config":
        import json

        from .config import validate_config

        validation = validate_config()
        print(json.dumps(validation, indent=2))
        return 0 if validation["ok"] else 2

    if args.check:
        import json

        from .context import build_context
        from .external import cli
        from .journal_check import checkout, runtime
        from .net import dns as dnsmod
        from .report.references import diagnose

        ctx = build_context()
        report = {
            "version": __version__,
            "runtime": runtime(ctx.settings.state_dir or ""),
            "checkout": checkout(),
            "scope": ctx.scope.entries(),
            "scope_enforced": ctx.settings.enforce_scope,
            "intrusive_allowed": ctx.settings.allow_intrusive,
            "dnspython": dnsmod.dnspython_available(),
            "report_references": diagnose(),
            "external_tools": {k: v["available"] for k, v in cli.detect_tools().items()},
        }
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd in (None, "call"):
        from .config import validate_config

        # Preserve the existing orientation-only response for unknown profiles.
        validation = validate_config()
        invalid = set(validation["invalid"]) - {"MOONMCP_PROFILE"}
        if invalid:
            print("Invalid configuration: " + ", ".join(sorted(invalid)), file=sys.stderr)
            return 2

        if "default_rate_limit_applied" in validation["warnings"]:
            print("MOONMCP_RATE_LIMIT: using the default rate limit.", file=sys.stderr)

    if args.cmd == "tools":
        return _cmd_tools(args.json)
    if args.cmd == "call":
        return _cmd_call(args.tool, args.json_args, args.arg, with_envelope=args.envelope)

    # Default: serve over stdio. Import lazily so --version/--check/tools stay fast.
    from .server import run

    run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
