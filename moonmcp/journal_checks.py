"""One fixed MCP operation over an immutable, aggregate-only journal snapshot."""

from __future__ import annotations

import hashlib
from typing import Literal, get_args

Section = Literal["integrity", "completeness", "usage"]
SECTIONS = get_args(Section)


def catalog(sections: tuple[str, ...] = SECTIONS) -> dict:
    """Return a fresh local descriptor limited to the reader’s sections."""
    return {
        "tools": [
            {
                "name": "journal_check",
                "description": "Check integrity, field completeness or usage on the published journal snapshot.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"section": {"type": "string", "enum": list(sections)}},
                    "required": ["section"],
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            }
        ]
    }


def calculate(data: dict, section: str) -> dict:
    """Pure check. Input is a previously validated aggregate. No paths or raw records."""
    from .report_transport import encode

    counts = data["counts"]
    if section == "integrity":
        n = counts["artifacts"]
        damaged = counts["damaged"]
        result = {
            "total": n,
            "verified": n - damaged,
            "damaged": damaged,
            "status": "empty" if not n else "mismatch" if damaged else "matched",
        }
    elif section == "completeness":
        total = counts["findings"]
        fields = (
            "linked",
            "classified",
            "attributed",
            "explained",
            "evidence",
            "labelled",
            "reviewed",
        )
        result = {"total": total, "missing": {key: total - counts[key] for key in fields}}
    elif section == "usage":
        calls = counts["calls"]
        result = {
            "calls": calls,
            "errors": counts["errors"],
            "mean_ms": round(counts["elapsed_ms"] / calls, 2) if calls else None,
            "error_percent": round(100 * counts["errors"] / calls, 2) if calls else None,
        }
    else:
        raise ValueError("unknown journal section")
    return {
        "section": section,
        "snapshot_sha256": hashlib.sha256(encode(data)).hexdigest(),
        "result": result,
    }


def request_section(params: dict) -> str:
    """Only the fixed section enum reaches the calculation."""

    args = params.get("arguments")
    if (
        set(params) - {"name", "arguments", "_meta"}
        or params.get("name") != "journal_check"
        or type(args) is not dict
        or set(args) != {"section"}
        or args["section"] not in SECTIONS
    ):
        raise ValueError("invalid journal check")
    return args["section"]


def tool_result(data: dict, section: str, *, restricted: bool = False) -> dict:
    from .report_transport import encode

    value = calculate(data, section)
    if restricted:
        # Even the full snapshot fingerprint can reveal changes in hidden sections.
        del value["snapshot_sha256"]
    return {
        "content": [{"type": "text", "text": encode(value).decode()}],
        "structuredContent": value,
        "isError": False,
    }
