"""Export projections only. Raw local records and their history stay unchanged."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ..findings import OUTCOMES
from ..redaction import redact as redact
from ..redaction import sensitive_field

EVIDENCE_LIMIT = 2000
TRUNCATED = "… [truncated]"


def _copy(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_copy(item) for item in value]
    if isinstance(value, dict):
        return export_copy(value)
    return value


def export_copy(record: dict) -> dict:
    """Project known report fields before deriving names, links or snippets."""
    copy = {
        key: "[redacted]" if sensitive_field(key) else _copy(value)
        for key, value in record.items()
    }
    if copy.get("evidence"):
        text = str(copy["evidence"])
        if len(text) > EVIDENCE_LIMIT:
            text = text[:EVIDENCE_LIMIT - len(TRUNCATED)] + TRUNCATED
        copy["evidence"] = text
    return copy


def counts_only(findings: list[dict]) -> dict:
    """No user-controlled labels, IDs, dates, locations or other free text."""
    severities = {"critical", "high", "medium", "low", "info"}
    severity: Counter[str] = Counter()
    outcome: Counter[str] = Counter()
    for row in findings:
        level = row.get("severity")
        verdict = row.get("outcome")
        severity[level if level in severities else "other"] += 1
        outcome[verdict if verdict in OUTCOMES else ("other" if verdict else "unlabelled")] += 1
    return {"total": len(findings), "by_severity": dict(severity), "by_outcome": dict(outcome)}

def share_row(row: dict) -> dict:
    """Versioned allowlist. Never derive output strings from untrusted free text."""
    identifier = row["id"]
    if type(identifier) is not int or identifier <= 0:
        raise ValueError("invalid record identifier")
    severity = row.get("severity")
    outcome = row.get("outcome")
    cwe = row.get("cwe", "")
    confidence = row.get("confidence")
    return {
        "id": identifier,
        "type": "finding",
        "run_id": "",
        "target": "redacted.invalid",
        "title": f"Finding {identifier}",
        "severity": severity if severity in ("info", "low", "medium", "high", "critical") else "info",
        "outcome": outcome if outcome in OUTCOMES else "",
        "cwe": cwe if isinstance(cwe, str) and re.fullmatch(r"CWE-[1-9][0-9]{0,5}", cwe) else "",
        "confidence": confidence if confidence in ("low", "medium", "high") else "",
    }
