"""Export projections only. Raw local records and their history stay unchanged."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ..findings import OUTCOMES

EVIDENCE_LIMIT = 2000
TRUNCATED = "… [truncated]"
_MASK = "[redacted]"

# Drop the entire remainder of a credential line. Quoting, cookies, embedded
# spaces and separators make guessing the end of one value unsafe.
_CREDENTIAL = re.compile(
    r"""\b(?:authorization|(?:set-)?cookie|(?:x[-_])?api[-_]?key|password|passwd|pwd|"""
    r"""(?:access[-_]?|refresh[-_]?|id[-_]?)?token|(?:client[-_]?)?secret|session(?:id)?|"""
    r"""signature)["']?[ \t]*[:=][^\r\n]*""",
    re.I,
)
_BEARER = re.compile(r"\bBearer[ \t]+\S+", re.I)
_USERINFO = re.compile(r"(://)[^/\s?#]*@")
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@[\w-]+(?:\.[\w-]+)+")
_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 -]{1,48} )?PRIVATE KEY-----")


def redact(text: str) -> str:
    """Best effort for common pasted data. Use counts for a text-free export."""
    private = _KEY.search(text)
    if private:
        # A pasted private key may have no closing delimiter.
        text = text[:private.start()] + _MASK
    text = _USERINFO.sub(r"\1", text)
    text = _EMAIL.sub(_MASK, text)
    text = _BEARER.sub("Bearer " + _MASK, text)
    return _CREDENTIAL.sub(_MASK, text)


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
    copy = {key: _copy(value) for key, value in record.items()}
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
