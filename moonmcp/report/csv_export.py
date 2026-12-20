"""CSV views of saved journal records. Only exported copies are transformed."""

from __future__ import annotations

import csv
import io
import json

from .privacy import export_copy

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cell(value: object) -> object:
    """Preserve text as data even in spreadsheet applications that evaluate quoted cells."""
    if not isinstance(value, str):
        return value
    text = value.replace("\r\n", "\n").replace("\r", "\n")
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def render_findings_csv(findings: list[dict], *, metadata: bool = False) -> str:
    """Keep the original six columns for existing CSV consumers."""
    buf = io.StringIO()
    fieldnames = ["id", "title", "severity", "timestamp", "target", "endpoint"]
    if metadata:
        fieldnames.extend(["run_id", "outcome", "flags", "review"])
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    ordered = sorted(findings, key=lambda row: (
        _SEVERITY_ORDER.get(row.get("severity", "info"), 5), row.get("timestamp", ""),
    ))
    for original in ordered:
        f = export_copy(original)
        row = {
            "id": f.get("id", ""),
            "title": f.get("title", ""),
            "severity": f.get("severity", "info").upper(),
            "timestamp": f.get("created_at", f.get("timestamp", "")),
            "target": f.get("target", ""),
            "endpoint": f.get("endpoint", f.get("detail", ""))[:100],
        }
        if metadata:
            row.update(run_id=f["run_id"], outcome=f["outcome"],
                       flags=json.dumps(f["flags"]) if "flags" in f else "",
                       review=json.dumps(f["review"]) if "review" in f else "")
        writer.writerow({key: _cell(value) for key, value in row.items()})
    return buf.getvalue()
