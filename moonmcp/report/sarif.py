"""SARIF 2.1.0 documents for local exports, including the Strix-derived variant."""

from __future__ import annotations

import os
import re
from typing import Any

from .privacy import export_copy, redact

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
_SEV_TO_SCORE: dict[str, float] = {
    "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0,
}


def _slug(text: str) -> str:
    out = "".join(c if c.isalnum() else "-" for c in str(text).lower()).strip("-")
    while "--" in out:
        out = out.replace("--", "-")
    return out or "finding"


def _normalize_cwe(cwe: str | int | list | None) -> str:
    """Normalise CWE variants to canonical CWE-NNN form."""
    if cwe is None:
        return ""
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else ""
    text = str(cwe).strip()
    if not text:
        return ""
    nums = re.findall(r"\d+", text)
    return f"CWE-{nums[0]}" if nums else ""


def finding_metadata(finding: dict) -> dict:
    """Portable identity, verdict and project-selected bookmark references."""
    return {key: finding[key] for key in ("id", "run_id", "outcome", "flags", "review") if key in finding}


def format_sarif(findings: list[dict], *, tool_name: str, version: str) -> dict:
    """Render findings as a SARIF 2.1.0 document (for GitHub code-scanning, etc.).

    Pure — no I/O, no clock. ``findings`` are dicts as stored by FindingsStore.
    """

    rules: dict[str, dict] = {}
    results: list[dict] = []
    for row in findings:
        f = export_copy(row)
        rule_id = _slug(f.get("type") or f.get("title") or "finding")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": str(f.get("type") or rule_id)},
            }
        sev = str(f.get("severity", "info")).lower()
        target = str(f.get("target") or "").strip()
        uri = target if "://" in target else (f"https://{target}" if target else "unknown")
        msg = str(f.get("title") or rule_id)
        if f.get("detail"):
            msg += f" — {f['detail']}"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "properties": {"severity": sev, "moonmcp": finding_metadata(f)},
        }
        if f.get("evidence"):
            result["properties"]["evidence"] = f["evidence"]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": tool_name,
                "version": version,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def format_sarif_enhanced(
    findings: list[dict],
    *,
    version: str = "0.0.0",
    repo_url: str | None = None,
    commit_sha: str | None = None,
    branch: str | None = None,
) -> dict:
    """Render findings as SARIF 2.1.0 with DAST support.

    Enhancements over MoonMCP's basic format_sarif:
    - CWE-based rule keys (CWE-NNN) with security-severity for GitHub ranking
    - logicalLocations for DAST findings (endpoint-based, no source file)
    - fixes array (fix_before → fix_after) when remediation suggestions exist
    - versionControlProvenance when repo context is supplied
    - Synthetic location fallback (SECURITY.md) for findings without locations
    """
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for row in findings:
        f = export_copy(row)
        cwe = _normalize_cwe(f.get("cwe") or f.get("type"))
        rule_id = cwe or _slug(f.get("type") or f.get("title") or "finding")

        if rule_id not in rules:
            sev = str(f.get("severity", "info")).lower()
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("-", " ").title(),
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                "properties": {
                    "security-severity": str(_SEV_TO_SCORE.get(sev, 0.0)),
                    "tags": [cwe] if cwe else [],
                },
            }

        sev = str(f.get("severity", "info")).lower()
        target = str(f.get("target") or "").strip()
        endpoint = f.get("endpoint") or f.get("detail", "")

        msg = str(f.get("title") or rule_id)
        if f.get("detail"):
            msg += f" — {f['detail']}"[:500]

        # Physical location (file) or logical location (endpoint/URL)
        locations: list[dict] = []
        if f.get("file"):
            locations.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f["file"])},
                    "region": {"startLine": int(f.get("line", 1))} if f.get("line") else None,
                },
            })
        else:
            # DAST: logical location (URL/endpoint)
            uri = target if "://" in target else (f"https://{target}" if target else "unknown")
            locations.append({
                "physicalLocation": {"artifactLocation": {"uri": uri}},
                "logicalLocation": {
                    "fullyQualifiedName": str(endpoint or target or uri),
                    "name": str(endpoint or target or "web"),
                },
            })

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": msg},
            "locations": locations,
            "properties": {
                "severity": sev,
                "moonmcp": {
                    **finding_metadata(f),
                    "target": target,
                    "endpoint": str(endpoint)[:200] if endpoint else "",
                    "source": f.get("source", ""),
                },
            },
        }

        if f.get("evidence"):
            result["properties"]["evidence"] = f["evidence"]

        # Fixes (fix_before → fix_after)
        if f.get("fix_before") and f.get("fix_after"):
            result["fixes"] = [{
                "description": {"text": "Suggested fix"},
                "artifactChanges": [{
                    "artifactLocation": {"uri": str(f.get("file", "unknown"))},
                    "replacements": [{
                        "deletedRegion": {"startLine": 1},
                        "insertedContent": {"text": str(f["fix_after"])},
                    }],
                }],
            }]

        results.append(result)

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": os.environ.get("MOONMCP_TOOL_NAME", "MoonMCP"),
                "version": version,
                "rules": list(rules.values()),
            },
        },
        "results": results,
    }

    if repo_url and commit_sha:
        run["versionControlProvenance"] = [{
            "repositoryUri": redact(repo_url),
            "revisionId": commit_sha,
            "branch": redact(branch or "main"),
        }]

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
