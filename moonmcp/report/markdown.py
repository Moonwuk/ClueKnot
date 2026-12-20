"""Format local Markdown summaries and Strix-derived single-record documents."""

from __future__ import annotations

from typing import Any

from .privacy import export_copy

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_BADGE = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _sev_key(f: dict) -> int:
    return _SEV_ORDER.get(str(f.get("severity", "info")).lower(), 5)


def format_markdown(report: dict, *, tool_name: str, generated_at: str | None = None) -> str:
    report = export_copy(report)
    target = report.get("target", "?")
    lines: list[str] = [f"# {tool_name} recon report — `{target}`", ""]
    if generated_at:
        lines.append(f"_Generated {generated_at}_")
        lines.append("")

    findings = sorted(report.get("findings", []), key=_sev_key)
    if findings:
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f.get("severity", "info")] = by_sev.get(f.get("severity", "info"), 0) + 1
        summary = ", ".join(f"{_SEV_BADGE.get(s, '')} {n} {s}"
                            for s, n in sorted(by_sev.items(), key=lambda kv: _SEV_ORDER.get(kv[0], 5)))
        lines += [f"**{len(findings)} finding(s):** {summary}", ""]

    # Attack surface
    surface = report.get("surface", {})
    if surface:
        lines += ["## Attack surface", ""]
        if "subdomains" in surface:
            lines.append(f"- **Subdomains:** {surface['subdomains']}")
        if surface.get("ips"):
            lines.append(f"- **IPs:** {', '.join(surface['ips'])}")
        if surface.get("technologies"):
            lines.append(f"- **Tech:** {', '.join(surface['technologies'])}")
        if surface.get("open_ports"):
            lines.append(f"- **Open ports:** {', '.join(str(p) for p in surface['open_ports'])}")
        lines.append("")

    # Posture grades
    grades = report.get("grades", {})
    if grades:
        lines += ["## Posture", "", "| Area | Grade |", "| --- | --- |"]
        for area, grade in grades.items():
            lines.append(f"| {area} | {grade} |")
        lines.append("")

    # Findings detail
    if findings:
        lines += ["## Findings", ""]
        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            badge = _SEV_BADGE.get(sev, "")
            title = f.get("title", "finding")
            lines.append(f"### {badge} [{sev.upper()}] {title}")
            if f.get("detail"):
                lines.append(f"{f['detail']}")
            if f.get("evidence"):
                lines.extend(f"> {line}" for line in f["evidence"].splitlines())
            lines.append("")

    if not findings and not surface and not grades:
        lines.append("_No data collected (target unreachable or out of scope)._")

    lines += ["---", "", f"_{tool_name} — authorised testing only. Verify findings before reporting._"]
    return "\n".join(lines)


def render_vulnerability_md(report: dict) -> str:
    """Render a single vulnerability as structured markdown.

    Fields: title, id, severity, timestamp, target, endpoint, method,
    cve, cwe, cvss, description, impact, technical_analysis,
    poc_description, poc_script_code, remediation, fix_before, fix_after.
    """
    report = export_copy(report)
    lines: list[str] = [
        f"# {report.get('title', 'Untitled Vulnerability')}\n",
        f"**ID:** {report.get('id', 'unknown')}",
        f"**Severity:** {report.get('severity', 'unknown').upper()}",
        f"**Found:** {report.get('timestamp') or report.get('created_at') or 'unknown'}",
    ]

    metadata: list[tuple[str, Any]] = [
        ("Run", report.get("run_id")),
        ("Outcome", report.get("outcome")),
        ("Flags", ", ".join(f"{flag['id']} ({flag['effective_status']})"
                            for flag in report.get("flags", []))),
        ("Target", report.get("target")),
        ("Endpoint", report.get("endpoint")),
        ("Method", report.get("method")),
        ("CVE", report.get("cve")),
        ("CWE", report.get("cwe")),
    ]
    cvss = report.get("cvss")
    if cvss is not None:
        metadata.append(("CVSS", cvss))
    for label, value in metadata:
        if value:
            lines.append(f"**{label}:** {value}")

    lines += ["", "## Description\n", report.get("description") or report.get("detail")
              or "No description provided.", ""]

    if report.get("impact"):
        lines += ["## Impact\n", str(report["impact"]), ""]

    if report.get("technical_analysis"):
        lines += ["## Technical Analysis\n", str(report["technical_analysis"]), ""]

    if report.get("poc_description") or report.get("poc_script_code"):
        lines.append("## Proof of Concept\n")
        if report.get("poc_description"):
            lines += [str(report["poc_description"]), ""]
        if report.get("poc_script_code"):
            lines += ["```", str(report["poc_script_code"]), "```", ""]

    if report.get("remediation"):
        lines += ["## Remediation\n", str(report["remediation"]), ""]

    if report.get("fix_before") and report.get("fix_after"):
        lines += ["## Suggested Fix\n",
                  "**Before:**", "```", str(report["fix_before"]), "```", "",
                  "**After:**", "```", str(report["fix_after"]), "```", ""]

    return "\n".join(lines)
