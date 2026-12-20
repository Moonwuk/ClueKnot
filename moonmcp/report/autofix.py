"""Render local remediation documents and suggested changes for review."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from . import cheatsheets, patch_suggestions
from .remediation_catalog import CWE_TO_TYPE, TEMPLATES, TYPE_ALIASES

_KB_ROOT = Path(os.environ.get(
    "HERMES_PIPELINE_KB",
    str(Path(__file__).resolve().parents[4] / "knowledge_base"),
))
_CHEATSHEET_DIR = _KB_ROOT / "owasp_cheatsheets"


def _normalize_vuln_type(finding: dict[str, Any]) -> str:
    """Extract and normalize the vulnerability type from a finding dict."""

    raw = str(finding.get("type") or "").strip().lower()
    if not raw:
        # Try to infer from the title
        title = str(finding.get("title") or "").strip().lower()
        for alias, key in TYPE_ALIASES.items():
            if alias in title:
                return key
    return TYPE_ALIASES.get(raw, raw)


def _cwe_from_finding(finding: dict[str, Any]) -> str:
    """Extract a normalized CWE-NNN from the finding, or ''."""

    cwe = finding.get("cwe") or finding.get("CWE") or ""
    if isinstance(cwe, list) and cwe:
        cwe = cwe[0]
    cwe = str(cwe).strip()
    nums = re.findall(r"\d+", cwe)
    return f"cwe-{nums[0]}" if nums else ""


class RemediationGenerator:
    """Render built-in guidance with optional excerpts from local OWASP sheets."""

    def __init__(self, cheatsheet_dir: str | None = None) -> None:
        """Optionally override the OWASP cheat sheet directory path."""

        self._cs_dir = Path(cheatsheet_dir) if cheatsheet_dir else _CHEATSHEET_DIR

    def _vuln_type(self, finding: dict[str, Any]) -> str:
        """Determine the normalized vuln type, with CWE fallback."""

        vtype = _normalize_vuln_type(finding)
        if vtype in TEMPLATES:
            return vtype
        # Try CWE fallback
        cwe = _cwe_from_finding(finding)
        if cwe and cwe in CWE_TO_TYPE:
            return CWE_TO_TYPE[cwe]
        return vtype

    def generate_remediation(self, finding: dict[str, Any]) -> str:
        """Generate concrete, vulnerability-type-specific remediation text.

        Args:
            finding: A finding dict with at least ``type`` (or ``title``
                containing a recognizable vuln name) and optionally ``cwe``,
                ``target``, ``severity``, ``detail``.

        Returns:
            A markdown-formatted remediation text with concrete, actionable
            steps (code examples, configuration changes, etc.).
        """

        vuln_type = self._vuln_type(finding)
        template = TEMPLATES.get(vuln_type)

        if not template:
            return self._generic_remediation(finding, vuln_type)

        # Build the full remediation: template + OWASP cheat sheet references
        lines: list[str] = [template]

        # Append OWASP cheat sheet references
        refs = cheatsheets.references(self._cs_dir, vuln_type)
        if refs:
            lines.append("### OWASP Cheat Sheet References\n")
            for ref in refs:
                lines.append(f"- **[{ref['file']}]({ref['url']})**")
                if ref.get("remediation_excerpt"):
                    # Include a short excerpt
                    excerpt = ref["remediation_excerpt"][:500].strip()
                    lines.append(f"  > {excerpt[:200]}...")
            lines.append("")

        # Append finding-specific context
        target = finding.get("target", "")
        if target:
            lines.append(f"### Affected Target\n`{target}`")
        detail = finding.get("detail", "")
        if detail:
            lines.append(f"### Finding Detail\n{detail}")

        return "\n".join(lines)

    def _generic_remediation(self, finding: dict[str, Any], vuln_type: str) -> str:
        """Fallback remediation for unrecognized vuln types."""

        cwe = _cwe_from_finding(finding)
        lines = [
            f"## Remediation ({vuln_type or 'unknown vulnerability'})\n",
            "### General Security Principles\n",
            "1. **Validate all input** — use allowlisting, not blocklisting.",
            "2. **Encode all output** — context-aware encoding for the output context.",
            "3. **Enforce authorization** on every access — authentication is not authorization.",
            "4. **Least privilege** — restrict permissions to the minimum needed.",
            "5. **Defence in depth** — multiple independent controls so no single point of failure.\n",
        ]
        if cwe:
            lines.append(f"### Relevant CWE: {cwe.upper()}\n")
            lines.append(f"See https://cwe.mitre.org/data/definitions/{cwe.replace('cwe-', '')}.html\n")

        # Try OWASP cheat sheet references anyway
        refs = cheatsheets.references(self._cs_dir, vuln_type)
        if refs:
            lines.append("### OWASP Cheat Sheet References\n")
            for ref in refs:
                lines.append(f"- **[{ref['file']}]({ref['url']})**\n")

        return "\n".join(lines)

    def generate_patch(
        self,
        finding: dict[str, Any],
        code_context: str,
    ) -> str:
        """Generate a suggested code patch (unified diff) for the finding.

        Uses heuristic pattern-matching by vuln type + detected language.
        The patch is a *suggestion* — it should be reviewed by a developer
        before merging. Not all vuln types have patch rules; in that case
        a comment with the recommended secure pattern is returned.

        Args:
            finding: A finding dict with at least ``type`` and optionally
                ``cwe``, ``target``, ``language``.
            code_context: The vulnerable source code snippet (as a string).

        Returns:
            A unified-diff-style string with the suggested fix, or a comment
            block with the recommended secure pattern.
        """

        vuln_type = self._vuln_type(finding)

        # Use explicit language hint from finding, or detect from code
        language = str(finding.get("language") or "").strip().lower()
        if not language:
            language = patch_suggestions.detect_language(code_context)

        patch = patch_suggestions.generate_code_patch(vuln_type, language, code_context, finding)

        # Prepend a header
        header = (
            f"# Suggested patch for {vuln_type} ({language or 'unknown language'})\n"
            f"# Target: {finding.get('target', 'unknown')}\n"
            f"# Severity: {finding.get('severity', 'unknown')}\n"
            f"# NOTE: This is a heuristic suggestion — review before merging.\n"
        )
        return header + "\n" + patch
