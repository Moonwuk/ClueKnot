"""Compatibility API for Markdown summaries and basic SARIF exports."""

from __future__ import annotations

import os

from .report import markdown, sarif
from .report.sarif import finding_metadata as finding_metadata

# The public setting also supplies the name used by Obsidian.
TOOL_NAME = os.environ.get("MOONMCP_TOOL_NAME", "MoonMCP") or "MoonMCP"


def format_sarif(findings: list[dict], *, version: str = "0.0.0") -> dict:
    """Render a SARIF 2.1.0 document with the configured tool name."""
    return sarif.format_sarif(findings, tool_name=TOOL_NAME, version=version)


def format_markdown(report: dict, *, generated_at: str | None = None) -> str:
    """Render a Markdown summary with the configured tool name."""
    return markdown.format_markdown(report, tool_name=TOOL_NAME, generated_at=generated_at)
