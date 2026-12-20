"""Read optional OWASP references from one local directory."""

from __future__ import annotations

import re
from pathlib import Path

from .remediation_catalog import CHEAT_SHEET_MAP, DEFAULT_SHEETS


def _load_cheat_sheet(path: Path, *, max_chars: int = 6000) -> str:
    """Read the selected local reference up to the excerpt limit."""
    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            return stream.read(max_chars)
    except OSError:
        return ""


def _extract_remediation_section(md_text: str) -> str:
    """Extract the most relevant 'Prevention'/'Defense'/'Mitigation' section."""

    if not md_text:
        return ""
    # Look for headers that typically contain remediation guidance
    pattern = re.compile(
        r"^(#{1,3})\s+(?:Prevention|Defense|Mitigation|How to (?:Prevent|Protect|Mitigate)|"
        r"Remediation|Recommendations?|Secure (?:Coding|Implementation)|"
        r"Defense (?:Implementation|Options)|Solution)\b.*$",
        re.IGNORECASE | re.MULTILINE,
    )
    matches = list(pattern.finditer(md_text))
    if not matches:
        return ""
    # Take the first matching section up to the next same-level header
    start = matches[0].start()
    level = len(matches[0].group(1))
    rest = md_text[start:]
    next_header = re.compile(rf"^#{{1,{level}}}\s", re.MULTILINE)
    next_match = next_header.search(rest, matches[0].end())
    if next_match:
        return rest[:next_match.start()].strip()
    return rest.strip()


def _locate(directory: Path, name: str) -> Path | None:
    """Prefer the exact spelling and accept case variants in local copies."""
    path = directory / name
    try:
        if path.is_file():
            return path
        return next((p for p in directory.iterdir()
                     if p.name.lower() == name.lower() and p.is_file()), None)
    except OSError:
        return None


def references(directory: Path, vuln_type: str) -> list[dict[str, str]]:
    """Return bounded excerpts in the order specified by the catalog."""
    refs: list[dict[str, str]] = []
    for name in CHEAT_SHEET_MAP.get(vuln_type, DEFAULT_SHEETS):
        path = _locate(directory, name)
        if path is None:
            continue
        md = _load_cheat_sheet(path)
        if not md:
            continue
        section = _extract_remediation_section(md)
        refs.append({
            "file": path.name,
            "url": f"https://cheatsheetseries.owasp.org/cheatsheets/{path.name.replace('.md', '.html')}",
            "remediation_excerpt": (section or md)[:2000],
        })
    return refs
