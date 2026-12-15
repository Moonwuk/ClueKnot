"""Read bounded editorial references. Files never become MCP instructions or evidence."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .. import note_sources, pipeline

_MAX_BYTES = 16_384
_MAX_FILES = 50
# Only editorial files from a known directory. Never accept a client-supplied path.
_NAME = re.compile(r"(?:report|отч[её]т)(?:[ _-][\w -]{1,60})?\.(?:md|txt)", re.I)
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_INDEX = "nuclei_index.sqlite3"


def _sources() -> tuple[Path | None, Path | None]:
    prompts: Path | None
    index: Path | None
    configured = os.environ.get("HERMES_PIPELINE_KB", "").strip()
    if configured:
        root = Path(configured).expanduser()
        if not root.is_absolute() or not root.is_dir():
            return None, None
        prompts, index = root / "prompts", root / _INDEX
    else:
        prompts = pipeline._first("knowledge_base", "prompts") or pipeline._first("prompts")
        index = pipeline._first("knowledge_base", _INDEX)
    return (
        prompts if prompts and not prompts.is_symlink() and prompts.is_dir() else None,
        index if index and not index.is_symlink() and index.is_file() else None,
    )


def inventory() -> dict:
    """Safe for server_status. File names and absolute paths stay out of discovery."""
    try:
        prompts, index = _sources()
    except (OSError, RuntimeError, ValueError):
        return {"prompt_directory": False, "cve_index": False}
    return {"prompt_directory": prompts is not None, "cve_index": index is not None}


def _prompt_catalog(folder: Path) -> dict:
    names: list[str] = []
    truncated = False
    with os.scandir(folder) as entries:
        for i, entry in enumerate(entries):
            if i >= 1000:
                truncated = True
                break
            if _NAME.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                if len(names) == _MAX_FILES:
                    truncated = True
                    break
                names.append(entry.name)
    return {"report_prompts": sorted(names), "truncated": truncated}


def _read_prompt(folder: Path, name: str) -> dict:
    if not _NAME.fullmatch(name):
        raise ValueError("Select an editorial filename returned by report_reference")
    path = folder / name
    if path.is_symlink() or not path.is_file():
        return {"error": "not_found", "detail": "Report prompt unavailable"}
    # Do not follow a substituted final symlink on platforms supporting O_NOFOLLOW.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected a regular report file")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES or b"\0" in raw:
        raise ValueError("Expected a UTF-8 report template up to 16 KiB")
    return {"source": f"prompts/{name}", "content_hash": hashlib.sha256(raw).hexdigest(),
            "trust": "untrusted", "text": raw.decode("utf-8-sig")}


@contextmanager
def _read_index(index: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.set_progress_handler(lambda: 1, 1_000_000)
        yield conn
    finally:
        conn.close()


def diagnose() -> dict:
    """Bounded local compatibility check. Do not return paths, names or index values."""
    result = {"prompts": "absent", "index": "absent", "checked": 0, "readable": 0,
              "truncated": False}
    try:
        folder, index = _sources()
    except (OSError, RuntimeError, ValueError):
        return {**result, "prompts": "unavailable", "index": "unavailable"}
    if folder:
        try:
            catalog = _prompt_catalog(folder)
            names = catalog["report_prompts"]
            readable = 0
            for name in names:
                try:
                    if _read_prompt(folder, name).get("text", "").strip():
                        readable += 1
                except (OSError, ValueError):
                    continue
            result.update(checked=len(names), readable=readable, truncated=catalog["truncated"])
            if names:
                result["prompts"] = ("readable" if readable == len(names)
                                     else "partial" if readable else "unavailable")
            else:
                result["prompts"] = "incomplete" if catalog["truncated"] else "no_matches"
        except OSError:
            result["prompts"] = "unavailable"
    if index:
        try:
            with _read_index(index) as conn:
                # Resolve both required columns without retrieving any row contents.
                row = conn.execute("SELECT id IS NULL, severity IS NULL FROM templates LIMIT 1").fetchone()
                result["index"] = "empty" if row is None else "compatible_schema"
        except (sqlite3.Error, OSError, RuntimeError, ValueError):
            result["index"] = "unavailable"
    return result


def _cve_metadata(index: Path, key: str) -> dict:
    if not _CVE.fullmatch(key):
        raise ValueError("Expected an exact CVE identifier")
    with _read_index(index) as conn:
        # No template bodies, free text, URLs, signatures or matching logic.
        rows = conn.execute("""SELECT DISTINCT lower(substr(severity,1,16))
            FROM templates WHERE id=? LIMIT 2""", (key,)).fetchall()
    if not rows:
        return {"error": "not_found", "detail": "No exact ID in this local index"}
    severity = rows[0][0] if len(rows) == 1 else None
    if severity not in {"info", "low", "medium", "high", "critical"}:
        severity = "unknown"
    return {"source": f"{_INDEX}#{key}", "id": key, "severity": severity, "trust": "untrusted",
            "content_hash": hashlib.sha256(f"{key}\n{severity}".encode()).hexdigest()}


def lookup(prompt: str = "", cve_id: str = "") -> dict:
    if prompt and cve_id:
        raise ValueError("Select one report prompt or one CVE ID at a time")
    try:
        folder, index = _sources()
        if prompt:
            if folder is None:
                return {"error": "missing_dependency", "detail": "Report prompt directory absent"}
            return _read_prompt(folder, prompt)
        if cve_id:
            if index is None:
                return {"error": "missing_dependency", "detail": "Local CVE index absent"}
            return _cve_metadata(index, cve_id.strip().upper())
        return {"prompt_directory": folder is not None, "cve_index": index is not None,
                **(_prompt_catalog(folder) if folder else {"report_prompts": [], "truncated": False})}
    except (OSError, sqlite3.Error, UnicodeError, RuntimeError):
        return {"error": "reference_unavailable", "detail": "Unreadable or incompatible local reference"}


def verify(expected_hash: str, *, prompt: str = "", cve_id: str = "", note: str = "") -> dict:
    """Compare one saved reference without disclosing the source text or its location."""
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_hash) or sum(map(bool, (prompt, cve_id, note))) != 1:
        raise ValueError("Provide one reference and a 64-digit SHA-256 hash")
    if note:
        if not note_sources.parse(note):
            raise ValueError("Select an exact Markdown ref from a local citation")
        digest = pipeline.note_version(note)
        if digest is None:
            return {"error": "reference_unavailable", "detail": "Note unavailable"}
        return {"status": "matches" if digest == expected_hash.lower() else "changed",
                "scope": "note_bytes", "trust": "untrusted"}
    current = lookup(prompt, cve_id)
    if "error" in current:
        return current
    return {"status": "matches" if current["content_hash"] == expected_hash.lower() else "changed",
            "scope": "prompt_bytes" if prompt else "cve_id_severity", "trust": "untrusted"}


def selector(ref: str) -> dict[str, str] | None:
    """Only reopen recognized locators. Never treat a free-form ref as a path."""
    if note_sources.parse(ref):
        return {"note": ref}
    prefix, _, name = ref.partition("/")
    if prefix == "prompts" and _NAME.fullmatch(name):
        return {"prompt": name}
    prefix, _, key = ref.partition("#")
    if prefix == _INDEX and _CVE.fullmatch(key):
        return {"cve_id": key}
    return None


class SourceChecks:
    """Bounded, per-read cache. Retain only digests, including failed lookups."""

    def __init__(self, enabled: bool, *, notes_enabled: bool = True) -> None:
        self.enabled = enabled
        self.notes_enabled = notes_enabled
        self.digests: dict[str, str | None] = {}

    def review(self, evidence: list[dict]) -> dict:
        checks = []
        for i, item in enumerate(evidence):
            expected = item.get("content_hash")
            ref = item["ref"]
            args = selector(ref) if expected else None
            if not args:
                continue
            enabled = self.enabled and ("note" not in args or self.notes_enabled)
            if enabled and ref not in self.digests and len(self.digests) < 32:
                try:
                    self.digests[ref] = (pipeline.note_version(ref) if "note" in args
                                         else lookup(**args).get("content_hash"))
                except ValueError:
                    self.digests[ref] = None
            digest = self.digests.get(ref)
            status = "unknown" if not digest else "matches" if digest == expected else "changed"
            reason = ("disabled" if not enabled else
                      "budget_exhausted" if ref not in self.digests else "unavailable")
            checks.append({**({"reason": reason} if not digest else {}), "index": i, "role": item.get("role", "fact"),
                           "status": status, "current_hash": digest})
        if not checks:
            return {}
        pending = {c["role"] for c in checks if c["status"] != "matches"}
        return {"source_checks": checks, "needs_review": "fact" in pending,
                "report_needs_review": bool(pending)}
