"""Bounded, offline summaries of reports explicitly shared with this server."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from .. import note_sources
from .contracts import ExternalSummary
from .external_formats import ADAPTERS, Adapter

_MAX_BYTES = 4 * 1024 * 1024
_MAX_ENTRIES = 100
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}")
_RESERVED = re.compile(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", re.I)


def _plain_directory(info: os.stat_result) -> bool:
    return (stat.S_ISDIR(info.st_mode)
            and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


def _directory(folder: Path) -> bool:
    try:
        return _plain_directory(folder.lstat())
    except (OSError, ValueError):
        return False


def _valid_id(value: str) -> bool:
    return bool(_ID.fullmatch(value) and not _RESERVED.fullmatch(value))


def _catalog(folder: Path) -> tuple[list[str], bool]:
    aliases: list[str] = []
    with ExitStack() as stack:
        # Keep the directory we checked open while inspecting its immediate entries.
        if os.scandir in os.supports_fd and hasattr(os, "O_NOFOLLOW"):
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            entries = stack.enter_context(os.scandir(fd))
        else:
            entries = stack.enter_context(os.scandir(folder))
        for index, entry in enumerate(entries):
            if index >= _MAX_ENTRIES:
                return sorted(aliases), True
            if _valid_id(entry.name) and _plain_directory(entry.stat(follow_symlinks=False)):
                aliases.append(entry.name)
    return sorted(aliases), False


def _snapshot(root: Path, folder: Path, adapter: Adapter) -> dict[str, bytes]:
    """Read only the declared files with a shared size limit."""
    files: dict[str, bytes] = {}
    remaining = _MAX_BYTES
    for name in adapter.files:
        path = folder / name
        try:
            path.lstat()
        except FileNotFoundError:
            if name == adapter.files[0]:
                raise
            continue
        data, _ = note_sources.read(root, path.relative_to(root), remaining)
        files[name] = data
        remaining -= len(data)
    return files


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous JSON")
    return obj


def _invalid_constant(value: str) -> None:
    raise ValueError("invalid number")


def _version(source: str, report_id: str, files: dict[str, bytes]) -> str:
    parts = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
    descriptor = json.dumps([source, report_id, parts], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(descriptor.encode()).hexdigest()


def review(source: str = "", report_id: str = "", expected_revision: str = "") -> dict:
    """Expose public aliases and aggregates only. Files and their text remain private."""
    configured = os.environ.get("MOONMCP_REPORTS_DIR", "")
    root = Path(configured)
    ready = (root.is_absolute() and _directory(root)
             and root.resolve() not in (Path(root.anchor), Path.home().resolve()))
    if not source and not report_id and not expected_revision:
        return {"configured": ready, "sources": sorted(ADAPTERS)}
    adapter = ADAPTERS.get(source)
    if adapter is None or not _valid_id(source) or (report_id and not _valid_id(report_id)):
        raise ValueError("Choose a listed source and a report alias, never a path")
    if expected_revision and (not report_id or not re.fullmatch("[a-f0-9]{64}", expected_revision)):
        raise ValueError("A revision requires a report alias and a SHA-256 digest")
    if not ready:
        return {"error": "not_configured", "detail": "Set MOONMCP_REPORTS_DIR to a local reports directory"}
    parent = root / source
    unavailable = {"error": "not_found", "detail": "Saved report or source unavailable"}
    if not _directory(parent):
        return unavailable
    try:
        if not report_id:
            names, truncated = _catalog(parent)
            return {"source": source, "report_ids": names, "truncated": truncated}
        folder = parent / report_id
        if not _directory(folder):
            return unavailable
        files = _snapshot(root, folder, adapter)
        revision = _version(source, report_id, files)
        if ((expected_revision and revision != expected_revision)
                or files != _snapshot(root, folder, adapter)):
            return {"error": "stale_snapshot", "detail": "Report changed. Review the saved copy again."}
    except FileNotFoundError:
        return unavailable
    except (ValueError, OSError):
        return {"error": "unreadable_report", "detail": "Use regular, stable files totalling at most 4 MiB"}
    try:
        documents = {k: json.loads(v.decode("utf-8-sig"), object_pairs_hook=_unique,
                                   parse_constant=_invalid_constant) for k, v in files.items()}
        summary = ExternalSummary.model_validate(adapter.parse(documents))
    except (ValueError, TypeError, RecursionError, OverflowError):
        return {"error": "invalid_report", "detail": "Malformed, unsupported or inconsistent report data"}
    return {"source": source, "report_id": report_id, "revision": revision,
            "trust": "untrusted", "summary": summary.model_dump(mode="json")}
