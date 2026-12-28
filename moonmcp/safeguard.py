"""Owner-only offline checks and cold copies. No MCP registration or automatic restore."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
from contextlib import ExitStack, closing
from pathlib import Path
from typing import BinaryIO

from . import journal_views, persistence
from .config import validate_config
from .journal_check import check_location

_DATABASES = persistence.JOURNAL_DATABASES
_FILES = (*_DATABASES, "programs.json", "scope.json", journal_views.NAME)
_MARKER = ".moonmcp-incomplete"
_SUFFIX = ".snapshot"
_CHUNK = 1024 * 1024


class _Refusal(ValueError):
    """Fixed codes only. Do not copy filesystem or parser diagnostics into output."""


def _check_path(path: Path) -> None:
    if os.name != "posix" or not path.is_absolute() or ".." in path.parts:
        raise _Refusal("absolute_posix_path_required")
    persistence.check_directory_path(str(path))


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _file_info(path: Path, *, private: bool) -> tuple[int, ...]:
    info = path.lstat()
    persistence.check_owner(info, private=private)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("expected a single regular file")
    return _identity(info)


def _members(folder: Path, *, sealed: bool) -> dict[str, tuple[int, ...]]:
    _check_path(folder)
    persistence.check_owner(folder.lstat(), private=sealed)
    if sealed:
        if any(p.name not in {name + _SUFFIX for name in _FILES} for p in folder.iterdir()):
            raise _Refusal("unexpected_backup_member")
    else:
        persistence.check_journal_root(str(folder))
        if any(os.path.lexists(folder / n) for n in persistence.JOURNAL_FILES if n not in _FILES):
            raise _Refusal("close_journal_writers")
    result = {}
    for name in _FILES:
        path = folder / (name + _SUFFIX if sealed else name)
        try:
            result[name] = _file_info(path, private=sealed)
        except FileNotFoundError:
            continue
    core = set(persistence.CORE_DATABASES)
    if not core.issubset(result) and (core.intersection(result) or "note-jobs.db" not in result):
        raise _Refusal("incomplete_journal")
    return result


def _stream(source: Path, identity: tuple[int, ...], destination: Path | None = None) -> str:
    """Copy in bounded chunks and refuse changes, aliases and replacement during the read."""
    digest = hashlib.sha256()
    with ExitStack() as stack:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        reader = stack.enter_context(os.fdopen(fd, "rb"))
        if _identity(os.fstat(fd)) != identity:
            raise _Refusal("source_changed")
        writer: BinaryIO | None = None
        if destination is not None:
            out = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            writer = stack.enter_context(os.fdopen(out, "wb"))
        remaining = identity[2]
        while remaining:
            chunk = reader.read(min(_CHUNK, remaining))
            if not chunk:
                raise ValueError("unexpected end of file")
            remaining -= len(chunk)
            digest.update(chunk)
            if writer:
                writer.write(chunk)
        if _identity(os.fstat(fd)) != identity or _identity(source.lstat()) != identity:
            raise _Refusal("source_changed")
        if writer:
            writer.flush()
            os.fsync(writer.fileno())
    return digest.hexdigest()


def _pin(domain: str, digests: dict[str, str], expected: str | None) -> str:
    data = json.dumps([domain, digests], separators=(",", ":"), sort_keys=True).encode()
    result = hashlib.sha256(data).hexdigest()
    if expected is not None and (
        not re.fullmatch("[0-9a-f]{64}", expected) or not hmac.compare_digest(result, expected)
    ):
        raise _Refusal("checkpoint_mismatch")
    return result


def _validate(path: Path, name: str) -> None:
    if name == journal_views.NAME:
        journal_views.read(path)
        return
    if name.endswith(".json"):
        if path.stat().st_size > 16 * _CHUNK:
            raise ValueError("oversized settings")
        data = json.loads(path.read_bytes())
        keys = ("allow", "deny") if name == "scope.json" else ("programs",)
        if not isinstance(data, dict) or not all(isinstance(data.get(k), list) for k in keys):
            raise ValueError("invalid settings")
        return
    uri = path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        table = "jobs" if name == "note-jobs.db" else name.removesuffix(".db")
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone() or db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
            raise _Refusal("database_check_failed")


def verify(source: Path, expected: str) -> dict:
    entries = _members(source, sealed=True)
    hashes = {n: _stream(source / (n + _SUFFIX), v) for n, v in entries.items()}
    # Authenticate against the owner's separate checkpoint before invoking a parser.
    digest = _pin("cold-journal-v1", hashes, expected)
    for name in entries:
        _validate(source / (name + _SUFFIX), name)
    if _members(source, sealed=True) != entries:
        raise _Refusal("backup_changed")
    return {"ok": True, "files": len(entries), "sha256": digest}


def copy_journal(source: Path, destination: Path, *, restore_pin: str | None = None) -> dict:
    restoring = restore_pin is not None
    if restore_pin is not None:
        verify(source, restore_pin)
    else:
        check_location(str(source))
    entries = _members(source, sealed=restoring)
    _check_path(destination)
    if destination.is_relative_to(source):
        raise _Refusal("overlapping_directories")
    parent = destination.parent
    persistence.check_owner(parent.lstat())
    destination.mkdir(mode=0o700, exist_ok=False)
    marker = destination / _MARKER
    marker.touch(mode=0o600, exist_ok=False)
    persistence.fsync_directory(str(destination))
    written: dict[str, str] = {}
    for name, info in entries.items():
        src = source / (name + _SUFFIX if restoring else name)
        dst = destination / (name if restoring else name + _SUFFIX)
        written[name] = _stream(src, info, dst)
    if entries != _members(source, sealed=restoring):
        raise _Refusal("source_changed")
    digest = _pin("cold-journal-v1", written, restore_pin)
    for name, checksum in written.items():
        dst = destination / (name if restoring else name + _SUFFIX)
        if _stream(dst, _file_info(dst, private=True)) != checksum:
            raise _Refusal("copy_mismatch")
        _validate(dst, name)
    persistence.fsync_directory(str(destination))
    marker.unlink()
    persistence.fsync_directory(str(destination))
    persistence.fsync_directory(str(parent))
    return {"ok": True, "files": len(entries), "sha256": digest}


def audit_checkpoint(expected: str | None) -> dict:
    """Seal the exact frozen set of local JSONL segments. No sidecar secret or automatic repin."""
    path = Path(os.environ["MOONMCP_AUDIT_LOG"])
    _check_path(path.parent)
    persistence.check_owner(path.parent.lstat())
    segments = [path, *(path.with_name(f"{path.name}.{i}") for i in range(1, 21))]

    def inventory() -> dict[Path, tuple[int, ...]]:
        return {p: _file_info(p, private=True) for p in segments if os.path.lexists(p)}

    files = inventory()
    if path not in files:
        raise _Refusal("audit_unavailable")
    hashes = {p.name: _stream(p, info) for p, info in files.items()}
    if inventory() != files:
        raise _Refusal("audit_changed")
    return {"ok": True, "segments": len(files), "sha256": _pin("audit-v1", hashes, expected)}


def status() -> dict:
    """Output contains only fixed policy names, booleans and diagnostic codes."""
    report = validate_config()
    return {
        "ok": report["ok"], "configuration": report,
        "controls": {
            "strict_state_requested": os.getenv("MOONMCP_STRICT_STATE") == "1",
            "note_pins_configured": "MOONMCP_NOTE_PINS" in os.environ,
            "audit_path_configured": bool(os.getenv("MOONMCP_AUDIT_LOG")),
            "posix_permissions": os.name == "posix",
            "client_curated_writes": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("status")
    commands.add_parser("audit-seal")
    commands.add_parser("audit-verify").add_argument("--sha256", required=True)
    commands.add_parser("backup").add_argument("destination", type=Path)
    for action in ("verify", "restore"):
        cmd = commands.add_parser(action)
        cmd.add_argument("source", type=Path)
        cmd.add_argument("--sha256", required=True)
        if action == "restore":
            cmd.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "status":
            result = status()
        elif args.action == "backup":
            result = copy_journal(Path(os.environ["MOONMCP_STATE_DIR"]), args.destination)
        elif args.action == "verify":
            result = verify(args.source, args.sha256)
        elif args.action == "restore":
            result = copy_journal(args.source, args.destination, restore_pin=args.sha256)
        else:
            result = audit_checkpoint(getattr(args, "sha256", None))
    except (OSError, ValueError, sqlite3.Error, KeyError, RecursionError, OverflowError) as exc:
        code = {
            FileExistsError: "destination_exists",
            FileNotFoundError: "missing_path",
            PermissionError: "permission_denied",
            KeyError: "missing_configuration",
        }.get(type(exc), "check_failed")
        result = {"ok": False, "error": str(exc) if isinstance(exc, _Refusal) else code,
                  "action": args.action}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    from .owner_config import run_configured

    raise SystemExit(run_configured(main))
