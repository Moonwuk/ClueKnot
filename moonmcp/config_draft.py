"""Offline drafts. Nothing here installs policy or edits live settings."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from . import note_sources, owner_scope
from .owner_config import FIELDS, ConfigError, installed, legacy_value, parse


def check_draft(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    if path.is_symlink() or not path.is_file():
        raise ConfigError("draft_file")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ConfigError("draft_file")
        parse(stream.read(owner_scope.MAX_BYTES + 1))


def _literal(value: Any) -> str:
    # Only strings, booleans, integers and lists of strings occur here.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _legacy(state: str) -> dict[str, Any]:
    if installed() is not None:
        raise ConfigError("already_installed")
    values = {key: legacy_value(key) for key, (name, _) in FIELDS.items() if name in os.environ}
    # The historic default was less strict. Preserve it in a migration draft
    # until the owner has reviewed the permissions of existing journal files.
    values.setdefault("journal.strict_state", False)
    policy = owner_scope.read_owner_scope(state)
    if policy.status not in {"missing", "loaded"}:
        raise ConfigError("legacy_policy." + policy.status)
    for key in ("allow", "deny", "allow_intrusive", "allow_external_tools"):
        values["scope." + key] = getattr(policy, key)
    return values


def render(*, migrate: bool) -> bytes:
    template = Path(__file__).with_name("clueknot.toml")
    if not template.is_file():  # source checkout or editable install
        template = template.parent.parent / "clueknot.toml"
    state = os.environ.get("MOONMCP_STATE_DIR", "").strip() or os.path.expanduser("~/.hermes/moonmcp_state")
    changes = _legacy(state) if migrate else {}
    changes["journal.state_dir"] = state
    section = ""
    lines = []
    for line in template.read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            section = line[1:-1]
        elif not line.startswith("#") and " = " in line:
            key = line.partition(" = ")[0]
            full = section + "." + key
            if full in changes:
                line = key + " = " + _literal(changes.pop(full))
        lines.append(line)
    if changes:
        raise ConfigError("template")
    if migrate:
        try:
            pins = note_sources.note_pins()
        except ValueError:
            raise ConfigError("notes.pins") from None
        if pins is not None:
            lines.extend(["", "[notes.pins]"])
            lines.extend(f"{_literal(k)} = {_literal(v)}" for k, v in pins.items())
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    parse(raw)
    return raw


def create_draft(path: Path, *, migrate: bool) -> None:
    try:
        raw = render(migrate=migrate)
    except UnicodeError:
        raise ConfigError("encoding") from None
    # Exclusive creation also rejects dangling symlinks. Never overwrite an
    # existing backup or make changes to the source files during migration.
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
