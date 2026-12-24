"""One administrator-controlled snapshot for local settings and owner policy."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from . import note_sources, osi_map, owner_scope
from .persistence import JOURNAL_FILES

# This is a closed list of local preferences, never an arbitrary env bridge.
# Defaults also define the exact TOML scalar types (bool is not an integer).
FIELDS = {
    "journal.state_dir": ("MOONMCP_STATE_DIR", ""),
    "journal.strict_state": ("MOONMCP_STRICT_STATE", True),
    "journal.expected_location_id": ("MOONMCP_EXPECTED_LOCATION_ID", ""),
    "client.compact": ("MOONMCP_COMPACT", False),
    "privacy.usage": ("MOONMCP_USAGE", False),
    "audit.path": ("MOONMCP_AUDIT_LOG", ""),
    "audit.max_bytes": ("MOONMCP_AUDIT_MAX_BYTES", 4194304),
    "audit.backups": ("MOONMCP_AUDIT_BACKUPS", 3),
    "audit.fsync": ("MOONMCP_AUDIT_FSYNC", True),
    "audit.log_level": ("MOONMCP_LOG_LEVEL", "WARNING"),
    "notes.directory": ("MOONMCP_NOTES_DIR", ""),
    "notes.project": ("MOONMCP_NOTES_PROJECT", ""),
    "notes.knowledge_dir": ("HERMES_PIPELINE_KB", ""),
    "reports.directory": ("MOONMCP_REPORTS_DIR", ""),
    "reports.vault_dir": ("MOONMCP_VAULT_DIR", ""),
    "dashboard.archive_dir": ("MOONMCP_DASHBOARD_ARCHIVES", ""),
    "dashboard.usage_file": ("MOONMCP_DASHBOARD_USAGE", ""),
}
_PATHS = {"journal.state_dir", "audit.path", "notes.directory", "notes.knowledge_dir",
          "reports.directory", "reports.vault_dir", "dashboard.archive_dir", "dashboard.usage_file"}
_GROUPS = {key.split(".")[0] for key in FIELDS}
_SCOPE_KEYS = {"allow", "deny", "allow_intrusive", "allow_external_tools"}


class ConfigError(ValueError):
    """Only fixed field names and error codes are safe to display."""


@dataclass(frozen=True)
class Snapshot:
    environment: Mapping[str, str]
    policy: owner_scope.OwnerScope
    osi: tuple[osi_map.Connection, ...] = ()


def _check_path(key: str, value: str) -> None:
    if not value and key != "journal.state_dir":
        return
    path = Path(value)
    if (not path.is_absolute() or value.startswith("//") or not path.name
            or str(path) != value or os.path.realpath(value) != value
            or (path.exists() and not (path.is_file() if key in {"audit.path", "dashboard.usage_file"} else path.is_dir()))):
        raise ConfigError(key)


def _parse(raw: bytes) -> Snapshot:
    if len(raw) > owner_scope.MAX_BYTES:
        raise ConfigError("file_size")
    data = tomllib.loads(raw.decode("utf-8"))
    if type(data.get("version")) is not int or data["version"] != 1:
        raise ConfigError("version")
    scope = data.pop("scope", None)
    if not isinstance(scope, dict) or scope.keys() - _SCOPE_KEYS:
        raise ConfigError("scope")
    data.pop("version")
    if data.keys() - _GROUPS:
        raise ConfigError("unknown_section")
    for group, table in data.items():
        if not isinstance(table, dict) or any(
            f"{group}.{key}" not in FIELDS
            and (group, key) not in (("notes", "pins"), ("dashboard", "osi"))
            for key in table
        ):
            raise ConfigError(group)

    values: dict[str, Any] = {}
    env: dict[str, str] = {}
    for key, (name, default) in FIELDS.items():
        section, field = key.split(".")
        value = data.get(section, {}).get(field, default)
        if type(value) is not type(default):
            raise ConfigError(key)
        if isinstance(value, str) and (value.strip() != value or not value.isprintable()):
            raise ConfigError(key)
        if isinstance(value, str) and key in _PATHS:
            _check_path(key, value)
        values[key] = value
        if value != "":
            env[name] = str(int(value)) if isinstance(value, bool) else str(value)
    pin = values["journal.expected_location_id"]
    if pin and not re.fullmatch("[0-9a-f]{24}", pin):
        raise ConfigError("journal.expected_location_id")
    if not 512 <= values["audit.max_bytes"] <= sys.maxsize:
        raise ConfigError("audit.max_bytes")
    if not 0 <= values["audit.backups"] <= 20:
        raise ConfigError("audit.backups")
    if values["audit.log_level"] not in {"ERROR", "WARNING", "INFO", "DEBUG"}:
        raise ConfigError("audit.log_level")
    if len(values["notes.project"]) > 300:
        raise ConfigError("notes.project")
    if "pins" in data.get("notes", {}):
        try:
            pins = note_sources.validate_pins(data["notes"]["pins"])
        except ValueError:
            raise ConfigError("notes.pins") from None
        env["MOONMCP_NOTE_PINS"] = json.dumps(pins, ensure_ascii=False, separators=(",", ":"))
    state = values["journal.state_dir"]
    if values["audit.path"] == state or values["audit.path"] in {str(Path(state) / name) for name in JOURNAL_FILES}:
        raise ConfigError("audit.path")
    archives = values["dashboard.archive_dir"]
    if archives and (Path(archives).is_relative_to(state) or Path(state).is_relative_to(archives)):
        raise ConfigError("dashboard.archive_dir")
    notes, vault = values["notes.directory"], values["reports.vault_dir"]
    if notes and vault and Path(vault).is_relative_to(notes):
        raise ConfigError("reports.vault_dir")
    try:
        policy = owner_scope.policy_from_mapping({"version": 1, "state_dir": state, **scope}, state)
    except ValueError:
        raise ConfigError("scope") from None
    if policy.status != "loaded":
        raise ConfigError("journal.state_dir")
    try:
        osi = osi_map.parse(data.get("dashboard", {}).get("osi", []))
    except ValueError:
        raise ConfigError("dashboard.osi") from None
    return Snapshot(MappingProxyType(env), policy, osi)


def parse(raw: bytes) -> Snapshot:
    """Parse untrusted drafts without echoing any contents or applying settings."""
    try:
        return _parse(raw)
    except ConfigError:
        raise
    except (ValueError, RecursionError, OSError, OverflowError):
        raise ConfigError("invalid_toml") from None


def installed() -> Snapshot | None:
    try:
        raw = owner_scope.read_settings_file()
    except (OSError, ValueError):
        raise ConfigError("untrusted_file") from None
    return parse(raw) if raw is not None else None


def legacy_value(key: str) -> Any:
    name, default = FIELDS[key]
    raw = os.environ[name].strip()
    if isinstance(default, bool):
        if raw in ("0", "1"):
            return raw == "1"
        if key in {"audit.fsync", "client.compact"}:
            if raw.lower() in {"yes", "on", "true", "no", "off", "false"}:
                return raw.lower() in {"yes", "on", "true"}
        raise ConfigError(key)
    if isinstance(default, int):
        try:
            return int(raw)
        except ValueError:
            raise ConfigError(key) from None
    return raw.upper() if key == "audit.log_level" else raw


def _check_conflicts(snapshot: Snapshot) -> None:
    for name, rules in (("MOONMCP_SCOPE", snapshot.policy.allow),
                        ("MOONMCP_SCOPE_EXCLUDE", snapshot.policy.deny)):
        if name in os.environ:
            entries = os.environ[name].replace("\n", ",").split(",")
            if {e.strip() for e in entries if e.strip()} != set(rules):
                raise ConfigError("environment_conflict." + name)
    for key, (name, _) in FIELDS.items():
        if name in os.environ:
            value = legacy_value(key)
            text = str(int(value)) if isinstance(value, bool) else str(value)
            if text != snapshot.environment.get(name, ""):
                raise ConfigError("environment_conflict." + key)
    if "MOONMCP_NOTE_PINS" in os.environ:
        try:
            pins = note_sources.note_pins()
        except ValueError:
            raise ConfigError("notes.pins") from None
        if pins != json.loads(snapshot.environment.get("MOONMCP_NOTE_PINS", "null")):
            raise ConfigError("environment_conflict.notes.pins")


# The standalone process enters once before importing the application. Scope
# comes from the same immutable read even when the first MCP call is lazy.
_active: ContextVar[Snapshot | None] = ContextVar("owner_config")


def policy_for(state_dir: str) -> owner_scope.OwnerScope:
    snapshot = _active.get()
    if snapshot is None:
        return owner_scope.read_owner_scope(state_dir)
    if snapshot.environment["MOONMCP_STATE_DIR"] != state_dir or os.path.realpath(state_dir) != state_dir:
        return owner_scope.OwnerScope("journal_mismatch")
    return snapshot.policy


@contextmanager
def configured() -> Iterator[Snapshot | None]:
    try:
        current = _active.get()
    except LookupError:
        pass
    else:
        yield current
        return

    snapshot = installed()
    if snapshot is not None:
        _check_conflicts(snapshot)
    environment = snapshot.environment if snapshot else {}
    before = {name: os.environ.get(name) for name in environment}
    token = _active.set(snapshot)
    try:
        os.environ.update(environment)
        yield snapshot
    finally:
        _active.reset(token)
        for name, old in before.items():
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old


def run_configured(action: Callable[[], int | None]) -> int:
    try:
        with configured():
            return action() or 0
    except ConfigError as exc:
        print(f"Invalid clueknot.toml: {exc}", file=sys.stderr)
        return 2
