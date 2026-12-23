"""Read the administrator's policy outside the MCP client's writable journal.

The administrator owns the installation and the policy tree. The server and
its clients run unprivileged. Neither MCP arguments nor the environment can
choose a policy file. A missing or unreadable policy grants nothing.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Any

_DIRECTORIES = ("etc", "clueknot", "scope.d")
MAX_BYTES = 64 * 1024
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class OwnerScope:
    status: str
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    allow_intrusive: bool = False
    allow_external_tools: bool = False


def _check_owner(info: os.stat_result, *, directory: bool) -> None:
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("untrusted policy permissions")
    if not directory and (info.st_nlink != 1 or info.st_size > MAX_BYTES):
        raise ValueError("invalid policy file")


def _read_file(directories: tuple[str, ...], filename: str) -> bytes:
    # O_NOFOLLOW protects only the final component of each open. Walk from
    # the filesystem root and check the same descriptors that we use.
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open("/", flags | os.O_DIRECTORY)
        stack.callback(os.close, parent)
        _check_owner(os.fstat(parent), directory=True)
        for part in directories:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
            _check_owner(os.fstat(parent), directory=True)
        fd = os.open(filename, flags | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        _check_owner(info, directory=False)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_BYTES + 1)
        after = os.fstat(fd)
        if (len(raw) != info.st_size or after.st_mtime_ns != info.st_mtime_ns
                or after.st_ctime_ns != info.st_ctime_ns):
            raise ValueError("policy changed during read")
        return raw


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate key")
    return obj


def _rules(entries: object) -> tuple[str, ...]:
    if not isinstance(entries, list):
        raise ValueError("expected rule list")
    rules = []
    for value in entries:
        if not isinstance(value, str) or not value.isascii() or not value or "%" in value:
            raise ValueError("invalid rule")
        entry = value.lower()
        try:
            ipaddress.ip_network(entry, strict=True)
        except ValueError:
            host = entry.removeprefix("*.")
            if (len(host) > 253 or not any(c.isalpha() for c in host)
                    or not all(_LABEL.fullmatch(label) for label in host.split("."))):
                raise ValueError("invalid domain") from None
        rules.append(entry)
    return tuple(rules)


def _parse(raw: bytes, state_dir: str) -> OwnerScope:
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    return policy_from_mapping(obj, state_dir)


def policy_from_mapping(obj: object, state_dir: str) -> OwnerScope:
    required = {"version", "state_dir", "allow", "deny"}
    limits = {"allow_intrusive", "allow_external_tools"}
    if (not isinstance(obj, dict) or not required <= obj.keys() <= required | limits
            or any(type(obj.get(name, False)) is not bool for name in limits)
            or type(obj["version"]) is not int or obj["version"] != 1):
        raise ValueError("unknown policy schema")
    if (not os.path.isabs(state_dir) or os.path.realpath(state_dir) != state_dir
            or obj["state_dir"] != state_dir):
        return OwnerScope("journal_mismatch")
    return OwnerScope("loaded", _rules(obj["allow"]), _rules(obj["deny"]),
                      allow_intrusive=obj.get("allow_intrusive", False),
                      allow_external_tools=obj.get("allow_external_tools", False))


def _identity() -> int | OwnerScope:
    if (os.name != "posix" or os.open not in os.supports_dir_fd
            or not all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))):
        return OwnerScope("unsupported")
    uid = os.geteuid()
    if uid == 0 or uid != os.getuid():
        return OwnerScope("privileged_process")
    return uid


def read_settings_file() -> bytes | None:
    """Only absence selects legacy configuration. Never trust a client path."""
    uid = _identity()
    if isinstance(uid, OwnerScope):
        return None
    try:
        return _read_file(("etc", "clueknot", str(uid)), "clueknot.toml")
    except FileNotFoundError:
        return None


def read_owner_scope(state_dir: str) -> OwnerScope:
    """Read the legacy JSON policy for installations without a TOML file."""
    uid = _identity()
    if isinstance(uid, OwnerScope):
        return uid
    try:
        return _parse(_read_file(_DIRECTORIES, f"{uid}.json"), state_dir)
    except FileNotFoundError:
        return OwnerScope("missing")
    except (OSError, ValueError, RecursionError):
        return OwnerScope("invalid")
