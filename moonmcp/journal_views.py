"""Opt-in owner layouts. The journal's data tables always remain read-only."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from datetime import date, datetime
from pathlib import Path

from . import persistence
from .journal_check import check_location

NAME = "dashboard.json"
MAX_BYTES = 16 * 1024 * 1024
_LIMITS = {"views": 12, "frames": 12, "labels": 2400, "history": 1000, "reviews": 1000}
_ID = re.compile(r"[0-9a-f]{32}")
_CODE = re.compile(r"[EMRB][1-9]\d{0,18}", re.ASCII)


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid dashboard document")


def _version(data: dict) -> None:
    _require(type(data["revision"]) is int and 0 <= data["revision"] < 2**53)
    value = data["journal"]
    _require(
        isinstance(value, str) and (bool(_ID.fullmatch(value)) if data["revision"] else not value)
    )


_LEVELS = tuple(f"L{i}" for i in range(1, 8))
_STAMP = re.compile(r"[ME][1-9]\d{0,18}/-?\d{1,20}/[0-9:+T-]{0,25}", re.ASCII)


def _tuple(row: object, size: int) -> bool:
    return type(row) is list and len(row) == size


def _code(value: object) -> bool:
    return type(value) is str and bool(_CODE.fullmatch(value))


def _token(value: object) -> bool:
    return type(value) is str and bool(re.fullmatch(r"[a-z0-9_]{1,32}", value))


def _time(value: str) -> None:
    _require(
        isinstance(value, str)
        and bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", value))
    )
    datetime.fromisoformat(value[:-1])


def _view(v: dict) -> None:
    if v["frame"] != "":
        _time(v["frame"])
    _require(bool(v["name"].strip()) and type(v["page"]) is int and 0 <= v["page"] <= 120)
    route = v["route"]
    _require(route is None or (_tuple(route, 2) and all(map(_code, route))))
    _require(
        isinstance(v["picked"], list) and len(v["picked"]) <= 2400 and all(map(_code, v["picked"]))
    )
    for pin in v["pins"]:
        _require(_tuple(pin, 2) and _code(pin[0]) and _tuple(pin[1], 2))
        x, y = pin[1]
        _require(
            type(x) in (float, int)
            and type(y) in (float, int)
            and 76 <= x <= 854
            and 33 <= y <= 425
        )


def _snapshot(frame: dict) -> None:
    _time(frame["at"])
    _require(frame["coverage"] in ("complete", "partial", "empty"))
    ids = set()
    for node in frame["nodes"]:
        _require(_tuple(node, 4))
        code, kind, status, version = node
        _require(
            _code(code) and code not in ids and (kind == "" or _token(kind)) and _token(status)
        )
        _require(type(version) is int and abs(version) < 2**53)
        ids.add(code)
    _require(frame["coverage"] != "empty" or not ids)
    for edge in frame["edges"]:
        _require(_tuple(edge, 6))
        left, right, verb, kind, layers, notes = edge
        _require(_code(left) and _code(right) and left in ids and right in ids and _token(verb))
        _require(kind in ("", "network", "unknown", "local"))
        _require(
            isinstance(layers, list)
            and len(layers) <= 7
            and isinstance(notes, list)
            and len(notes) <= 7
        )
        for pair in layers:
            _require(_tuple(pair, 2) and pair[0] in _LEVELS and _token(pair[1]))
        for link in notes:
            _require(
                _tuple(link, 2) and link[0] in (*_LEVELS, "local") and isinstance(link[1], list)
            )
            _require(
                len(link[1]) <= 600
                and all(_code(i) and i.startswith("M") and i in ids for i in link[1])
            )


def _review(row: list) -> None:
    a, b, predicate, x, y, count, ca, cb, start, end, when, _ = row
    _require(_code(a) and _code(b) and _token(predicate))
    _require(all(type(n) is int and 0 <= n < 2**53 for n in (x, y, count)) and 1 <= count <= 2400)
    for code, stamp in ((a, ca), (b, cb)):
        _require(isinstance(stamp, str))
        creation, sep, key = stamp.partition("@")
        if creation:
            _require(len(creation) == 25 and creation.endswith("+00:00"))
            datetime.fromisoformat(creation)
        _require(
            not sep or (code.startswith("B") and (key == "missing" or bool(_ID.fullmatch(key))))
        )
    for value in (start, end):
        if value != "":
            _require(isinstance(value, str) and date.fromisoformat(value).isoformat() == value)
    _require(not start or not end or start <= end)
    _require(row[-1] == "confirm" or (not start and not end))
    _time(when)


def _validate(payload: dict) -> None:
    _require(isinstance(payload, dict) and set(payload) == _LIMITS.keys())
    for name, limit in _LIMITS.items():
        rows = payload[name]
        _require(isinstance(rows, list) and len(rows) <= limit)
        unique: set[str] = set()
        for row in rows:
            if name in ("views", "frames"):
                _require(isinstance(row, dict) and isinstance(row.get("location"), str))
                _require(bool(re.fullmatch(r"[0-9a-f]{24}", row["location"])))
                key = row.get("name" if name == "views" else "at")
                _require(isinstance(key, str) and key not in unique)
                unique.add(key)
            if name == "views":
                _require(
                    isinstance(row, dict)
                    and set(row)
                    == {
                        "format",
                        "location",
                        "name",
                        "role",
                        "frame",
                        "page",
                        "route",
                        "picked",
                        "pins",
                    }
                )
                _require(row["role"] == "owner" and row["format"] == "clueknot.board.1")
                _require(isinstance(row["name"], str) and 1 <= len(row["name"]) <= 40)
                _require(isinstance(row["pins"], list) and len(row["pins"]) <= 2400)
                _view(row)
            elif name == "frames":
                _require(
                    isinstance(row, dict)
                    and set(row) == {"at", "coverage", "edges", "format", "location", "nodes"}
                )
                _require(row["format"] == "clueknot.graph.1")
                for key in ("nodes", "edges"):
                    _require(isinstance(row[key], list) and len(row[key]) <= 2400)
                _snapshot(row)
            elif name == "labels":
                _require(
                    isinstance(row, list)
                    and len(row) == 2
                    and row[1] in ("fact", "assumption", "decision")
                )
                _require(
                    isinstance(row[0], str)
                    and row[0].startswith("M")
                    and bool(_STAMP.fullmatch(row[0]))
                )
            elif name == "history":
                _require(
                    isinstance(row, list)
                    and len(row) == 4
                    and row[2] in ("separate", "pending", "merge")
                )
                _require(all(isinstance(v, str) for v in row))
                _time(row[0])
                stamps = row[1].split(",")
                _require(all(_STAMP.fullmatch(v) for v in stamps))
                if row[2] == "merge":
                    _require(_code(row[3]) and any(v.startswith(row[3] + "/") for v in stamps))
                else:
                    _require(not row[3])
            elif name == "reviews":
                _require(
                    isinstance(row, list) and len(row) == 12 and row[-1] in ("confirm", "revoke")
                )
                _review(row)


def read(path: Path) -> dict:
    info = path.lstat()
    persistence.check_owner(info, private=True)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_BYTES)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        _require(os.path.samestat(info, os.fstat(fd)))
        raw = stream.read(MAX_BYTES + 1)
    _require(len(raw) == info.st_size)
    data = json.loads(raw)
    _require(isinstance(data, dict) and set(data) == {"journal", "revision", "payload", "bindings"})
    _version(data)
    _require(data["revision"] > 0)
    _validate(data["payload"])
    bindings = data["bindings"]
    _require(isinstance(bindings, dict) and len(bindings) <= 2400)
    for code, token in bindings.items():
        _require(
            bool(_CODE.fullmatch(code)) and isinstance(token, str) and bool(_ID.fullmatch(token))
        )
    return data


def _current(root: Path) -> dict:
    check_location(str(root))
    persistence.check_journal_root(str(root))
    try:
        return read(root / NAME)
    except FileNotFoundError:
        return {"journal": "", "revision": 0, "bindings": {}, "payload": None}


def _identity(data: dict, anchors: dict[str, str]) -> dict:
    key = data["journal"]
    return {
        "journal": key,
        "revision": data["revision"],
        "records": {
            code: hashlib.sha256(f"{key}/{anchor}".encode()).hexdigest()[:32]
            for code, anchor in anchors.items()
        }
        if key
        else {},
    }


def describe(root: Path, anchors: dict[str, str]) -> dict:
    try:
        data = _current(root)
        return {
            **_identity(data, anchors),
            "payload": data["payload"],
            "bindings": data["bindings"],
        }
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        return {"unavailable": True}


def save(root: Path, body: dict, anchors: dict[str, str]) -> dict:
    _require(set(body) == {"journal", "revision", "payload", "projection"})
    _version(body)
    _validate(body["payload"])
    _require(body["projection"] == projection(anchors))
    check_location(str(root))
    persistence.check_journal_root(str(root))
    path = root / NAME
    with persistence.path_lock(path):
        old = _current(root)
        if old["revision"] != body["revision"] or old["journal"] != body["journal"]:
            return {"conflict": True}
        data = {
            "journal": old["journal"] or secrets.token_hex(16),
            "revision": old["revision"] + 1,
            "payload": body["payload"],
        }
        _version(data)
        identity = _identity(data, anchors)
        data["bindings"] = identity["records"]
        raw = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        _require(len(raw) <= MAX_BYTES)
        persistence.atomic_write(str(path), raw)
        return identity


def projection(anchors: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(anchors, sort_keys=True).encode()).hexdigest()
