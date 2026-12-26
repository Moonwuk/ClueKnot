"""Read-only checks on one bounded dashboard projection. No other database reads."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections import defaultdict


def _label(value: str) -> str:
    """Fold display spelling only. Never fold contexts, predicates or note bodies."""
    return unicodedata.normalize("NFC", " ".join(value.split()).casefold())


def _key(*parts: str) -> bytes:
    # Private to this projection. Bound retained memory even for large revisions.
    return hashlib.sha256(json.dumps(parts).encode()).digest()


def _order(code: str) -> tuple[str, int]:
    return code[0], int(code[1:])


class GraphReview:
    """Only owners can learn equality across otherwise hidden fields."""

    def __init__(self, *, owner: bool):
        self.owner = owner
        self._keys: dict[str, bytes] = {}
        self._unresolved: set[str] = set()
        self._relations: dict[bytes, list[int]] = defaultdict(list)

    def entity(self, code: str, kind: str, identity: str, name: str) -> None:
        if not self.owner or not all(isinstance(v, str) for v in (kind, identity, name)):
            return
        if not kind.strip() or len(name) > 4096:
            return
        label = _label(name)
        if label:
            self._keys[code] = _key("E", kind, identity, label)

    def note(self, code: str, entry: dict) -> None:
        """Called only for the accepted current revision, never for a proposal."""
        if not self.owner:
            return
        kind, identity = entry.get("kind"), entry.get("target_identity")
        title, body = entry.get("title"), entry.get("body")
        if not (
            isinstance(kind, str)
            and kind.strip()
            and isinstance(identity, str)
            and isinstance(title, str)
            and isinstance(body, str)
            and body.strip()
        ):
            return
        label = _label(title)
        if label:
            self._keys[code] = _key("M", kind, identity, label, body)

    def unresolved(self, code: str) -> None:
        if self.owner:
            self._unresolved.add(code)

    def relation(self, index: int, src: str, dst: str, verb: str, identity: str) -> None:
        if self.owner and isinstance(identity, str) and isinstance(verb, str) and verb.strip():
            # Keep raw predicates distinct even when both display as "связь".
            self._relations[_key(src, dst, verb, identity)].append(index)

    def result(self, nodes: dict[str, dict], edges: list[list[str]], *, complete: bool) -> dict:
        linked: set[str] = set()
        loops: set[str] = set()
        for src, dst, _ in edges:
            if src == dst:
                loops.add(src)
            else:
                linked.update((src, dst))
        isolation = {}
        for code in sorted(nodes.keys() - linked, key=_order):
            if code in self._unresolved:
                isolation[code] = "unresolved"
            elif code in loops:
                isolation[code] = "self"
            else:
                isolation[code] = "isolated" if complete else "no_visible_links"
        if not self.owner:
            return {"isolation": isolation}

        groups: dict[bytes, list[str]] = defaultdict(list)
        compared = {"M": 0, "E": 0}
        for code in sorted(self._keys, key=_order):
            if code.startswith("M"):
                node = nodes[code]
                # Include malformed rows in the ambiguity check, even when
                # their content could not yield a key.
                if sum(v["accepted"] and v["n"] == node["current"] for v in node["versions"]) != 1:
                    continue
            groups[self._keys[code]].append(code)
            compared[code[0]] += 1
        return {
            "isolation": isolation,
            "compared": compared,
            "matches": [ids for ids in groups.values() if len(ids) > 1],
            "relations_checked": sum(map(len, self._relations.values())),
            "repeated": [
                {"index": indices[0], "count": len(indices)}
                for indices in self._relations.values()
                if len(indices) > 1
            ],
        }
