"""Read-only comparison of local Strix module copies with a trusted reference digest."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import NoReturn

from . import note_sources

_LIMIT = 4 * 1024 * 1024
_MARKER = b"moonmcp strix proxy patch"


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse normally echoes the rejected input, which can include private paths.
        raise ValueError("invalid arguments")


def _read(path: Path) -> bytes:
    # Walk from the filesystem anchor so an intermediate link cannot become
    # a trusted parent. For relative paths the caller selects the working directory.
    root = Path(path.anchor or ".")
    if path.drive and not path.is_absolute():
        raise ValueError("drive-relative path")
    data, _ = note_sources.read(root, path.relative_to(root), _LIMIT)
    if not data.strip() or b"\x00" in data:
        raise ValueError("expected nonempty source")
    return data


def _describe(data: bytes, reference: str | None) -> dict[str, bool | None]:
    return {
        "legacy_marker": _MARKER in data,
        "matches_reference": (
            None if reference is None else hashlib.sha256(data).hexdigest() == reference
        ),
    }


def audit(module: Path, backup: Path | None, reference: str | None) -> dict:
    """Compare exact bytes. Never import, execute or modify the selected files."""
    if reference is not None:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", reference):
            raise ValueError("invalid reference")
        reference = reference.lower()

    current = _read(module)
    saved = _read(backup) if backup is not None else None
    files = {"module": _describe(current, reference)}
    if saved is not None:
        files["backup"] = _describe(saved, reference)

    status = "matches_reference" if reference else "unverified"
    if (saved is not None and current != saved) or any(
        f["legacy_marker"] or f["matches_reference"] is False for f in files.values()
    ):
        status = "review_required"
    return {
        "status": status,
        "files": files,
        "same_bytes": None if saved is None else current == saved,
    }


def main() -> int:
    parser = _Parser(prog="installation_audit", description=__doc__, allow_abbrev=False)
    parser.add_argument("module", type=Path, help="Local copy of the module")
    parser.add_argument(
        "--backup", type=Path, action="append", help="Optional local backup to compare"
    )
    parser.add_argument(
        "--reference-sha256", action="append", help="Digest of an independently trusted original"
    )
    try:
        args = parser.parse_args()
        if any(len(values or []) > 1 for values in (args.backup, args.reference_sha256)):
            raise ValueError("duplicate option")
        result = audit(
            args.module,
            args.backup[0] if args.backup else None,
            args.reference_sha256[0] if args.reference_sha256 else None,
        )
    except (OSError, ValueError, RuntimeError):
        print(json.dumps({"status": "invalid_or_unreadable_input"}))
        return 2
    print(json.dumps(result, indent=2))
    return {"matches_reference": 0, "review_required": 1, "unverified": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
