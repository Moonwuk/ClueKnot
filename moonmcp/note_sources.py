"""File identity for local Markdown citations. Never interpret note text as instructions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import ExitStack
from pathlib import Path

MAX_BYTES = 5_000_000

# Only these two logical namespaces can be re-opened. The tool caller cannot
# supply a filesystem root. URL encoding, backslashes and fragments in names
# are deliberately unsupported so that each locator has a single meaning.
_LINE = re.compile(r"[1-9][0-9]{0,6}")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", re.I)
_PART = re.compile(r"[\w ()+,.'@&-]{1,255}")


def configured_root() -> Path | None:
    """Only an explicitly selected directory may supply Obsidian notes."""
    value = os.environ.get("MOONMCP_NOTES_DIR", "").strip()
    if not value:
        return None
    try:
        folder = Path(value).expanduser()
        if (folder.is_absolute() and ".." not in folder.parts and folder.is_dir()
                and not any(p.is_symlink() for p in (folder, *folder.parents))
                and folder.resolve() not in (Path(folder.anchor), Path.home().resolve())):
            return folder
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def parse(ref: str) -> tuple[str, str, int] | None:
    """Parse exactly the relative locator used in a Markdown search hit."""
    if len(ref) > 1024:
        return None
    namespace, _, rest = ref.partition("/")
    file, _, number = rest.partition("#L")
    if namespace not in {"writeups", "obsidian"} or not _LINE.fullmatch(number):
        return None
    if not valid_name(file):
        return None
    return namespace, file, int(number)


def valid_name(file: str) -> bool:
    parts = file.split("/")
    return (len(parts) <= 16 and file.lower().endswith(".md")
            and all(_PART.fullmatch(p) and not p.startswith((".", " "))
                    and not p.endswith((".", " ")) and not _DEVICE.fullmatch(p)
                    for p in parts))


def _open(root: Path, relative: Path) -> int:
    """Open one regular file under a trusted root, never through a symlink."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    file_flags = flags | getattr(os, "O_NONBLOCK", 0)
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        with ExitStack() as stack:
            directory = os.open(root, flags | os.O_DIRECTORY)
            stack.callback(os.close, directory)
            for part in relative.parts[:-1]:
                directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
                stack.callback(os.close, directory)
            return os.open(relative.name, file_flags, dir_fd=directory)
    path = root
    for part in relative.parts:
        path /= part
        attrs = getattr(path.lstat(), "st_file_attributes", 0)
        if path.is_symlink() or attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("Note links are unavailable")
    return os.open(path, file_flags)


def read(root: Path, relative: Path, limit: int) -> tuple[bytes, int]:
    """Use identical bytes for both search and version checks, or fail closed."""
    if (relative.anchor or ".." in relative.parts or not relative.name
            or root.is_symlink() or not (root / relative).is_file()):
        raise OSError("Note unavailable")
    with os.fdopen(_open(root, relative), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
            raise OSError("Note unavailable")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (after.st_nlink != 1 or before.st_size != len(raw) or after.st_size != len(raw) or len(raw) > limit
            or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
        raise OSError("Note changed during reading")
    return raw, after.st_mtime_ns


def note_pins() -> dict[str, str] | None:
    """Optional exact allowlist from the owner. An empty map denies all notes."""
    value = os.getenv("MOONMCP_NOTE_PINS")
    if value is None:
        return None

    def unique(pairs: list[tuple]) -> dict:
        if len(pairs) != len(dict(pairs)):
            raise ValueError("ambiguous note policy")
        return dict(pairs)

    if len(value) > 65536:
        raise ValueError("oversized note policy")
    try:
        pins = json.loads(value, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("invalid note policy") from None
    return validate_pins(pins)


def validate_pins(pins: object) -> dict[str, str]:
    if not isinstance(pins, dict) or len(pins) > 128 or any(
        not valid_name(name) or not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        for name, digest in pins.items()
    ):
        raise ValueError("invalid note policy")
    return pins


def read_note(root: Path, relative: Path, limit: int) -> tuple[bytes, int]:
    """Enforce the owner's version selection on the exact bytes being returned."""
    try:
        pins = note_pins()
    except ValueError:
        raise OSError("Note policy unavailable") from None
    name = relative.as_posix()
    if not valid_name(name) or (pins is not None and name not in pins):
        raise OSError("Note unavailable")
    raw, stamp = read(root, relative, limit)
    if pins is not None and hashlib.sha256(raw).hexdigest() != pins[name]:
        raise OSError("Note requires review")
    return raw, stamp
