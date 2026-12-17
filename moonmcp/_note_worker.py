"""One fixed Markdown calculation in a fresh Linux process. No application imports."""

from __future__ import annotations

import ctypes as c
import errno
import json
import os
import re
import socket
import sys

_WORD = re.compile(r"[^\W_]+(?:[-’'][^\W_]+)*")
_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]|$)", re.MULTILINE)
_WIKI = re.compile(r"\[\[[^\[\]\n]{1,512}\]\]")
_TASK = re.compile(r"^ {0,3}[-*+] \[ \] ", re.MULTILINE)


def _confine() -> None:
    """Install a default-deny syscall filter before reading any document bytes."""
    if sys.platform != "linux" or not sys.flags.isolated or not sys.flags.no_site:
        raise RuntimeError("unsupported isolation")
    import resource

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_release.argtypes = [c.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    lib.seccomp_load.argtypes = [c.c_void_p]
    deny, allow = 0x00050000 | errno.EPERM, 0x7FFF0000  # SCMP_ACT_ERRNO, SCMP_ACT_ALLOW
    ctx = lib.seccomp_init(deny)
    if not ctx:
        raise RuntimeError("no filter")
    try:
        for name in (
            b"read",
            b"write",
            b"close",
            b"exit",
            b"exit_group",
            b"brk",
            b"mmap",
            b"munmap",
            b"mremap",
            b"madvise",
            b"futex",
            b"rt_sigreturn",
        ):
            nr = lib.seccomp_syscall_resolve_name(name)
            if nr >= 0 and lib.seccomp_rule_add(ctx, allow, nr, 0):
                raise RuntimeError("filter invalid")
        if lib.seccomp_load(ctx):
            raise RuntimeError("filter unavailable")
    finally:
        lib.seccomp_release(ctx)
    # No connections or external targets. Both local operations must be denied.
    for attempt in (lambda: os.open(os.devnull, os.O_RDONLY), socket.socket):
        try:
            attempt()
        except PermissionError as exc:
            if exc.errno == errno.EPERM:
                continue
        raise RuntimeError("isolation not confirmed")


def main() -> int:
    _confine()
    if sys.argv[1:] == ["self-test"]:
        return 0
    data = sys.stdin.buffer.read(262145)
    if len(data) > 262144 or b"\x00" in data:
        return 2
    text = data.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    if sys.argv[1:] == ["outline"]:
        result = dict(words=len(_WORD.findall(text)), headings=len(_HEADING.findall(text)))
    elif sys.argv[1:] == ["wiki"]:
        result = dict(wikilinks=len(_WIKI.findall(text)), open_tasks=len(_TASK.findall(text)))
    else:
        return 2
    sys.stdout.buffer.write(json.dumps(result).encode())
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception:
        code = 2
    os._exit(code)
