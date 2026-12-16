"""Runtime patcher for the installed Strix sandbox bootstrap.

Adds a bug-bounty header tamper rule to every Caido bootstrap, so all HTTP
traffic Strix generates inside its sandbox proxy carries the mandated
header. Edit is idempotent and fully revertible.

Usage:
    python3 -m scripts.install_strix_proxy_patch           # apply
    python3 -m scripts.install_strix_proxy_patch --check   # detect state
    python3 -m scripts.install_strix_proxy_patch --revert  # restore original

Locates the active module in preference order: ``STRIX_PACKAGE_PATH``,
``pipx`` venvs, then any importable ``strix`` on ``sys.path``.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import shutil
import sys
from pathlib import Path

MARK_BEGIN = "# >>> moonmcp strix proxy patch >>>"
MARK_END = "# <<< moonmcp strix proxy patch <<<"

HELPER_NAME = "_create_bb_tamper_rule"

HELPER_SRC = r'''# >>> moonmcp strix proxy patch >>>
async def _create_bb_tamper_rule(session, *, container_url, header, value, attempts=10):
    """Register + enable a requestHeader-add tamper rule in sandbox Caido."""
    import asyncio
    import json as _json

    def _q(query):
        return _json.dumps({"query": query})

    async def _call(query):
        last = "no attempt"
        for i in range(1, attempts + 1):
            result = await session.exec(
                "curl", "-fsS", "-X", "POST",
                "-H", "Content-Type: application/json",
                "-d", _q(query),
                container_url + "/graphql",
                timeout=15,
            )
            if result.ok():
                try:
                    payload = _json.loads(result.stdout)
                except _json.JSONDecodeError as exc:
                    last = "unparseable: %s: %r" % (exc, result.stdout)
                else:
                    if "errors" not in payload:
                        return payload
                    last = "graphql errors: " + repr(payload["errors"])
                    return payload
            else:
                stderr = result.stderr.decode("utf-8", errors="replace")[:200]
                last = "curl exit %s: %s" % (result.exit_code, stderr)
            await asyncio.sleep(min(2.0 * i, 8.0))
        raise RuntimeError(
            "tamper query failed after %d attempts: %s" % (attempts, last)
        )

    coll = await _call(
        'mutation { createTamperRuleCollection(input: {name: "bb-header"}) '
        "{ collection { id } } }"
    )
    collection_id = coll["data"]["createTamperRuleCollection"]["collection"]["id"]

    q = (
        "mutation { createTamperRule(input: {collectionId: \"%s\", name: \"bb-header\", "
        "section: {requestHeader: {operation: {add: {"
        "matcher: {name: \\\"%s\\\"}, replacer: {term: {term: \\\"%s\\\"}}}}}}},"
        "sources: [INTERCEPT, AUTOMATE, REPLAY]) "
        "{ rule { id } } } }"
        % (collection_id, header.replace("\\", "\\\\").replace('"', '\\"'),
           value.replace("\\", "\\\\").replace('"', '\\"'))
    )
    rule = await _call(q)
    rule_id = rule["data"]["createTamperRule"]["rule"]["id"]

    await _call(
        'mutation { toggleTamperRule(id: "%s", enabled: true) { rule { id } } }'
        % rule_id
    )
# <<< moonmcp strix proxy patch <<<'''

INJECT_SRC = '''# >>> moonmcp strix proxy patch >>>
# Bug-bounty header injection (MoonMCP patch). Adds a Caido tamper rule so
# every proxied request carries the mandated header. No-op unless both
# STRIX_BB_HEADER and STRIX_BB_VALUE are set.
import os as _bb_os

_bb_header = _bb_os.environ.get("STRIX_BB_HEADER", "")
_bb_value = _bb_os.environ.get("STRIX_BB_VALUE", "")
if _bb_header and _bb_value and _bb_os.environ.get("STRIX_PROXY_MODE", "inject") != "off":
    await _create_bb_tamper_rule(
        session, container_url=container_url, header=_bb_header, value=_bb_value
    )
# <<< moonmcp strix proxy patch <<<\n'''

ORIG_BOOTSTRAP_HEAD = (
    "async def bootstrap_caido(\n"
    "    session: BaseSandboxSession,\n"
    "    *,\n"
    "    host_url: str,\n"
    "    container_url: str,\n"
    ") -> Client:\n"
    '    """Connect to the in-container Caido sidecar and select a fresh project."""\n'
    '    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)\n'
)

ANCHOR = (
    '    await client.project.select(project.id)\n'
    '    logger.info("Caido project selected: %s", project.id)\n'
)


def find_module() -> Path:
    import os

    candidates: list[Path] = []
    env = os.environ.get("STRIX_PACKAGE_PATH")
    if env:
        candidates.append(Path(env))
    pipx_root = Path.home() / ".local/share/pipx/venvs"
    if pipx_root.is_dir():
        candidates.extend(sorted(pipx_root.glob("strix-agent/lib/python*/site-packages/strix")))
    spec = importlib.util.find_spec("strix")
    if spec and spec.submodule_search_locations:
        candidates.append(Path(list(spec.submodule_search_locations)[0]))
    for cand in candidates:
        target = cand / "runtime" / "caido_bootstrap.py"
        if target.is_file():
            return target
    raise SystemExit("caido_bootstrap.py not found (set STRIX_PACKAGE_PATH)")


def apply(path: Path) -> int:
    text = path.read_text()
    if MARK_BEGIN in text:
        print(f"already patched: {path}")
        return 0
    if ORIG_BOOTSTRAP_HEAD not in text:
        print(f"ERROR: bootstrap signature changed, refusing to patch {path}")
        return 1
    if ANCHOR not in text:
        print(f"ERROR: injection anchor not found in {path}")
        return 1
    backup = path.with_suffix(".py.bak-moonmcp")
    shutil.copy2(path, backup)
    text = text.replace(ANCHOR, ANCHOR + INJECT_SRC, 1)
    marker = "async def _login_as_guest("
    helper_missing = "async def " + HELPER_NAME not in text
    if helper_missing:
        text = text.replace(marker, HELPER_SRC + "\n\n\n" + marker, 1)
    if MARK_BEGIN not in text or "async def " + HELPER_NAME not in text:
        print(f"ERROR: patch application failed for {path}")
        return 1
    path.write_text(text)
    print(f"patched: {path}")
    print(f"backup: {backup}")
    return 0


def revert(path: Path) -> int:
    text = path.read_text()
    backup = path.with_suffix(".py.bak-moonmcp")
    if backup.is_file():
        shutil.copy2(backup, path)
        backup.unlink()
        print(f"reverted from backup: {path}")
        return 0
    if MARK_BEGIN not in text:
        print(f"nothing to revert: {path}")
        return 0
    pattern = re.escape(MARK_BEGIN) + r".*?" + re.escape(MARK_END) + r"\n?"
    text = re.sub(pattern, "", text, flags=re.S)
    path.write_text(text)
    print(f"patch markers stripped: {path}")
    return 0


def check(path: Path) -> int:
    text = path.read_text()
    state = "PATCHED" if MARK_BEGIN in text else "clean"
    print(f"{state}: {path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--revert", action="store_true")
    args = parser.parse_args()
    target = find_module()
    if args.check:
        return check(target)
    if args.revert:
        return revert(target)
    return apply(target)


if __name__ == "__main__":
    sys.exit(main())
