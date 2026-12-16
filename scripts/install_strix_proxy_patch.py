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

The injected call block is 4-space indented and placed directly after the
``project.select`` anchor inside ``bootstrap_caido``, so the trailing
``return client`` remains the function's final statement.

GraphQL parameters travel as query ``variables`` (JSON-encoded), which
sidesteps string escaping inside the GraphQL document entirely. The rule
shape below was verified live against Caido 0.56.0.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import shutil
import sys
from pathlib import Path

MARK_BEGIN = "    # >>> moonmcp strix proxy patch >>>"
MARK_END = "    # <<< moonmcp strix proxy patch <<<"
HELPER_DEF = "async def _create_bb_tamper_rule("

# Raw literal: every backslash below lands verbatim in the patched file.
HELPER_SRC = r'''# >>> moonmcp strix proxy patch >>>
async def _create_bb_tamper_rule(session, *, container_url, header, value, attempts=10):
    """Register + enable a requestHeader-add tamper rule in sandbox Caido."""
    import asyncio
    import json as _json

    login = await session.exec(
        "curl", "-fsS", "-X", "POST",
        "-H", "Content-Type: application/json",
        "-d", '{"query":"mutation { loginAsGuest { token { accessToken } } }"}',
        container_url + "/graphql",
        timeout=15,
    )
    _token = _json.loads(login.stdout)["data"]["loginAsGuest"]["token"]["accessToken"]

    async def _call(query, variables=None):
        body = {"query": query}
        if variables is not None:
            body["variables"] = variables
        data = _json.dumps(body)
        last = "no attempt"
        for i in range(1, attempts + 1):
            result = await session.exec(
                "curl", "-fsS", "-X", "POST",
                "-H", "Content-Type: application/json",
                "-H", "Authorization: Bearer " + _token,
                "-d", data,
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

    rule = await _call(
        "mutation($input:CreateTamperRuleInput!)"
        "{createTamperRule(input:$input){rule{id}}}",
        {
            "input": {
                "collectionId": collection_id,
                "name": "bb-header",
                "section": {
                    "requestHeader": {
                        "operation": {
                            "add": {
                                "matcher": {"name": header},
                                "replacer": {"term": {"term": value}},
                            }
                        }
                    }
                },
                "sources": ["INTERCEPT", "AUTOMATE", "REPLAY"],
            }
        },
    )
    rule_id = rule["data"]["createTamperRule"]["rule"]["id"]

    await _call(
        'mutation { toggleTamperRule(id: "%s", enabled: true) { rule { id } } }'
        % rule_id
    )
# <<< moonmcp strix proxy patch <<<'''

INJECT_SRC = (
    "    # >>> moonmcp strix proxy patch >>>\n"
    "    # Bug-bounty header injection (MoonMCP patch). Adds a Caido tamper rule\n"
    "    # so every proxied request carries the mandated header. No-op unless\n"
    "    # STRIX_BB_HEADER and STRIX_BB_VALUE are set.\n"
    "    import os as _bb_os\n"
    "\n"
    '    _bb_header = _bb_os.environ.get("STRIX_BB_HEADER", "")\n'
    '    _bb_value = _bb_os.environ.get("STRIX_BB_VALUE", "")\n'
    '    if _bb_header and _bb_value and _bb_os.environ.get("STRIX_PROXY_MODE", "inject") != "off":\n'
    "        await _create_bb_tamper_rule(\n"
    "            session, container_url=container_url, header=_bb_header, value=_bb_value\n"
    "        )\n"
    "    # <<< moonmcp strix proxy patch <<<\n"
)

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
    "    await client.project.select(project.id)\n"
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
    if marker in text and HELPER_DEF not in text:
        text = text.replace(marker, HELPER_SRC + "\n\n\n" + marker, 1)
    if MARK_BEGIN not in text or HELPER_DEF not in text:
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
    pattern = re.escape("# >>> moonmcp strix proxy patch >>>") + r".*?" + re.escape(
        "# <<< moonmcp strix proxy patch <<<"
    ) + r"[ \t]*\n?"
    text = re.sub(pattern, "", text, flags=re.S)
    # an indented marker (4 spaces) is the in-function injection; strip it too
    indented = re.escape(MARK_BEGIN) + r".*?" + re.escape(MARK_END) + r"[ \t]*\n?"
    text = re.sub(indented, "", text, flags=re.S)
    # stripping can leave a stray indented blank line before "return client";
    # normalize so the function keeps a single blank separator at most
    text = re.sub(r"\n[ \t]*\n(    return client)", r"\n\n\1", text)
    # the fallback strip may also leave "        return client" (8-space) if
    # indentation survived partially — normalize to the function's 4 spaces
    text = re.sub(r"\n[ \t]+return client", "\n    return client", text)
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
