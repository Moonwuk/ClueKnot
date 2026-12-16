"""Uninstallable patch: add the bug-bounty header rule after Caido bootstrap.

This file documents the exact edit applied to an installed Strix's
``strix/runtime/caido_bootstrap.py``. The installer
(``scripts/install_strix_proxy_patch.py``) applies it idempotently and can
revert it (``--revert``).

The patched bootstrap makes an additional GraphQL call chain inside the
sandbox (same transport as ``_login_as_guest``: ``session.exec("curl", ...)``):

    mutation createTamperRuleCollection(input: {name: "..."}) { ... }
    mutation createTamperRule(input: {...}) { ... }
    mutation toggleTamperRule(id: "...", enabled: true) { ... }

The rule (section ``requestHeader`` → ``operation.add``) rewrites
``X-Bug-Bounty: <value>`` onto every request Caido proxies, so shell
commands, Python/curl runs and the agent browser all emit the mandated
header without the LLM having to remember it.

Operation details proven live against Caido 0.56.0:

- ``replacer`` is ``{term: {term: "<value>"}}`` (nested object, not a
  bare string);
- ``sources`` accepts ``["INTERCEPT", "AUTOMATE", "REPLAY"]`` (enum
  ``Source``; WORKFLOW/SAMPLE/PLUGIN/IMPORT exist but are not needed);
- ``toggleTamperRule(id:, enabled:)`` uses scalar arguments rather than
  an input object;
- collections/rules live inside the temporary project selected at
  bootstrap, so no cross-run state is retained.
"""

from __future__ import annotations
