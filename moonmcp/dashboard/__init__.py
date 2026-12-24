"""Local UI for the owner's journal metadata. Separate from the MCP runtime."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

from ..owner_config import configured, run_configured
from .server import Dashboard
from .server import server as make_server


def _serve(app: Dashboard, port: int) -> int:
    with make_server(app, port) as http:
        code = app.access.issue("owner", "owner", 480)
        print(f"ClueKnot Dashboard   http://127.0.0.1:{http.server_port}/", file=sys.stderr)
        print(f"Код владельца на 8 часов   {code}", file=sys.stderr, flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def main(args: argparse.Namespace) -> int:
    def live() -> int:
        root = os.getenv("MOONMCP_STATE_DIR", "").strip() or os.path.expanduser(
            "~/.hermes/moonmcp_state"
        )
        folder = os.getenv("MOONMCP_DASHBOARD_ARCHIVES")
        totals = os.getenv("MOONMCP_DASHBOARD_USAGE")
        # Reuse the active configuration snapshot. Request threads receive immutable data.
        with configured() as snapshot:
            app = Dashboard(
                Path(root),
                Path(folder) if folder else None,
                Path(totals) if totals else None,
                osi=snapshot.osi if snapshot else (),
            )
        return _serve(app, args.port)

    if not 0 <= args.port <= 65535:
        return 2
    try:
        if args.demo:
            from .demo import example

            # Demo data has its own disposable location, never the owner's journal.
            pin = os.environ.pop("MOONMCP_EXPECTED_LOCATION_ID", None)
            try:
                with tempfile.TemporaryDirectory(prefix="clueknot-demo-") as base:
                    return _serve(example(Path(base)), args.port)
            finally:
                if pin is not None:
                    os.environ["MOONMCP_EXPECTED_LOCATION_ID"] = pin
        return run_configured(live)
    except (OSError, ValueError):
        print("Проверьте доступность локального порта и настройки журнала.", file=sys.stderr)
        return 2
