"""Private, read-only journal projections. The local view never includes free text."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from html import escape
from pathlib import Path
from xml.etree import ElementTree as ET

from . import usage
from .journal_check import check_location, journal_reader
from .registry import POLICIES
from .report.privacy import share_row
from .runs import verified_artifact

FIELDS = (
    "findings",
    "linked",
    "classified",
    "attributed",
    "explained",
    "evidence",
    "labelled",
    "reviewed",
    "platform_events",
    "artifacts",
    "damaged",
    "calls",
    "errors",
    "elapsed_ms",
)
VERSION = 1


def aggregate(data: dict) -> dict:
    """Reject schema drift, negative numbers, booleans and logically impossible totals."""
    if (
        type(data) is not dict
        or set(data) != {"version", "counts"}
        or type(data["version"]) is not int
        or data["version"] != VERSION
    ):
        raise ValueError("incompatible report")
    counts = data["counts"]
    if (
        type(counts) is not dict
        or set(counts) != set(FIELDS)
        or any(type(n) is not int or not 0 <= n < 2**63 for n in counts.values())
        or any(counts[key] > counts["findings"] for key in FIELDS[1:9])
        or counts["damaged"] > counts["artifacts"]
        or counts["errors"] > counts["calls"]
    ):
        raise ValueError("inconsistent counters")
    return {"version": VERSION, "counts": {key: counts[key] for key in FIELDS}}


def inspect(root: Path) -> dict:
    """Independent read snapshots per database. Never derive true positives from reviews."""
    check_location(str(root))
    with journal_reader(root) as db:
        db.row_factory = sqlite3.Row
        rows = [
            share_row(dict(row))
            for row in db.execute(
                """SELECT id, severity, outcome, cwe, confidence FROM current_findings
               ORDER BY id DESC LIMIT 50"""
            )
        ]
        metrics = db.execute("""SELECT count(*) AS findings,
            count(nullif(run_id,'')) AS linked, count(nullif(cwe,'')) AS classified,
            count(nullif(source_tool,'')) AS attributed,
            count(CASE WHEN confidence<>'' AND trim(confidence_reason)<>'' THEN 1 END) AS explained,
            count(nullif(trim(evidence),'')) AS evidence, count(nullif(outcome,'')) AS labelled,
            (SELECT count(DISTINCT r.finding_id) FROM editorial_reviews r
                JOIN current_findings f ON f.id=r.finding_id) AS reviewed,
            (SELECT count(*) FROM editorial_platform) AS platform_events
            FROM current_findings""").fetchone()
        counts = dict(metrics)
    artifacts: list[dict] = []
    counts.update(artifacts=0, damaged=0)
    with closing(
        sqlite3.connect((root / "runs.db").as_uri() + "?mode=ro", uri=True, timeout=1)
    ) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        for row in db.execute("SELECT id, content, sha256 FROM artifacts ORDER BY id DESC"):
            counts["artifacts"] += 1
            try:
                verified_artifact(row)
                verified = True
            except ValueError:
                counts["damaged"] += 1
                verified = False
            if len(artifacts) < 50:
                artifacts.append(dict(id=int(row["id"]), verified=verified))
    tools = usage.totals(root)
    for name in ("calls", "errors", "elapsed_ms"):
        counts[name] = sum(t[name] for t in tools)
    return dict(
        report=aggregate(dict(version=VERSION, counts=counts)),
        latest=rows,
        artifacts=artifacts,
        tools=tools,
    )


def prometheus(report: dict) -> str:
    return "".join(
        f"# TYPE moonmcp_{name} gauge\nmoonmcp_{name} {n}\n"
        for name, n in aggregate(report)["counts"].items()
    )


def otlp(report: dict) -> str:
    """OTLP/HTTP JSON file for manual collector import, no automatic network traffic."""
    import time

    when = str(time.time_ns())
    metrics = [
        {
            "name": "moonmcp." + key,
            "gauge": {"dataPoints": [{"timeUnixNano": when, "asInt": str(n)}]},
        }
        for key, n in aggregate(report)["counts"].items()
    ]
    return json.dumps(
        {
            "resourceMetrics": [
                {"scopeMetrics": [{"scope": {"name": "moonmcp.journal"}, "metrics": metrics}]}
            ]
        }
    )


def junit(report: dict) -> str:
    counts = aggregate(report)["counts"]
    suite = ET.Element("testsuite", name="moonmcp.journal")
    checks = {
        "artifact_integrity": (counts["artifacts"], counts["damaged"]),
        "linked_to_run": (counts["findings"], counts["findings"] - counts["linked"]),
        "source_attribution": (counts["findings"], counts["findings"] - counts["attributed"]),
    }
    for name, (total, bad) in checks.items():
        case = ET.SubElement(suite, "testcase", name=name, classname="journal")
        if not total:
            ET.SubElement(case, "skipped", message="no records")
        elif bad:
            ET.SubElement(case, "failure", message=f"{bad} of {total} records")
    suite.set("tests", str(len(checks)))
    for tag in ("failure", "skipped"):
        suite.set("failures" if tag == "failure" else tag, str(len(suite.findall(".//" + tag))))
    return ET.tostring(suite, encoding="unicode")


def viewer(view: dict) -> str:
    c = aggregate(view["report"])["counts"]

    def table(headers, data):
        titles = "".join(f"<th>{escape(title)}</th>" for title in headers)
        rows = "".join(
            "<tr>" + "".join(f"<td>{escape(str(value) or '—')}</td>" for value in row) + "</tr>"
            for row in data
        )
        if not rows:
            return "<p>Записей нет</p>"
        return f"<table><thead><tr>{titles}</tr></thead><tbody>{rows}</tbody></table>"

    labels = {
        "linked": "Связаны с запуском",
        "classified": "Указан CWE",
        "attributed": "Указан источник",
        "explained": "Обоснована уверенность",
        "evidence": "Заполнено поле доказательств",
        "labelled": "Присвоен статус",
        "reviewed": "Есть редакционная рецензия",
    }
    total = c["findings"]
    bars = "".join(
        f'<section><span>{label}</span><meter min="0" max="{max(1, total)}" '
        f'value="{c[k]}"></meter><b>{c[k]} / {total}</b></section>'
        for k, label in labels.items()
    )
    findings = table(
        ["ID", "Уровень", "CWE", "Уверенность", "Решение"],
        [(r["id"], r["severity"], r["cwe"], r["confidence"], r["outcome"]) for r in view["latest"]],
    )
    tools = table(
        ["Инструмент", "Вызовы", "Ошибки", "Всего, мс"],
        [(t["tool"], t["calls"], t["errors"], t["elapsed_ms"]) for t in view["tools"]],
    )
    unseen = sorted(set(POLICIES) - {t["tool"] for t in view["tools"]})
    observed = len(POLICIES) - len(unseen)
    no_calls = " · ".join(map(escape, unseen))
    artifacts = table(
        ["ID", "Проверка SHA-256"],
        [(a["id"], "Совпадает" if a["verified"] else "Ошибка") for a in view["artifacts"]],
    )
    cards = "".join(
        f"<article>{label}<strong>{c[k]}</strong></article>"
        for k, label in [
            ("findings", "Записей"),
            ("artifacts", "Артефактов"),
            ("damaged", "Ошибок SHA-256"),
            ("platform_events", "Событий площадки"),
        ]
    )
    return f"""<!doctype html><html lang="ru"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>MoonMCP · Журнал</title>
<style>body{{margin:0 auto;padding:5vw;max-width:980px;background:#f4f6f4;color:#142e36;
font:16px/1.5 system-ui,sans-serif}}header{{color:#10685f;letter-spacing:2px;font-weight:700}}
h1{{font-size:clamp(28px,5vw,47px);letter-spacing:-1.5px;margin:12px 0}}h2{{margin:34px 0 12px}}
main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}}
article{{padding:17px;border-radius:12px;background:#153640;color:#c3e9e3}}
strong{{display:block;font-size:35px;color:white}}section{{display:flex;align-items:center;
gap:10px;padding:8px 0}}span{{flex:2}}meter{{flex:2;min-width:40px}}b{{min-width:60px;text-align:right}}
details{{margin:14px 0;overflow-wrap:anywhere}}summary{{cursor:pointer;color:#10685f}}\ntable{{width:100%;border-collapse:collapse;background:white}}th,td{{padding:10px;text-align:left;
border-bottom:1px solid #dfe6e2;overflow-wrap:anywhere}}th{{color:#10685f}}p{{color:#506369}}
@media(max-width:600px){{body{{font-size:13px}}th,td{{padding:6px}}main{{grid-template-columns:1fr 1fr}}}}
</style><header>MOONMCP &nbsp; / &nbsp; ЛОКАЛЬНЫЙ СНИМОК</header>
<h1>Журнал исследования</h1><main>{cards}</main>
<h2>Полнота записей</h2>{bars}
<p>Считаются заполненные поля. Подтверждение находки и ответ площадки проверяются отдельно.</p>
<h2>Последние записи</h2>{findings}<h2>Целостность артефактов</h2>{artifacts}
<p>В обеих таблицах до 50 последних записей. Счётчики охватывают все записи.</p>
<h2>Вызовы MCP</h2>
<p>Есть вызовы у {observed} из {len(POLICIES)} инструментов текущего каталога.</p>{tools}
<details><summary>Без зарегистрированных вызовов ({len(unseen)})</summary>
<p>В эту группу входят и инструменты, скрытые профилем клиента.</p><p>{no_calls}</p></details>
<p>Показаны вызовы за период сбора локальной статистики. При отключённом сборе новые вызовы не учитываются.</p>
</html>"""


def main() -> int:
    import hashlib

    from . import (
        journal_access,
        journal_checks,
        reader_federation,
        report_retention,
        report_transport,
    )

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export")
    export.add_argument("format", choices=report_retention.EXTENSIONS)
    export.add_argument(
        "--save", action="store_true", help="create a private file under journal-reports"
    )
    serve = commands.add_parser("serve", help="serve one fixed aggregate until stopped")
    serve.add_argument("--port", type=int, default=0)
    modes = serve.add_mutually_exclusive_group()
    modes.add_argument(
        "--agents",
        action="store_true",
        help="manage local readers with MOONMCP_READER_NAME credentials. Use grant NAME "
        "SECTIONS SECONDS READS, pause NAME, resume NAME, revoke NAME, status, events or quit",
    )
    modes.add_argument(
        "--checks", action="store_true", help="enable the fixed read-only journal_check tool"
    )
    peers = commands.add_parser("federate", help="read pinned snapshots from local peers")
    peers.add_argument("peer", nargs="+", metavar="NAME=PORT,SHA256")
    peers.add_argument(
        "--section",
        choices=(*journal_checks.SECTIONS, *journal_checks.NOTE_FIELDS),
        help="read one pinned section from each independently managed source",
    )
    peers.add_argument(
        "--stdio", action="store_true", help="publish this fixed reader over MCP stdio"
    )
    prune = commands.add_parser("retention", help="preview expiry of reports and usage counters")
    prune.add_argument("--days", type=int, default=30)
    prune.add_argument("--apply", metavar="PLAN_SHA256")
    args = parser.parse_args()
    try:
        if args.command == "federate":
            if args.section:
                federation = reader_federation.Federation(args.peer, args.section)
                if args.stdio:
                    federation.stdio()
                    return 0
                snapshot = federation.snapshot()
                print(json.dumps(snapshot))
                return 0 if snapshot["complete"] else 2
            if args.stdio:
                raise ValueError("a fixed section is required")
            print(json.dumps(report_transport.federate(args.peer)))
            return 0
        root = Path(os.getenv("MOONMCP_STATE_DIR", ""))
        if not root.is_absolute():
            raise ValueError("absolute state directory required")
        if args.command == "retention":
            print(json.dumps(report_retention.expire(root, args.days, args.apply)))
            return 0
        view = inspect(root)
        report = view["report"]
        if args.command == "serve":
            if args.port != 0 and not 1024 <= args.port <= 65535:
                raise ValueError("invalid port")
            access = journal_access.AgentAccess() if args.agents else None
            with report_transport.server(
                report, args.port, checks=args.checks, access=access
            ) as http:
                if access is not None:
                    print(
                        json.dumps(
                            {
                                "port": http.server_port,
                                "mode": "agents",
                                "pins": reader_federation.pins(report, access),
                            }
                        ),
                        flush=True,
                    )
                    journal_access.console(http, access)
                    return 0
                digest = hashlib.sha256(report_transport.encode(report)).hexdigest()
                print(json.dumps({"port": http.server_port, "sha256": digest}), flush=True)
                http.serve_forever()
            return 0
        if args.format == "html":
            data = viewer(view)
        elif args.format == "json":
            data = report_transport.encode(report).decode()
        else:
            data = {"junit": junit, "otlp": otlp, "prometheus": prometheus}[args.format](report)
        print(report_retention.save(root, args.format, data) if args.save else data)
        return 0
    except (ValueError, sqlite3.Error, OSError, OverflowError):
        print(
            f"Journal {args.command} failed. Check state, permissions and parameters.",
            file=sys.stderr,
        )
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
