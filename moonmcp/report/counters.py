"""Validate and render count-only journal summaries without opening a journal."""

from __future__ import annotations

import json
from xml.etree import ElementTree as ET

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


def encode(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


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
