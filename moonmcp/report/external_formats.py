"""Pure readers. Never return free text, report identifiers or instructions."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Expected object")
    return value


def _rows(value: Any) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise ValueError("Expected records")
    return value


def _count(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Invalid count")
    return value


def _identity(row: dict, key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Missing identity")
    return value


def strix(documents: dict[str, Any]) -> dict[str, Any]:
    run = _object(documents["run.json"])
    run_id = _identity(run, "run_id")
    status = _identity(run, "status")
    if status not in {"completed", "running", "stopped", "failed", "interrupted"}:
        status = "unknown"
    cost = _object(run.get("llm_usage", {})).get("cost")
    if cost is not None and (type(cost) not in (int, float) or not math.isfinite(cost) or cost < 0):
        raise ValueError("Invalid cost")

    total = items = gaps = complete = None
    if "coverage.json" in documents:
        coverage = _object(documents["coverage.json"])
        if _count(coverage.get("schema_version", 1)) != 1:
            raise ValueError("Unsupported coverage schema")
        if _identity(coverage, "run_id") != run_id:
            raise ValueError("Different reports")
        outcome = _object(coverage.get("completeness"))
        complete = outcome.get("complete")
        if type(complete) is not bool or outcome.get("scan_status", run["status"]) != run["status"]:
            raise ValueError("Inconsistent status")
        if complete and status != "completed":
            raise ValueError("Inconsistent completion")
        summary = _object(coverage.get("summary"))
        items = _count(summary.get("surfaces_reviewed"))
        gaps = _count(summary.get("gaps"))
        total = _count(summary.get("findings_filed"))
        if items != len(_rows(coverage.get("entries"))) or gaps != len(_rows(coverage.get("gaps"))):
            raise ValueError("Inconsistent coverage")
        observed = _object(coverage.get("machine_observed", {}))
        if _count(observed.get("findings_filed", total)) != total:
            raise ValueError("Inconsistent count")

    levels: Counter[str] = Counter()
    if "vulnerabilities.json" in documents:
        rows = _rows(documents["vulnerabilities.json"])
        if (total is not None and len(rows) != total) or len({_identity(r, "id") for r in rows}) != len(rows):
            raise ValueError("Inconsistent finding index")
        total = len(rows)
        for row in rows:
            level = row.get("severity")
            levels[level if level in {"critical", "high", "medium", "low", "info"} else "unknown"] += 1
    return {
        "process_status": status, "record_complete": complete, "reported_items": items,
        "gaps": gaps, "reported_findings": total, "levels": dict(levels), "reported_cost_usd": cost,
        "count_source": "index" if "vulnerabilities.json" in documents else
                        "summary" if total is not None else "unknown",
    }


def _index(value: Any, size: int) -> int:
    if type(value) is not int or not -1 <= value < size:
        raise ValueError("Invalid SARIF index")
    return value


class _Descriptors:
    """Index inline components or rules once per run, keeping their namespaces separate."""

    def __init__(self, rows: list[dict], field: str):
        self.rows = rows
        self.field = field
        self.keys: dict[tuple[str, str], int] = {}
        for i, row in enumerate(rows):
            for key in (field, "guid"):
                if key in row:
                    token = (key, _identity(row, key))
                    # An ambiguous name alone cannot identify a descriptor.
                    self.keys[token] = -1 if token in self.keys else i

    def resolve(self, ref: dict) -> int:
        index = _index(ref.get("index", -1), len(self.rows))
        for key in ("guid", self.field):
            if key not in ref:
                continue
            value = _identity(ref, key)
            if index < 0 and (key, value) in self.keys:
                index = self.keys[key, value]
                if index < 0:
                    raise ValueError("Ambiguous SARIF reference")
        # A later ID can resolve a rule even when the supplied GUID was unknown.
        if index >= 0 and any(key in ref and self.rows[index].get(key) != ref[key]
                              for key in ("guid", self.field)):
            raise ValueError("Conflicting SARIF reference")
        return index


class _SarifLevels:
    """Resolve fail levels in SARIF 2.1.0 §3.27.10 order."""

    def __init__(self, tool: dict, invocations: list[dict]):
        extensions = _rows(tool.get("extensions", []))
        self.extensions = _Descriptors(extensions, "name")
        self.rules = {i: _Descriptors(_rows(component.get("rules", [])), "id")
                      for i, component in enumerate([tool["driver"], *extensions], start=-1)}
        self.overrides: list[dict[tuple[int, int | str], str]] = []
        for invocation in invocations:
            levels: dict[tuple[int, int | str], str] = {}
            for entry in _rows(invocation.get("ruleConfigurationOverrides", [])):
                key = self._rule(_object(entry.get("descriptor")))
                config = _object(entry.get("configuration"))
                if key is None or key in levels:
                    raise ValueError("Invalid SARIF override")
                if "level" in config:
                    levels[key] = config["level"]
            self.overrides.append(levels)

    def _rule(self, ref: dict) -> tuple[int, int | str] | None:
        component = -1
        if "toolComponent" in ref:
            component = self.extensions.resolve(_object(ref["toolComponent"]))
            if component < 0:
                raise ValueError("Unknown SARIF extension")
        index = self.rules[component].resolve(ref)
        if index >= 0:
            return component, index
        # A report may give just a rule ID without embedding the rule catalog.
        if "id" in ref:
            return component, ref["id"]
        return None

    def level(self, row: dict) -> str:
        ref = dict(_object(row.get("rule", {})))
        for field, key in (("ruleId", "id"), ("ruleIndex", "index")):
            if field in row:
                if key in ref and (type(ref[key]) is not type(row[field]) or ref[key] != row[field]):
                    raise ValueError("Conflicting SARIF rule reference")
                ref[key] = row[field]
        rule = self._rule(ref)
        provenance = _object(row.get("provenance", {}))
        default = 0 if len(self.overrides) == 1 else -1
        invocation = _index(provenance.get("invocationIndex", default), len(self.overrides))
        if "level" in row:
            return row["level"]
        if rule is not None:
            if invocation >= 0 and rule in self.overrides[invocation]:
                return self.overrides[invocation][rule]
            component, index = rule
            if isinstance(index, int):
                descriptor = self.rules[component].rows[index]
                return _object(descriptor.get("defaultConfiguration", {})).get("level", "warning")
        return "warning"


def sarif(documents: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0 inline results only. Non-fail kinds are not findings."""
    data = _object(documents["findings.sarif"])
    if data.get("version") != "2.1.0":
        raise ValueError("Unsupported SARIF")
    runs = _rows(data.get("runs"))
    if not runs:
        raise ValueError("No runs")
    successes: list[bool | None] = []
    levels: Counter[str] = Counter()
    kinds: Counter[str] = Counter()
    for run in runs:
        tool = _object(run.get("tool"))
        _identity(_object(tool.get("driver")), "name")
        if "results" in _object(run.get("externalPropertyFileReferences", {})):
            raise ValueError("External results unsupported")
        invocations = _rows(run.get("invocations", []))
        if not invocations:
            successes.append(None)
        for invocation in invocations:
            success = invocation.get("executionSuccessful")
            if type(success) is not bool:
                raise ValueError("Invalid invocation")
            successes.append(success)
        resolver = _SarifLevels(tool, invocations)
        for row in _rows(run.get("results")):
            message = _object(row.get("message"))
            if not any(isinstance(message.get(k), str) for k in ("text", "id")):
                raise ValueError("Invalid message")
            kind = row.get("kind", "fail")
            if kind not in {"fail", "review", "open", "pass", "notApplicable", "informational"}:
                raise ValueError("Invalid kind")
            kinds[kind] += 1
            level = resolver.level(row) if kind == "fail" else row.get("level", "none")
            if level not in {"none", "note", "warning", "error"}:
                raise ValueError("Invalid level")
            if kind == "fail":
                levels[level] += 1
    status = "failed" if False in successes else "unknown" if None in successes else "completed"
    return {
        "process_status": status, "reported_findings": kinds["fail"],
        "count_source": "index", "levels": dict(levels), "result_kinds": dict(kinds),
    }


@dataclass(frozen=True)
class Adapter:
    """The first document is required. Parsers receive JSON data only."""

    files: tuple[str, ...]
    parse: Callable[[dict[str, Any]], dict[str, Any]]

    def __post_init__(self) -> None:
        if not self.files or len(set(self.files)) != len(self.files) or not all(
            re.fullmatch(r"[a-zA-Z0-9_-]+[.][a-zA-Z0-9_-]+", name) for name in self.files
        ):
            raise ValueError("Use unique, fixed filenames")


# Closed registration. No imports, paths or executable settings from the caller.
ADAPTERS = {
    "strix": Adapter(("run.json", "coverage.json", "vulnerabilities.json"), strix),
    "sarif": Adapter(("findings.sarif",), sarif),
}
