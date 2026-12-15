"""Local scorecards for reviewed journal records and versioned reference cases."""

from __future__ import annotations

from collections.abc import Iterable

from .report.review import fingerprint


def _get(f, attr: str, default=""):
    return getattr(f, attr, default) if not isinstance(f, dict) else f.get(attr, default)


def _precision(tp: int, fp: int) -> float | None:
    """TP / (TP + FP); None when nothing has been labelled either way."""

    return round(tp / (tp + fp), 3) if (tp + fp) else None


def compute_metrics(findings: Iterable, *, runs: dict[str, int] | None = None,
                    known_positives: int | None = None, run_id: str = "",
                    dataset_version: str = "", known_case_ids: list[str] | None = None,
                    case_by_finding: dict[str, str] | None = None) -> dict:
    """Aggregate findings into a detection scorecard.

    ``runs`` (optional) = tool-name → invocation count. ``known_positives`` (optional)
    = a denominator for a legacy estimate. Verified matching requires case IDs.
    """

    items = list(findings)
    if run_id and any(_get(f, "run_id") != run_id for f in items):
        raise ValueError("all records must belong to the requested run")
    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_outcome: dict[str, int] = {}
    # per-source TP/FP for precision-by-tool.
    src_tp: dict[str, int] = {}
    src_fp: dict[str, int] = {}

    for f in items:
        by_type[_get(f, "type") or "?"] = by_type.get(_get(f, "type") or "?", 0) + 1
        by_severity[_get(f, "severity") or "?"] = by_severity.get(_get(f, "severity") or "?", 0) + 1
        src = _get(f, "source") or "?"
        by_source[src] = by_source.get(src, 0) + 1
        oc = _get(f, "outcome") or "unlabelled"
        by_outcome[oc] = by_outcome.get(oc, 0) + 1
        if oc == "true_positive":
            src_tp[src] = src_tp.get(src, 0) + 1
        elif oc == "false_positive":
            src_fp[src] = src_fp.get(src, 0) + 1

    tp = by_outcome.get("true_positive", 0)
    fp = by_outcome.get("false_positive", 0)
    labelled = tp + fp
    precision_by_source = {
        s: _precision(src_tp.get(s, 0), src_fp.get(s, 0))
        for s in sorted(set(src_tp) | set(src_fp))
    }

    out: dict = {
        "total_findings": len(items),
        "by_type": by_type,
        "by_severity": by_severity,
        "by_source": by_source,
        "by_outcome": by_outcome,
        "labelled": labelled,
        "precision": _precision(tp, fp),
        "precision_by_source": precision_by_source,
        "note": ("precision = true_positive / (true_positive + false_positive) over labelled "
                 "findings; label outcomes with label_finding to grow the sample"),
    }
    if runs:
        out["tool_runs"] = dict(sorted(runs.items(), key=lambda kv: -kv[1]))
        out["total_runs"] = sum(runs.values())
    out["run_id"] = run_id or None
    out["unlabelled_fraction"] = round((len(items) - labelled) / len(items), 3) if items else None
    out["recall"] = None
    out["recall_status"] = "reference_required"
    if known_positives is not None:
        if known_positives <= 0 or isinstance(known_positives, bool):
            raise ValueError("known_positives must be positive")
        out["known_positives"] = known_positives
        if len({_get(f, "run_id") for f in items}) > 1:
            out["recall_status"] = "mixed_runs"
        elif tp > known_positives:
            out["recall_status"] = "count_exceeds_reference"
        else:
            out["recall_estimate"] = round(tp / known_positives, 3)
            out["recall_status"] = "count_only"
    if known_case_ids is None and case_by_finding is None and not dataset_version:
        return out
    if not run_id or not dataset_version.strip() or not known_case_ids or case_by_finding is None:
        raise ValueError("matching requires run_id, dataset_version, known_case_ids and case_by_finding")
    expected = set(known_case_ids)
    if (len(expected) != len(known_case_ids) or any(not x or x.strip() != x for x in expected)
            or (known_positives is not None and known_positives != len(expected))):
        raise ValueError("use unique nonblank case IDs and a consistent denominator")
    positives = {str(_get(f, "id")) for f in items if _get(f, "outcome") == "true_positive"}
    if not set(case_by_finding) <= positives or not set(case_by_finding.values()) <= expected:
        raise ValueError("map positive finding IDs from this run to known case IDs")
    matched = set(case_by_finding.values())
    unmapped = len(positives.difference(case_by_finding))
    ratio = round(len(matched) / len(expected), 3)
    out.pop("recall_estimate", None)
    out.update(dataset_version=dataset_version.strip(), known_positives=len(expected),
               reference_hash=fingerprint(["case-match-v1", dataset_version.strip(), sorted(expected)]),
               matching_rule="case-match-v1", matched_cases=len(matched),
               missing_cases=len(expected - matched), unmapped_positives=unmapped,
               duplicate_matches=len(case_by_finding) - len(matched),
               recall_status="incomplete_mapping" if unmapped else "matched",
               recall=None if unmapped else ratio)
    return out
