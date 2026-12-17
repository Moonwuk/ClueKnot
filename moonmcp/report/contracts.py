"""Portable, additive wire contracts for local records and report handoff."""

from __future__ import annotations

from functools import cache
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, NonNegativeFloat, NonNegativeInt, TypeAdapter


class Record(BaseModel):
    # Validate only the public contract. Preserve all existing fields on the wire.
    model_config = ConfigDict(strict=True, extra="allow")


class SourceCheck(Record):
    reason: Literal["budget_exhausted", "disabled", "unavailable"] | None = None
    index: int
    role: Literal["fact", "template"]
    status: Literal["matches", "changed", "unknown"]
    current_hash: str | None


class Mark(Record):
    purpose: Literal["legacy", "evidence", "bookmark", "contradiction"] = "legacy"
    review_id: int | None = None
    review_source_checks: list[SourceCheck] = []
    id: str
    effective_status: str
    needs_review: bool = False
    report_needs_review: bool = False
    source_checks: list[SourceCheck] = []


class Flag(Mark):
    check_scope: Literal["batch", "flag"] | None = None
    status: str
    subjects: list[str]
    evidence: list[dict]


class FlagResult(Record):
    flag: Flag
    related: list[dict]


class Hypothesis(Record):
    review_id: int | None = None
    review_source_checks: list[SourceCheck] = []
    id: str
    status: str
    effective_status: str
    needs_review: bool
    invalid_support: list[str]
    contradicting_flags: list[str]


class Page(Record):
    total: int
    offset: int
    next_offset: int | None
    snapshot: str
    page_status: Literal["first", "verified", "unchecked"]


class Flags(Page):
    flags: list[Flag]


class Hypotheses(Page):
    hypotheses: list[Hypothesis]


class Analysis(Record):
    flags: Flags
    hypotheses: Hypotheses
    revision: str | None


class Coverage(Record):
    status: Literal["unknown", "partial", "complete"]
    open: int
    in_progress: int
    blocked: int


class Review(Record):
    decision_id: int | None
    has_evidence: bool
    has_actor: bool
    has_reason: bool
    needs_review: bool
    report_needs_review: bool
    ready: bool
    blockers: list[str]
    conflicting_verdicts: bool = False
    human_status: Literal["pending", "confirmed", "rejected", "duplicate", "insufficient", "stale"] = "pending"
    human_review_id: int | None = None
    platform_status: Literal["submitted", "accepted", "rejected", "duplicate"] | None = None
    approved: bool = False


class Row(Record):
    id: int
    review: Review | None = None
    flags: list[Mark] | None = None


class Finding(Row):
    cwe: str = ""
    source_tool: str = ""
    confidence: str = ""
    confidence_reason: str = ""
    outcome: str
    review: Review


class Counts(Record):
    total: int
    by_severity: dict[str, int]


class Findings(Record):
    summary: Counts
    findings: list[Finding]


class Selection(Record):
    approved_only: bool = False
    selected: int
    withheld: int
    coverage: Coverage
    revision: str | None = None
    changed_source_flags: int | None = None
    status: Literal["baseline", "changed", "unchanged", "project_mismatch"] | None = None
    project_scope: str


class Export(Record):
    selection: Selection | None = None


class Journal(Export):
    format: Literal["json"]
    findings: list[Row]


class Summary(Export):
    format: Literal["summary"]
    summary: Counts


class Csv(Export):
    format: Literal["csv"]
    count: int
    csv: str


class Sarif(Export):
    format: Literal["sarif"]
    enhanced: bool
    sarif: dict


class Cursor(Record):
    status: Literal["baseline", "unchanged", "changed"]
    cursor: str
    sections: list[Literal["run", "findings", "analysis"]]


class Window(Record):
    total: int
    returned: int
    next_offset: int | None
    snapshot: str
    review_ids: list[str]
    report_review_ids: list[str] = []
    ids: list[str] | None = None


class Pages(Record):
    flags: Window
    hypotheses: Window


class Scoped(Record):
    status: Literal["partial", "complete"]
    pages: Pages


class Unscoped(Record):
    status: Literal["project_required"]


class ReportReview(Record):
    stale: int = 0
    missing_citations: int = 0
    approved: int = 0
    conflicts: int = 0
    project_scope: str
    ready: int
    coverage: Coverage


class Run(Record):
    id: str
    state: str


class BriefFindings(Record):
    summary: Counts
    findings: list[Finding] | None = None


class RecordPage(Record):
    total: int
    returned: int
    offset: int
    next_offset: int | None
    truncated: bool


class Brief(Record):
    findings: BriefFindings
    artifact_page: RecordPage | None = None
    invocation_page: RecordPage | None = None
    run: Run
    changes: Cursor
    report_review: ReportReview
    flag_context: Scoped | Unscoped


class Redacted(BaseModel):
    # A mismatch must never validate as a partial response containing record data.
    model_config = ConfigDict(strict=True, extra="forbid")


class EmptyWindow(Redacted):
    total: Literal[0] = 0
    returned: Literal[0] = 0
    next_offset: None = None
    ids: list[int] = Field(default_factory=list, max_length=0)


class EmptyContext(Redacted):
    status: Literal["complete"] = "complete"
    pages: dict[Literal["flags", "hypotheses"], EmptyWindow]


class MismatchReview(Redacted):
    project_scope: Literal["mismatch"] = "mismatch"
    ready: Literal[0] = 0
    approved: Literal[0] = 0


class UnavailableCursor(Redacted):
    status: Literal["unavailable"] = "unavailable"
    sections: list[Literal["analysis"]] = Field(max_length=1)


class ProjectMismatch(Redacted):
    status: Literal["project_mismatch"]
    summary_only: bool
    changes: UnavailableCursor
    report_review: MismatchReview
    flag_context: EmptyContext
    analysis: dict[Literal["flags", "hypotheses"], dict[Literal["total"], Literal[0]]] | None = None


class ReportQuality(Record):
    reviewed_records: int
    last_verdicts: dict[str, int]
    confirmed_fraction: float | None
    false_discovery_fraction: float | None
    duplicate_fraction: float | None
    additional_reviews: int
    reconsidered_after_change: int
    changed_verdicts: int
    platform: dict[str, int]
    closed_submissions: int
    acceptance_fraction: float | None
    severity_comparisons: int
    severity_disagreements: int
    severity_disagreement_fraction: float | None


class Metrics(Record):
    report_quality: ReportQuality | None = None
    run_id: str | None
    labelled: int
    total_findings: int
    precision: float | None
    recall: float | None
    recall_status: str
    unlabelled_fraction: float | None


class Recorded(Record):
    recorded: dict
    subject: str
    memory_id: int | None
    sync: Literal["pending", "complete"]
    summary: Counts


class ExternalSources(Record):
    configured: bool
    sources: list[str]


class ExternalCatalog(Record):
    source: str
    report_ids: list[str]
    truncated: bool


class ExternalSummary(BaseModel):
    # A new reader can only expose counts and closed categories.
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    process_status: Literal["completed", "running", "stopped", "failed", "interrupted", "unknown"]
    record_complete: bool | None = None
    reported_items: NonNegativeInt | None = None
    gaps: NonNegativeInt | None = None
    reported_findings: NonNegativeInt | None
    count_source: Literal["index", "summary", "unknown"]
    levels: dict[Literal["critical", "high", "medium", "low", "info", "unknown",
                         "none", "note", "warning", "error"], NonNegativeInt]
    result_kinds: dict[Literal["fail", "review", "open", "pass", "notApplicable", "informational"], NonNegativeInt] = Field(default_factory=dict)
    reported_cost_usd: NonNegativeFloat | None = None


class ExternalReport(Record):
    source: str
    report_id: str
    revision: str
    trust: Literal["untrusted"]
    summary: ExternalSummary


class Reference(Record):
    source: str
    content_hash: str
    trust: Literal["untrusted"]


class Comparison(Record):
    status: Literal["matches", "changed"]
    scope: Literal["prompt_bytes", "cve_id_severity", "note_bytes"]


class Catalog(Record):
    report_prompts: list[str]
    truncated: bool


class Diagnostics(Record):
    checked: int
    readable: int
    truncated: bool
    prompts: str
    index: str


_MODELS: dict[str, Any] = {
    "flag_get": FlagResult, "flag_update": Flag, "flag_record": FlagResult, "flag_search": Flags,
    "hypothesis_get": Hypothesis | Hypotheses, "hypothesis_record": Hypothesis,
    "hypothesis_update": Hypothesis, "analysis_brief": Analysis, "run_brief": Brief | ProjectMismatch,
    "list_findings": Findings, "export_findings": Journal | Summary | Csv | Sarif,
    "add_finding": Recorded, "metrics": Metrics,
    "review_external_report": ExternalSources | ExternalCatalog | ExternalReport,
    "report_reference": Reference | Comparison | Catalog | Diagnostics,
}


@cache
def adapter(name: str) -> TypeAdapter | None:
    return TypeAdapter(_MODELS[name]) if name in _MODELS else None


@cache
def schema(name: str) -> dict | None:
    model = adapter(name)
    if model is None:
        return None
    result = {"type": "object", **model.json_schema()}
    if name == "run_brief":
        # Keep the common required keys visible to clients inspecting the outer schema.
        result["required"] = sorted(
            key for key, field in Brief.model_fields.items() if field.is_required()
            and key in ProjectMismatch.model_fields and ProjectMismatch.model_fields[key].is_required()
        )
    return result
