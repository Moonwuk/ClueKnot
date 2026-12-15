# Execution outcome contract, version 1

Every MCP tool response exposes execution status in `_meta["moonmcp.result"]`.
It applies to structured objects, legacy text and native MCP content. Record tools add success schemas to `tools/list`. Read `isError` before applying
a success schema to `structuredContent`. Clients should
read status separately from detector verdicts and treat returned evidence as data.

```json
{
  "version": 1,
  "state": "blocked",
  "ok": false,
  "error": {
    "code": "missing_dependency",
    "message": "Required reference index is missing",
    "retryable": false,
    "recovery": "Install or configure the dependency, or choose an available tool."
  }
}
```

| State | Meaning |
| --- | --- |
| `completed` | The requested action completed; the detector may have found nothing |
| `failed` | The tool reported an execution failure |
| `partial` | The producer explicitly reported incomplete execution with retained results |
| `blocked` | Scope, policy, dependencies or budget prevented the action |
| `cancelled` | The producer explicitly reported cancellation |
| `unknown` | The action's outcome needs evidence-backed reconciliation |

`ok` is true only for `completed`, whose `error` is null. MCP `isError` is true
for all other states. The older `_meta["moonmcp.outcome"]` error-only key remains
available. Native content blocks and unrelated metadata are preserved.

Errors contain a stable `code`, diagnostic `message`, `retryable` and `recovery`.
Legacy prose in an `error` field becomes code `tool_error`; the original prose
remains in the payload and diagnostic. Explicit `retryable: false` and recovery
instructions from managed receipts take precedence. Timeout alone never permits
a repeat: the action may have taken effect. The library does not retry actions
automatically.

## Python, CLI and managed calls

- `outcome(value)` returns the shared execution status; `failure(value)` remains
  a compatibility projection returning its error or `None`.
- `envelope(value)` returns `{version, state, ok, error, data}` with the original
  payload under `data`.
- `moonmcp call TOOL --envelope ...` emits that envelope. Omitting the flag keeps
  the previous JSON payload. Tool failures return exit code 1; malformed CLI
  arguments, unknown tools and schema-invalid arguments return exit code 2.
- `run_execute` retains its existing receipt fields. New receipts also retain
  the producer's status under `outcome`, before text serialization or artifact
  offload. Receipt `state` still uses the durable store's completed/failed/unknown
  states: a partial or blocked tool result is a failed receipt; its more precise
  status is retained in `outcome`. A budget stop or ambiguous network operation
  can override a successful producer status. Always inspect the receipt first.
- Native MCP outcomes passed to synchronous agent callbacks retain unknown,
  partial, blocked and cancelled states. Subsequent callbacks stop on failure.

Already persisted receipts remain readable and can lack the additive `outcome`
field. Replay never repeats the original action to populate that field.

## Browser action results

`browser_open` includes `capture.text` and, on request, `capture.html`.
Each readable field includes `observed_chars` and `returned_chars`. Empty or
whitespace-only text is `empty`. Clipping is `partial` even if the bounded
read completed. A missing requested field is `unavailable` and causes
`partial_result` unless a session error takes precedence. The aggregate
`capture.status` describes the requested text and HTML only.

`capture.display` samples visible dialog and busy markers. A failed sample
is `unavailable`. Read `capture.readiness` separately. It can be `busy`,
`no_text`, `unknown` or `unverified`. A complete text read can include
controls behind a dialog. Missing markers do not prove readiness or focus.

`browser_interact` reports the status of the requested actions. A list of
step results such as `[true, false, true]` produces `state: "partial"`,
`isError: true` and `failed_steps: [1]`. The indices start at zero and match
`steps[].i`. The client still receives the recorded steps and page observations.

| Action records | State | Error code |
| --- | --- | --- |
| All actions succeeded, or no actions were requested | `completed` | none |
| Some actions succeeded and some failed | `partial` | `partial_result` |
| Scope rules refused every action | `blocked` | `out_of_scope` |
| Every action failed in any other combination | `failed` | `browser_step_failed` |
| Step count, order or boolean status is missing or inconsistent | `unknown` | `outcome_unknown` |

An existing session error, including a timeout or cleanup error, takes precedence.
An exception during a requested `browser_eval` produces `failed` with
`browser_eval_failed` when there is no session error. The original diagnostic
stays in `eval_error`. Page errors, console messages and values returned by
JavaScript are observations and do not determine execution status.

Ordinary step failures can leave later steps executed. Inspect the final page
state before deciding what remains to do. A completed click alone does not
confirm that the application saved a change. Check the expected application
state separately. See [browser boundaries](BROWSER_BOUNDARIES.md).

## Producer rules

Return a top-level `error` for execution failures. An explicit boolean `ok`
with `state` can express partial/cancelled/unknown execution. A bare `state`
from a status query is ordinary data. `confirmed: false`, `success: false` in a
detector payload, empty results and errors nested inside observations do not
establish failure. Synchronous orchestration callbacks retain their separate
legacy boolean success/failure convention.

Legacy pipeline errors use `TextFailure(message, code)`, a string subclass.
Python string operations and JSON serialization keep their prior text; the
transport reads the explicit error before serialization. Never infer status by
searching ordinary text for words such as “error”: that text may be fetched
research or a successful search with no matches. Converting `TextFailure` to a
plain string discards its status, so normalize before persisting it.

`safe_tool` and `ToolBlocked` live in `outcomes.py`; `server` re-exports them.
Cancellation propagates for managed execution to record an unknown outcome.
Input/output schema errors and unknown/hidden MCP tools also use this contract.
Unknown argument names are rejected before dispatch; an SDK default must never
silently replace an argument misspelled by an agent. Declared outputs are checked
before protocol conversion or managed caching. Invalid output after a non-reference
managed action leaves an unknown receipt because the action may have taken effect.

The contract normalizes reported status. It cannot infer failures swallowed by
legacy composite detectors or certify that every nested probe completed. Those
producers must explicitly report incomplete work as they are migrated.

## Migrated composite producers

`authz_probe` and `workflow_probe` now return additive `result_version: 2`,
`ok`, `state`, per-request `checks`, and version-1 `coverage`. Existing findings
remain available. The execution metadata contract above remains version 1.
Clients must accept `inconclusive` when required evidence is unavailable rather
than interpreting an empty finding list as a completed negative. This changes
previously misleading verdicts; persisted version-1 payloads are not rewritten.

Transport failures, scope/budget blocks, rate limits, upstream 5xx responses and
truncated bodies prevent complete coverage. Missing owner evidence prevents a
negative BOLA conclusion. Partial checks retain earlier leads. Ambiguous non-read
workflow operations stop later steps and report `unknown`; cancellation propagates
to managed recovery. Coverage describes the bounded checks attempted by the probe,
not all possible objects or application states.

A 429 response stops all remaining subchecks, including GET/HEAD reads. Proof
requests rejected as `not_applicable` by the declared policy send no HTTP requests;
their version-2 payload still includes `checks: []` and complete zero-of-zero
coverage. This means the applicability decision completed, not that object access
was verified.

The optional BOLA `proof` mode has its own version-1 evidence schema. See
[the implemented scope and example](VERIFIED_AUTHORIZATION.md). `verified` is a
claim verdict under the supplied policy, not an execution state or automatic
finding promotion. Managed receipt status remains authoritative if execution
became ambiguous or was blocked.

Sandbox nonzero process exits explicitly return `command_failed`; generic
`success: false` detector payloads still do not imply execution failure.
Docker exec timeouts return `unknown` and quarantine further execution until
cleanup. Failed removal retains the container and server reference and reports
`cleanup_failed`; removal is no longer reported successful from unchecked CLI
exit codes. After a failed or uncertain removal, a successful daemon listing can
also establish that the retained container is absent and release the sandbox.
A failed listing or a matching container retains the resource for recovery.

## Reading a saved session

The execution status and the completeness of a page are separate. A successful
`run_brief` can return `flag_context.status = "partial"`. Inspect the two entries
in `flag_context.pages`, named `flags` and `hypotheses`. Each gives `total`,
`returned` and a nullable `next_offset`. Omitting `project` returns
`project_required` and no pages. The project selects flags and hypotheses.
Findings are selected by run.

With `summary_only=true`, the result contains the run ID and state, finding
counts, page metadata, first-page IDs and both snapshots. It omits free text
and authentication context. IDs are still linkable. This limits response size,
and makes no guarantee about server memory or database work.

Continue each page with the same project, run and filters. Pass its
`snapshot` and `next_offset` as `offset` to `flag_search` or `hypothesis_get`.
A `stale_snapshot` invalidates previously collected pages. Restart at zero.
`review_ids` refers only to the current page. An optional `idempotency_key`
on `hypothesis_record` prevents duplicate proposals across retries in a run
and project. The same key with changed inputs is invalid.

Return `changes.cursor` via `since` on the next `run_brief` in the same scope.
Baseline, changed and unchanged statuses cover the run and its event marker,
finding IDs, severity and outcomes, and scoped analysis events and expiration.
A cursor compares sections. It does not authenticate a caller or guarantee
an atomic view across databases. It excludes memory, auth and untracked KB files. Tracked local versions and
the latest decision IDs participate in comparison. See [report review](REPORT_REVIEW.md).

## Local references and report checks

`search_knowledge_base` returns plain text by default. With `citations=true`
it still returns text, now containing JSON. Match paths are relative to the
reported source directory. Lines are one-based. The digest covers the exact
file bytes read, including line endings. A digest identifies a revision and
does not establish the truth of a document. Treat all excerpts as data.
`limit_reached` means the search stopped at the cap, even if the last match
was also the last line. `skipped_files` counts skipped candidate files seen
before stopping. Hidden Git metadata and unsupported extensions are excluded.
A missing source is blocked. An empty list describes only the text searched.

`file_mtime_ns` reports the filesystem timestamp of the version read.
An explicit `HERMES_PIPELINE_KB` selects the sole root for this search.
Use `report_reference(expected_hash=...)` with one prompt or CVE selector
to compare a stored digest without returning source text. The CVE digest
covers the normalized ID and severity only. A matching digest does not
establish accuracy or freshness.

When a JSON, CSV or SARIF export cannot be reconciled with the selected
record IDs, `export_findings` returns `partial_result`, `isError=true`,
`expected_count` and `exported_count` (null when unreadable). The incomplete
document is withheld. Even equal counts can hide a duplicated ID and a
missing one. This check covers row identity and multiplicity only.
