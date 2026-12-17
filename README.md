# 🌙 MoonMCP

MoonMCP is a **stateful security-research harness exposed through MCP** for authorised security research and bug bounty. It combines scope-aware tools with resumable assessments, persistent research context, evidence artifacts and bounded verification.

The external agent chooses hypotheses and research strategy; MoonMCP maintains investigation state and executes supported checks. Its tools cover OSINT, web and infrastructure reconnaissance, vulnerability detection and finding management. Findings require independent human review before external disclosure. A complete internal model-driven investigation loop remains proposed work; see the [harness architecture and roadmap](docs/RESEARCH_HARNESS_ROADMAP.md).

The project is **stdlib-first**: its core reconnaissance features work without a large external toolchain. When compatible security CLIs are installed, MoonMCP can use them as optional extensions.

> **Authorised testing only.** Use MoonMCP only on systems you own or have explicit permission to test. Always follow the target program's scope, rules and applicable law.

## What it provides

- **Scope controls** — allow/exclude domains, hosts, IPs and CIDRs; active tools fail closed outside the configured scope.
- **Reconnaissance** — DNS, HTTP/TLS inspection, fingerprinting, subdomain discovery, historical URLs, crawling, JavaScript analysis and OSINT.
- **Web security checks** — structured checks for common access-control, configuration, injection, WebSocket, GraphQL, OAuth, cache and server-side issues.
- **Finding workflow** — confirmation helpers, CVSS scoring, deduplication, reporting, SARIF/JSON/CSV export and surface snapshots.
- **Persistent research context** — optional SQLite-backed memory and a small knowledge graph for findings, assets and research notes.
- **Resumable assessments** — persistent runs, role-based tasks, dependency ordering, coverage tracking, usage budgets and immutable evidence artifacts.
- **Observations and hypotheses** — persistent flags with evidence, source groups, role/time context, links and counterevidence; reviewed hypotheses remain distinct from confirmed findings.
- **Optional CLI integration** — can detect and use tools such as `nuclei`, `httpx`, `subfinder`, `nmap` and others when they are available.
- **Safety controls** — scope enforcement, request rate/concurrency limits, private-address protection, audit logging and a separate gate for intrusive tools.

Use `tool_catalog` from an MCP client, or `moonmcp tools` from the shell, for the current tool list. This avoids relying on README counts as the project evolves.

## Quick start

Requires **Python 3.10+**.

```bash
# uv
uv tool install --from . moonmcp

# or pip
pip install .

# verify the installation
moonmcp --check
```

### MCP client configuration

```json
{
  "mcpServers": {
    "moonmcp": {
      "command": "moonmcp",
      "env": {
        "MOONMCP_SCOPE": "*.example.com,203.0.113.0/24",
        "MOONMCP_ALLOW_INTRUSIVE": "0"
      }
    }
  }
}
```

A fuller example is available in [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json).

MoonMCP can also be used directly from a shell:

```bash
moonmcp tools
moonmcp call fingerprint --arg target=https://example.com
moonmcp call injection_info --json '{"injection_class":"ssti"}'
```

Scope checks still apply to shell calls.

### Bookmarking saved work

Use `flag_record` for a location you want to revisit. For a saved finding, target-specific
memory item or run artifact, copy the `subject` returned by `add_finding`, `memory_add` or
`run_artifact_add`. Keep the original target and include the owning `run_id` where applicable.
The same flag can mark several records through `flag_link(relation="marks")`.
Set `purpose="bookmark"` for reminders, `"evidence"` for a report dependency
or `"contradiction"` for an unresolved objection. Omitted purposes preserve
the conservative rules for legacy marks. Use `run_start(project=...)` to bind
the report scope up front. Managed journal selectors inherit the outer run ID.

| What you want to see | Local read |
|---|---|
| Bookmarks on a saved record | `flag_search(project=..., subject="finding:17")` |
| A specific page, including its query string | `flag_search(project=..., target=..., exact_target=True)` |
| One saved session | `run_brief(run_id=..., project=...)` |
| Shared history for the same host | `memory_brief(target=..., project=...)` |
| Saved rows and their verdicts | `list_findings` and `export_findings` with the same filters |

Use `run_id` to select findings. Passing `project` adds that project's flag references to
the selected records. A flag's `effective_status`, a finding's `outcome` and the origin of
memory content (`trust`) are independent. Legacy memory notes without a finding ID stay
available in host history. `export_findings(format="csv")` includes verdicts and run IDs.
`export_csv` retains its original six columns.

Use `export_findings(format="summary", run_id=...)` for counts by severity and
verdict without free text, IDs or locations. For detailed exports MoonMCP masks
common credentials and email addresses and limits evidence to 2,000 characters
including a truncation marker. Review the copy before sharing. Local storage,
`list_findings`, history and memory may still contain the original sensitive data.
Use a new or empty destination for each Obsidian export. Nonempty destinations are rejected.

### Journal handoff and private reports

Run `moonmcp validate-config` before connecting a client. After a handoff, read
`finding_history(finding_id=..., current_only=True)` and pass its `decision_id`
to `label_finding` as `expected_decision_id` to reject stale writes.
Use `export_findings(audience="share", format="json")` for a reduced copy
without target names, evidence or free text. Internal exports remain the default.

With an explicit `MOONMCP_STATE_DIR`, `moonmcp-journal export html --save`
creates a local dashboard. Optional daily counters use `MOONMCP_USAGE=1`.
The loopback service publishes a fixed snapshot. To let another local MoonMCP
process check the snapshot, opt in with `moonmcp-journal serve --checks`.
After the operator configures `MOONMCP_JOURNAL_PEERS`, an agent can list
aliases with `journal_sources` and call `journal_check` for integrity, field
completeness or usage. Both tools stay out of the default catalog. See the
[Russian operator guide, limits and reproducible checks](docs/JOURNAL_PRIVACY.md).

### Editable Markdown notes

Set `MOONMCP_NOTES_DIR` to a dedicated absolute folder of shareable notes.
Use `search_knowledge_base(source="obsidian", keyword="edition", citations=true)`.
Save the returned `ref` and `file_sha256` as the evidence locator and content hash.
A changed or missing cited document triggers review. No personal vault is
discovered automatically. [Local examples and optional Graphify snapshots](docs/NOTE_MEMORY.md)
cover Hermes, OpenCode, Codebase Memory and Engram.
For a dedicated editorial notebook, the optional [read-only note card](docs/NOTE_MEMORY.md#карточка-редакционной-заметки)
combines one marked note, its flags and checked Markdown citations in a separate
stdio process. Preview it with `python -m moonmcp.note_card --read`.

Use the `subject` returned by a saved row. In `memory_graph`, copy `src_subject`
or `dst_subject` for bookmarks. The original graph keys use memory row numbers.
For multiple pages of flags, pass the first page's `snapshot` along with each
`next_offset` as `offset`. On `stale_snapshot` discard prior pages and start over.
Use `finding_history` for dated verdict changes. `label_finding` accepts optional
`actor` and `reason` fields. These are separate from bookmark reviews.

### Reviewing saved records

The default export remains a journal. Pass `project` and `run_id` to
`list_findings` for decision metadata and `review.blockers`. Add
`ready_only=true` to `export_findings` with that same scope to select
attributed positive decisions with evidence and current linked references.
Check `selection.coverage` separately. For a final copy use `approved_only=true`.
It also requires a current local confirmation via `python -m moonmcp.report.desk`.
Changed evidence or conflicting group verdicts can hold a record for review.
Review notes stay local. `metrics(run_id=...).report_quality` separates reviewer
decisions from manually recorded platform responses. See the [review guide and
examples](docs/REPORT_REVIEW.md) for scope, trust limits and denominators.

### Checking a saved journal

[Share a local journal across clients](docs/JOURNAL_HANDOFF.md) and compare saved record versions after a restart.

See the [offline journal guide](docs/JOURNAL_INTEGRITY.md) for version checks, client storage comparison, historical reviews and anonymized event counts.

`add_finding` returns the committed ID even if the secondary memory write is
pending. Supply the same `idempotency_key` and payload for a retry. Startup
replays pending copies. `triage_findings` exposes group members and conflicts.
Applying it only groups unreviewed standalone drafts for display.

For comparable `metrics`, provide one `run_id`, a `dataset_version`, unique
`known_case_ids` and `case_by_finding` keyed by the positive record IDs as strings.
Each matched case counts once. Compare results with the same `reference_hash`.
A count alone can produce `recall_estimate`. Verified `recall` stays null without
a complete mapping. Reviewers supply the labels and case assignments.

### Local report references

The `review_saved_report` MCP prompt describes how to review a saved draft offline.
Hosts that only expose tools can use `report_reference()` to list editorial
templates and check for a local CVE index. Choose one filename via `prompt` or
request the catalog severity of an already cited identifier via `cve_id`.
This is a local reference check. It cannot establish applicability.

Use `report_reference(diagnose=true)` or the `report_references` section of
`moonmcp --check` to check template readability and SQLite schema compatibility
without disclosing file names or content. The server checks its own filesystem.

By default the reader checks the deployed and Desktop copies of `hermes_pipeline`
under the server user's home. It looks for `knowledge_base/prompts`, then
`prompts`, and for `knowledge_base/nuclei_index.sqlite3`. An explicit absolute
`HERMES_PIPELINE_KB` selects a single knowledge directory for this reader.
Only place material suitable for sharing with the connected host in the selected
report files. See [saved records and local references](docs/AGENT_WORKFLOW.md#local-references)
for file formats and limits.

### Saved external reports

Set `MOONMCP_REPORTS_DIR` to a dedicated absolute folder of shareable copies.
Use `review_external_report()` to discover formats, `review_external_report(source="sarif")`
to list aliases, then pass `report_id` to read a versioned summary. The same read-only
tool handles Strix and inline SARIF 2.1.0. It returns counts and status without
launching other programs or importing findings. See the [folder layout, examples
and reader contract](docs/EXTERNAL_REPORTS.md).

For a separate [offline check of local Strix module copies](docs/STRIX_INSTALLATION_AUDIT_RU.md),
use `python -B -m moonmcp.installation_audit` with an explicit file path. It can compare
a backup and a trusted SHA-256 digest without running or modifying the inspected code.

### Resumable assessment runs

Set `MOONMCP_STATE_DIR` to retain runs, findings and evidence across restarts. Use
`run_start` with an authorised target, `run_brief` to resume context, and `run_claim`
with a heartbeat for coordinated work. Discover a tool with `tool_search`, inspect
its schema and request accounting through `tool_describe`, then use `run_execute`
for supported local/HTTP tools. It records calls and HTTP sends against the run
budget; direct typed calls do not automatically join that budget.

Large results are preserved in ordered artifact chunks with SHA-256 manifests;
summary mode shortens the preview. Interrupted outcomes need evidence-backed
reconciliation through `run_recover`/`run_reconcile` before explicit task retry.
`run_finish` checks unfinished work and preserves coverage limitations. See the
[agent workflow guide](docs/AGENT_WORKFLOW.md) for exact recovery rules and the
flag → hypothesis → verification workflow.

`MOONMCP_COMPACT=1` advertises a smaller facade when the selected profile includes
both `run_start` and `run_execute`. Profiles without that pair, such as `knowledge`,
keep their direct tools. Compact does not bypass profile permissions or make
unmetered browser, CLI or raw-protocol tools executable through the run facade.

Operator skills in `.claude/skills/assessment-planning`,
`.claude/skills/systematic-validation`, and `.claude/skills/run-coordination`
describe planning, evidence validation and coordination through these MCP tools.

## Scope and safety

Scope is the main authorization boundary for active testing.

| Entry | Meaning |
| --- | --- |
| `example.com` | apex and subdomains |
| `*.example.com` | subdomains only |
| `api.example.com` | that host and deeper labels |
| `203.0.113.10` | one IP |
| `203.0.113.0/24` | CIDR range |

Exclusions override inclusions. With scope enforcement enabled, active tools refuse targets that are not authorised. Private, loopback, link-local and reserved addresses are blocked by default; this can be changed for explicitly authorised internal testing.

Intrusive capabilities have a separate `MOONMCP_ALLOW_INTRUSIVE` switch. Outbound requests also share rate and concurrency controls.

## Configuration

Common settings:

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOONMCP_SCOPE` | empty | authorised domains, hosts, IPs or CIDRs |
| `MOONMCP_SCOPE_EXCLUDE` | empty | explicit exclusions |
| `MOONMCP_ENFORCE_SCOPE` | `1` | enforce active-tool scope checks |
| `MOONMCP_BLOCK_PRIVATE` | `1` | block private/reserved destinations |
| `MOONMCP_ALLOW_INTRUSIVE` | `0` | enable separately gated intrusive tools |
| `MOONMCP_RATE_LIMIT` | `10` | outbound requests per second |
| `MOONMCP_MAX_CONCURRENCY` | `20` | concurrent outbound connections |
| `MOONMCP_TIMEOUT` | `10` | default request timeout |
| `MOONMCP_ALLOW_EXTERNAL_TOOLS` | `1` | permit installed CLI integrations |
| `MOONMCP_STATE_DIR` | `~/.hermes/moonmcp_state` | persistent runs, findings, flags and program/memory state |
| `HERMES_PIPELINE_KB` | empty | absolute directory for knowledge search and report references. The `targets.yaml` lookup stays separate. |
| `MOONMCP_COMPACT` | `0` | advertise the run facade when the selected profile supports it |

See the source and documentation for specialised integrations and provider-specific API keys.

## Documentation

Start implementation work with the [consolidated priorities](docs/IMPLEMENTATION_PRIORITIES.md).
They distinguish near-term fixes and the BOLA proof path from conditional research,
link all retained discovery proposals, and credit capabilities that already exist.
Merging a roadmap does not implement its features.

Technical and operating references:

- [Research harness: positioning, architecture and delivery roadmap](docs/RESEARCH_HARNESS_ROADMAP.md)
- [Roadmap status and client handoff checks (2026-12-15, RU)](docs/ROADMAP_STATUS_2026-12-15.md)
- [Earlier implementation audit (2026-10-21)](docs/ROADMAP_STATUS_2026-10-21.md)
- [Implementation priorities and discovery-plan index](docs/IMPLEMENTATION_PRIORITIES.md)
- [Artifact reconnaissance roadmap: OCI layers, GitLab acquisition and Android analysis](docs/ARTIFACT_RECON_ROADMAP.md)
- [Capability audit and roadmap reconciliation (2026-10-15)](docs/CAPABILITY_AUDIT_2026-10-15.md)
- [Research and design notes](docs/RESEARCH.md)
- [Autonomy roadmap](docs/AUTONOMY_ROADMAP.md)
- [Agent navigation and optimization plan](docs/AGENT_NAVIGATION_PLAN.md)
- [Agent workflow: tools, flags, hypotheses and recovery](docs/AGENT_WORKFLOW.md)
- [Tool registry and registration architecture](docs/TOOL_ARCHITECTURE.md)
- [Execution results and errors: versioned contract](docs/TOOL_OUTCOMES.md)
- [Implemented private-object verification, agent workflow and remaining limits](docs/VERIFIED_AUTHORIZATION.md)
- [Reproducible local HTTP/SQLite research recipe and cleanup](docs/RESEARCH_REPLAY.md)
- [Research into comparable flag and hypothesis systems](docs/FLAG_SYSTEM_RESEARCH.md)
- [Strix integration](docs/STRIX_INTEGRATION.md)
- [System prompts](docs/SYSTEM_PROMPTS.md)
- [Injection reference](docs/INJECTIONS.md)
- [Security techniques](docs/TECHNIQUES.md)
- [Privilege escalation reference](docs/PRIVESC.md)
- [Server-side vulnerability reference](docs/SERVER_SIDE_VULNS.md)
- [Root-cause reference](docs/ROOT_CAUSES.md)
- [WAF reference](docs/WAF.md)

## Development

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev,enhanced]"
pytest -q
ruff check .
```

## Design notes

Registered active tools use shared scope controls. Managed execution and request accounting apply to supported paths; optional browser, raw-protocol and external-tool adapters have their own documented limits. Core features prefer Python implementations, while external security tools remain optional integrations.

The project includes passive and active capabilities. Detection results should be treated as leads until they are independently verified.

## License

MIT — see [LICENSE](LICENSE).
