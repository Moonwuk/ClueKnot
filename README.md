# 🌙 MoonMCP

**English** · [Русский](README.ru.md)

MoonMCP is a [Model Context Protocol](https://modelcontextprotocol.io/) server for authorized security testing and bug bounty. It gives AI agents a local project journal so a reviewer can see what was observed, which evidence supports a finding and why a decision changed.

Your MCP client connects a model to MoonMCP. The server provides tools and stores the records. For example, an agent in Hermes can bookmark a note, and a reviewer in OpenCode can find it later if both clients use the same journal. MoonMCP shares saved records across sessions. It does not transfer chat histories.

[Quick start](#quick-start) · [Client setup](#mcp-client-configuration) · [Journal](#bookmarking-saved-work) · [Report review](#reviewing-saved-records) · [Configuration](#configuration) · [Documentation](#documentation)

> **Authorized use only.** Work within the owner's permission and the program rules. Review the evidence and remove sensitive data before sharing a report.

## What it provides

| Task | How MoonMCP helps |
| --- | --- |
| Pick up previous work | SQLite stores notes, flags, findings and run history. A run summary shows open work and gaps in coverage. |
| Track an observation | A flag marks a location or record as a bookmark, supporting evidence or a contradiction. Hypotheses, findings and review decisions have separate histories. |
| Review evidence | Check cited Markdown versions, inspect changes to a verdict and compare saved Strix or SARIF summaries. |
| Prepare a report | Group duplicate records, record CVSS scores and export JSON, CSV or SARIF. Separate filters select ready and human-approved findings. |
| Manage an assessment | Define allowed and excluded targets, track supported calls against a run budget and keep artifacts with SHA-256 manifests. |

MoonMCP also includes tools for DNS, HTTP and TLS inspection, web security testing and OSINT. Many use Python directly. External command-line tools and browser support are optional. The tools a client can see depend on its profile. Use `tool_catalog` or `moonmcp tools` to inspect the installed version.

## Quick start

Use **Python 3.10+**. From the repository root, run these Bash commands with [uv](https://docs.astral.sh/uv/).

```bash
uv venv
source .venv/bin/activate
uv pip install .
moonmcp --version
```

With pip, use `python3 -m venv .venv`, activate it as above and run `python -m pip install .`. For a standalone command, use `uv tool install --from . moonmcp` instead.

### Try a local journal

This example uses a temporary directory, a fictional document and the `knowledge` profile. The commands make no requests to a target. Run the block in a fresh shell with the virtual environment active and no existing MoonMCP settings. Each `moonmcp` call starts a separate process.

```bash
(
  set -e
  journal=$(mktemp -d)
  export MOONMCP_STATE_DIR="$journal" MOONMCP_PROFILE=knowledge
  echo "$journal"
  moonmcp --check
  moonmcp call tool_search --json '{"query":"find my saved notes","limit":1}'
  note=$(moonmcp call memory_add --json '{
    "kind":"note", "target":"manual.invalid", "title":"Edition 7",
    "body":"The appendix is missing from the table of contents."
  }')
  subject=$(printf '%s' "$note" | python -c 'import json,sys; print(json.load(sys.stdin)["subject"])')
  moonmcp call flag_record --arg subject="$subject" --json '{
    "project":"demo", "target":"manual.invalid", "purpose":"bookmark",
    "observation":"Check the appendix against the table of contents.",
    "evidence":[{"ref":"local://edition-7","source_group":"manual"}]
  }'
  moonmcp call flag_search --arg project=demo --arg subject="$subject"
)
```

Look for `memory_search` as the first candidate. The last call should report `"total": 1` and show `bookmark` under `mark_purposes` for the saved note. The directory printed at the start keeps the example data. The settings apply only inside the parentheses.

### MCP client configuration

Without arguments, `moonmcp` runs over stdio. For clients that use `mcpServers`, replace both paths below with absolute paths on the machine running the server. Use a dedicated journal directory.

```json
{
  "mcpServers": {
    "moonmcp": {
      "command": "/absolute/path/to/.venv/bin/moonmcp",
      "env": {
        "MOONMCP_PROFILE": "knowledge",
        "MOONMCP_STATE_DIR": "/absolute/path/to/project/journal"
      }
    }
  }
}
```

The `knowledge` profile exposes local reference and memory tools, including flags. The default profile is `full`. Run management and report exports require a profile that includes those tools.

Call `server_status` to check `tool_profile` and `runtime.state.location_id`. Try `tool_search` with “find my saved notes” or “найди мои заметки” and use `tool_describe` to inspect a tool's arguments. Search only returns candidates.

For client-specific syntax, see the notebook examples for [Hermes](examples/notes/hermes.yaml) and [OpenCode](examples/notes/opencode.json). These examples use a narrower list of tools. Copy only the services you need. See also the [Claude Desktop example](examples/claude_desktop_config.json).

## Working with the journal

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
the selected records. A project name alone does not isolate data between users. A flag's `effective_status`, a finding's `outcome` and the origin of
memory content (`trust`) are independent. Legacy memory notes without a finding ID stay
available in host history. `export_findings(format="csv")` includes verdicts and run IDs.
`export_csv` retains its original six columns.

Use `export_findings(format="summary", run_id=...)` for counts by severity and
verdict without free text, IDs or locations. For detailed exports MoonMCP masks
common credentials and email addresses and limits evidence to 2,000 characters
including a truncation marker. Review the copy before sharing. Local storage,
`list_findings`, history and memory may still contain the original sensitive data.
Use a new or empty destination for each Obsidian export. Nonempty destinations are rejected.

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

Clients using the same state directory share the journal **and saved scope**. Use separate directories for different access groups. Back up the journal before upgrading. [Check both clients and compare record versions after a restart](docs/JOURNAL_HANDOFF.md).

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
`HERMES_PIPELINE_KB` selects a single knowledge directory for this reader. The `targets.yaml` lookup is separate.
Only place material suitable for sharing with the connected host in the selected
report files. See [saved records and local references](docs/AGENT_WORKFLOW.md#local-references)
for file formats and limits.

### Saved external reports

The [offline HTTP audit](docs/STRIX_HTTP_AUDIT_RU.md) compares a saved
Strix report with a policy and independent HTTP counters. Model request counts
cannot establish HTTP traffic volume. Missing counters leave compliance unknown.

Set `MOONMCP_REPORTS_DIR` to a dedicated absolute folder of shareable copies.
Use `review_external_report()` to discover formats, `review_external_report(source="sarif")`
to list aliases, then pass `report_id` to read a versioned summary. The same read-only
tool handles Strix and inline SARIF 2.1.0. It returns counts and status without
launching other programs or importing findings. See the [folder layout, examples
and reader contract](docs/EXTERNAL_REPORTS.md).

### Resumable assessment runs

Choose a persistent `MOONMCP_STATE_DIR` for your project. Use
`run_start` with an authorized target, `run_brief` to resume context, and `run_claim`
with a heartbeat for coordinated work. Discover a tool with `tool_search`, inspect
its schema and request accounting through `tool_describe`, then use `run_execute`
for supported local/HTTP tools. It records calls and HTTP sends against the run
budget. Direct typed calls do not automatically join that budget.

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

Configure the authorized scope for active checks. A local configuration cannot grant permission to test a system.

| Entry | Meaning |
| --- | --- |
| `example.com` | apex and subdomains |
| `*.example.com` | subdomains only |
| `api.example.com` | that host and deeper labels |
| `203.0.113.10` | one IP |
| `203.0.113.0/24` | CIDR range |

Exclusions override inclusions. With scope enforcement enabled, active tools refuse targets that are not authorized. Private, loopback, link-local and reserved addresses are blocked by default.

Intrusive capabilities have a separate `MOONMCP_ALLOW_INTRUSIVE` switch. Requests made through the shared HTTP client use its rate and concurrency controls. Check the limits of each external integration separately.

## Configuration

Set these variables in the server process. Restart it after changing the configuration.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOONMCP_PROFILE` | `full` | tool families available to the client. The quick start selects `knowledge` |
| `MOONMCP_SCOPE` | empty | authorized domains, hosts, IPs or CIDRs |
| `MOONMCP_SCOPE_EXCLUDE` | empty | explicit exclusions |
| `MOONMCP_ENFORCE_SCOPE` | `1` | enforce active-tool scope checks |
| `MOONMCP_BLOCK_PRIVATE` | `1` | block private/reserved destinations |
| `MOONMCP_ALLOW_INTRUSIVE` | `0` | enable separately gated intrusive tools |
| `MOONMCP_RATE_LIMIT` | `10` | requests per second through the shared HTTP client |
| `MOONMCP_MAX_CONCURRENCY` | `20` | concurrent connections through the shared HTTP client |
| `MOONMCP_TIMEOUT` | `10` | default request timeout in seconds |
| `MOONMCP_ALLOW_EXTERNAL_TOOLS` | `1` | permit installed CLI integrations |
| `MOONMCP_STATE_DIR` | `~/.hermes/moonmcp_state` | persistent runs, findings, flags and program/memory state |
| `MOONMCP_COMPACT` | `0` | advertise the run facade when the selected profile supports it |
| `MOONMCP_EXPECTED_LOCATION_ID` | unset | refuse to start if the selected journal path differs or the databases are missing |
| `MOONMCP_NOTES_DIR` | unset | dedicated folder of shareable Markdown notes |
| `MOONMCP_REPORTS_DIR` | unset | dedicated folder of saved external reports |

Use absolute paths. For knowledge base lookup and the `HERMES_PIPELINE_KB` override, see [local report references](#local-report-references).

## Documentation

The [implementation priorities](docs/IMPLEMENTATION_PRIORITIES.md) distinguish current features, planned work and research proposals.

### Guides

- [Using the journal across clients](docs/JOURNAL_HANDOFF.md)
- [Checking journal integrity and historical reviews](docs/JOURNAL_INTEGRITY.md)
- [Markdown notes and optional Graphify snapshots](docs/NOTE_MEMORY.md)
- [Human review and export filters](docs/REPORT_REVIEW.md)
- [Saved external reports](docs/EXTERNAL_REPORTS.md) and [offline HTTP audit](docs/STRIX_HTTP_AUDIT_RU.md)

### Architecture, project history and references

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

The core uses Python, the MCP SDK and `defusedxml`. Managed execution and request accounting apply to supported paths. Optional browser, raw-protocol and external-tool adapters have their own documented limits.

The project includes passive and active capabilities. Detection results should be treated as leads until they are independently verified.

## License

MIT — see [LICENSE](LICENSE).
