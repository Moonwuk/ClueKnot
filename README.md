# 🌙 MoonMCP

**English** · [Русский](README.ru.md)

**MoonMCP gives AI agents tools for penetration testing and bug bounty work.** An agent can inspect a web application and its APIs, run authorized security checks, compare results with source code and prepare a report backed by evidence. A project journal keeps tasks, observations and decisions available across sessions.

MoonMCP runs locally as a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server. Connect it to Hermes, OpenCode or another MCP client and choose your model in the client. You can also call individual tools from the command line without a model.

[Capabilities](#what-it-provides) · [Quick start](#quick-start) · [Client setup](#mcp-client-configuration) · [Journal](#bookmarking-saved-work) · [Report review](#reviewing-saved-records) · [Configuration](#configuration) · [Documentation](#documentation)

## How it works

Suppose your team shipped a new release. You ask your agent to compare the security settings of the last two versions.

1. **You define the task and its limits.** For example, restrict the comparison to two saved datasets.
2. **The agent chooses a tool.** In this case it gives MoonMCP two lists of HTTP response headers.
3. **MoonMCP compares the lists** and returns the difference. In this example, the second list is missing `Content-Security-Policy`.
4. **The agent interprets the result.** It can flag the change and leave a question for the next session. *Did the two responses come from the same page?* The comparison alone cannot establish security impact.

An agent in another session can retrieve the saved flag, supporting material and decision history by opening the same project journal. Chat history stays with the client.

## What it provides

| Task | What the agent gets through MoonMCP |
| --- | --- |
| In-scope reconnaissance | Public sources, domain information, DNS, HTTP and TLS data, page inventories and API descriptions. |
| Web application and API testing | Checks for configuration, authentication, access control and browser behaviour. Individual results still need verification. |
| Source code review | Local, rule-based checks with the file, line and code excerpt for manual review. |
| Hypothesis review | Flags on specific locations, supporting and conflicting evidence, references and a separate decision on each finding. |
| Reference lookup | Built-in catalogs, search over configured Markdown notes and local CVE data, and export to Obsidian. |
| Task coordination | Task dependencies, request accounting for supported tools, saved results and resumable assessments. |
| Reporting | Duplicate grouping, CVSS scoring, review history and JSON, CSV or SARIF exports. |

**Who drives the assessment?** The model in your client chooses the next action. MoonMCP executes tool calls, applies the configured scope to active checks and keeps the records the agent saves. You verify the evidence and decide what to submit to a bug bounty program.

Many checks run in Python without external scanners. The installation requires the MCP SDK and `defusedxml`. Some capabilities also need a browser, external utilities or access to a data provider. Use `tool_catalog` in your client or `moonmcp tools` in a shell to see the tools in your installation. Check `server_status` for the current profile and detected dependencies.

> **Authorized use only.** Stay within the owner's permission and the program rules. Remove sensitive data before sharing a report.

## Quick start

Use **Python 3.10+**. From the repository root, run these Bash commands with [uv](https://docs.astral.sh/uv/).

```bash
uv venv
source .venv/bin/activate
uv pip install .
moonmcp --version
```

With pip, use `python3 -m venv .venv`, activate it as above and run `python -m pip install .`. For a standalone command, use `uv tool install --from . moonmcp` instead.

### Try the release comparison offline

Here are the two header lists from the example above. The commands work entirely on the supplied data. Run the entire block in a fresh shell with the virtual environment active and no existing MoonMCP settings.

```bash
(
  set -e
  journal=$(mktemp -d)
  export MOONMCP_STATE_DIR="$journal" MOONMCP_PROFILE=passive
  echo "$MOONMCP_STATE_DIR"
  moonmcp call surface_diff --json '{"name":"release-headers","items":["Content-Security-Policy","Referrer-Policy"]}'
  moonmcp call surface_diff --json '{"name":"release-headers","items":["Referrer-Policy"]}'
  moonmcp call list_findings
)
```

The first `surface_diff` call saves the baseline. A second process reads it, returns `"removed": ["Content-Security-Policy"]` and stores the latest list for the next comparison. The `list_findings` response still shows zero under `summary.total`. Run the entire block again for a fresh journal. Its temporary path is printed at the start.

### MCP client configuration

Without arguments, `moonmcp` runs over stdio. For clients that use `mcpServers`, replace both paths below with absolute paths on the machine running the server. Use a dedicated journal directory.

```json
{
  "mcpServers": {
    "moonmcp": {
      "command": "/absolute/path/to/.venv/bin/moonmcp",
      "env": {
        "MOONMCP_PROFILE": "passive",
        "MOONMCP_STATE_DIR": "/absolute/path/to/project/journal"
      }
    }
  }
}
```

This example uses the `passive` profile. It includes list comparisons, flags, reporting and third-party data sources. The default `full` profile includes run management and the complete catalog. Profiles select tools. Network isolation requires separate environment controls.

**Try asking your agent** to work through this task after connecting.

> Use only the data in this message. Compare the response headers before the release (`Content-Security-Policy`, `Referrer-Policy`) and after it (`Referrer-Policy`) with MoonMCP. Save the difference as a note for `demo.invalid` and bookmark it in project `demo`. Leave a question for me to check against the original responses.

In a new session, ask the agent to retrieve the flags for project `demo` and explain what still needs checking. Both sessions need access to the same journal.

### Check what the agent can use

1. Call `server_status`. The response shows the profile in `tool_profile`, registered tools in `tools_exposed` and the number advertised directly to the client in `tools_advertised`.
2. Try `tool_search` with “find my saved notes” or “найди мои заметки” to locate `memory_search`.
3. Check arguments and prerequisites with `tool_describe`.

On build `0.2.0rc2` (commit `b5481bb`), the `full` profile advertised 236 tools, or 27 with compact mode enabled. These totals include catalog search, task management and record keeping. Individual checks depend on configuration and installed components.

For client-specific syntax, see the notebook examples for [Hermes](examples/notes/hermes.yaml) and [OpenCode](examples/notes/opencode.json). These examples use a narrower list of tools. Copy only the services you need. See also the [Claude Desktop example](examples/claude_desktop_config.json).

## Working with the journal

### Bookmarking saved work

For the example above, the agent calls `memory_add` and passes the returned `subject` to `flag_record` with `purpose="bookmark"`. The next session can retrieve the bookmark with `flag_search`.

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

Some tools create temporary files. For example, when handling a .NET assembly, `analyze_binary` can write a local copy, invoke an external decompiler and attempt to remove the temporary copy afterwards. Take this into account when handling sensitive data.

## Configuration

Set these variables in the server process. Restart it after changing the configuration.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOONMCP_PROFILE` | `full` | tool families available to the client. The quick start selects `passive` |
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
