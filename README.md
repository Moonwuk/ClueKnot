# ClueKnot

**English** · [Русский](README.ru.md) · [Project roadmap (RU)](MASTER_ROADMAP.md)

**Different agents. One investigation.**

ClueKnot (formerly MoonMCP) keeps a shared journal for security research and bug bounty work. One agent can bookmark an observation and link it to supporting material. In the next session, another agent with access to the same journal can review the decision and pick up the open question.

ClueKnot runs locally as a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server. Connect it to Hermes, OpenCode or another MCP client and choose your model in the client. You can also call individual tools from the command line without a model.

[How it works](#how-it-works) · [Tools](#tool-surface) · [Quick start](#quick-start) · [Client setup](#mcp-client-configuration) · [Journal](#bookmarking-saved-work) · [Report review](#reviewing-saved-records) · [Configuration](#configuration) · [Documentation](#documentation)

[Code map](CODE-MAP.md) · [Architecture V2](docs/ARCHITECTURE_V2.md) · [Architecture V3 Roadmap](docs/ARCHITECTURE_V3_ROADMAP.md) · [Python inventory](docs/CODE_INVENTORY.md) (in Russian)

[Security roadmap and recovery](docs/SECURITY_ROADMAP.md) · [Incident response](SECURITY.md) (in Russian)

Run `python -m moonmcp.safeguard status` in the server environment before connecting a client. Client-written memory is untrusted. Remove any `trust="curated"` argument from `memory_add`. Strict POSIX permissions and notebook version checks are opt-in.

## How it works

Suppose your team shipped a new release. You ask your agent to compare the security settings of the last two versions.

1. **You define the task and its limits.** For example, restrict the comparison to two saved datasets.
2. **The agent chooses a tool.** In this case it gives ClueKnot two lists of HTTP response headers.
3. **ClueKnot compares the lists** and returns the difference. In this example, the second list is missing `Content-Security-Policy`.
4. **The agent interprets the result.** It can flag the change and leave a question for the next session. *Did the two responses come from the same page?* The comparison alone cannot establish security impact.

An agent in another session can retrieve the saved flag, supporting material and decision history by opening the same project journal. Chat history stays with the client.

<a id="what-it-provides"></a>

## Tool surface

**236 tools in 12 families** in the default `full` profile at commit `3a68d59`. The table follows the [registry](moonmcp/registry.py), sorted by tool count. It shows representative examples. Some tools perform multiple checks, while others help the agent search, save and review results.

| Family and identifier | Tools | Purpose and examples |
| --- | ---: | --- |
| Web applications and APIs (`light_active`) | 51 | DNS, TLS, HTTP headers, pages and API schemas. `analyze_headers`, `tls_inspect` |
| Setup and controls (`setup`) | 29 | Program profiles, scope, tool discovery, audit log and local source checks. `server_status`, `scope_list`, `tool_search`, `sast_scan` |
| Assessment coordination (`orchestration`) | 24 | Tasks, dependencies, budgets, saved artifacts and resuming work. `run_status`, `run_brief`, `run_artifacts` |
| Knowledge and review (`knowledge`) | 23 | Root causes, reference material, duplicate grouping and report drafts. `rootcause_info`, `report_reference`, `deduplicate_findings` |
| Checks requiring extra authorization (`intrusive`) | 23 | Active web tests that can affect the system. Disabled by default. |
| Public sources (`passive_osint`) | 17 | Third-party catalogs, archives and CVE databases. These tools can contact external services. `web_search`, `cve_lookup` |
| Memory and hypotheses (`memory`) | 17 | Notes, relationships, flags and evidence for or against a hypothesis. `memory_search`, `memory_graph`, `flag_record`, `hypothesis_get` |
| HTTP traffic review (`intercept`) | 14 | Exchange history, response comparisons and evaluation of observations. `http_history`, `confirm_finding` |
| Findings and reports (`reporting`) | 14 | Release changes, decisions, CVSS, Strix and SARIF summaries, exports. `surface_diff`, `finding_history`, `cvss_score`, `export_findings` |
| Local project data (`pipeline`) | 13 | Task queue, knowledge bases, report collections and Markdown notes. `list_queue`, `search_knowledge_base`, `search_datasets` |
| Infrastructure (`infra`) | 8 | Variations in DNS, TLS and HTTP behaviour. `tls_behavior`, `http_behavior` |
| External utilities (`external`) | 3 | Installed utility detection and coverage information. `external_tools`, `scan_coverage` |

Use `tool_catalog` for the complete list in your installation. Pass an identifier from the table to inspect one family, for example `tool_catalog(family="memory")`. Clients can also use two other MCP features.

- **10 prompts** give the agent guidance. For example, `review_saved_report` outlines a review of a saved draft.
- **12 resources** expose data for reading. For example, `moonmcp://scope` shows the assessment scope and `findings://current` lists saved findings.

### Built-in features and optional components

- **Core checks** run in Python. The package requires the MCP SDK and `defusedxml`. Some browser features also need Playwright and Chromium.
- **External utilities** are installed separately. The [utility registry](moonmcp/external/cli.py) lists 57 programs, including `httpx`, `nmap`, `nuclei` and `sslyze`. This is a separate inventory. The three tools in the `external` family connect ClueKnot to installed utilities.
- **Memory and reference sources** serve different purposes. An agent retrieves previous project observations from memory and checks them against built-in catalogs, configured notes and CVE data. The built-in graph records relationships between entries. Graphify can produce a separate snapshot of notes.

### How a tool call is processed

```text
You → agent in Hermes or OpenCode
              ⇅ MCP over stdio
          ClueKnot ← command line
              ├── catalog and access rules
              ├── built-in functions and external utilities
              └── project journal and saved artifacts
```

1. **Selection.** The client receives tool names and argument schemas. The agent picks the next action. `tool_search` ranks candidates without invoking them.
2. **Authorization.** The server checks arguments and applies scope and exclusions to active checks. The shared HTTP client enforces rate and concurrency limits.
3. **Execution.** The agent receives data and execution status. A `completed` status means the tool finished. Confirming a vulnerability still requires a separate evaluation of the evidence.
4. **Persistence.** In a managed assessment, `run_execute` associates a supported call with a run or task and accounts for its budget. Direct calls store data according to each tool's contract. For example, `surface_diff` updates the comparison baseline. The agent explicitly saves notes and flags.
5. **Handoff and reporting.** The next agent can read the brief and flags, compare evidence, update a hypothesis and prepare a report. A person reviews the evidence and decides what to submit.

> **Authorized use only.** Stay within the owner's permission and the program rules. Remove sensitive data before sharing a report.

## Quick start

Use **Python 3.10+**. From the repository root, run these Bash commands with [uv](https://docs.astral.sh/uv/).

```bash
uv venv
source .venv/bin/activate
uv pip install .
clueknot --version
```

**Upgrading from MoonMCP?** Keep your client settings, the `moonmcp` package, `MOONMCP_*` variables and journal location. The `clueknot` command provides local diagnostics only. The MCP server command remains `moonmcp`. [Check your installation](docs/VERSIONING.md#upgrading-from-moonmcp).

**Did every CI job pass?** `clueknot ci-status` evaluates a saved snapshot of this project's CI. Seven successes and one skipped job yield `partial` and `unknown`. [Input format and journal examples (RU)](docs/LOCAL_CHECK_STATUS.md).

With pip, use `python3 -m venv .venv`, activate it as above and run `python -m pip install .`. For a standalone command, use `uv tool install --from . moonmcp` instead.

### Try the release comparison offline

Here are the two header lists from the example above. The commands work entirely on the supplied data. Run the entire block in a fresh shell with the virtual environment active and no existing ClueKnot settings.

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

The first `surface_diff` call saves the baseline. A second process reads it, returns `"removed": ["Content-Security-Policy"]` and stores the latest list for the next comparison. The `list_findings` response still shows zero under `summary.total`. Run the entire block again for a fresh journal. Its temporary path is printed at the start. To see the same data in your client, set `MOONMCP_STATE_DIR` to that path.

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

> Use only the data in this message. Compare the response headers before the release (`Content-Security-Policy`, `Referrer-Policy`) and after it (`Referrer-Policy`) with ClueKnot. Save the difference as a note for `demo.invalid` and bookmark it in project `demo`. Leave a question for me to check against the original responses.

In a new session, ask the agent to retrieve the flags for project `demo` and explain what still needs checking. Both sessions need access to the same journal.

### Check what the agent can use

1. Call `server_status`. The response shows the profile in `tool_profile`, registered tools in `tools_exposed` and the number advertised directly to the client in `tools_advertised`.
2. Try `tool_search` with “find my saved notes” or “найди мои заметки” to locate `memory_search`.
3. Check arguments and prerequisites with `tool_describe`.

In the `full` profile, MCP `tools/list` returned 236 tools by default and 27 in compact mode. With [local journal checks](docs/JOURNAL_PRIVACY.md) configured through `MOONMCP_JOURNAL_PEERS`, the counts rose to 238 and 29. Listing a tool does not verify its prerequisites or the availability of a peer.

For client-specific syntax, see the notebook examples for [Hermes](examples/notes/hermes.yaml) and [OpenCode](examples/notes/opencode.json). These examples use a narrower list of tools. Copy only the services you need. See also the [Claude Desktop example](examples/claude_desktop_config.json).

## ClueKnot Dashboard

Run `clueknot dashboard --demo` for a disposable sample, or `clueknot dashboard`
for your local journal. Open the loopback address and enter the owner code
printed in the terminal. Explore links, compare revisions and see gaps in the
timeline. The Russian-language interface displays metadata only. Local backup
and token totals are opt-in. See the [screenshot and operator guide](docs/DASHBOARD.md).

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
verdict without free text, IDs or locations. For detailed exports ClueKnot masks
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
The loopback service publishes a fixed snapshot. To let another local ClueKnot
process check the snapshot, opt in with `moonmcp-journal serve --checks`.
After the operator configures `MOONMCP_JOURNAL_PEERS`, an agent can list
aliases with `journal_sources` and call `journal_check` for integrity, field
completeness or usage. Both tools stay out of the default catalog. See the
[Russian operator guide, limits and reproducible checks](docs/JOURNAL_PRIVACY.md).

To manage independent local MCP clients, use [`moonmcp-journal serve --agents`](docs/JOURNAL_PRIVACY.md#agent-access). The owner can grant specific checks, cap reads, pause, resume or revoke a reader from the terminal. Only aggregate checks are available. These controls apply to this snapshot service and leave the clients' own processes running.

[Local Markdown batches](docs/NOTE_JOBS_RU.md) support approval, pause, recovery and emergency stop through `moonmcp-notes`. Linux workers count headings, words, wiki links and open tasks under a shared isolation policy. `moonmcp-journal federate --section` reads separately authorized summaries from local publishers. Add `--stdio` to expose the selected summaries to a local MCP client.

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

Clients using the same state directory share the journal. Only the administrator policy grants scope. Use separate directories for different access groups. Back up the journal before upgrading. [Check both clients and compare record versions after a restart](docs/JOURNAL_HANDOFF.md).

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

For a separate [offline check of local Strix module copies](docs/STRIX_INSTALLATION_AUDIT_RU.md),
use `python -B -m moonmcp.installation_audit` with an explicit file path. It can compare
a backup and a trusted SHA-256 digest without running or modifying the inspected code.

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

**Breaking change for existing installations.** The standalone server uses a read-only [owner policy](docs/OWNER_SCOPE.md). Without a matching policy the scope is empty. The local journal remains available. A local setting cannot grant permission to test a system.

On supported POSIX hosts the administrator controls `/etc/clueknot/<uid>/clueknot.toml` outside the journal. Legacy JSON applies only when TOML is absent. Run the server as an unprivileged user. The policy must match its state directory. Stop all instances before changing or revoking permissions. Restart and check `scope_list` for the effective policy. Existing `scope.json` and program records are never imported as permissions. The old MCP editing methods return an audited denial.

| Entry | Meaning |
| --- | --- |
| `example.com` | apex and subdomains |
| `*.example.com` | subdomains only |
| `api.example.com` | that host and deeper labels |
| `203.0.113.10` | one IP |
| `203.0.113.0/24` | CIDR range |

Exclusions override inclusions. The scope check refuses targets that are not authorized. Private, loopback, link-local and reserved addresses remain blocked.

The environment can only narrow the owner’s permissions. Requests made through the shared HTTP client use its rate and concurrency controls. Check the limits of each external integration separately.

Some tools create temporary files. For example, when handling a .NET assembly, `analyze_binary` can write a local copy, invoke an external decompiler and attempt to remove the temporary copy afterwards. Take this into account when handling sensitive data.

## Configuration

On Linux, use the [commented `clueknot.toml` template](clueknot.toml) for the shared journal,
owner policy, compact display, local counters, audit rotation, notes, knowledge directory and report paths.

```bash
clueknot config-init ./clueknot.toml
clueknot validate-config --file ./clueknot.toml
```

Use `config-init --from-current` for a new migration draft. Existing files are never overwritten.
The administrator reviews and installs the file at `/etc/clueknot/<uid>/clueknot.toml` for the
unprivileged server UID. Restart all instances and run `clueknot validate-config` as that user.
Expect `source` to equal `clueknot.toml`. The working directory cannot supply permissions.
Remove duplicate client settings. Conflicts stop startup before opening the journal.
Archive the previous JSON policy outside its live location to prevent fallback on TOML removal.
Keep credentials and external program configuration separate.
[Installation and rollback in Russian](docs/OWNER_SCOPE.md#единый-файл-на-linux).

### Environment compatibility

These defaults apply to legacy launches. Fresh TOML drafts enable strict journal permissions.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MOONMCP_PROFILE` | `full` | tool families available to the client. The quick start selects `passive` |
| `MOONMCP_SCOPE` | empty | legacy consistency check only, cannot grant access |
| `MOONMCP_SCOPE_EXCLUDE` | empty | legacy consistency check only, cannot change exclusions |
| `MOONMCP_ENFORCE_SCOPE` | `1` | required, disabling is rejected |
| `MOONMCP_BLOCK_PRIVATE` | `1` | required, disabling is rejected |
| `MOONMCP_ALLOW_INTRUSIVE` | `0` | restricted by the owner policy |
| `MOONMCP_RATE_LIMIT` | `10` | requests per second through the shared HTTP client. Legacy `0` applies the default with a warning |
| `MOONMCP_MAX_CONCURRENCY` | `20` | concurrent connections through the shared HTTP client |
| `MOONMCP_TIMEOUT` | `10` | default request timeout in seconds |
| `MOONMCP_ALLOW_EXTERNAL_TOOLS` | `0` | restricted by the owner policy |
| `MOONMCP_STATE_DIR` | `~/.hermes/moonmcp_state` | persistent runs, findings, flags and program/memory state |
| `HERMES_PIPELINE_KB` | empty | absolute directory for knowledge search and report references. The `targets.yaml` lookup stays separate. |
| `MOONMCP_COMPACT` | `0` | advertise the run facade when the selected profile supports it |
| `MOONMCP_EXPECTED_LOCATION_ID` | unset | refuse to start if the selected journal path differs or the databases are missing |
| `MOONMCP_NOTES_DIR` | unset | dedicated folder of shareable Markdown notes |
| `MOONMCP_REPORTS_DIR` | unset | dedicated folder of saved external reports |

Use absolute paths. For knowledge base lookup and the `HERMES_PIPELINE_KB` override, see [local report references](#local-report-references).

## Documentation

The [implementation priorities](docs/IMPLEMENTATION_PRIORITIES.md) distinguish current features, planned work and research proposals.

### Guides

- [Five anonymized cases and the author’s local knowledge collection (in Russian)](REAL_WORLD_CASES.md)
- [Using the journal across clients](docs/JOURNAL_HANDOFF.md)
- [Checking journal integrity and historical reviews](docs/JOURNAL_INTEGRITY.md)
- [Markdown notes and optional Graphify snapshots](docs/NOTE_MEMORY.md)
- [Human review and export filters](docs/REPORT_REVIEW.md)
- [Saved external reports](docs/EXTERNAL_REPORTS.md) and [offline HTTP audit](docs/STRIX_HTTP_AUDIT_RU.md)

### Architecture, project history and references

- [Research harness: positioning, architecture and delivery roadmap](docs/RESEARCH_HARNESS_ROADMAP.md)
- [Roadmap update and local bookmark experiment (2026-12-20, RU)](docs/ROADMAP_STATUS_2026-12-20.md)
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

[Build identity, installation diagnostics and updates](docs/VERSIONING.md) (in Russian).

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev,enhanced]" "mcp<2"
pytest -q
ruff check .
```

The full suite and mypy still use SDK 1.x because some fixtures require FastMCP. To test SDK 2.x separately, use a fresh environment and run

```bash
uv pip install -e ".[dev]" "mcp>=2.3,<3"
python -m pytest -q tests/test_sdk_adapter.py tests/test_protocol_errors.py tests/test_safeguard.py
```

## Design notes

The core uses Python, the MCP SDK and `defusedxml`. Managed execution and request accounting apply to supported paths. Optional browser, raw-protocol and external-tool adapters have their own documented limits.

The project includes passive and active capabilities. Detection results should be treated as leads until they are independently verified.

## License

MIT — see [LICENSE](LICENSE).
