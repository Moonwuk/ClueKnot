"""Scope-coverage guard.

Every packet-sending tool must pass MoonMCP's single scope choke point — the
``@active_tool`` decorator. This test enumerates every registered tool and fails
loudly if one sends traffic without the gate (or if the passive allowlist drifts
out of date), so an un-gated capability can never ship by accident.
"""

from moonmcp import server as srv
from moonmcp.registry import JOURNAL_PEERS_ENABLED

# Tools that legitimately need NO scope gate: server meta, scope/program/auth/
# oast management, keyless OSINT that never touches the *target*, the offline
# knowledge bases, and the reporting/findings helpers. Everything else must be
# an @active_tool. Adding a new tool here is a deliberate, reviewed decision.
PASSIVE = {
    # meta / management
    "server_status", "tool_catalog", "tool_search", "tool_describe",
    "scope_list", "scope_add", "scope_exclude", "scope_remove",
    "program_add", "program_use", "program_list", "program_remove",
    "auth_set", "auth_clear",
    "oast_configure", "oast_selfhost", "oast_generate", "oast_poll", "oast_list",
    "oast_payload_gen", "oast_techniques",
    "proxy_rules", "telemetry", "view_dashboard",
    "sast_scan", "generate_remediation",
    "opsec_config", "extract_api_schemas",
    # keyless OSINT (queries a third party, never the target)
    "web_search", "web_read", "search_dorks", "cve_lookup", "cve_search",
    "dependency_confusion",
    "host_intel", "ip_intel", "reverse_ip", "cloud_audit", "cloud_buckets", "jwt_analyze", "jwt_crack",
    "jwt_alg_confusion", "deserialize_fingerprint", "js_library_scan",
    # interception history (reads the in-memory log; no traffic)
    "http_history",
    # shared memory hub (local store; no traffic)
    "memory_add", "memory_search", "memory_get", "memory_stats",
    "memory_link", "memory_graph", "memory_brief", "memory_lesson",
    "flag_record", "flag_get", "flag_search", "flag_update", "flag_link",
    "hypothesis_record", "hypothesis_get", "hypothesis_update", "analysis_brief",
    "run_brief", "run_claim", "run_heartbeat", "run_task_retry", "run_artifact_read", "run_recover", "run_reconcile",
    # local persistent run/task coordinator (run_start validates scope but sends no traffic)
    "run_start", "run_status", "run_list", "run_control", "run_task_add",
    "run_task_update", "run_next", "run_coverage_update", "run_usage", "run_finish",
    "run_artifact_add", "run_artifacts",
    # findings / reporting / monitoring
    "add_finding", "promote_lead", "label_finding", "finding_history", "metrics",
    "list_findings", "clear_findings", "triage_findings", "cvss_score",
    "audit_log",
    "export_obsidian", "surface_diff", "surface_snapshots", "export_findings", "review_external_report",
    # offline knowledge bases
    "injection_info", "injection_search", "match_injection_signatures",
    "technique_info", "technique_search",
    "privesc_info", "privesc_search", "privesc_tools", "match_privesc",
    "vuln_info", "vuln_search", "rootcause_info", "vuln_tools",
    "waf_info", "identify_waf",
    # external-tool inventory + nuclei coverage map (no traffic; run_scanner/vuln_scan do the work)
    "external_tools", "scan_coverage",
    # AI zero-day hunting — query NVD / pure reference mapping
    "cve_patch_diff", "variant_search", "version_vuln_check",
    # Strix-derived playbooks — pure reference
    "playbook_info",
    # Strix-adapted enhancement tools — pure logic, no traffic
    "deduplicate_findings", "render_finding_md", "report_reference",
    "proxy_manage", "sandbox_exec", "agent_tree", "export_csv",
    # Fixed local recipe; no caller-selected network targets or commands.
    "research_environment",
    # hermes-pipeline absorbed tools — local KB/SQLite/queue only
    "queue_task", "list_queue", "get_target", "list_targets",
    "search_bugbounty_reports", "list_report_categories",
    "search_knowledge_base", "search_datasets",
    "match_signature_to_cve", "get_nuclei_template",
    "search_web_security_resources", "list_web_security_categories",
    "check_subdomain_takeover",
}


if JOURNAL_PEERS_ENABLED:
    # Operator-pinned loopback journal only. No target, URL or tool name arguments.
    PASSIVE.update({"journal_sources", "journal_check"})


def _tools():
    # The internal tool manager exposes the wrapped callable as `.fn`, which
    # carries the @active_tool markers (the async mcp.list_tools() returns only
    # the wire schema).
    return {t.name: t.fn for t in srv.mcp._tool_manager.list_tools()}


def test_every_packet_tool_is_scope_gated():
    ungated = [
        name for name, fn in _tools().items()
        if not getattr(fn, "__moonmcp_gated__", False) and name not in PASSIVE
    ]
    assert not ungated, f"tools that send traffic without @active_tool: {sorted(ungated)}"


def test_passive_allowlist_is_current():
    tools = _tools()
    stale = sorted(PASSIVE - set(tools))
    assert not stale, f"PASSIVE lists tools that no longer exist: {stale}"
    # A passive tool must not also carry the gate marker (that would be a lie).
    contradictory = [n for n in PASSIVE if getattr(tools[n], "__moonmcp_gated__", False)]
    assert not contradictory, f"passive tools wrongly marked gated: {contradictory}"


def test_known_packet_tools_are_gated():
    tools = _tools()
    for name in ("http_probe", "tls_inspect", "dns_lookup", "port_scan",
                 "content_discovery", "vuln_scan", "probe_batch", "run_scanner",
                 "recon_target", "email_security"):
        assert getattr(tools[name], "__moonmcp_gated__", False), f"{name} is not gated"


def test_intrusive_tools_carry_intrusive_marker():
    tools = _tools()
    for name in ("port_scan", "content_discovery", "http_methods", "waf_efficacy",
                 "desync_probe", "vuln_scan"):
        assert getattr(tools[name], "__moonmcp_intrusive__", False), f"{name} not intrusive"
