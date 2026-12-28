# Инвентаризация Python-кода

[Карта кода](../CODE-MAP.md) · [План V3](ARCHITECTURE_V3_ROADMAP.md) · [Архитектура V2](ARCHITECTURE_V2.md)

В Git числится **437** файлов `.py`. Из них **238** входят в каталог пакета `moonmcp/`. Учтены инициализаторы пакетов и встроенные таблицы данных. Число файлов ничего не говорит о количестве доступных инструментов или тестов.

Индекс собран из `git ls-files`. Числа рядом с каталогами учитывают только непосредственно лежащие в них файлы. После добавления путей в Git выполните `python scripts/code_map.py`. Не редактируйте этот документ вручную.

## Установленные команды по pyproject.toml

- `clueknot` → [`moonmcp/diagnostics.py`](../moonmcp/diagnostics.py) → `main`
- `moonmcp` → [`moonmcp/__main__.py`](../moonmcp/__main__.py) → `main`
- `moonmcp-journal` → [`moonmcp/insights.py`](../moonmcp/insights.py) → `main`
- `moonmcp-notes` → [`moonmcp/note_jobs.py`](../moonmcp/note_jobs.py) → `main`

## moonmcp · 78

- [`__init__.py`](../moonmcp/__init__.py) · [`__main__.py`](../moonmcp/__main__.py) · [`_evaluation_fixture.py`](../moonmcp/_evaluation_fixture.py) · [`_note_worker.py`](../moonmcp/_note_worker.py)
- [`_version.py`](../moonmcp/_version.py) · [`agent_state.py`](../moonmcp/agent_state.py) · [`agent_tools.py`](../moonmcp/agent_tools.py) · [`audit.py`](../moonmcp/audit.py)
- [`auth.py`](../moonmcp/auth.py) · [`bench.py`](../moonmcp/bench.py) · [`build_identity.py`](../moonmcp/build_identity.py) · [`catalog.py`](../moonmcp/catalog.py)
- [`check_status.py`](../moonmcp/check_status.py) · [`ci_status.py`](../moonmcp/ci_status.py) · [`config.py`](../moonmcp/config.py) · [`config_draft.py`](../moonmcp/config_draft.py)
- [`confirm.py`](../moonmcp/confirm.py) · [`context.py`](../moonmcp/context.py) · [`cvss.py`](../moonmcp/cvss.py) · [`diagnostics.py`](../moonmcp/diagnostics.py)
- [`doctor.py`](../moonmcp/doctor.py) · [`evaluation.py`](../moonmcp/evaluation.py) · [`execution.py`](../moonmcp/execution.py) · [`findings.py`](../moonmcp/findings.py)
- [`flags.py`](../moonmcp/flags.py) · [`insights.py`](../moonmcp/insights.py) · [`installation_audit.py`](../moonmcp/installation_audit.py) · [`intercept.py`](../moonmcp/intercept.py)
- [`journal_access.py`](../moonmcp/journal_access.py) · [`journal_check.py`](../moonmcp/journal_check.py) · [`journal_checks.py`](../moonmcp/journal_checks.py) · [`journal_handoff.py`](../moonmcp/journal_handoff.py)
- [`journal_state.py`](../moonmcp/journal_state.py) · [`journal_views.py`](../moonmcp/journal_views.py) · [`leadpipe.py`](../moonmcp/leadpipe.py) · [`live.py`](../moonmcp/live.py)
- [`memory.py`](../moonmcp/memory.py) · [`metrics.py`](../moonmcp/metrics.py) · [`monitor.py`](../moonmcp/monitor.py) · [`note_card.py`](../moonmcp/note_card.py)
- [`note_graph.py`](../moonmcp/note_graph.py) · [`note_jobs.py`](../moonmcp/note_jobs.py) · [`note_sources.py`](../moonmcp/note_sources.py) · [`obsidian.py`](../moonmcp/obsidian.py)
- [`opsec.py`](../moonmcp/opsec.py) · [`osi_map.py`](../moonmcp/osi_map.py) · [`outcomes.py`](../moonmcp/outcomes.py) · [`owner_config.py`](../moonmcp/owner_config.py)
- [`owner_scope.py`](../moonmcp/owner_scope.py) · [`persistence.py`](../moonmcp/persistence.py) · [`pi_scan.py`](../moonmcp/pi_scan.py) · [`pipeline.py`](../moonmcp/pipeline.py)
- [`programs.py`](../moonmcp/programs.py) · [`prompts.py`](../moonmcp/prompts.py) · [`reader_federation.py`](../moonmcp/reader_federation.py) · [`redaction.py`](../moonmcp/redaction.py)
- [`registry.py`](../moonmcp/registry.py) · [`report_retention.py`](../moonmcp/report_retention.py) · [`report_transport.py`](../moonmcp/report_transport.py) · [`reporting.py`](../moonmcp/reporting.py)
- [`research.py`](../moonmcp/research.py) · [`research_app.py`](../moonmcp/research_app.py) · [`research_notes_app.py`](../moonmcp/research_notes_app.py) · [`research_recipes.py`](../moonmcp/research_recipes.py)
- [`research_runtime.py`](../moonmcp/research_runtime.py) · [`research_setup.py`](../moonmcp/research_setup.py) · [`result_status.py`](../moonmcp/result_status.py) · [`runs.py`](../moonmcp/runs.py)
- [`safeguard.py`](../moonmcp/safeguard.py) · [`scope.py`](../moonmcp/scope.py) · [`sdk.py`](../moonmcp/sdk.py) · [`serialization.py`](../moonmcp/serialization.py)
- [`server.py`](../moonmcp/server.py) · [`strix_adapted.py`](../moonmcp/strix_adapted.py) · [`toolsearch.py`](../moonmcp/toolsearch.py) · [`toolspec.py`](../moonmcp/toolspec.py)
- [`usage.py`](../moonmcp/usage.py) · [`visibility.py`](../moonmcp/visibility.py)

## moonmcp/dashboard · 8

- [`__init__.py`](../moonmcp/dashboard/__init__.py) · [`demo.py`](../moonmcp/dashboard/demo.py) · [`graph_review.py`](../moonmcp/dashboard/graph_review.py) · [`health.py`](../moonmcp/dashboard/health.py)
- [`labdata.py`](../moonmcp/dashboard/labdata.py) · [`ledger.py`](../moonmcp/dashboard/ledger.py) · [`server.py`](../moonmcp/dashboard/server.py) · [`storage.py`](../moonmcp/dashboard/storage.py)

## moonmcp/external · 3

- [`__init__.py`](../moonmcp/external/__init__.py) · [`cli.py`](../moonmcp/external/cli.py) · [`nuclei.py`](../moonmcp/external/nuclei.py)

## moonmcp/families · 15

- [`__init__.py`](../moonmcp/families/__init__.py) · [`composition.py`](../moonmcp/families/composition.py) · [`discovery.py`](../moonmcp/families/discovery.py) · [`infrastructure.py`](../moonmcp/families/infrastructure.py)
- [`journal.py`](../moonmcp/families/journal.py) · [`journal_peers.py`](../moonmcp/families/journal_peers.py) · [`knowledge.py`](../moonmcp/families/knowledge.py) · [`memory.py`](../moonmcp/families/memory.py)
- [`monitoring.py`](../moonmcp/families/monitoring.py) · [`network.py`](../moonmcp/families/network.py) · [`passive.py`](../moonmcp/families/passive.py) · [`pipeline.py`](../moonmcp/families/pipeline.py)
- [`reporting.py`](../moonmcp/families/reporting.py) · [`research.py`](../moonmcp/families/research.py) · [`runs.py`](../moonmcp/families/runs.py)

## moonmcp/intel · 11

- [`__init__.py`](../moonmcp/intel/__init__.py) · [`asn.py`](../moonmcp/intel/asn.py) · [`cve.py`](../moonmcp/intel/cve.py) · [`email.py`](../moonmcp/intel/email.py)
- [`oast.py`](../moonmcp/intel/oast.py) · [`oast_payloads.py`](../moonmcp/intel/oast_payloads.py) · [`oast_server.py`](../moonmcp/intel/oast_server.py) · [`reader.py`](../moonmcp/intel/reader.py)
- [`search.py`](../moonmcp/intel/search.py) · [`shodan.py`](../moonmcp/intel/shodan.py) · [`zeroday.py`](../moonmcp/intel/zeroday.py)

## moonmcp/interface · 4

- [`__init__.py`](../moonmcp/interface/__init__.py) · [`cicd.py`](../moonmcp/interface/cicd.py) · [`viewer.py`](../moonmcp/interface/viewer.py) · [`viewer_data.py`](../moonmcp/interface/viewer_data.py)

## moonmcp/knowledge · 14

- [`__init__.py`](../moonmcp/knowledge/__init__.py) · [`injections.py`](../moonmcp/knowledge/injections.py) · [`injections_data.py`](../moonmcp/knowledge/injections_data.py) · [`privesc.py`](../moonmcp/knowledge/privesc.py)
- [`privesc_data.py`](../moonmcp/knowledge/privesc_data.py) · [`strix_playbooks.py`](../moonmcp/knowledge/strix_playbooks.py) · [`strix_playbooks_data.py`](../moonmcp/knowledge/strix_playbooks_data.py) · [`techniques.py`](../moonmcp/knowledge/techniques.py)
- [`techniques_data.py`](../moonmcp/knowledge/techniques_data.py) · [`validation.py`](../moonmcp/knowledge/validation.py) · [`vulns.py`](../moonmcp/knowledge/vulns.py) · [`vulns_data.py`](../moonmcp/knowledge/vulns_data.py)
- [`waf_kb.py`](../moonmcp/knowledge/waf_kb.py) · [`waf_kb_data.py`](../moonmcp/knowledge/waf_kb_data.py)

## moonmcp/net · 7

- [`__init__.py`](../moonmcp/net/__init__.py) · [`dns.py`](../moonmcp/net/dns.py) · [`http.py`](../moonmcp/net/http.py) · [`jarm.py`](../moonmcp/net/jarm.py)
- [`ports.py`](../moonmcp/net/ports.py) · [`ratelimit.py`](../moonmcp/net/ratelimit.py) · [`tls.py`](../moonmcp/net/tls.py)

## moonmcp/orchestration · 2

- [`__init__.py`](../moonmcp/orchestration/__init__.py) · [`agents.py`](../moonmcp/orchestration/agents.py)

## moonmcp/recon · 27

- [`__init__.py`](../moonmcp/recon/__init__.py) · [`api_schemas.py`](../moonmcp/recon/api_schemas.py) · [`binary.py`](../moonmcp/recon/binary.py) · [`buckets.py`](../moonmcp/recon/buckets.py)
- [`cloud_audit.py`](../moonmcp/recon/cloud_audit.py) · [`config_audit.py`](../moonmcp/recon/config_audit.py) · [`content.py`](../moonmcp/recon/content.py) · [`crawl.py`](../moonmcp/recon/crawl.py)
- [`datastores.py`](../moonmcp/recon/datastores.py) · [`depconf.py`](../moonmcp/recon/depconf.py) · [`deserialize.py`](../moonmcp/recon/deserialize.py) · [`favicon.py`](../moonmcp/recon/favicon.py)
- [`fingerprint.py`](../moonmcp/recon/fingerprint.py) · [`firebase.py`](../moonmcp/recon/firebase.py) · [`gitdump.py`](../moonmcp/recon/gitdump.py) · [`headers.py`](../moonmcp/recon/headers.py)
- [`infra.py`](../moonmcp/recon/infra.py) · [`jsendpoints.py`](../moonmcp/recon/jsendpoints.py) · [`jslibs.py`](../moonmcp/recon/jslibs.py) · [`openapi.py`](../moonmcp/recon/openapi.py)
- [`origin.py`](../moonmcp/recon/origin.py) · [`sast.py`](../moonmcp/recon/sast.py) · [`secrets.py`](../moonmcp/recon/secrets.py) · [`sourcemaps.py`](../moonmcp/recon/sourcemaps.py)
- [`subdomains.py`](../moonmcp/recon/subdomains.py) · [`supabase.py`](../moonmcp/recon/supabase.py) · [`wayback.py`](../moonmcp/recon/wayback.py)

## moonmcp/report · 19

- [`__init__.py`](../moonmcp/report/__init__.py) · [`autofix.py`](../moonmcp/report/autofix.py) · [`cheatsheets.py`](../moonmcp/report/cheatsheets.py) · [`citations.py`](../moonmcp/report/citations.py)
- [`contracts.py`](../moonmcp/report/contracts.py) · [`counters.py`](../moonmcp/report/counters.py) · [`csv_export.py`](../moonmcp/report/csv_export.py) · [`desk.py`](../moonmcp/report/desk.py)
- [`editorial.py`](../moonmcp/report/editorial.py) · [`external.py`](../moonmcp/report/external.py) · [`external_formats.py`](../moonmcp/report/external_formats.py) · [`markdown.py`](../moonmcp/report/markdown.py)
- [`mirror.py`](../moonmcp/report/mirror.py) · [`patch_suggestions.py`](../moonmcp/report/patch_suggestions.py) · [`privacy.py`](../moonmcp/report/privacy.py) · [`references.py`](../moonmcp/report/references.py)
- [`remediation_catalog.py`](../moonmcp/report/remediation_catalog.py) · [`review.py`](../moonmcp/report/review.py) · [`sarif.py`](../moonmcp/report/sarif.py)

## moonmcp/telemetry · 2

- [`__init__.py`](../moonmcp/telemetry/__init__.py) · [`collector.py`](../moonmcp/telemetry/collector.py)

## moonmcp/web · 48

- [`__init__.py`](../moonmcp/web/__init__.py) · [`authflow.py`](../moonmcp/web/authflow.py) · [`authz.py`](../moonmcp/web/authz.py) · [`behavior.py`](../moonmcp/web/behavior.py)
- [`bola_proof.py`](../moonmcp/web/bola_proof.py) · [`browser.py`](../moonmcp/web/browser.py) · [`browser_runtime.py`](../moonmcp/web/browser_runtime.py) · [`browser_safety.py`](../moonmcp/web/browser_safety.py)
- [`cache_deception.py`](../moonmcp/web/cache_deception.py) · [`checks.py`](../moonmcp/web/checks.py) · [`cors.py`](../moonmcp/web/cors.py) · [`crlf.py`](../moonmcp/web/crlf.py)
- [`cspp.py`](../moonmcp/web/cspp.py) · [`debugpanel.py`](../moonmcp/web/debugpanel.py) · [`desync.py`](../moonmcp/web/desync.py) · [`exposure.py`](../moonmcp/web/exposure.py)
- [`fastjson.py`](../moonmcp/web/fastjson.py) · [`graphql.py`](../moonmcp/web/graphql.py) · [`graphqldeep.py`](../moonmcp/web/graphqldeep.py) · [`graphqli.py`](../moonmcp/web/graphqli.py)
- [`inject.py`](../moonmcp/web/inject.py) · [`interp.py`](../moonmcp/web/interp.py) · [`jwt.py`](../moonmcp/web/jwt.py) · [`logic.py`](../moonmcp/web/logic.py)
- [`methods.py`](../moonmcp/web/methods.py) · [`nosqli.py`](../moonmcp/web/nosqli.py) · [`oauth.py`](../moonmcp/web/oauth.py) · [`ormleak.py`](../moonmcp/web/ormleak.py)
- [`params.py`](../moonmcp/web/params.py) · [`parserdiff.py`](../moonmcp/web/parserdiff.py) · [`pathnorm.py`](../moonmcp/web/pathnorm.py) · [`probes.py`](../moonmcp/web/probes.py)
- [`proxy_rules.py`](../moonmcp/web/proxy_rules.py) · [`redirect.py`](../moonmcp/web/redirect.py) · [`saml.py`](../moonmcp/web/saml.py) · [`screenshot.py`](../moonmcp/web/screenshot.py)
- [`secondorder.py`](../moonmcp/web/secondorder.py) · [`singlepacket.py`](../moonmcp/web/singlepacket.py) · [`ssrf_meta.py`](../moonmcp/web/ssrf_meta.py) · [`ssrf_protocol.py`](../moonmcp/web/ssrf_protocol.py)
- [`stacks.py`](../moonmcp/web/stacks.py) · [`takeover.py`](../moonmcp/web/takeover.py) · [`value.py`](../moonmcp/web/value.py) · [`waf.py`](../moonmcp/web/waf.py)
- [`waf_bypass.py`](../moonmcp/web/waf_bypass.py) · [`websocket.py`](../moonmcp/web/websocket.py) · [`workflow.py`](../moonmcp/web/workflow.py) · [`xxe.py`](../moonmcp/web/xxe.py)

## Корень репозитория · 1

- [`test_proxy_rules.py`](../test_proxy_rules.py)

## docs/research/2026-10-14 · 2

- [`measure_search.py`](../docs/research/2026-10-14/measure_search.py) · [`reproduce.py`](../docs/research/2026-10-14/reproduce.py)

## examples/strix_mcp · 1

- [`server.py`](../examples/strix_mcp/server.py)

## scripts · 14

- [`audit_run_compliance.py`](../scripts/audit_run_compliance.py) · [`code_map.py`](../scripts/code_map.py) · [`compare_documents.py`](../scripts/compare_documents.py) · [`compare_journal_recall.py`](../scripts/compare_journal_recall.py)
- [`dashboard_benchmark.py`](../scripts/dashboard_benchmark.py) · [`import_map.py`](../scripts/import_map.py) · [`journal_benchmark.py`](../scripts/journal_benchmark.py) · [`journal_model_check.py`](../scripts/journal_model_check.py)
- [`journal_transport_check.py`](../scripts/journal_transport_check.py) · [`master_roadmap.py`](../scripts/master_roadmap.py) · [`mcp_contract.py`](../scripts/mcp_contract.py) · [`mcp_smoke.py`](../scripts/mcp_smoke.py)
- [`note_federation_check.py`](../scripts/note_federation_check.py) · [`stamp_build.py`](../scripts/stamp_build.py)

## tests · 181

- [`__init__.py`](../tests/__init__.py) · [`bola_fixture.py`](../tests/bola_fixture.py) · [`conftest.py`](../tests/conftest.py) · [`test_active_tool_guard.py`](../tests/test_active_tool_guard.py)
- [`test_agent_workflow_protocol.py`](../tests/test_agent_workflow_protocol.py) · [`test_audit.py`](../tests/test_audit.py) · [`test_audit_run_compliance.py`](../tests/test_audit_run_compliance.py) · [`test_auth.py`](../tests/test_auth.py)
- [`test_authflow.py`](../tests/test_authflow.py) · [`test_authz.py`](../tests/test_authz.py) · [`test_baseline_scenarios.py`](../tests/test_baseline_scenarios.py) · [`test_batch_export.py`](../tests/test_batch_export.py)
- [`test_binary.py`](../tests/test_binary.py) · [`test_bola_proof.py`](../tests/test_bola_proof.py) · [`test_browser.py`](../tests/test_browser.py) · [`test_browser_completion.py`](../tests/test_browser_completion.py)
- [`test_browser_guards.py`](../tests/test_browser_guards.py) · [`test_buckets.py`](../tests/test_buckets.py) · [`test_bug_fixes.py`](../tests/test_bug_fixes.py) · [`test_bugfixes.py`](../tests/test_bugfixes.py)
- [`test_build_identity.py`](../tests/test_build_identity.py) · [`test_cache_deception.py`](../tests/test_cache_deception.py) · [`test_catalog.py`](../tests/test_catalog.py) · [`test_cloud_db_exposure.py`](../tests/test_cloud_db_exposure.py)
- [`test_cmdi.py`](../tests/test_cmdi.py) · [`test_code_map.py`](../tests/test_code_map.py) · [`test_config_audit.py`](../tests/test_config_audit.py) · [`test_confirm_cvss.py`](../tests/test_confirm_cvss.py)
- [`test_content.py`](../tests/test_content.py) · [`test_crlf.py`](../tests/test_crlf.py) · [`test_cspp.py`](../tests/test_cspp.py) · [`test_dashboard.py`](../tests/test_dashboard.py)
- [`test_dashboard_browser.py`](../tests/test_dashboard_browser.py) · [`test_dashboard_contract.py`](../tests/test_dashboard_contract.py) · [`test_datastores.py`](../tests/test_datastores.py) · [`test_debugpanel.py`](../tests/test_debugpanel.py)
- [`test_depconf.py`](../tests/test_depconf.py) · [`test_deserialize.py`](../tests/test_deserialize.py) · [`test_desync_modern.py`](../tests/test_desync_modern.py) · [`test_discovery_evaluation.py`](../tests/test_discovery_evaluation.py)
- [`test_dns_pin_fail_closed.py`](../tests/test_dns_pin_fail_closed.py) · [`test_document_comparison.py`](../tests/test_document_comparison.py) · [`test_document_contract.py`](../tests/test_document_contract.py) · [`test_editorial_review.py`](../tests/test_editorial_review.py)
- [`test_eval_detectors.py`](../tests/test_eval_detectors.py) · [`test_execution.py`](../tests/test_execution.py) · [`test_external_bounds.py`](../tests/test_external_bounds.py) · [`test_external_reports.py`](../tests/test_external_reports.py)
- [`test_external_tools.py`](../tests/test_external_tools.py) · [`test_family_registration.py`](../tests/test_family_registration.py) · [`test_fastjson.py`](../tests/test_fastjson.py) · [`test_findings.py`](../tests/test_findings.py)
- [`test_findings_desync.py`](../tests/test_findings_desync.py) · [`test_flags.py`](../tests/test_flags.py) · [`test_flags_review.py`](../tests/test_flags_review.py) · [`test_gitdump.py`](../tests/test_gitdump.py)
- [`test_graphqldeep.py`](../tests/test_graphqldeep.py) · [`test_graphqli.py`](../tests/test_graphqli.py) · [`test_handoff_quality.py`](../tests/test_handoff_quality.py) · [`test_hardening.py`](../tests/test_hardening.py)
- [`test_http_redirect_headers.py`](../tests/test_http_redirect_headers.py) · [`test_import_map.py`](../tests/test_import_map.py) · [`test_infra_behavior.py`](../tests/test_infra_behavior.py) · [`test_infra_fingerprint.py`](../tests/test_infra_fingerprint.py)
- [`test_injection_kb_calibration.py`](../tests/test_injection_kb_calibration.py) · [`test_injections.py`](../tests/test_injections.py) · [`test_installation_audit.py`](../tests/test_installation_audit.py) · [`test_intel_roadmap_completion.py`](../tests/test_intel_roadmap_completion.py)
- [`test_intercept.py`](../tests/test_intercept.py) · [`test_interp.py`](../tests/test_interp.py) · [`test_jarm.py`](../tests/test_jarm.py) · [`test_journal_access.py`](../tests/test_journal_access.py)
- [`test_journal_handoff.py`](../tests/test_journal_handoff.py) · [`test_journal_integrity.py`](../tests/test_journal_integrity.py) · [`test_journal_lifetime.py`](../tests/test_journal_lifetime.py) · [`test_journal_peers.py`](../tests/test_journal_peers.py)
- [`test_journal_recall.py`](../tests/test_journal_recall.py) · [`test_journal_safety.py`](../tests/test_journal_safety.py) · [`test_journal_search.py`](../tests/test_journal_search.py) · [`test_jslibs.py`](../tests/test_jslibs.py)
- [`test_knowledge_validation.py`](../tests/test_knowledge_validation.py) · [`test_leadpipe.py`](../tests/test_leadpipe.py) · [`test_lfi.py`](../tests/test_lfi.py) · [`test_live_console.py`](../tests/test_live_console.py)
- [`test_local_boundaries.py`](../tests/test_local_boundaries.py) · [`test_local_status.py`](../tests/test_local_status.py) · [`test_logic.py`](../tests/test_logic.py) · [`test_managed_db.py`](../tests/test_managed_db.py)
- [`test_master_roadmap.py`](../tests/test_master_roadmap.py) · [`test_mcp_contract.py`](../tests/test_mcp_contract.py) · [`test_memory.py`](../tests/test_memory.py) · [`test_memory_integrity.py`](../tests/test_memory_integrity.py)
- [`test_metrics.py`](../tests/test_metrics.py) · [`test_monitor.py`](../tests/test_monitor.py) · [`test_network_registration.py`](../tests/test_network_registration.py) · [`test_nosqli.py`](../tests/test_nosqli.py)
- [`test_note_card.py`](../tests/test_note_card.py) · [`test_note_graph.py`](../tests/test_note_graph.py) · [`test_note_jobs.py`](../tests/test_note_jobs.py) · [`test_note_sources.py`](../tests/test_note_sources.py)
- [`test_nuclei_bridge.py`](../tests/test_nuclei_bridge.py) · [`test_oast_poll_error.py`](../tests/test_oast_poll_error.py) · [`test_oast_redirect.py`](../tests/test_oast_redirect.py) · [`test_oast_selfhost.py`](../tests/test_oast_selfhost.py)
- [`test_oauth_jwt.py`](../tests/test_oauth_jwt.py) · [`test_oauth_jwt_ato.py`](../tests/test_oauth_jwt_ato.py) · [`test_obsidian.py`](../tests/test_obsidian.py) · [`test_openapi_js.py`](../tests/test_openapi_js.py)
- [`test_operator_skills.py`](../tests/test_operator_skills.py) · [`test_orchestration.py`](../tests/test_orchestration.py) · [`test_ormleak.py`](../tests/test_ormleak.py) · [`test_outcome_contract.py`](../tests/test_outcome_contract.py)
- [`test_owner_config.py`](../tests/test_owner_config.py) · [`test_owner_scope.py`](../tests/test_owner_scope.py) · [`test_params.py`](../tests/test_params.py) · [`test_parserdiff.py`](../tests/test_parserdiff.py)
- [`test_parsers.py`](../tests/test_parsers.py) · [`test_pathnorm.py`](../tests/test_pathnorm.py) · [`test_persistence_limits.py`](../tests/test_persistence_limits.py) · [`test_pi_scan.py`](../tests/test_pi_scan.py)
- [`test_privesc.py`](../tests/test_privesc.py) · [`test_probe_coverage.py`](../tests/test_probe_coverage.py) · [`test_profile_finalization.py`](../tests/test_profile_finalization.py) · [`test_profiles_cli.py`](../tests/test_profiles_cli.py)
- [`test_programs.py`](../tests/test_programs.py) · [`test_prompts.py`](../tests/test_prompts.py) · [`test_protocol_errors.py`](../tests/test_protocol_errors.py) · [`test_provider_auth_isolation.py`](../tests/test_provider_auth_isolation.py)
- [`test_proxy_rule_boundaries.py`](../tests/test_proxy_rule_boundaries.py) · [`test_reader.py`](../tests/test_reader.py) · [`test_reader_federation.py`](../tests/test_reader_federation.py) · [`test_record_consistency.py`](../tests/test_record_consistency.py)
- [`test_redirect_param.py`](../tests/test_redirect_param.py) · [`test_regional_kb.py`](../tests/test_regional_kb.py) · [`test_registry_contract.py`](../tests/test_registry_contract.py) · [`test_remediation.py`](../tests/test_remediation.py)
- [`test_report_privacy.py`](../tests/test_report_privacy.py) · [`test_report_references.py`](../tests/test_report_references.py) · [`test_report_review.py`](../tests/test_report_review.py) · [`test_reporting.py`](../tests/test_reporting.py)
- [`test_research.py`](../tests/test_research.py) · [`test_research_live.py`](../tests/test_research_live.py) · [`test_research_notes.py`](../tests/test_research_notes.py) · [`test_research_races.py`](../tests/test_research_races.py)
- [`test_review_regressions.py`](../tests/test_review_regressions.py) · [`test_roadmap_index.py`](../tests/test_roadmap_index.py) · [`test_run_recovery.py`](../tests/test_run_recovery.py) · [`test_runs.py`](../tests/test_runs.py)
- [`test_safeguard.py`](../tests/test_safeguard.py) · [`test_saml.py`](../tests/test_saml.py) · [`test_sandbox_outcomes.py`](../tests/test_sandbox_outcomes.py) · [`test_sast.py`](../tests/test_sast.py)
- [`test_saved_review_handoff.py`](../tests/test_saved_review_handoff.py) · [`test_scope.py`](../tests/test_scope.py) · [`test_sdk_adapter.py`](../tests/test_sdk_adapter.py) · [`test_search.py`](../tests/test_search.py)
- [`test_secondorder.py`](../tests/test_secondorder.py) · [`test_secrets.py`](../tests/test_secrets.py) · [`test_server_integration.py`](../tests/test_server_integration.py) · [`test_singlepacket.py`](../tests/test_singlepacket.py)
- [`test_singlepacket_cleanup.py`](../tests/test_singlepacket_cleanup.py) · [`test_sourcemaps.py`](../tests/test_sourcemaps.py) · [`test_sqli_breakout.py`](../tests/test_sqli_breakout.py) · [`test_sqli_lanes.py`](../tests/test_sqli_lanes.py)
- [`test_ssrf_meta.py`](../tests/test_ssrf_meta.py) · [`test_ssrf_protocol.py`](../tests/test_ssrf_protocol.py) · [`test_stacks.py`](../tests/test_stacks.py) · [`test_strix_demo.py`](../tests/test_strix_demo.py)
- [`test_strix_wrapper.py`](../tests/test_strix_wrapper.py) · [`test_techniques.py`](../tests/test_techniques.py) · [`test_telemetry.py`](../tests/test_telemetry.py) · [`test_tool_search.py`](../tests/test_tool_search.py)
- [`test_toolspec.py`](../tests/test_toolspec.py) · [`test_triage.py`](../tests/test_triage.py) · [`test_value.py`](../tests/test_value.py) · [`test_vulns.py`](../tests/test_vulns.py)
- [`test_waf_fp.py`](../tests/test_waf_fp.py) · [`test_web_tools.py`](../tests/test_web_tools.py) · [`test_websocket.py`](../tests/test_websocket.py) · [`test_workflow.py`](../tests/test_workflow.py)
- [`test_xxe.py`](../tests/test_xxe.py)
