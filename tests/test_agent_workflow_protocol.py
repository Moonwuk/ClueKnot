"""Exercise discovery, flags and profile boundaries through a real stdio client."""

import asyncio
import csv
import hashlib
import io
import json
import os
import sys
from contextlib import asynccontextmanager

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

TARGET = "workflow.test"
PROJECT = "protocol-fixture"


# Only this offline fixture supplies a synthetic owner policy. No test
# argument or environment variable on the installed server can grant scope.
_FIXTURE_SERVER = """
from unittest.mock import patch
from moonmcp import owner_scope
from moonmcp.__main__ import main
policy = owner_scope.OwnerScope("loaded", ("workflow.test",))
with patch.object(owner_scope, "read_owner_scope", return_value=policy):
    raise SystemExit(main())
"""


@asynccontextmanager
async def _session(state_dir, *, fixture_policy=True, **configuration):
    env = {key: value for key, value in os.environ.items() if not key.startswith("MOONMCP_")}
    env.update(MOONMCP_STATE_DIR=str(state_dir), **configuration)
    args = ["-c", _FIXTURE_SERVER] if fixture_policy else ["-m", "moonmcp"]
    params = StdioServerParameters(command=sys.executable, args=args, env=env)
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as client:
            initialized = await client.initialize()
            assert initialized.model_dump(by_alias=True)["serverInfo"]["name"] == "moonmcp"
            yield client


async def _ok(client, _tool, **arguments):
    result = await client.call_tool(_tool, arguments)
    wire = result.model_dump(by_alias=True)
    assert wire["isError"] is False, (_tool, result)
    assert isinstance(wire["structuredContent"], dict), (_tool, result)
    assert json.loads(result.content[0].text) == wire["structuredContent"]
    return wire["structuredContent"]


async def _error(client, _tool, code=None, **arguments):
    result = await client.call_tool(_tool, arguments)
    wire = result.model_dump(by_alias=True)
    assert wire["isError"] is True, (_tool, result)
    if code:
        assert wire["structuredContent"]["error"] == code, (_tool, result)
    return result


def _observation(**extra):
    return {
        "project": PROJECT, "target": TARGET,
        "observation": "The captured application bundle refers to a legacy API route.",
        "evidence": [{"ref": "fixture://bundle/app.js", "source_group": "bundle-response-1"}],
        "entities": ["/api/v1/profile"], "auth_context": "anonymous", **extra,
    }


async def _inventory(client):
    listed = await client.list_tools()
    assert listed.model_dump(by_alias=True)["nextCursor"] is None
    names = {tool.name for tool in listed.tools}
    assert len(names) == len(listed.tools)
    schemas = [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in listed.tools]
    size = len(json.dumps(schemas, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return names, size


async def test_bookmark_and_verdict_reach_the_same_record_after_restart(tmp_path):
    async with _session(tmp_path) as client:
        run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        other = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        common = dict(target=TARGET, title="Shared title", severity="info")
        # A separate note deliberately makes the memory and finding IDs differ.
        note = await _ok(client, "memory_add", kind="note", title="Draft", target=TARGET)
        first = await _ok(client, "add_finding", run_id=run, **common)
        second = await _ok(client, "add_finding", run_id=other, **common)
        assert first["memory_id"] != second["memory_id"]
        await _ok(client, "add_finding", run_id=run, target=TARGET, title="Footer", severity="low")
        finding_id = first["recorded"]["id"]
        subject = first["subject"]
        assert subject == f"finding:{finding_id}"
        mirrored = f"memory:{first['memory_id']}"
        assert finding_id != first["memory_id"]
        arguments = _observation(observation="Review this wording", subject=mirrored, run_id=run)
        recorded = await _ok(client, "flag_record", **arguments)
        flag_id = recorded["flag"]["id"]
        assert recorded["flag"]["subjects"] == [subject]
        assert not (await _ok(client, "flag_record", **arguments))["created"]
        await _ok(client, "flag_link", project=PROJECT, src=flag_id, dst=note["subject"],
                  relation="marks", reason="Shared draft")
        await _ok(client, "label_finding", finding_id=finding_id, outcome="false_positive")

    async with _session(tmp_path) as client:
        selection = dict(project=PROJECT, run_id=run, severity="info")
        listed = await _ok(client, "list_findings", **selection)
        exported = await _ok(client, "export_findings", format="json", **selection)
        assert exported == {"format": "json", **listed}
        assert listed["summary"] == {"total": 1, "by_severity": {"info": 1}}
        row, = listed["findings"]
        assert row["id"] == finding_id and row["run_id"] == run
        assert row["outcome"] == "false_positive"
        assert row["flags"] == [{"id": flag_id, "importance": "unknown", "effective_status": "new"}]
        assert "Review this wording" not in json.dumps(exported)
        for enhanced in (True, False):
            sarif = await _ok(client, "export_findings", enhanced=enhanced, **selection)
            result, = sarif["sarif"]["runs"][0]["results"]
            for key in ("run_id", "id", "flags", "outcome"):
                assert result["properties"]["moonmcp"][key] == row[key]
        data = await _ok(client, "export_findings", format="csv", **selection)
        csv_row, = csv.DictReader(io.StringIO(data["csv"]))
        assert csv_row["run_id"] == run and csv_row["outcome"] == "false_positive"
        assert json.loads(csv_row["flags"]) == row["flags"]
        legacy = await _ok(client, "export_csv")
        assert legacy["csv"].splitlines()[0] == "id,title,severity,timestamp,target,endpoint"
        markdown = (await _ok(client, "render_finding_md", finding_id=finding_id, project=PROJECT))["markdown"]
        assert all(value in markdown for value in (flag_id, run, "false_positive"))
        vault = tmp_path / "notes"
        await _ok(client, "export_obsidian", out_dir=str(vault), include_kb=False,
                  run_id=run, project=PROJECT)
        document = next(vault.glob(f"Findings/Finding {finding_id} -*.md")).read_text()
        assert all(value in document for value in (flag_id, run, "false_positive"))
        assert other not in (vault / "graph.json").read_text()
        summary = await _ok(client, "run_brief", run_id=run, project=PROJECT)
        assert row in summary["findings"]["findings"]
        assert summary["memory"]["counts"]["findings"] == 2
        assert all(m["run_id"] == run for m in summary["memory"]["findings"])
        hit, = (await _ok(client, "memory_search", query="Shared", run_id=run,
                          project=PROJECT, limit=1))["results"]
        assert hit["finding_id"] == finding_id and hit["outcome"] == "false_positive"
        assert hit["flags"] == row["flags"]
        for ref in (subject, mirrored, f"memory:{note['id']}"):
            result = await _ok(client, "flag_search", project=PROJECT, subject=ref)
            assert [flag["id"] for flag in result["flags"]] == [flag_id]
        assert (await _ok(client, "memory_get", item_id=note["id"], project=PROJECT))["flags"] == row["flags"]
        assert (await _ok(client, "memory_get", item_id=second["memory_id"], project=PROJECT))["flags"] == []
        assert (await _ok(client, "memory_get", item_id=first["memory_id"], project="other"))["flags"] == []
        assert flag_id not in json.dumps(await _ok(client, "export_findings", format="json"))
        await _ok(client, "flag_update", project=PROJECT, flag_id=flag_id, status="stale", reason="Old draft")
        brief = await _ok(client, "memory_brief", target=TARGET, run_id=run, project=PROJECT)
        mirror = next(m for m in brief["findings"] if m["finding_id"] == finding_id)
        assert mirror["flags"][0]["effective_status"] == "stale"
        assert mirror["outcome"] == "false_positive"


async def test_record_references_pages_and_decisions_after_restart(tmp_path):
    async with _session(tmp_path) as client:
        run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        await _ok(client, "memory_add", kind="note", title="Extra", target=TARGET)
        common = dict(target=TARGET, severity="info", run_id=run)
        a = await _ok(client, "add_finding", title="Alpha", **common)
        b = await _ok(client, "add_finding", title="Beta", **common)
        assert f"finding:{a['memory_id']}" == b["subject"]
        args = dict(project=PROJECT, run_id=run)
        for n in range(12):
            flag = await _ok(client, "flag_record", **_observation(
                observation=f"Paragraph {n}", subject=a["subject"], run_id=run))
        decision = dict(finding_id=a["recorded"]["id"])
        await _ok(client, "label_finding", **decision, outcome="duplicate")
        await _ok(client, "flag_update", project=PROJECT, flag_id=flag["flag"]["id"],
                  status="stale", reason="Old layout")
        for _ in range(2):
            await _ok(client, "label_finding", **decision, outcome="false_positive",
                      actor="editor", reason="Reviewed manuscript")
    async with _session(tmp_path) as client:
        graph = await _ok(client, "memory_graph", target=TARGET)
        edge = next(r for r in graph["relations"] if r["src"] == b["subject"])
        assert edge["src_subject"] == a["subject"]
        assert (await _ok(client, "flag_search", subject=edge["src_subject"], **args))["total"] == 12
        assert (await _ok(client, "flag_search", subject=b["subject"], **args))["total"] == 0
        assert (await _ok(client, "memory_get", item_id=a["memory_id"]))["subject"] == a["subject"]
        assert (await _ok(client, "run_brief", run_id=run))["flag_context"]["status"] == "project_required"
        empty = await _ok(client, "run_brief", run_id=run, project="other")
        assert empty["flag_context"]["status"] == "complete" and empty["analysis"]["flags"]["total"] == 0
        brief = await _ok(client, "run_brief", **args)
        assert brief["flag_context"]["status"] == "partial"
        first = brief["analysis"]["flags"]
        follow = dict(offset=first["next_offset"], snapshot=first["snapshot"])
        last = await _ok(client, "flag_search", **args, **follow)
        assert len({f["id"] for f in first["flags"] + last["flags"]}) == first["total"] == 12
        await _ok(client, "flag_record", **_observation(observation="New", run_id=run))
        await _error(client, "flag_search", "stale_snapshot", **args, **follow)
        history = await _ok(client, "finding_history", **decision, limit=1)
        latest, = history["decisions"]
        assert latest["previous"] == "duplicate" and latest["outcome"] == "false_positive"
        assert latest["reason"] == "Reviewed manuscript" and latest["actor"] == "editor"
        assert latest["changed_at"] and history["subject"] == a["subject"]
        older = await _ok(client, "finding_history", **decision, before_id=history["next_before_id"])
        assert older["next_before_id"] is None and older["decisions"][0]["reason"] is None
        assert "Old layout" not in json.dumps(history)
        assert "Reviewed manuscript" not in json.dumps(brief)
        found = await _ok(client, "tool_search", query="что я отметил")
        assert found["candidates"][0]["name"] == "flag_search"


async def test_bookmark_ownership_and_retirement(tmp_path):
    async with _session(tmp_path) as client:
        run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        other = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
        saved = await _ok(client, "run_artifact_add", run_id=run, kind="note", name="v1", content="Draft")
        artifact_id = saved["artifact"]["id"]
        ref = saved["subject"]
        assert ref == f"artifact:{artifact_id}"
        finding = await _ok(client, "add_finding", target=TARGET, title="Separate", severity="info", run_id=other)
        note = await _ok(client, "memory_add", target="different.test", title="Other", kind="note")
        for wrong_subject, wrong_run in ((ref, other), (ref, ""), ("memory:0", run),
                                         (f"memory:{note['id']}", run), ("finding:999", run),
                                         (f"finding:{finding['recorded']['id']}", run)):
            await _error(client, "flag_record", "invalid_input",
                         **_observation(run_id=wrong_run, subject=wrong_subject))
        assert (await _ok(client, "flag_search", project=PROJECT))["total"] == 0
        flag = (await _ok(client, "flag_record", **_observation(run_id=run)))["flag"]
        link = dict(src=flag["id"], dst=ref, relation="marks", reason="Save this draft")
        await _error(client, "flag_link", "invalid_input", project="other", **link)
        for _ in range(2):
            await _ok(client, "flag_link", project=PROJECT, **link)
        brief = await _ok(client, "run_brief", project=PROJECT, run_id=run)
        item = await _ok(client, "run_artifact_read", project=PROJECT, run_id=run, artifact_id=artifact_id)
        assert item["flags"] == brief["artifacts"][0]["flags"]
        assert item["flags"][0]["id"] == flag["id"]
        assert item["content"] == "Draft" and item["sha256"] == saved["artifact"]["sha256"]
        await _ok(client, "flag_link", project=PROJECT, **link, active=False)
        assert (await _ok(client, "flag_search", project=PROJECT, subject=ref))["total"] == 0
        records = await _ok(client, "run_artifacts", run_id=run, project=PROJECT)
        assert records["artifacts"][0]["flags"] == []
        read = await _ok(client, "flag_get", project=PROJECT, flag_id=flag["id"], include_history=True)
        assert read["flag"]["subjects"] == []
        assert [event["kind"] for event in read["flag"]["history"]] == ["recorded", "marked", "unmarked"]


async def test_full_and_compact_discovery_flags_and_schema_cost(tmp_path, record_property):
    async def check():
        async with _session(tmp_path / "full") as full:
            full_names, full_bytes = await _inventory(full)
            assert {"flag_record", "run_execute", "injection_info"} <= full_names
            direct = await _ok(full, "flag_record", **_observation())
            assert direct["flag"]["project"] == PROJECT
            assert direct["flag"]["status"] == "new"
            assert direct["flag"]["trust"] == "untrusted"

        async with _session(tmp_path / "compact", MOONMCP_COMPACT="1") as compact:
            compact_names, compact_bytes = await _inventory(compact)
            assert {"tool_search", "tool_describe", "run_start", "run_execute"} <= compact_names
            assert {"flag_record", "injection_info"}.isdisjoint(compact_names)
            assert compact_names < full_names
            assert compact_bytes < full_bytes / 3
            status = await _ok(compact, "server_status")
            assert status["compact_mode"] is True
            assert status["tools_advertised"] == len(compact_names)
            assert status["tools_exposed"] == len(full_names)
            measurements = {"full_tools": len(full_names), "compact_tools": len(compact_names),
                            "full_schema_bytes": full_bytes, "compact_schema_bytes": compact_bytes,
                            "schema_bytes_reduction_percent": round(100 * (1 - compact_bytes / full_bytes), 2)}
            for key, value in measurements.items():
                record_property(key, value)
            print("\nstdio_schema_measurements=" + json.dumps(measurements, sort_keys=True))

            candidates = await _ok(compact, "tool_search", query="flag_record")
            assert candidates["candidates"][0]["name"] == "flag_record"
            description = await _ok(compact, "tool_describe", name="flag_record")
            assert description["name"] == "flag_record"
            assert {"project", "target", "observation", "evidence"} <= set(description["input_schema"]["required"])
            assert description["request_accounting"] == "local"
            await _error(compact, "flag_record", **_observation())

            run = await _ok(compact, "run_start", target=TARGET, focus="offline flag workflow")
            run_id = run["run"]["id"]
            # A flag invoked through the dispatcher inherits its executing run.
            arguments = _observation()
            recorded = await _ok(compact, "run_execute", run_id=run_id, tool_name="flag_record",
                                 arguments=arguments, idempotency_key="observation-1")
            flag = recorded["data"]["flag"]
            assert recorded["ok"] is True and recorded["state"] == "completed"
            assert recorded["requests"] == 0
            assert flag["project"] == PROJECT and flag["target"] == TARGET
            assert flag["run_id"] == run_id and flag["trust"] == "untrusted"
            replay = await _ok(compact, "run_execute", run_id=run_id, tool_name="flag_record",
                               arguments=arguments, idempotency_key="observation-1")
            assert replay["replayed"] is True
            assert replay["data"]["flag"]["id"] == flag["id"]

            brief = await _ok(compact, "run_brief", run_id=run_id, project=PROJECT)
            assert brief["run"]["budget"]["tool_calls"]["used"] == 1
            assert brief["run"]["budget"]["requests"]["used"] == 0
            assert flag["id"] in json.dumps(brief["analysis"])
            await _error(compact, "run_execute", "invalid_input", run_id=run_id,
                         tool_name="flag_record", arguments=_observation(target="other.test"))
            await _error(compact, "run_execute", "invalid_input", run_id=run_id,
                         tool_name="flag_record", arguments={"target": TARGET})
            other_run = (await _ok(compact, "run_start", target=TARGET))["run"]["id"]
            await _error(compact, "run_execute", "invalid_input", run_id=run_id,
                         tool_name="flag_record", arguments=_observation(run_id=other_run))
            await _error(compact, "run_execute", "invalid_input", run_id=run_id,
                         tool_name="flag_get", arguments={"project": "other-project", "flag_id": flag["id"]})

    await asyncio.wait_for(check(), timeout=45)


async def test_knowledge_profile_compact_falls_back_to_usable_direct_tools(tmp_path):
    async def check():
        async with _session(tmp_path, MOONMCP_PROFILE="knowledge", MOONMCP_COMPACT="1") as client:
            names, _ = await _inventory(client)
            assert {"injection_info", "flag_record", "tool_describe"} <= names
            assert {"run_start", "run_execute", "http_probe"}.isdisjoint(names)
            status = await _ok(client, "server_status")
            assert status["compact_mode"] is False
            assert (await _ok(client, "injection_info", injection_class="ssti"))["id"] == "ssti"
            assert (await _ok(client, "flag_record", **_observation()))["created"] is True
            await _error(client, "tool_describe", "tool_unavailable", name="http_probe")
            await _error(client, "http_probe", target=f"https://{TARGET}")
            await _error(client, "run_execute", run_id="missing", tool_name="http_probe", arguments={})

    await asyncio.wait_for(check(), timeout=30)


@pytest.mark.parametrize("configuration,hidden", [
    ({"MOONMCP_PROFILE": "knowledge", "MOONMCP_EXPOSE_TOOLS": "run_start,run_execute"}, "http_probe"),
    ({"MOONMCP_HIDE_TOOLS": "flag_record"}, "flag_record"),
])
async def test_compact_dispatch_cannot_bypass_logical_profile(tmp_path, configuration, hidden):
    async def check():
        async with _session(tmp_path, MOONMCP_COMPACT="1", **configuration) as client:
            names, _ = await _inventory(client)
            assert "run_execute" in names and hidden not in names
            assert (await _ok(client, "server_status"))["compact_mode"] is True
            candidates = await _ok(client, "tool_search", query=hidden, available_only=False)
            assert hidden not in {item["name"] for item in candidates["candidates"]}
            await _error(client, "tool_describe", "tool_unavailable", name=hidden)
            run = await _ok(client, "run_start", target=TARGET)
            await _error(client, "run_execute", "tool_unavailable", run_id=run["run"]["id"],
                         tool_name=hidden, arguments={})

    await asyncio.wait_for(check(), timeout=30)


async def test_compact_artifact_resource_and_chunk_read_preserve_evidence(tmp_path):
    async def check():
        async with _session(tmp_path, MOONMCP_COMPACT="1") as client:
            run_id = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
            content = "Наблюдение: маршрут /api/v1/profile\n" * 400
            artifact = (await _ok(client, "run_artifact_add", run_id=run_id, kind="evidence",
                                  name="captured-response.txt", content=content))["artifact"]
            resources = await client.list_resource_templates()
            assert any(str(item.uriTemplate) == "moonmcp://runs/{run_id}/artifacts/{artifact_id}"
                       for item in resources.resourceTemplates)
            resource = await client.read_resource(artifact["uri"])
            chunk = json.loads(resource.contents[0].text)
            parts = [chunk["content"]]
            assert chunk["next_offset"] is not None
            while chunk["next_offset"] is not None:
                chunk = await _ok(client, "run_artifact_read", run_id=run_id,
                                  artifact_id=artifact["id"], offset=chunk["next_offset"], limit=1024)
                parts.append(chunk["content"])
            recovered = "".join(parts)
            assert recovered == content
            assert hashlib.sha256(recovered.encode()).hexdigest() == artifact["sha256"]
            other_run = (await _ok(client, "run_start", target=TARGET))["run"]["id"]
            await _error(client, "run_artifact_read", "invalid_input", run_id=other_run,
                         artifact_id=artifact["id"])

    await asyncio.wait_for(check(), timeout=30)
