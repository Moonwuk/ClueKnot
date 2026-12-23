"""Only inspect the final, client-visible metadata. No traffic tools are invoked."""

from collections import Counter

import pytest

from moonmcp import catalog, registry

from .test_agent_workflow_protocol import _inventory, _ok, _session


@pytest.mark.parametrize("profile", catalog.profile_names())
@pytest.mark.parametrize("compact", [False, True])
async def test_profile_after_all_registrations(tmp_path, profile, compact):
    expected = catalog.select_profile(registry.POLICIES, profile=profile)
    active = compact and {"run_execute", "run_start"} <= expected
    visible = expected & registry.COMPACT_TOOLS if active else expected
    async with _session(tmp_path, fixture_policy=False, MOONMCP_PROFILE=profile, MOONMCP_COMPACT=str(int(compact))) as c:
        names, _ = await _inventory(c)
        assert names == visible
        status = await _ok(c, "server_status")
        assert status["tools_exposed"] == len(expected)
        assert status["tools_advertised"] == len(visible)
        assert status["compact_mode"] is active
        assert status["compact_requested"] is compact
        routes = status["tool_routes"]
        assert routes["direct"] == len(visible)
        assert sum(routes.values()) == len(expected)
        availability = status["tool_availability"]
        assert sum(availability.values()) == len(expected)
        assert availability["unavailable"] >= routes["unavailable"]
        if not active:
            assert routes["managed"] == routes["unavailable"] == 0
        if "tool_catalog" in names:
            groups = (await _ok(c, "tool_catalog"))["families"]
            rows = [t for g in groups for t in g["tools"]]
            assert {t["name"] for t in rows} == expected
            assert Counter(t["route"] for t in rows) == Counter(routes)
            assert Counter(t["availability"]["status"] for t in rows) == Counter(availability)
            assert {t["name"] for t in rows if t["route"] == "direct"} == names


@pytest.mark.parametrize(
    "settings",
    [
        {"MOONMCP_HIDE_TOOLS": "detect_prompt_injection"},
        {"MOONMCP_EXPOSE_TOOLS": "memory_get"},
        {"MOONMCP_PROFILE": "   "},
        {"MOONMCP_PROFILE": "knwledge", "MOONMCP_EXPOSE_TOOLS": "memory_get"},
    ],
)
async def test_restrictions_apply_to_late_registrations(tmp_path, settings):
    async with _session(tmp_path, fixture_policy=False, **settings) as c:
        names, _ = await _inventory(c)
        assert "detect_prompt_injection" not in names
        if "MOONMCP_PROFILE" in settings:
            assert names == registry.ORIENTATION_TOOLS
        if "tool_describe" in names:
            reply = await c.call_tool("tool_describe", {"name": "detect_prompt_injection"})
            assert reply.isError


def _local_app(*names):
    from moonmcp import sdk

    app = sdk.MoonMCPFastMCP("local")

    def read() -> str:
        raise AssertionError("Visibility checks must never invoke a handler")

    for name in names:
        app.tool(name=name)(read)
    return app


async def test_visibility_uses_only_this_apps_registry_and_options(monkeypatch):
    from moonmcp import sdk
    from moonmcp.visibility import finalize_visibility

    monkeypatch.setenv("MOONMCP_HIDE_TOOLS", "summary")
    monkeypatch.setenv("MOONMCP_COMPACT", "true")
    names = ("summary", "document", "private_notes", "archive")
    first = _local_app(*names)
    second = _local_app(*names)
    finalize_visibility(first, {
        "MOONMCP_EXPOSE_TOOLS": "summary document,\nprivate_notes",
        "MOONMCP_HIDE_TOOLS": "private_notes",
    })
    finalize_visibility(second, {"MOONMCP_HIDE_TOOLS": "summary, document, archive"})
    for app, expected in ((first, ["summary", "document"]), (second, ["private_notes"])):
        assert list(sdk.registered_tools(app)) == expected
        assert [tool.name for tool in await app.list_tools()] == expected
        assert not app.compact_requested and app.advertised_tools is None


@pytest.mark.parametrize("profile", ["   ", "secret-invalid-setting"])
def test_invalid_profile_cannot_be_widened_by_explicit_names(profile, capsys):
    from moonmcp import sdk
    from moonmcp.visibility import finalize_visibility

    app = _local_app("server_status", "private_notes")
    finalize_visibility(app, {
        "MOONMCP_PROFILE": profile,
        "MOONMCP_EXPOSE_TOOLS": "private_notes",
        "MOONMCP_COMPACT": "yes",
    })
    assert list(sdk.registered_tools(app)) == ["server_status"]
    assert app.compact_requested and app.advertised_tools is None
    warning = capsys.readouterr().err
    assert "FAILING CLOSED" in warning and "secret-invalid-setting" not in warning


def test_compact_cannot_restore_a_filtered_tool():
    from moonmcp import sdk
    from moonmcp.visibility import finalize_visibility

    app = _local_app("run_execute", "run_start", "private_notes")
    finalize_visibility(app, {"MOONMCP_COMPACT": " On ", "MOONMCP_HIDE_TOOLS": "run_start"})
    assert app.compact_requested and app.advertised_tools is None
    assert set(sdk.registered_tools(app)) == {"run_execute", "private_notes"}


async def test_profile_cannot_be_widened_by_late_sdk_registrations():
    from moonmcp import sdk
    from moonmcp.visibility import finalize_visibility

    app = _local_app("summary", "private_notes")
    other = _local_app("summary")

    def note() -> str:
        raise AssertionError("A rejected registration must never run")

    def entry(key: str) -> str:
        raise AssertionError("A rejected template must never run")

    # A provider may capture decorators before the application is finalized.
    tool = app.tool(name="private_notes")
    prompt = app.prompt(name="notes_prompt")
    resource = app.resource("journal://notes")
    template = app.resource("journal://entries/{key}")
    finalize_visibility(app, {"MOONMCP_HIDE_TOOLS": "private_notes"},
                        expected_tools={"summary", "private_notes"})
    for register in (
        lambda: tool(note),
        lambda: app.add_tool(note, name="new_name"),
        lambda: prompt(note),
        lambda: resource(note),
        lambda: template(entry),
        lambda: finalize_visibility(app, {}),
    ):
        with pytest.raises(RuntimeError, match="registration is closed"):
            register()
    assert [t.name for t in await app.list_tools()] == ["summary"]
    assert list(sdk.registered_tools(app)) == ["summary"]
    denied = await app.call_tool("private_notes", {})
    assert denied.model_dump(by_alias=True)["isError"]
    assert not await app.list_prompts()
    assert not await app.list_resources()
    assert not await app.list_resource_templates()
    other.tool(name="private_notes")(note)
    assert list(sdk.registered_tools(other)) == ["summary", "private_notes"]


@pytest.mark.parametrize("declared", [{"summary"}, {"summary", "private_notes", "missing"}])
async def test_catalog_mismatch_is_rejected_before_profile_filtering(declared):
    from moonmcp import sdk
    from moonmcp.visibility import finalize_visibility

    app = _local_app("summary", "private_notes")
    with pytest.raises(RuntimeError, match="declared catalog"):
        finalize_visibility(app, {"MOONMCP_EXPOSE_TOOLS": "summary"}, expected_tools=declared)
    assert list(sdk.registered_tools(app)) == ["summary", "private_notes"]
    assert await app.list_tools() == []
    denied = await app.call_tool("summary", {})
    assert denied.model_dump(by_alias=True)["isError"]
    with pytest.raises(RuntimeError, match="registration is closed"):
        finalize_visibility(app, {})


async def test_filter_failure_leaves_no_client_tools(monkeypatch):
    from moonmcp.visibility import finalize_visibility

    app = _local_app("summary", "private_notes")
    monkeypatch.setattr(app, "remove_tool", lambda name: None)
    with pytest.raises(RuntimeError, match="selected profile"):
        finalize_visibility(app, {"MOONMCP_HIDE_TOOLS": "private_notes"})
    assert await app.list_tools() == []
    denied = await app.call_tool("private_notes", {})
    assert denied.model_dump(by_alias=True)["isError"]


async def test_duplicate_prompt_is_rejected_on_the_same_app():
    app = _local_app()

    def note() -> str:
        return "example"

    app.prompt(name="note")(note)
    with pytest.raises(ValueError, match="duplicate prompt"):
        app.prompt(name="note")(note)
    assert [item.name for item in await app.list_prompts()] == ["note"]


async def test_both_entry_points_close_registration(tmp_path):
    from moonmcp import server
    from moonmcp.families.journal import journal_application

    with journal_application(tmp_path / "journal") as (embedded, _):
        for app in (server.mcp, embedded):
            before = [tool.name for tool in await app.list_tools()]
            with pytest.raises(RuntimeError, match="registration is closed"):
                app.close_registration()
            assert [tool.name for tool in await app.list_tools()] == before


async def test_compact_respects_a_narrower_host_visibility_policy():
    from moonmcp.visibility import finalize_visibility

    app = _local_app("run_start", "run_execute", "server_status", "private_notes")
    app.advertised_tools = frozenset({"server_status", "private_notes"})
    finalize_visibility(app, {"MOONMCP_COMPACT": "1"})
    assert [item.name for item in await app.list_tools()] == ["server_status"]
    denied = await app.call_tool("private_notes", {})
    assert denied.model_dump(by_alias=True)["isError"]
