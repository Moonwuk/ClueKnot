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
    async with _session(tmp_path, MOONMCP_PROFILE=profile, MOONMCP_COMPACT=str(int(compact))) as c:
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
    async with _session(tmp_path, **settings) as c:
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
