"""Check rule boundaries with dictionaries. The tests send no requests."""

import pytest

from moonmcp.web.proxy_rules import ProxyRule, ProxyRuleEngine


@pytest.mark.parametrize(
    ("host", "enabled", "remove", "applied"),
    [
        ("project.test", True, False, True),
        ("outside.test", True, False, False),
        ("project.test", False, False, False),
        ("project.test", True, True, False),
    ],
    ids=("matching-host", "different-host", "disabled", "removed"),
)
def test_rule_respects_host_and_lifecycle(host, enabled, remove, applied):
    engine = ProxyRuleEngine()
    rule = engine.add_rule(ProxyRule(
        match_type="add_header",
        header_name="X-Fixture",
        replace_pattern="recorded",
        scope_filter="project.test",
        enabled=enabled,
    ))
    if remove:
        assert engine.remove_rule(rule.id) is True

    original = {
        "url": f"https://{host}/items",
        "method": "GET",
        "headers": {"Accept": "application/json"},
        "body": "",
    }
    result = engine.apply_rules(original)

    assert ("X-Fixture" in result["headers"]) is applied
    assert bool(result["_applied_rules"]) is applied
    assert original["headers"] == {"Accept": "application/json"}
