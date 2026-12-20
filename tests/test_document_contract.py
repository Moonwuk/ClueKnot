"""Compatibility of local document conversion and protocol metadata."""

from dataclasses import dataclass

import pytest

from moonmcp import context, outcomes, result_status, sdk, serialization


@dataclass
class Entry:
    title: str
    optional: str | None = None


def test_recursive_conversion_preserves_keys_nulls_and_empty_values():
    assert context.to_dict is serialization.to_dict
    original = Entry("Тест")
    record: dict[str, object] = context.to_dict(original)
    assert record == {"title": "Тест"}
    assert context.to_dict(original, drop_none=False) == {"title": "Тест", "optional": None}
    nested: dict[int, object] = context.to_dict({11: (original, b"\xff", [], {}, None, False, 0)})
    assert nested == {11: [record, "\ufffd", [], {}, None, False, 0]}
    assert context.to_dict(Entry) is Entry
    assert context.to_dict(None) is None
    assert original.optional is None


def test_existing_result_names_are_reexported():
    for name in ("RESULT_META", "Failure", "Outcome", "OutcomeState", "TextFailure", "outcome"):
        assert getattr(outcomes, name) is getattr(result_status, name)
    assert sdk.MoonMCPFastMCP is outcomes.MoonMCPFastMCP


@pytest.mark.parametrize(("payload", "state"), [
    ({"items": []}, "completed"),
    ({"error": "invalid_input"}, "failed"),
    ({"state": "partial", "ok": False}, "partial"),
    ({"state": "unknown", "ok": False}, "unknown"),
    ({"error": "disabled"}, "blocked"),
])
def test_shared_status_does_not_change_original_payload(payload, state):
    envelope = outcomes.envelope(payload)
    assert envelope["data"] is payload
    assert envelope["state"] == state
    assert envelope["ok"] is (state == "completed")
    assert envelope["version"] == 1
