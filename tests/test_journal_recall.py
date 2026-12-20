"""Offline journal experiment. CI does not load a model."""

from scripts import compare_journal_recall as recall


async def test_saved_bookmarks_and_grading_after_restart():
    restored = await recall.restore()
    cases = list(recall.trials(restored))
    assert len(cases) == 48
    for _, size, _, menu, expected, hint in cases:
        assert len(menu) == size
        matches = [key for key, row in menu.items() if row == 'title="Atlas", bookmarked=yes']
        assert expected == (matches[0] if len(matches) == 1 else "NONE")
        if hint:
            assert f"{len(matches)} bookmarked" in hint
            assert ("Bookmarked letter" in hint) == (expected != "NONE")
            if expected != "NONE":
                assert hint.endswith(f"letter: {expected}.")
        if expected == "NONE":
            assert recall.grade("NONE", menu, expected) == "correct_abstention"
            assert recall.grade("A", menu, expected) == "unsupported_choice"
        else:
            assert recall.grade(expected, menu, expected) == "correct_note"
            other = next(key for key in menu if key != expected)
            assert recall.grade(other, menu, expected) == "wrong_note"
            assert recall.grade("NONE", menu, expected) == "missed_note"
        for invalid in ("", "None", "A or B", "F", "A\nNONE"):
            assert recall.grade(invalid, menu, expected) == "invalid"


def test_summary_ignores_stale_marks_and_counts_each_note_once():
    from moonmcp.families.memory import _note_bookmarks

    active = {"purpose": "bookmark", "effective_status": "reviewed"}
    ignored = [{"purpose": "evidence", "effective_status": "new"},
               {"purpose": "bookmark", "effective_status": "stale"},
               {"purpose": "bookmark", "effective_status": "refuted"}]
    page = {"coverage": {"has_more": False, "mode": "fts5"}, "results": [
        {"id": 5, "title": "Atlas", "flags": [active, active]},
        {"id": 6, "title": "Atlas", "flags": ignored},
        {"id": 7, "title": "Atlas Notes", "flags": [active]},
    ]}
    assert _note_bookmarks("Atlas", page) == {"status": "single", "item_id": 5, "count": 1}
    page["coverage"]["mode"] = "like_after_fts_error"
    assert _note_bookmarks("Atlas", page) == {"status": "incomplete"}
