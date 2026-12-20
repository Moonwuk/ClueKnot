"""Small labelled discovery checks, not a measure of a model's language skills."""

import json

import pytest

from moonmcp import toolsearch

from .test_agent_workflow_protocol import _inventory, _ok, _session

# Keep these paired prompts stable to compare both languages and both MCP modes.
QUERIES = [
    ("run_brief", "продолжить прошлую сессию", "resume previous session"),
    ("memory_search", "найти заметку в памяти", "search for a note in memory"),
    ("memory_add", "сохранить заметку", "save a note in memory"),
    ("flag_record", "поставить закладку", "create a bookmark"),
    ("flag_search", "найти закладки проекта", "find project bookmarks"),
    ("hypothesis_record", "записать гипотезу", "record a hypothesis"),
    ("finding_history", "история решений по находке", "finding decision history"),
    ("list_findings", "показать список находок", "list findings"),
    ("export_findings", "выгрузить подтверждённые находки", "export approved findings"),
    ("review_external_report", "проверить внешний отчёт", "review saved external report"),
]


@pytest.mark.parametrize("compact", [False, True], ids=["full", "compact"])
async def test_journal_discovery(tmp_path, compact, record_property):
    scores = {}
    misses = []
    async with _session(tmp_path, MOONMCP_COMPACT=str(int(compact))) as client:
        advertised, _ = await _inventory(client)
        assert ("memory_add" in advertised) == (not compact)
        for column, language in enumerate(("exact", "ru", "en")):
            ranks = []
            for row in QUERIES:
                expected, query = row[0], row[column]
                found = await _ok(client, "tool_search", query=query, limit=3)
                cards = found["candidates"]
                names = [card["name"] for card in cards]
                rank = names.index(expected) + 1 if expected in names else 0
                ranks.append(rank)
                if rank != 1:
                    misses.append((query, expected, names))
                else:
                    route = "direct" if expected in advertised else "managed"
                    assert cards[0]["route"] == route
                    assert cards[0]["reason"]
            scores[language] = {"top1": ranks.count(1), "top3": sum(bool(r) for r in ranks),
                                "total": len(ranks)}
    report = json.dumps({"compact": compact, **scores}, sort_keys=True)
    record_property("journal_search", report)
    print("journal_search=" + report)
    assert not misses, misses


@pytest.mark.parametrize("query, expected", [
    ("СОХРАНИ, пожалуйста, новую заметку!", "memory_add"),
    ("Добавь запись в память", "memory_add"),
    ("Найди мои заметки", "memory_search"),
    ("Поищи в памяти проекта", "memory_search"),
    ("Посмотреть сохранённые заметки", "memory_search"),
    ("Создай новую гипотезу", "hypothesis_record"),
    ("Покажи список подтвержденных находок", "list_findings"),
    ("Выгрузи список находок", "export_findings"),
    ("Выгрузить находки без дублей", "export_findings"),
    ("Экспортировать находки в JSON", "export_findings"),
    ("Покажи историю решений по находке", "finding_history"),
    ("Восстанови последнюю сессию", "run_brief"),
    ("Найди заметки по прошлой сессии", "memory_search"),
    ("Сохрани в памяти", "memory_add"),
    ("Покажите гипотезы проекта", "hypothesis_get"),
    ("Покажи историю находки", "finding_history"),
    ("Find a hypothesis record", "hypothesis_get"),
    ("Save a new note", "memory_add"),
    ("Find my saved notes", "memory_search"),
])
def test_journal_paraphrases(query, expected):
    names = [c["name"] for c in toolsearch.search(query, limit=3)["candidates"]]
    assert names[:1] == [expected]


@pytest.mark.parametrize("query, forbidden", [
    ("сохранить", "memory_add"),
    ("память", "memory_add"),
    ("найти заметку", "memory_add"),
    ("сохранить закладку", "memory_add"),
    ("показать гипотезу", "hypothesis_record"),
    ("показать список находок", "export_findings"),
    ("выгрузить список находок", "list_findings"),
    ("обновить гипотезу", "hypothesis_record"),
    ("найти заметку", "flag_record"),
    ("заметка о гипотезе", "hypothesis_record"),
    ("примечание к списку", "list_findings"),
    ("find a hypothesis record", "hypothesis_record"),
    ("найти заметки по прошлой сессии", "run_brief"),
    ("покажи историю находки", "list_findings"),
    ("подтверждённые находки", "export_findings"),
    ("не надо сохранять, только покажи заметки", "memory_add"),
    ("не хочу сохранить заметку", "memory_add"),
    ("я хочу найти, а не создать гипотезу", "hypothesis_record"),
    ("покажи список находок, не нужно экспортировать", "export_findings"),
    ("do not save a note", "memory_add"),
    ("найти незаметку", "memory_search"),
])
def test_no_unintended_expansion(query, forbidden):
    assert forbidden not in toolsearch._query_tokens(query)


async def test_hidden_journal_tool_stays_hidden(tmp_path):
    async with _session(tmp_path, MOONMCP_COMPACT="1", MOONMCP_HIDE_TOOLS="memory_add") as client:
        for query in ("сохранить заметку", "save a note", "memory_add"):
            result = await _ok(client, "tool_search", query=query, available_only=False)
            assert all(card["name"] != "memory_add" for card in result["candidates"])


def test_journal_lookup_with_configured_document_sources(tmp_path, monkeypatch):
    docs = tmp_path / "library"
    docs.mkdir(mode=0o700)
    (docs / "Index.md").write_text("Library")
    monkeypatch.setenv("HERMES_PIPELINE_KB", str(docs))
    monkeypatch.setenv("MOONMCP_NOTES_DIR", str(docs))
    for query, first in (
        ("Найди заметки по прошлой сессии", "memory_search"),
        ("Найди заметки в Obsidian", "search_knowledge_base"),
        ("Найди заметки в базе знаний", "search_knowledge_base"),
        ("Find notes in Obsidian", "search_knowledge_base"),
        ("Поищи в памяти проекта", "memory_search"),
        ("memory_search", "memory_search"),
    ):
        names = [c["name"] for c in toolsearch.search(query, limit=3)["candidates"]]
        assert names[:1] == [first], (query, names)
        if "прошлой" in query:
            assert "search_knowledge_base" in names  # the competing source is actually present


async def test_note_search_window_survives_restart(tmp_path):
    async with _session(tmp_path) as c:
        for i in range(3):
            await _ok(c, "memory_add", kind="note", title=f"Atlas edition {i}")
    async with _session(tmp_path) as c:
        recent = await _ok(c, "memory_search", kind="note", limit=2)
        assert recent["count"] == len(recent["results"]) == 2
        assert recent["coverage"] == {
            "source": "local_memory", "mode": "recent", "limit": 2,
            "has_more": True, "filters": ["kind"],
        }
        exact = await _ok(c, "memory_search", query="Atlas", limit=3)
        assert exact["count"] == 3 and not exact["coverage"]["has_more"]
        missing = await _ok(c, "memory_search", query="Atlas", trust="curated")
        assert not missing["results"] and missing["coverage"]["filters"] == ["trust"]
        assert missing["coverage"]["mode"] in ("fts5", "like")
