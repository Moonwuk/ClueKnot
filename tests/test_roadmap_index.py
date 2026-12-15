"""Keep historical layer IDs distinct from the current status review."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAYERS = ROOT / "roadmaps"
REVIEW = ROOT / "docs" / "ROADMAP_STATUS_2026-12-15.md"


def test_layer_ids_and_review_links():
    index = (LAYERS / "README.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\d+) \| .*? \| \[.*?\]\((\d\d-[\w-]+\.md)\) \| (\d+) \|$", index, re.M)
    assert [row[1] for row in rows] == sorted(p.name for p in LAYERS.glob("[0-9][0-9]-*.md"))
    total = 0
    for number, name, count in rows:
        layer = (LAYERS / name).read_text(encoding="utf-8")
        assert int(number) == int(name[:2])
        ids = set(re.findall(r"^\|\s*`?([A-Z]+[0-9]+)\b", layer, re.M))
        assert ids and len(ids) == int(count), name
        assert REVIEW.name in layer, name
        total += len(ids)
    assert f"**{total} historical IDs across {len(rows)} layers.**" in index
    review = REVIEW.read_text(encoding="utf-8")
    for link in re.findall(r"\]\(([^)]+)\)", review):
        if not link.startswith(("https://", "#")):
            assert (REVIEW.parent / link.split("#", 1)[0]).is_file(), link
