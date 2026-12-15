"""Test the frozen editorial grader without downloading a model or starting any server."""
import runpy
from pathlib import Path

import pytest

SCRIPT = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts" / "compare_documents.py"))


@pytest.mark.parametrize("answer,expected,grade", [
    (" 17\n", "17", "correct"),
    ("17 pages", "17", "incorrect"),
    ("17", "NONE", "incorrect"),
    ("NONE", "17", "abstained"),
    ("NONE", "NONE", "correct"),
    ("", "NONE", "empty"),
])
def test_literal_grading_keeps_missing_answers_distinct(answer, expected, grade):
    assert SCRIPT["grade"](answer, expected) == grade
