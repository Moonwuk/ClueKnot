from moonmcp.reporting import format_markdown


def test_format_markdown_orders_and_renders():
    report = {
        "target": "example.com",
        "surface": {"subdomains": 12, "ips": ["1.2.3.4"], "technologies": ["nginx", "PHP"],
                    "open_ports": [80, 443]},
        "grades": {"Security headers": "C", "Email (SPF/DMARC)": "B"},
        "findings": [
            {"severity": "low", "title": "Low thing", "detail": "d1"},
            {"severity": "high", "title": "High thing", "detail": "d2", "evidence": "ev"},
            {"severity": "medium", "title": "Mid thing", "detail": "d3"},
        ],
    }
    md = format_markdown(report, generated_at="2026-07-08 00:00 UTC")
    assert "# MoonMCP recon report — `example.com`" in md
    assert "3 finding(s):" in md
    # high must be rendered before low
    assert md.index("High thing") < md.index("Low thing")
    assert "| Security headers | C |" in md
    assert "**Subdomains:** 12" in md
    assert "> ev" in md


def test_format_markdown_empty():
    md = format_markdown({"target": "x.com"})
    assert "No data collected" in md
    assert "authorised testing only" in md


def test_report_imports_and_metadata_remain_compatible(monkeypatch):
    from moonmcp import reporting, strix_adapted
    from moonmcp.report import markdown, sarif

    assert strix_adapted.render_vulnerability_md is markdown.render_vulnerability_md
    assert strix_adapted.format_sarif_enhanced is sarif.format_sarif_enhanced
    assert strix_adapted.finding_metadata is reporting.finding_metadata is sarif.finding_metadata
    row = {"id": 8, "run_id": "local", "severity": "medium", "title": "Local 界 | Review"}
    monkeypatch.setattr(reporting, "TOOL_NAME", "Local name")
    monkeypatch.setenv("MOONMCP_TOOL_NAME", "Other name")
    assert format_markdown({"findings": [row]}).startswith("# Local name ")
    for render, tool_name in ((reporting.format_sarif, "Local name"),
                              (strix_adapted.format_sarif_enhanced, "Other name")):
        run, = render([row], version="fixture")["runs"]
        assert run["tool"]["driver"]["name"] == tool_name
        assert run["tool"]["driver"]["version"] == "fixture"
        result, = run["results"]
        assert result["ruleId"] == "local-界-review"
        assert result["level"] == "warning"
        assert result["properties"]["moonmcp"]["id"] == 8
        assert result["properties"]["moonmcp"]["run_id"] == "local"


def test_atomic_document_write_preserves_previous_file_on_failure(tmp_path, monkeypatch):
    import os
    from pathlib import Path

    import pytest

    from moonmcp import persistence, strix_adapted

    assert strix_adapted.atomic_write is persistence.atomic_write_text
    path = tmp_path / "subdirectory" / "report.md"
    strix_adapted.atomic_write(str(path), "previous")
    strix_adapted.atomic_write(path, "Новый текст\n")
    expected = ("Новый текст" + os.linesep).encode("utf-8")
    assert path.read_bytes() == expected
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0

    def fail(source, destination):
        assert Path(destination) == path
        assert Path(source).parent == path.parent
        assert Path(source).read_bytes() == b"next"
        assert path.read_bytes() == expected
        raise OSError("replacement blocked")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="replacement blocked"):
        strix_adapted.atomic_write(path, "next")
    assert path.read_bytes() == expected
    assert list(path.parent.iterdir()) == [path]
