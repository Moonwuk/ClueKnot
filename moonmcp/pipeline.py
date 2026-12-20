"""hermes-pipeline tools, absorbed into MoonMCP.

The old Node server (hermes_pipeline/mcp_server/index.js) exposed 13 tools
over the same knowledge bases this repo ships. MoonMCP now serves them all
from one Python process, so the second MCP server can be retired.

Everything here is passive (local files/SQLite, zero traffic) — the whole
module belongs in the PASSIVE allowlist of tests/test_active_tool_guard.py.

Paths resolve against the *deployed* pipeline copy (``~/hermes_pipeline``)
with the dev copy (``~/Desktop/hermes_pipeline``) as fallback, so the tools
keep working regardless of which tree is current.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from . import check_status, note_sources
from .outcomes import TextFailure

_PIPELINE_DIRS = [
    Path.home() / "hermes_pipeline",
    Path.home() / "Desktop" / "hermes_pipeline",
]
"""Deployed copy first (the one targets.yaml/KB on disk belongs to), dev copy
second so the tools survive either checkout being current."""

_MAX_FILE_BYTES = note_sources.MAX_BYTES
_MAX_MATCHES = 20

KB_SOURCES: dict[str, str] = {
    "waf_bypass": "waf_bypass",
    "payloads": "payloads_all_the_things",
    "zero_trust": "zero_trust",
    "kernel_exploitation": "kernel_exploitation",
    "business_logic": "business_logic",
    "writeups": "writeups",
    "chained_writeups": "chained_writeups",
    "creative_writeups": "creative_writeups",
    "enumeration_methodology": "enumeration_methodology",
    "src_hunter_cn": "src_hunter_cn",
    "ssrf_cloud_metadata": "ssrf_cloud_metadata",
    "graphql_security": "graphql_security",
    "owasp_cheatsheets": "owasp_cheatsheets",
    "secret_patterns": "secret_patterns",
    "hacktricks": "hacktricks",
}

REPORT_TYPE_MAP: dict[str, str] = {
    "idor": "TOPIDOR.md",
    "auth": "TOPAUTH.md",
    "authorization": "TOPAUTHORIZATION.md",
    "authz": "TOPAUTHORIZATION.md",
    "sqli": "TOPSQLI.md",
    "sql": "TOPSQLI.md",
    "xss": "TOPXSS.md",
    "ssrf": "TOPSSRF.md",
    "rce": "TOPRCE.md",
    "csrf": "TOPCSRF.md",
    "xxe": "TOPXXE.md",
    "ssti": "TOPSSTI.md",
    "graphql": "TOPGRAPHQL.md",
    "oauth": "TOPOAUTH.md",
    "openid": "TOPOPENID.md",
    "open-redirect": "TOPOPENREDIRECT.md",
    "redirect": "TOPOPENREDIRECT.md",
    "account-takeover": "TOPACCOUNTTAKEOVER.md",
    "ato": "TOPACCOUNTTAKEOVER.md",
    "race-condition": "TOPRACECONDITION.md",
    "race": "TOPRACECONDITION.md",
    "info-disclosure": "TOPINFODISCLOSURE.md",
    "disclosure": "TOPINFODISCLOSURE.md",
    "upload": "TOPUPLOAD.md",
    "mfa": "TOPMFA.md",
    "mobile": "TOPMOBILE.md",
    "business-logic": "TOPBUSINESSLOGIC.md",
    "clickjacking": "TOPCLICKJACKING.md",
    "dos": "TOPDOS.md",
    "file-reading": "TOPFILEREADING.md",
    "request-smuggling": "TOPREQUESTSMUGGLING.md",
    "smuggling": "TOPREQUESTSMUGGLING.md",
    "subdomain-takeover": "TOPSUBDOMAINTAKEOVER.md",
    "webcache": "TOPWEBCACHE.md",
    "api": "TOPAPI.md",
}

AIRECON_DBS: dict[str, dict[str, str]] = {
    "bug_bounty_pentest": {
        "file": "bug-bounty-pentest.db",
        "label": "Bug Bounty & Pentest Methodology (146 записей: exploitation steps, payloads, WAF bypass, report templates)",
    },
    "web_vuln_patterns": {
        "file": "airecon-web-vuln-patterns.db",
        "label": "Web Vulnerability Detection Patterns (3000 записей: HTTP-индикаторы XSS/SQLi/SSTI/SSRF/LFI/RCE + validation steps)",
    },
    "nuclei_templates": {
        "file": "nuclei-templates.db",
        "label": "Nuclei Templates Instruct (23180 записей: canonical CVE records + готовые DAST шаблоны)",
    },
}

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ---------------------------------------------------------------- helpers

def _first(*rel: str) -> Path | None:
    """First existing path across the pipeline dirs, else None."""
    for base in _PIPELINE_DIRS:
        p = base.joinpath(*rel)
        if p.exists():
            return p
    return None


def _queue_file() -> Path:
    for base in _PIPELINE_DIRS:
        q = base / "hermes_queue.jsonl"
        if q.exists():
            return q
    return _PIPELINE_DIRS[0] / "hermes_queue.jsonl"


def _read_queue() -> list[dict[str, Any]]:
    q = _queue_file()
    if not q.exists():
        return []
    items = []
    for line in q.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def _targets_fallback_parser(text: str) -> dict[str, Any]:
    """Minimal stdlib parser for the simple targets.yaml shape (flat dict of
    dicts with scalar values, one nested `headers` mapping). Only used when
    PyYAML is unavailable — keeps the zero-dependency contract."""
    targets: dict[str, Any] = {}
    current: dict[str, Any] | None = None
    section: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip() if not raw_line.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if indent == 0:
            if not stripped.endswith(":"):
                continue
            current = {}
            targets[stripped[:-1]] = current
            section = None
        elif current is not None and stripped.endswith(":") and indent <= 2:
            section = stripped[:-1]
            current[section] = {}
        elif current is not None and ":" in stripped:
            key, _, value = stripped.partition(":")
            value = value.strip().strip("'\"")
            if section and indent >= 4:
                current.setdefault(section, {})[key.strip()] = value
            else:
                current[key.strip()] = value
    return targets


def _load_targets() -> dict[str, Any]:
    t = _first("targets.yaml")
    if t is None:
        return {}
    text = t.read_text(encoding="utf-8")
    try:
        import yaml  # optional dependency, like recon/openapi.py
    except ImportError:
        return _targets_fallback_parser(text)
    try:
        data = yaml.safe_load(text) or {}
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 — malformed YAML is data, not a crash
        return {}


def _resolve_env_vars(value: str) -> str:
    return re.sub(
        r"\{\{(\w+)\}\}",
        lambda m: os.environ.get(m.group(1), f"<MISSING_{m.group(1)}>"),
        value,
    )


def _source_directory(source: str = "") -> Path | None:
    """Resolve the same root for discovery, search and citation checks."""
    if source == "obsidian":
        return note_sources.configured_root()
    configured = os.environ.get("HERMES_PIPELINE_KB", "").strip()
    try:
        folder = Path(configured).expanduser() if configured else _first("knowledge_base")
        if folder is None or not folder.is_absolute() or folder.is_symlink():
            return None
        if source:
            folder = folder / KB_SOURCES[source]
        if folder.is_dir() and not folder.is_symlink():
            return folder
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def has_text_source() -> bool:
    return _source_directory() is not None or _source_directory("obsidian") is not None


def note_version(ref: str) -> str | None:
    """Check a line locator against the original file. Never disclose its text."""
    locator = note_sources.parse(ref)
    if locator is None:
        return None
    source, file, line = locator
    folder = _source_directory(source)
    if folder is None:
        return None
    try:
        read = note_sources.read_note if source == "obsidian" else note_sources.read
        raw, _ = read(folder, Path(file), _MAX_FILE_BYTES)
        if b"\0" in raw or line > len(raw.decode("utf-8").splitlines()):
            return None
        return hashlib.sha256(raw).hexdigest()
    except (OSError, UnicodeError, ValueError):
        return None


def _grep_kb(source_dir: Path, keyword: str,
             max_matches: int = _MAX_MATCHES,
             max_file_bytes: int = _MAX_FILE_BYTES, *,
             citations: bool = False, source: str = "") -> tuple[list[dict[str, Any]], int]:
    """Return bounded excerpts and the count of skipped candidate files."""
    kw = keyword.lower()
    results: list[dict[str, Any]] = []
    skipped = 0
    for path in source_dir.rglob("*"):
        relative = path.relative_to(source_dir)
        if any(part.startswith(".git") for part in relative.parts):
            continue
        if not re.search(r"\.(md|txt|toml|json)$", path.name, re.I):
            continue
        if source == "obsidian" and not note_sources.valid_name(relative.as_posix()):
            continue
        try:
            read = note_sources.read_note if source == "obsidian" else note_sources.read
            raw, mtime = read(source_dir, relative, max_file_bytes)
        except OSError:
            skipped += 1
            continue
        digest = ""
        try:
            text = raw.decode("utf-8")
            trackable = b"\0" not in raw
        except UnicodeError:
            text = raw.decode("utf-8", errors="ignore")
            trackable = False
        if source == "obsidian" and not trackable:
            skipped += 1
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if kw not in line.lower():
                continue
            excerpt = line.strip()
            match: dict[str, Any] = {"file": relative.as_posix(), "line": i, "text": excerpt[:300]}
            if citations:
                digest = digest or hashlib.sha256(raw).hexdigest()
                match.update(file_sha256=digest, file_mtime_ns=mtime,
                             excerpt_truncated=len(excerpt) > 300)
                locator = f"{source}/{relative.as_posix()}#L{i}"
                if trackable and note_sources.parse(locator):
                    match["ref"] = locator
            results.append(match)
            if len(results) >= max_matches:
                return results, skipped
    return results, skipped


def _fmt_report_line(entry: dict[str, Any]) -> str:
    title = entry.get("title", "").strip()
    url = entry.get("url", "")
    author = (entry.get("author") or {}).get("name", "") if isinstance(entry.get("author"), dict) else str(entry.get("author") or "")
    upvotes = entry.get("upvotes", 0)
    bounty = entry.get("bounty")
    bounty_s = f", ${bounty}" if bounty else ""
    return f"{title} ({url}) to {author} — {upvotes} upvotes{bounty_s}"


def _severity_sort_sql() -> str:
    return ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC")


# ------------------------------------------------------------ tool logic

def queue_task(text: str, target: str | None = None) -> str:
    q = _queue_file()
    q.parent.mkdir(parents=True, exist_ok=True)
    item: dict[str, Any] = {"ts": time.time(), "text": text}
    if target:
        item["target"] = target
    with q.open("a", encoding="utf-8") as f:
        f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return f"Задача поставлена в очередь (id={item['ts']}): {text}"


def list_queue() -> str:
    items = _read_queue()
    if not items:
        return "Очередь пуста."
    return "\n".join(f"[{it.get('ts', '?')}] {it.get('text', '')}" for it in items)


def get_target(name: str) -> str:
    targets = _load_targets()
    t = targets.get(name)
    if not t:
        return TextFailure(f"Таргет \"{name}\" не найден. Доступные: "
                f"{', '.join(targets) or 'нет настроенных таргетов'}", "not_found")
    headers = {k: _resolve_env_vars(v) for k, v in (t.get("headers") or {}).items()}
    return json.dumps({
        "base_url": t.get("base_url"),
        "headers": headers,
        "scope": t.get("scope") or None,
    }, indent=2, ensure_ascii=False)


def list_targets() -> str:
    targets = _load_targets()
    return ", ".join(targets) if targets else "targets.yaml пуст или не найден."


def search_bugbounty_reports(vuln_type: str, limit: int = 10) -> str:
    key = vuln_type.lower().strip()
    fname = REPORT_TYPE_MAP.get(key)
    if not fname:
        known = ", ".join(REPORT_TYPE_MAP)  # insertion order, as before
        return TextFailure(f"Неизвестный тип уязвимости \"{vuln_type}\". Доступные: {known}", "invalid_input")
    path = _first("knowledge_base", "hackerone_reports", "tops_by_bug_type", fname)
    if path is None:
        return TextFailure(f"Файл {fname} не найден в базе репортов.", "missing_dependency")
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return TextFailure(f"Ошибка чтения {fname}.", "read_failed")
    # The TOP*.md files are markdown numbered lists — keep report lines only.
    numbered = [line.strip() for line in raw.split("\n")
                if re.match(r"^\d+\.", line.strip())]
    selected = numbered[:limit]
    if selected:
        return "\n".join(selected)
    return "\n".join(raw.split("\n")[:limit + 2])


def list_report_categories() -> str:
    return ", ".join(sorted(REPORT_TYPE_MAP))


def search_knowledge_base(source: str, keyword: str, limit: int = 20, *,
                          citations: bool = False) -> str:
    dir_name = "obsidian" if source == "obsidian" else KB_SOURCES.get(source)
    if not dir_name:
        return TextFailure(f"Неизвестный источник \"{source}\". Доступные: "
                           f"{', '.join(KB_SOURCES)}, obsidian", "invalid_input")
    source_dir = _source_directory(source)
    if source_dir is None:
        if source == "obsidian":
            return TextFailure("Папка MOONMCP_NOTES_DIR недоступна.", "missing_dependency")
        return TextFailure(f"Директория {dir_name} не найдена в базе знаний.", "missing_dependency")
    if limit < 1 or (citations and limit > 100):
        return TextFailure("Для citations нужно 1–100 результатов. Лимит должен быть положительным.",
                           "invalid_input")
    matches, skipped = _grep_kb(source_dir, keyword, max_matches=limit, citations=citations, source=source)
    # The reader stops at the limit. There may or may not be another match.
    reached = len(matches) == limit
    check = check_status.window(len(matches), limited=reached, skipped_files=skipped)
    status = {"complete": "matches", "empty": "no_matches", "partial": "partial"}[check["status"]]
    if citations:
        return json.dumps({"source": source, "directory": dir_name, "trust": "untrusted",
                           "matches": matches, "limit_reached": reached,
                           "skipped_files": skipped, "status": status, "check": check}, ensure_ascii=False)
    if status == "no_matches":
        return f"Совпадений для \"{keyword}\" в {source} не найдено."
    if not matches:
        return f"Поиск в {source} неполный. Пропущено файлов: {skipped}."
    # Preserve the legacy file:line: text format. Coverage is in citations mode.
    return "\n".join(
        f"{dir_name}/{m['file']}:{m['line']}: {m['text']}" for m in matches
    )


def search_datasets(dataset: str, query: str, limit: int = 5,
                    full_answer: bool = False) -> str:
    info = AIRECON_DBS.get(dataset)
    if not info:
        return TextFailure(f"Неизвестный датасет \"{dataset}\". Доступные: "
                f"{', '.join(AIRECON_DBS)}", "invalid_input")
    db_path = _first("knowledge_base", "airecon_datasets", info["file"])
    if db_path is None:
        return TextFailure(f"База {info['file']} не найдена в knowledge_base/airecon_datasets/", "missing_dependency")
    limit = max(1, min(limit, 10))
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows: list[tuple] = []
        try:
            rows = con.execute(
                "SELECT r.id, r.query, r.answer, r.category, r.source "
                "FROM records_fts f JOIN records r ON r.rowid = f.rowid "
                "WHERE records_fts MATCH ? LIMIT ?",
                (query, limit),
            ).fetchall()
        except sqlite3.OperationalError:
            like = f"%{query.lower()}%"
            rows = con.execute(
                "SELECT id, query, answer, category, source FROM records "
                "WHERE LOWER(query) LIKE ? OR LOWER(answer) LIKE ? LIMIT ?",
                (like, like, limit),
            ).fetchall()
        if not rows:
            return f"Совпадений для \"{query}\" в {dataset} не найдено."
        parts = []
        for r in rows:
            answer = r[2] if full_answer else r[2][:500] + ("…" if len(r[2]) > 500 else "")
            parts.append(f"[#{r[0]} | {r[3] or ''}]\nQ: {r[1]}\nA: {answer}\n---")
        return f"Датасет: {info['label']}\n\n" + "\n".join(parts)
    finally:
        con.close()


def match_signature_to_cve(technology: str, min_severity: str | None = None,
                           limit: int = 15) -> str:
    db_path = _first("knowledge_base", "nuclei_index.sqlite3")
    if db_path is None:
        return TextFailure("Индекс nuclei-templates не найден. Запусти build_nuclei_index.py.", "missing_dependency")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        tech = f"%{technology.lower()}%"
        sql = ("SELECT id, name, severity, tags, description, shodan_query, reference "
               "FROM templates WHERE (LOWER(tags) LIKE ? OR LOWER(name) LIKE ?)")
        params: list[Any] = [tech, tech]
        if min_severity:
            min_level = _SEVERITY_ORDER.get(min_severity.lower())
            if min_level is not None:
                allowed = ",".join(f"'{k}'" for k, v in _SEVERITY_ORDER.items() if v >= min_level)
                sql += f" AND severity IN ({allowed})"
        sql += f" ORDER BY {_severity_sort_sql()} LIMIT ?"
        params.append(limit)
        rows = con.execute(sql, params).fetchall()
    finally:
        con.close()
    if not rows:
        return f"Совпадений для \"{technology}\" не найдено в индексе."
    lines = []
    for r in rows:
        ref = f"\n  ref: {r[6]}" if r[6] else ""
        lines.append(f"[{(r[2] or '').upper()}] {r[0]} — {r[1]}{ref}")
    return "\n".join(lines)


def get_nuclei_template(template_id: str) -> str:
    db_path = _first("knowledge_base", "nuclei_index.sqlite3")
    if db_path is None:
        return TextFailure("Индекс nuclei-templates не найден.", "missing_dependency")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT filepath FROM templates WHERE id = ?",
                          (template_id,)).fetchone()
    finally:
        con.close()
    if not row:
        return TextFailure(f"Шаблон {template_id} не найден в индексе.", "not_found")
    filepath = row[0]
    if not os.path.exists(filepath):
        return TextFailure(f"Файл шаблона отсутствует на диске: {filepath}", "missing_dependency")
    try:
        return Path(filepath).read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        return TextFailure(f"Ошибка чтения шаблона: {e}", "read_failed")


def search_web_security_resources(category: str, keyword: str | None = None,
                                  difficulty: str | None = None,
                                  language: str | None = None,
                                  type_: str | None = None,
                                  limit: int = 15) -> str:
    idx_path = _first("knowledge_base", "web_security_index", "index.json")
    if idx_path is None:
        return TextFailure("Индекс web_security_index/index.json не найден.", "missing_dependency")
    try:
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return TextFailure("Ошибка чтения web_security_index/index.json.", "read_failed")
    results = [e for e in idx.get("entries", [])
               if e.get("category") == category.lower()]
    if keyword:
        kw = keyword.lower()
        results = [e for e in results if kw in (e.get("title") or "").lower()]
    if difficulty:
        results = [e for e in results if e.get("difficulty") == difficulty.lower()]
    if language:
        results = [e for e in results
                   if language.lower() in (e.get("languages") or [])]
    if type_:
        results = [e for e in results if e.get("type") == type_.lower()]
    results = results[:limit]
    if not results:
        return f"Ничего не найдено для категории \"{category}\" с указанными фильтрами."
    parts = []
    for e in results:
        author = e.get("author")
        author_s = f" — {author['name']}" if isinstance(author, dict) and author.get("name") else ""
        diff = f" [{e['difficulty']}]" if e.get("difficulty") else ""
        langs = f" ({','.join(e['languages'])})" if e.get("languages") else ""
        archive = f"\n  archive: {e['archive_url']}" if e.get("archive_url") else ""
        parts.append(f"{e.get('title','')}{author_s}{diff}{langs}\n  {e.get('url','')}{archive}")
    return "\n\n".join(parts)


def list_web_security_categories() -> str:
    idx_path = _first("knowledge_base", "web_security_index", "index.json")
    if idx_path is None:
        return TextFailure("Индекс web_security_index/index.json не найден.", "missing_dependency")
    try:
        idx = json.loads(idx_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return TextFailure("Ошибка чтения web_security_index/index.json.", "read_failed")
    return "\n".join(f"{c['key']} — {c['title']}"
                     for c in idx.get("categories", []))


def check_subdomain_takeover(service: str) -> str:
    fp_path = _first("knowledge_base", "subdomain_takeover", "fingerprints.json")
    if fp_path is None:
        return TextFailure("База fingerprints.json не найдена.", "missing_dependency")
    try:
        data = json.loads(fp_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return TextFailure("Ошибка чтения fingerprints.json.", "read_failed")
    q = service.lower()
    matches = [d for d in data
               if q in (d.get("service") or "").lower()
               or any(q in c.lower() for c in (d.get("cname") or []))]
    if not matches:
        return f"Сервис \"{service}\" не найден в базе can-i-take-over-xyz."
    parts = []
    for m in matches:
        status = "VULNERABLE" if m.get("vulnerable") else (m.get("status") or "unknown")
        cnames = ", ".join(m.get("cname") or []) or "N/A"
        docs = f"\n  docs: {m['documentation']}" if m.get("documentation") else ""
        parts.append(
            f"{m.get('service')} [{status}]\n"
            f"  fingerprint: {m.get('fingerprint') or 'N/A'}\n"
            f"  cname: {cnames}{docs}"
        )
    return "\n\n".join(parts)