"""Build the repository inventory from tracked Python paths without importing MoonMCP."""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/CODE_INVENTORY.md"
MAP = ROOT / "CODE-MAP.md"
DESIGN = ROOT / "docs/ARCHITECTURE_V2.md"
ROADMAP = ROOT / "docs/ARCHITECTURE_V3_ROADMAP.md"


def sources() -> list[Path]:
    """Use the Git index for membership and the working tree for content."""
    files = subprocess.check_output(["git", "ls-files", "-z", "--", "*.py"], cwd=ROOT)
    return sorted(Path(p) for p in files.decode("utf-8").split("\0") if p)


def script_targets() -> dict[str, tuple[Path, str]]:
    # This project has a simple PEP 621 string table. Fail visibly on any other form.
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    table = text.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
    targets = {}
    for line in table.splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r'''([\w-]+)\s*=\s*["']([\w.]+):(\w+)["']''', line)
        if not match:
            raise ValueError(f"Unrecognized project script: {line}")
        name, module, symbol = match.groups()
        targets[name] = (Path(module.replace(".", "/") + ".py"), symbol)
    return targets


def inventory(files: list[Path]) -> str:
    areas = defaultdict(list)
    for path in files:
        areas[path.parent.as_posix()].append(path)
    package = sum(path.parts[0] == "moonmcp" for path in files)
    lines = [
        "# Инвентаризация Python-кода",
        "",
        "[Карта кода](../CODE-MAP.md) · [План V3](ARCHITECTURE_V3_ROADMAP.md) · [Архитектура V2](ARCHITECTURE_V2.md)",
        "",
        f"В Git числится **{len(files)}** файлов `.py`. "
        f"Из них **{package}** входят в каталог пакета `moonmcp/`. "
        "Учтены инициализаторы пакетов и встроенные таблицы данных. "
        "Число файлов ничего не говорит о количестве доступных инструментов или тестов.",
        "",
        "Индекс собран из `git ls-files`. Числа рядом с каталогами учитывают только "
        "непосредственно лежащие в них файлы. После добавления путей в Git выполните "
        "`python scripts/code_map.py`. Не редактируйте этот документ вручную.",
        "",
        "## Установленные команды по pyproject.toml",
        "",
    ]
    for name, (path, symbol) in script_targets().items():
        lines.append(f"- `{name}` → [`{path}`](../{path}) → `{symbol}`")
    for folder in sorted(areas, key=lambda x: (x.split("/")[0] != "moonmcp", x)):
        paths = areas[folder]
        name = "Корень репозитория" if folder == "." else folder
        lines.extend(["", f"## {name} · {len(paths)}", ""])
        for start in range(0, len(paths), 4):
            chunk = paths[start : start + 4]
            lines.append("- " + " · ".join(f"[`{p.name}`](../{p})" for p in chunk))
    return "\n".join(lines) + "\n"


def verify_references(files: list[Path]) -> list[str]:
    """Check links, mapped symbols and actual script bindings without running target modules."""
    problems = []
    definitions = {}
    for path in files:
        tree = ast.parse((ROOT / path).read_bytes(), filename=str(path))
        definitions[path] = {
            node.name for node in tree.body
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        }
    for doc in (MAP, DESIGN, ROADMAP, ROOT / "SECURITY.md", ROOT / "docs" / "SECURITY_ROADMAP.md",
                ROOT / "docs" / "THREAT_MODEL.md", ROOT / "docs" / "SECURITY_INVARIANTS.md"):
        text = doc.read_text(encoding="utf-8")
        if doc == ROADMAP:
            anchors = set(re.findall(r"^\[([^\]]+)\]:", text, re.MULTILINE))
            for anchor in sorted(set(re.findall(r"\]\[([^\]\n]+)\]", text)) - anchors):
                problems.append(f"{doc.name}: undefined reference {anchor}")
        for label, href in re.findall(r"\[([^\]\n]+)\]\(([^)\n]+)\)", text):
            if href.startswith(("https://", "#")):
                continue
            path = (doc.parent / href.partition("#")[0]).resolve().relative_to(ROOT)
            if ROOT / path == OUT:
                continue  # Generated below, including when bootstrapping a missing index.
            if not (ROOT / path).exists():
                problems.append(f"{doc.name}: missing {path}")
            elif path.suffix == ".py":
                if path not in definitions:
                    problems.append(f"{doc.name}: untracked {path}")
                elif re.fullmatch(r"`\w+`", label) and label[1:-1] not in definitions[path]:
                    problems.append(f"{doc.name}: missing {path} {label}")
    code_map = MAP.read_text(encoding="utf-8")
    for name, (path, symbol) in script_targets().items():
        binding = f"| `{name}` | [`{symbol}`]({path}) |"
        if binding not in code_map or symbol not in definitions.get(path, set()):
            problems.append(f"Check CODE-MAP.md entry and definition for {name} -> {path}:{symbol}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify documentation without writing")
    args = parser.parse_args()
    files = sources()
    expected = inventory(files)
    problems = verify_references(files)
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != expected:
            problems.append("Stale docs/CODE_INVENTORY.md. Run python scripts/code_map.py")
    elif not problems:
        OUT.write_text(expected, encoding="utf-8")
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print(f"Verified {len(files)} Python paths, {len(script_targets())} scripts and map references")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
