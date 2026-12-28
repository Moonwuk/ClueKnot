"""Build ClueKnot's project roadmap from tracked references, without importing the app."""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = "docs/master_roadmap.json"
OUT = "MASTER_ROADMAP.md"
REVIEW = "docs/ROADMAP_STATUS_2026-12-15.md"
STATES = {
    "done": "Готово",
    "partial": "Частично",
    "verify": "Нужна проверка",
    "planned": "В плане",
}
SECTIONS = {
    "P14": "Единая карта проекта",
    "P15": "Память и перенос между клиентами",
    "P16": "Идентичность и масштаб графа",
    "P17": "Качество ответов на учебных данных",
    "P18": "Совместимость и поддержка кода",
    "P19": "Хранение, измерения и поставка",
    "V3": "Architecture V3",
    "DASH": "Dashboard",
    "CORE": "Общие функции",
}
FIELDS = {"id", "title", "status", "code", "test", "source", "limit", "accept"}
HISTORICAL = re.compile(r"^\|\s*`?([A-Z]+\d+)\b", re.ASCII)


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT).decode("utf-8")


def unique_keys(pairs: list[tuple]) -> dict:
    item = {}
    for key, value in pairs:
        if key in item:
            raise ValueError(f"duplicate JSON key {key}")
        item[key] = value
    return item


def cards(text: str) -> dict[str, dict]:
    rows = json.loads(text, object_pairs_hook=unique_keys)
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected a non-empty task list")
    result = {}
    fragments = set()
    for n, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) - {"legacy"} != FIELDS:
            raise ValueError(f"row {n}: expected {sorted(FIELDS)} and optional legacy")
        for field in FIELDS:
            v = row[field]
            if not isinstance(v, str) or not v.strip() or re.search(r"[\x00-\x1f|<>]", v):
                raise ValueError(f"row {n}: invalid {field}")
        key = row["id"]
        if (
            not re.fullmatch(r"[A-Z0-9]+-[A-Z0-9]+[a-z]?", key)
            or key.partition("-")[0] not in SECTIONS
        ):
            raise ValueError(f"unknown section or invalid ID {key}")
        if key.lower() in fragments:
            raise ValueError(f"duplicate ID {key}")
        if row["status"] not in STATES:
            raise ValueError(f"{key}: invalid status")
        refs = row.get("legacy", [])
        if (
            not isinstance(refs, list)
            or not all(isinstance(s, str) for s in refs)
            or len(set(refs)) != len(refs)
        ):
            raise ValueError(f"{key}: invalid legacy list")
        fragments.add(key.lower())
        result[key] = row
    return result


def archive(root: Path, tracked: set[str]) -> dict[str, list[str]]:
    """Preserve every source row while counting (layer, ID) only once."""
    links = defaultdict(list)
    for path in sorted(tracked):
        if not re.fullmatch(r"roadmaps/[0-9]{2}-[\w-]+\.md", path):
            continue
        layer = Path(path).name[:2]
        for n, line in enumerate((root / path).read_text(encoding="utf-8").splitlines(), 1):
            if match := HISTORICAL.match(line):
                links[f"{layer}:{match[1]}"].append(f"{path}#L{n}")
    return dict(links)


def test_locations(path: Path) -> dict[str, int]:
    definitions = {}
    for node in ast.parse(path.read_bytes(), filename=str(path)).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
            "test_"
        ):
            if node.name in definitions:
                raise ValueError(f"{path.name}: duplicate definition {node.name}")
            definitions[node.name] = node.lineno
    return definitions


def validate(root: Path, tracked: set[str], tasks: dict, history: dict) -> dict[str, str]:
    tests = {}
    anchors = {}
    for key, item in tasks.items():
        path, _, name = item["test"].partition("::")
        for ref in (item["code"], item["source"], path):
            if (
                ref not in tracked
                or not re.fullmatch(r"[\w./-]+", ref)
                or not (root / ref).is_file()
            ):
                raise ValueError(f"{key}: missing or untracked file {ref}")
        if not item["source"].endswith(".md") or not re.fullmatch(
            r"tests/(?:\w+/)*test_\w+\.py", path
        ):
            raise ValueError(f"{key}: expected a Markdown source and a test module")
        if path not in tests:
            tests[path] = test_locations(root / path)
        if name not in tests[path]:
            raise ValueError(f"{key}: test not found {item['test']}")
        anchors[key] = f"{path}#L{tests[path][name]}"
        for ref in item.get("legacy", []):
            if ref not in history:
                raise ValueError(f"{key}: unknown historical ID {ref}")
    missing = SECTIONS.keys() - {k.partition("-")[0] for k in tasks}
    if missing:
        raise ValueError(f"missing sections {sorted(missing)}")
    return anchors


def dated_references(text: str, history: dict) -> dict[str, int]:
    """Cross-reference ID cells only. Older review prose is never a current verdict."""
    ids = defaultdict(list)
    for ref in history:
        ids[ref.split(":")[1]].append(ref)
    found = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.startswith("|"):
            continue
        cell = line.split("|")[1].strip()
        if not re.match(r"(?:[0-9]{2} [A-Z]|[A-Z]{2,}[0-9])", cell):
            continue
        layer = ""
        for explicit, prefix, first, last in re.findall(
            r"\b(?:([0-9]{2}) )?([A-Z]+)([0-9]+)(?:–\2([0-9]+))?\b", cell
        ):
            layer = explicit or layer
            end = int(last or first)
            if not 0 <= end - int(first) <= len(history):
                raise ValueError(f"{REVIEW}:{n}: invalid range")
            for number in range(int(first), end + 1):
                key = f"{prefix}{number}"
                matches = [ref for ref in ids[key] if not layer or ref.startswith(layer + ":")]
                if len(matches) != 1:
                    raise ValueError(f"{REVIEW}:{n}: missing or ambiguous historical ID {key}")
                found[matches[0]] = n
    return found


def historical_links(history: dict, tasks: dict, reviewed: dict) -> list[str]:
    cross = defaultdict(list)
    for key, row in tasks.items():
        for ref in row.get("legacy", []):
            cross[ref].append(key)
    layers = sorted({ref[:2] for ref in history})
    lines = [
        "## Исторические таблицы",
        "",
        f"В [архиве](roadmaps/README.md) {len(layers)} слоёв, "
        f"{sum(map(len, history.values()))} строк и **{len(history)} уникальных пар «слой + ID»**. "
        f"В обзоре от 15 декабря упомянуто {len(reviewed)} пар. Метка [15.12]({REVIEW}) ведёт к соответствующей строке. "
        f"С карточками сопоставлено {len(cross)} пар. Стрелка ведёт к связанной карточке. "
        "Статус карточки не переносится на старое требование. Для остальных ID здесь "
        "сохранены исходные строки без новой оценки. Повторы отмечены дополнительными ссылками.",
        "",
        "[Сверка 15 декабря](docs/ROADMAP_STATUS_2026-12-15.md) · "
        "[Сверка 20 декабря](docs/ROADMAP_STATUS_2026-12-20.md) · [Ранние планы](docs/ROADMAP.md)",
        "",
    ]
    for layer in layers:
        refs = [ref for ref in history if ref.startswith(layer + ":")]
        links = []
        for ref in refs:
            label = ref.split(":")[1]
            link = " ".join(
                f"[{label if i == 1 else '+' + str(i)}]({url})"
                for i, url in enumerate(history[ref], 1)
            )
            if ref in reviewed:
                link += f" [15.12]({REVIEW}#L{reviewed[ref]})"
            if ref in cross:
                link += " → " + ", ".join(f"[{k}](#{k.lower()})" for k in cross[ref])
            links.append(link)
        lines.extend([f"**Слой {layer} · {len(refs)}**", "", " · ".join(links), ""])
    return lines


def render(tasks: dict, history: dict, anchors: dict, reviewed: dict) -> str:
    counts = Counter(t["status"] for t in tasks.values())
    lines = [
        "# ClueKnot · Единая дорожная карта",
        "",
        "Здесь собраны задачи по журналу, панели, совместимости и обслуживанию проекта. "
        "Для оценки оставшейся работы считаем только карточки из [реестра](docs/master_roadmap.json). "
        "Исторические таблицы учитываются отдельно.",
        "",
        f"**Всего {len(tasks)} · Завершено {counts['done']} · Осталось {len(tasks) - counts['done']}**",
        "",
        " | ".join(STATES.values()),
        " | ".join("---:" for _ in STATES),
        " | ".join(str(counts[k]) for k in STATES),
        "",
        "«Готово» относится к указанному критерию. «Частично» означает, что часть работы ещё впереди. "
        "«Нужна проверка» требует отдельного опыта или подтверждения владельца. "
        "«В плане» обозначает предложение. Для незавершённых карточек ссылки ведут на текущую основу и её тест.",
        "",
        "## Порядок работы",
        "",
        "Этапы P14–P19 задают порядок работы. В P18 входят также оставшиеся задачи V3. "
        "Их считаем один раз в разделе V3. Нумерация Dashboard самостоятельная. "
        "В DASH-BASE объединены изменения из PR №78–83.",
        "",
        "| Раздел | Осталось | Ближайшая открытая задача |",
        "| --- | ---: | --- |",
    ]
    groups = {}
    for section, title in SECTIONS.items():
        rows = [row for key, row in tasks.items() if key.startswith(section + "-")]
        groups[section] = rows
        pending = [row for row in rows if row["status"] != "done"]
        first = pending[0]["title"] if pending else "—"
        lines.append(
            f"| [{section} · {title}](#section-{section.lower()}) | {len(pending)} из {len(rows)} | {first} |"
        )
    for section, rows in groups.items():
        lines.extend(
            [
                "",
                f'<a id="section-{section.lower()}"></a>',
                "",
                f"## {section} · {SECTIONS[section]}",
                "",
                "| Задача и источник | Статус | Границы проверки | Критерий готовности |",
                "| --- | --- | --- | --- |",
            ]
        )
        for row in rows:
            key = row["id"]
            lines.append(
                f'| <a id="{key.lower()}"></a>**[{key}]({row["source"]})** · {row["title"]} '
                f'<br>[Код]({row["code"]}) · [Тест]({anchors[key]} "{row["test"]}") '
                f"| {STATES[row['status']]} | {row['limit']} | {row['accept']} |"
            )
    lines.extend(
        [
            "",
            *historical_links(history, tasks, reviewed),
            "## Обновление карты",
            "",
            "1. Измените [карточки](docs/master_roadmap.json). Сохраняйте ID при изменении статуса. "
            "Для связи с архивом укажите массив `legacy` с ключами вида `13:RP9`.",
            "2. Добавьте новые файлы в Git. Из корня репозитория запустите `python -I scripts/master_roadmap.py`. "
            "Включите сгенерированный `MASTER_ROADMAP.md` в тот же коммит.",
            "3. Проверьте результат командой `python -I scripts/master_roadmap.py --check`. "
            "Для сравнения добавьте `--base` и полный SHA локального базового коммита.",
            "",
            "В CI проверяются структура, уникальность ID, исходные файлы, ссылки на определения тестов и совпадение карты с реестром. "
            "Проверка карты не запускает код приложения или тесты. Результаты тестов смотрите в [GitHub Actions](https://github.com/Moonwuk/ClueKnot/actions/workflows/ci.yml). "
            "Решение о статусе принимает автор изменения при проверке критерия.",
        ]
    )
    return "\n".join(lines) + "\n"


def comparison(base: str, tasks: dict) -> str:
    if not re.fullmatch("[a-f0-9]{40}", base):
        raise ValueError("--base requires a full commit SHA")
    old = (
        cards(git("show", f"{base}:{DATA}"))
        if git("ls-tree", "--name-only", base, "--", DATA).strip()
        else {}
    )
    changed = set(git("diff", "--name-only", "-z", base, "--").split("\0"))
    lines = [f"### Roadmap · {base[:10]}", ""]
    for key in sorted(old.keys() | tasks.keys()):
        if key not in tasks:
            info = "удалено из реестра"
        elif key not in old:
            info = "добавлено · " + STATES[tasks[key]["status"]]
        elif old[key]["status"] != tasks[key]["status"]:
            info = STATES[old[key]["status"]] + " → " + STATES[tasks[key]["status"]]
        elif old[key] != tasks[key]:
            info = "изменена карточка"
        elif changed.intersection(
            {tasks[key]["code"], tasks[key]["test"].split("::")[0], tasks[key]["source"]}
        ):
            info = "изменился связанный файл, проверьте актуальность"
        else:
            continue
        lines.append(f"- {key} · {info}")
    if len(lines) == 2:
        lines.append("Изменений в карточках и связанных файлах нет.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="check the generated roadmap without writing"
    )
    parser.add_argument("--base", help="compare with a local base SHA (for pull requests)")
    args = parser.parse_args()
    try:
        tracked = set(git("ls-files", "-z").split("\0"))
        tasks = cards((ROOT / DATA).read_text(encoding="utf-8"))
        history = archive(ROOT, tracked)
        anchors = validate(ROOT, tracked, tasks, history)
        reviewed = dated_references((ROOT / REVIEW).read_text(encoding="utf-8"), history)
        expected = render(tasks, history, anchors, reviewed)
        if args.base:
            print(comparison(args.base, tasks))
        path = ROOT / OUT
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                raise ValueError(f"Stale {OUT}. Run python -I scripts/master_roadmap.py")
        else:
            path.write_text(expected, encoding="utf-8")
    except (OSError, ValueError, SyntaxError, subprocess.CalledProcessError) as exc:
        print(f"Roadmap: {exc}", file=sys.stderr)
        return 1
    print(f"Проверены карточки ({len(tasks)}) и исторические ID ({len(history)}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
