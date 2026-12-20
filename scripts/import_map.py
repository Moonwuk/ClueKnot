"""Report package dependencies and review candidates without importing application code."""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "moonmcp"
Edge = tuple[str, str]


def git(*args: str, data: bytes = b"") -> bytes:
    return subprocess.check_output(["git", *args], input=data, cwd=ROOT)


def baseline(sha: str) -> dict[str, bytes]:
    """Read only Python blobs from a local commit. Never check out or execute the base."""
    if not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", sha):
        raise ValueError("expected a full base commit SHA")
    tree = git("ls-tree", "-rz", sha, "--", PACKAGE).decode().split("\0")
    blobs = {}
    for entry in tree:
        if entry.endswith(".py"):
            metadata, path = entry.split("\t", 1)
            mode, kind, oid = metadata.split()
            if kind != "blob" or not mode.startswith("100"):
                raise ValueError(f"expected regular Python source at {path}")
            blobs[path] = oid
    if not blobs:
        raise ValueError("no Python sources in the base package")
    request = "".join(oid + "\n" for oid in blobs.values()).encode()
    stream = io.BytesIO(git("cat-file", "--batch", data=request))
    files = {}
    for path, oid in blobs.items():
        actual, kind, size = stream.readline().decode().split()
        if actual != oid or kind != "blob":
            raise ValueError("unexpected base blob")
        files[path] = stream.read(int(size))
        if stream.read(1) != b"\n":
            raise ValueError(f"incomplete base blob for {path}")
    return files


def module(path: str) -> str:
    return path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")


def targets(node: ast.Import | ast.ImportFrom, package: str, modules: set[str]) -> set[str]:
    if isinstance(node, ast.Import):
        return {alias.name for alias in node.names} & modules
    base = node.module or ""
    if node.level:
        parts = package.split(".") if package else []
        if node.level > len(parts):
            return set()
        parent = ".".join(parts[:len(parts) - node.level + 1])
        base = f"{parent}.{base}" if base else parent
    candidates = {f"{base}.{item.name}" for item in node.names}
    return {name if name in modules else base for name in candidates} & modules


class Dependencies(ast.NodeVisitor):
    """Classify each occurrence, including a pair used in multiple contexts."""

    def __init__(self, path: str, tree: ast.Module, modules: set[str]):
        self.name = module(path)
        self.package = self.name if path.endswith("/__init__.py") else self.name.rpartition(".")[0]
        self.modules = modules
        self.direct = set(tree.body)
        self.types_only = False
        self.imports: dict[str, set[str]] = defaultdict(set)
        self.visit(tree)

    def visit_If(self, node: ast.If) -> None:
        expr = node.test
        inverse = isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not)
        if isinstance(expr, ast.UnaryOp) and inverse:
            expr = expr.operand
        guard = (isinstance(expr, ast.Name) and expr.id == "TYPE_CHECKING"
                 or isinstance(expr, ast.Attribute) and expr.attr == "TYPE_CHECKING"
                 and isinstance(expr.value, ast.Name) and expr.value.id == "typing")
        original = self.types_only
        for items, positive in ((node.body, True), (node.orelse, False)):
            self.types_only = original or (guard and positive != inverse)
            for item in items:
                self.visit(item)
        self.types_only = original

    def visit_Import(self, node: ast.Import | ast.ImportFrom) -> None:
        kind = "typing" if self.types_only else "direct" if node in self.direct else "nested"
        self.imports[kind].update(targets(node, self.package, self.modules) - {self.name})

    visit_ImportFrom = visit_Import


def components(edges: set[Edge]) -> list[list[str]]:
    """Tarjan's strongly connected components, omitting singleton modules."""
    adjacency: dict[str, list[str]] = defaultdict(list)
    for source, target in sorted(edges):
        adjacency[source].append(target)
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    active: set[str] = set()
    groups = []

    def walk(name: str) -> None:
        index[name] = low[name] = len(index)
        stack.append(name)
        active.add(name)
        for other in adjacency.get(name, ()):
            if other not in index:
                walk(other)
                low[name] = min(low[name], low[other])
            elif other in active:
                low[name] = min(low[name], index[other])
        if low[name] == index[name]:
            group = []
            while True:
                member = stack.pop()
                active.remove(member)
                group.append(member)
                if member == name:
                    break
            if len(group) > 1:
                groups.append(sorted(group))

    for name in adjacency:
        if name not in index:
            walk(name)
    return sorted(groups)


def dependencies(files: dict[str, bytes]) -> dict[str, set[Edge]]:
    paths = [path for path in files if path.startswith(PACKAGE + "/") and path.endswith(".py")]
    modules = {module(p) for p in paths}
    if not paths or len(modules) != len(paths):
        raise ValueError("missing or ambiguous package sources")
    edges: dict[str, set[Edge]] = {"direct": set(), "nested": set(), "typing": set()}
    for path in paths:
        parsed = Dependencies(path, ast.parse(files[path], filename=path), modules)
        for kind, names in parsed.imports.items():
            edges[kind].update((parsed.name, name) for name in names)
    edges["runtime"] = edges["direct"] | edges["nested"]
    edges["all"] = edges["runtime"] | edges["typing"]
    return edges


def cyclic_edges(edges: set[Edge]) -> set[Edge]:
    group_id = {name: i for i, group in enumerate(components(edges)) for name in group}
    return {(a, b) for a, b in edges if a in group_id and group_id[a] == group_id.get(b)}


def compare(before: dict[str, set[Edge]], after: dict[str, set[Edge]]) -> dict:
    delta = {}
    for kind in ("direct", "runtime"):
        delta[kind] = {
            "added": sorted(after[kind] - before[kind]),
            "removed": sorted(before[kind] - after[kind]),
            "new_cycle_edges": sorted(cyclic_edges(after[kind]) - cyclic_edges(before[kind])),
        }
    return delta


def entry_points(tree: ast.Module) -> set[str]:
    hints = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.If) and ast.unparse(stmt.test) == "__name__ == '__main__'":
            hints.add("direct entry")
        if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__"
                                                for t in stmt.targets):
            hints.add("public exports")
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                fn = decorator.func if isinstance(decorator, ast.Call) else decorator
                if isinstance(fn, ast.Attribute) and fn.attr in {"tool", "resource", "prompt"}:
                    hints.add("registration decorator")
    return hints


def review(files: dict[str, bytes], edges: dict[str, set[Edge]]) -> list[dict]:
    """Record alternate entry points. Static evidence alone never authorizes removal."""
    modules = {module(p): p for p in files if p.startswith(PACKAGE + "/") and p.endswith(".py")}
    names = modules.keys() - {b for _, b in edges["all"]}
    evidence: dict[str, set[str]] = {name: set() for name in names}
    for path, source in files.items():
        if path.endswith(".py"):
            tree = ast.parse(source, filename=path)
            owner = module(path)
            if owner in names:
                if path.endswith("/__init__.py"):
                    evidence[owner].add("package")
                if path.endswith("/__main__.py"):
                    evidence[owner].add("module entry")
                evidence[owner].update(entry_points(tree))
            if not path.startswith(PACKAGE + "/"):
                imports = Dependencies(path, tree, set(modules))
                for used in imports.imports.values():
                    for name in used & names:
                        evidence[name].add("test" if path.startswith("tests/") else "script")
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                value = node.args[0]
                if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                    continue
                called = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if called == "with_name" and value.value.endswith(".py") and "/" not in value.value:
                    name = module(Path(path).with_name(value.value).as_posix())
                    if name in names and name != owner:
                        evidence[name].add(f"path in {path}")
                if called in ("import_module", "__import__") and value.value in names:
                    evidence[value.value].add(f"dynamic import in {path}")
        elif path == "pyproject.toml":
            for name in re.findall(rb'["\'](moonmcp[.\w]*):\w+["\']', source):
                if name.decode() in names:
                    evidence[name.decode()].add("console script")
        elif path.endswith((".md", ".yml", ".yaml", ".sh")) and path != "docs/CODE_INVENTORY.md":
            for name in names:
                if name.encode() in source or modules[name].encode() in source:
                    evidence[name].add("documentation" if path.endswith(".md") else "automation")
    rows = []
    for name in sorted(names):
        reasons = evidence[name]
        confirmed = reasons - {"test", "documentation", "automation", "registration decorator",
                               "public exports"}
        rows.append({"module": name, "path": modules[name], "references": sorted(reasons),
                     "status": "referenced" if confirmed else "review"})
    return rows


def checkout() -> dict[str, bytes]:
    files = {}
    for path in git("ls-files", "-z").decode().split("\0"):
        if not path or not (path.startswith(PACKAGE + "/") or path == "pyproject.toml"
                            or path.endswith((".py", ".md", ".yml", ".yaml", ".sh"))):
            continue
        file = ROOT / path
        if file.is_symlink() or not file.resolve().is_relative_to(ROOT):
            raise ValueError(f"unexpected source alias at {path}")
        files[path] = file.read_bytes()
    return files


def report(files: dict[str, bytes], base: dict[str, bytes] | None = None) -> dict:
    edges = dependencies(files)
    result: dict = {
        "edges": {kind: len(pairs) for kind, pairs in edges.items()},
        "groups": {kind: components(edges[kind]) for kind in ("direct", "runtime", "all")},
        "type_only": sorted(edges["typing"] - edges["runtime"]),
        "no_package_imports": review(files, edges),
        "package_data": sorted(path for path in files if path.startswith(PACKAGE + "/")
                               and not path.endswith(".py")),
    }
    if base is not None:
        result["delta"] = compare(dependencies(base), edges)
        result["new_files_for_review"] = sorted(
            {r["module"] for r in result["no_package_imports"] if r["status"] == "review"}
            & {module(p) for p in files.keys() - base.keys() if p.endswith(".py")}
        )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="full base commit SHA available in this checkout")
    args = parser.parse_args()
    base = baseline(args.base) if args.base else None
    data = report(checkout(), base)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return int(any(diff["new_cycle_edges"] for diff in data.get("delta", {}).values()))


if __name__ == "__main__":
    raise SystemExit(main())
