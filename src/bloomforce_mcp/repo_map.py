"""Local, read-only repository mapping for reverse engineering.

Uses Git's tracked-file list and Python's AST parser. It never imports or
executes project modules and never uploads repository contents.
"""
from __future__ import annotations

import argparse
import ast
import json
import subprocess
from pathlib import Path
from typing import Iterable

SKIP_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tox"}
MAX_PARSE_BYTES = 1_000_000


def _module_name(path: str) -> str | None:
    parts = Path(path).with_suffix("").parts
    if not parts or parts[0] not in {"src", "tests"}:
        return None
    if parts[0] == "src":
        parts = parts[1:]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else None


def _imports(path: Path, module: str, known: set[str]) -> set[str]:
    try:
        if path.stat().st_size > MAX_PARSE_BYTES:
            return set()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, UnicodeError, SyntaxError):
        return set()

    found: set[str] = set()
    for node in ast.walk(tree):
        candidates: list[str] = []
        if isinstance(node, ast.Import):
            candidates.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                package = module if path.name == "__init__.py" else module.rpartition(".")[0]
                package_parts = package.split(".") if package else []
                trim = max(0, node.level - 1)
                if trim:
                    package_parts = package_parts[:-trim]
                base = ".".join(package_parts + ([base] if base else []))
            candidates.append(base)
        for candidate in candidates:
            pieces = candidate.split(".") if candidate else []
            while pieces:
                value = ".".join(pieces)
                if value in known and value != module:
                    found.add(value)
                    break
                pieces.pop()
    return found


def build_map(root: Path, tracked_paths: Iterable[str]) -> dict:
    root = root.resolve()
    files = []
    modules: dict[str, str] = {}
    for raw in sorted(set(tracked_paths)):
        rel = Path(raw)
        if rel.is_absolute() or any(part in SKIP_PARTS for part in rel.parts):
            continue
        full = (root / rel).resolve()
        if root not in full.parents or not full.is_file():
            continue
        entry = {"path": rel.as_posix(), "suffix": rel.suffix.lower() or "[none]"}
        files.append(entry)
        name = _module_name(rel.as_posix()) if rel.suffix == ".py" else None
        if name:
            modules[name] = rel.as_posix()

    known = set(modules)
    edges = set()
    for module, rel in modules.items():
        for target in _imports(root / rel, module, known):
            edges.add((module, target))

    return {
        "schema_version": "1.0",
        "mode": "LOCAL_READ_ONLY_STATIC_ANALYSIS",
        "files": files,
        "modules": [{"name": name, "path": path} for name, path in sorted(modules.items())],
        "python_import_edges": [
            {"from": source, "to": target} for source, target in sorted(edges)
        ],
        "limitations": [
            "Only Git-tracked files are inventoried.",
            "Python imports are inferred statically; dynamic imports and runtime behavior are not discovered.",
            "No project code is imported or executed.",
            "This map is an inspection aid, not a security audit or proof of behavior."
        ],
    }


def render_markdown(data: dict) -> str:
    counts: dict[str, int] = {}
    for item in data["files"]:
        counts[item["suffix"]] = counts.get(item["suffix"], 0) + 1
    lines = [
        "# Local Repository Map",
        "",
        f"- Mode: `{data['mode']}`",
        f"- Tracked files: **{len(data['files'])}**",
        f"- Python modules: **{len(data['modules'])}**",
        f"- In-repository Python import edges: **{len(data['python_import_edges'])}**",
        "",
        "## File types",
        "",
    ]
    lines.extend(f"- `{suffix}`: {count}" for suffix, count in sorted(counts.items()))
    lines += ["", "## Python import graph", ""]
    modules = data["modules"][:80]
    allowed = {item["name"] for item in modules}
    edges = [
        edge for edge in data["python_import_edges"]
        if edge["from"] in allowed and edge["to"] in allowed
    ]
    if modules:
        lines.append("```mermaid")
        lines.append("flowchart LR")
        for index, item in enumerate(modules):
            label = item["name"].replace('"', "'")
            lines.append(f'  M{index}["{label}"]')
        ids = {item["name"]: f"M{index}" for index, item in enumerate(modules)}
        for edge in edges:
            lines.append(f"  {ids[edge['from']]} --> {ids[edge['to']]}")
        lines.append("```")
        if len(data["modules"]) > 80:
            lines.append("")
            lines.append("Diagram capped at 80 modules. Full inventory and edges are in `repo-map.json`.")
    else:
        lines.append("No tracked Python modules under `src/` or `tests/` were found.")
    lines += ["", "## Limits", ""]
    lines.extend(f"- {item}" for item in data["limitations"])
    lines += ["", "Generated locally by `bloomforce-map`. Review source files and Git history before drawing conclusions.", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a local, read-only repository map.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Git repository root (default: current directory)")
    parser.add_argument("--output", type=Path, default=Path(".bloomforce-map"), help="Output directory (default: .bloomforce-map)")
    args = parser.parse_args()
    root = args.root.resolve()
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True, capture_output=True,
    )
    tracked = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    data = build_map(root, (item for item in tracked if item))
    output = args.output if args.output.is_absolute() else root / args.output
    output.mkdir(parents=True, exist_ok=True)
    (output / "repo-map.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (output / "repo-map.md").write_text(render_markdown(data), encoding="utf-8")
    print(f"Mapped {len(data['files'])} tracked files and {len(data['modules'])} Python modules.")
    print(f"Reports: {output / 'repo-map.md'} and {output / 'repo-map.json'}")


if __name__ == "__main__":
    main()
