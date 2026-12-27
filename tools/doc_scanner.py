"""DocTruth (Lite): scan README.md/markdown docs and docstrings for stale symbol references."""

from __future__ import annotations

import ast
from pathlib import Path
import re

from schemas import DocRefRecord
from security.ingress import IngressError, IngressGuard


def scan_doc_references(
    repo_root: Path,
    parsed_modules: dict[str, tuple[ast.Module, str]],
    target_names: set[str],
    ingress: IngressGuard,
) -> list[DocRefRecord]:
    """Find references to duplicate function names across markdown docs and docstrings."""
    if not target_names:
        return []

    patterns = {
        name: re.compile(rf"\b{re.escape(name)}\b")
        for name in sorted(target_names)
    }
    records: list[DocRefRecord] = []

    # 1. Markdown docs inside repo_root (top-level README.md & *.md, ignoring suggestions/)
    root_resolved = repo_root.resolve()
    md_files = sorted(root_resolved.glob("*.md"))
    for md_path in md_files:
        try:
            _resolved, masked_text, _fhash, _secrets, _inj = ingress.read_safe_file(
                root_resolved, md_path
            )
        except IngressError:
            continue
        rel = md_path.relative_to(root_resolved).as_posix()
        for line_no, line in enumerate(masked_text.splitlines(), start=1):
            for name, pat in patterns.items():
                if pat.search(line):
                    records.append(
                        DocRefRecord(
                            file_path=rel,
                            line=line_no,
                            symbol=name,
                            context=line.strip()[:180],
                            source_kind="markdown",
                        )
                    )

    # 2. Module, class, and function docstrings in parsed Python files
    for rel_path, (tree, _masked_src) in sorted(parsed_modules.items()):
        doc_nodes: list[tuple[str, int]] = []
        mod_doc = ast.get_docstring(tree, clean=False)
        if mod_doc:
            doc_nodes.append((mod_doc, 1))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc:
                    doc_nodes.append((doc, node.lineno))

        for doc_text, start_line in doc_nodes:
            for offset, line in enumerate(doc_text.splitlines()):
                for name, pat in patterns.items():
                    if pat.search(line):
                        records.append(
                            DocRefRecord(
                                file_path=rel_path,
                                line=start_line + offset,
                                symbol=name,
                                context=line.strip()[:180],
                                source_kind="docstring",
                            )
                        )

    return records