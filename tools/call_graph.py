"""BlastCheck static AST call graph + DeadCodeMap unused symbol analyzer."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from schemas import CallerRecord, DeadCodeRecord


_DYNAMIC_CALL_FUNCS: frozenset[str] = frozenset(
    {"getattr", "setattr", "delattr", "globals", "locals", "vars", "__import__"}
)


def _resolve_relative_module(current_file: str, module: str | None, level: int) -> str:
    """Resolve a relative import against current_file's POSIX path."""
    if level == 0:
        return module or ""
    parts = list(Path(current_file).with_suffix("").parts[:-1])
    up = level - 1
    if up > 0:
        parts = parts[:-up] if up <= len(parts) else []
    if module:
        parts.extend(module.split("."))
    return ".".join(parts)


def _extract_module_imports(
    tree: ast.Module,
    file_path: str,
) -> tuple[dict[str, tuple[str, str]], list[tuple[str, int, str, bool]]]:
    """Return import binding map and raw import records.

    import_map[local_name] = (resolved_module, original_symbol_or_star)
    import_list entries = (local_name, lineno, import_desc, in_type_checking)
    """
    import_map: dict[str, tuple[str, str]] = {}
    import_list: list[tuple[str, int, str, bool]] = []

    type_checking_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            test = node.test
            is_tc = (
                (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING")
                or (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")
            )
            if is_tc:
                for sub in node.body:
                    for desc in ast.walk(sub):
                        type_checking_nodes.add(id(desc))

    for node in ast.walk(tree):
        in_tc = id(node) in type_checking_nodes
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                import_map[local] = (alias.name, "")
                import_list.append((local, node.lineno, f"import {alias.name}", in_tc))
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            resolved_mod = _resolve_relative_module(file_path, node.module, node.level)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                import_map[local] = (resolved_mod, alias.name)
                desc = f"from {resolved_mod or '.'} import {alias.name}"
                import_list.append((local, node.lineno, desc, in_tc))

    return import_map, import_list


def _extract_exported_names(tree: ast.Module) -> set[str]:
    exported: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                exported.add(elt.value)
    return exported


def _collect_dynamic_caveats(tree: ast.Module, file_path: str) -> list[str]:
    caveats: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC_CALL_FUNCS:
                caveats.append(
                    f"{file_path}:L{node.lineno} calls {node.func.id}() — needs manual check"
                )
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                caveats.append(
                    f"{file_path}:L{node.lineno} calls import_module() — needs manual check"
                )
    return caveats


def build_call_graph(
    parsed_modules: dict[str, tuple[ast.Module, str]],
) -> tuple[list[CallerRecord], dict[str, list[tuple[str, int, str, bool]]], list[str]]:
    """Build static AST call graph with import resolution across all parsed modules.

    Returns (all_calls, module_imports, dynamic_caveats).
    """
    all_calls: list[CallerRecord] = []
    module_imports: dict[str, list[tuple[str, int, str, bool]]] = {}
    dynamic_caveats: list[str] = []

    for file_path, (tree, _masked_src) in sorted(parsed_modules.items()):
        import_map, import_list = _extract_module_imports(tree, file_path)
        module_imports[file_path] = import_list
        dynamic_caveats.extend(_collect_dynamic_caveats(tree, file_path))

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            arg_count = len(node.args)
            kwarg_names = [kw.arg for kw in node.keywords if kw.arg is not None]
            try:
                call_expr = ast.unparse(node)
            except Exception:
                call_expr = f"<call@L{node.lineno}>"

            target_func = ""
            resolved_mod = ""

            if isinstance(node.func, ast.Name):
                local = node.func.id
                if local in import_map:
                    mod, orig_sym = import_map[local]
                    target_func = orig_sym or local
                    resolved_mod = mod
                else:
                    target_func = local
                    resolved_mod = Path(file_path).stem
            elif isinstance(node.func, ast.Attribute):
                target_func = node.func.attr
                if isinstance(node.func.value, ast.Name):
                    obj_name = node.func.value.id
                    if obj_name in import_map:
                        mod, orig_sym = import_map[obj_name]
                        resolved_mod = f"{mod}.{orig_sym}" if orig_sym else mod
                    else:
                        resolved_mod = obj_name

            if target_func:
                all_calls.append(
                    CallerRecord(
                        target_func=target_func,
                        caller_file=file_path,
                        caller_line=node.lineno,
                        call_expr=call_expr[:160],
                        arg_count=arg_count,
                        kwarg_names=kwarg_names,
                        resolved_module=resolved_mod,
                    )
                )

    return all_calls, module_imports, dynamic_caveats


def get_callers(
    target_names: set[str],
    all_calls: list[CallerRecord],
    exclude_defs: set[tuple[str, str]] | None = None,
) -> list[CallerRecord]:
    """Return every static call matching any symbol name in target_names."""
    matched: list[CallerRecord] = []
    for rec in all_calls:
        if rec.target_func in target_names:
            matched.append(rec)
    return matched


def find_dead_code(
    parsed_modules: dict[str, tuple[ast.Module, str]],
    module_imports: dict[str, list[tuple[str, int, str, bool]]],
    duplicate_symbols: list[tuple[str, str, int]],
    all_calls: list[CallerRecord],
    dynamic_caveats: list[str],
) -> list[DeadCodeRecord]:
    """Identify unused imports and unreferenced duplicate symbols with dynamic caveats."""
    findings: list[DeadCodeRecord] = []
    has_repo_dynamic = bool(dynamic_caveats)

    # 1. Unused imports per module
    for file_path, (tree, _masked_src) in sorted(parsed_modules.items()):
        used_names: set[str] = set()
        exported = _extract_exported_names(tree)
        file_has_dynamic = any(c.startswith(f"{file_path}:") for c in dynamic_caveats)

        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used_names.add(node.id)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                # Keep names referenced in string forward-refs only if exact identifier match
                pass

        for local_name, lineno, desc, in_tc in module_imports.get(file_path, []):
            if local_name in used_names or local_name in exported or local_name.startswith("_"):
                continue
            needs_manual = in_tc or file_has_dynamic
            reason = f"Unused import ({desc})"
            if in_tc:
                reason += " — inside TYPE_CHECKING block; needs manual check"
            elif file_has_dynamic:
                reason += " — module uses dynamic lookup; needs manual check"
            findings.append(
                DeadCodeRecord(
                    symbol=local_name,
                    file_path=file_path,
                    lineno=lineno,
                    kind="unused_import",
                    needs_manual_check=needs_manual,
                    reason=reason,
                )
            )

    # 2. Unreferenced duplicate symbols
    called_counts: dict[str, int] = {}
    for call in all_calls:
        called_counts[call.target_func] = called_counts.get(call.target_func, 0) + 1

    seen_dup: set[tuple[str, str]] = set()
    for sym_name, file_path, lineno in duplicate_symbols:
        key = (sym_name, file_path)
        if key in seen_dup:
            continue
        seen_dup.add(key)
        if called_counts.get(sym_name, 0) == 0:
            needs_manual = has_repo_dynamic
            reason = "No static callers found in repository"
            if has_repo_dynamic:
                reason += " — dynamic call (e.g. getattr) exists in repo; needs manual check"
            findings.append(
                DeadCodeRecord(
                    symbol=sym_name,
                    file_path=file_path,
                    lineno=lineno,
                    kind="unreferenced_duplicate",
                    needs_manual_check=needs_manual,
                    reason=reason,
                )
            )

    return findings