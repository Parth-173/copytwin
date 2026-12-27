"""CopyTwin core AST scanner: normalization, Type-1/2/3 clone detection, behavioral diffs."""

from __future__ import annotations

import ast
import difflib
import hashlib
from typing import Any

from schemas import BehavioralDiff, FunctionRecord, TwinCluster, TwinPair


_SAFE_BUILTINS: frozenset[str] = frozenset(
    {
        "abs", "all", "any", "bool", "dict", "enumerate", "float", "int",
        "isinstance", "len", "list", "max", "min", "range", "round", "set",
        "sorted", "str", "sum", "tuple", "zip",
        "Exception", "ValueError", "TypeError", "KeyError", "ZeroDivisionError",
        "RuntimeError", "IndexError",
    }
)


def _const_type_token(value: Any) -> str:
    # Check bool before int because bool subclasses int in Python.
    if isinstance(value, bool):
        return "CONST_BOOL"
    if value is None:
        return "CONST_NONE"
    if isinstance(value, int):
        return "CONST_INT"
    if isinstance(value, float):
        return "CONST_FLOAT"
    if isinstance(value, bytes):
        return "CONST_BYTES"
    if isinstance(value, str):
        return "CONST_STR"
    return "CONST_OTHER"


def _strip_docstring_body(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _normalize_function_tokens(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    alpha_rename: bool,
) -> list[str]:
    """Produce a deterministic structural token sequence from a function AST.

    When alpha_rename=False (Type-1): strips formatting/comments/docstrings/annotations
    while preserving exact identifier names and literal values.
    When alpha_rename=True (Type-2/3): renames identifiers to VAR_N and literals to
    CONST_TYPE.
    """
    var_map: dict[str, str] = {}
    tokens: list[str] = []

    def _map_id(name: str) -> str:
        if not alpha_rename:
            return f"ID:{name}"
        if name in _SAFE_BUILTINS:
            return f"BI:{name}"
        mapped = var_map.get(name)
        if mapped is None:
            mapped = f"VAR_{len(var_map) + 1}"
            var_map[name] = mapped
        return mapped

    def _visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            tokens.append("ASYNC_DEF" if isinstance(node, ast.AsyncFunctionDef) else "DEF")
            tokens.append("FUNC_NAME" if alpha_rename else f"FN:{node.name}")
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                tokens.append(f"ARG:{_map_id(arg.arg)}")
            if node.args.vararg:
                tokens.append(f"VARARG:{_map_id(node.args.vararg.arg)}")
            if node.args.kwarg:
                tokens.append(f"KWARG:{_map_id(node.args.kwarg.arg)}")
            for default in node.args.defaults:
                tokens.append("DEFAULT")
                _visit(default)
            for stmt in _strip_docstring_body(node.body):
                _visit(stmt)
            tokens.append("END_DEF")
            return

        if isinstance(node, ast.Name):
            tokens.append(_map_id(node.id))
            return

        if isinstance(node, ast.Constant):
            if alpha_rename:
                tokens.append(_const_type_token(node.value))
            else:
                tokens.append(f"LIT:{type(node.value).__name__}:{node.value!r}")
            return

        if isinstance(node, ast.Compare):
            tokens.append("COMPARE")
            _visit(node.left)
            for op, comp in zip(node.ops, node.comparators):
                tokens.append(f"OP:{type(op).__name__}")
                _visit(comp)
            return

        if isinstance(node, ast.BinOp):
            tokens.append(f"BINOP:{type(node.op).__name__}")
            _visit(node.left)
            _visit(node.right)
            return

        if isinstance(node, ast.UnaryOp):
            tokens.append(f"UNARY:{type(node.op).__name__}")
            _visit(node.operand)
            return

        if isinstance(node, ast.BoolOp):
            tokens.append(f"BOOLOP:{type(node.op).__name__}")
            for val in node.values:
                _visit(val)
            return

        if isinstance(node, ast.Attribute):
            tokens.append("ATTR")
            _visit(node.value)
            tokens.append(f"FIELD:{node.attr}")
            return

        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                tokens.append("EXCEPT:BARE")
            elif isinstance(node.type, ast.Name):
                tokens.append(f"EXCEPT:{node.type.id}")
            else:
                tokens.append("EXCEPT:TYPED")
            for stmt in node.body:
                _visit(stmt)
            return

        if isinstance(node, ast.Call):
            tokens.append("CALL")
            _visit(node.func)
            for arg in node.args:
                _visit(arg)
            for kw in node.keywords:
                tokens.append(f"KW:{kw.arg or '**'}")
                _visit(kw.value)
            return

        if isinstance(node, (ast.Load, ast.Store, ast.Del)):
            return

        # Skip type annotations on variable assignments so typed/untyped clones align.
        if isinstance(node, ast.AnnAssign):
            tokens.append("ASSIGN")
            _visit(node.target)
            if node.value is not None:
                _visit(node.value)
            return

        tokens.append(type(node).__name__.upper())
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(fn_node)
    return tokens


def _extract_ast_features(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Capture behavioral signatures used to pinpoint subtle twin mismatches."""
    comp_ops: list[str] = []
    comp_contexts: list[str] = []
    raise_stmts: list[str] = []
    return_exprs: list[str] = []
    broad_excepts: list[str] = []
    if_conditions: list[str] = []

    for node in ast.walk(fn_node):
        if isinstance(node, ast.Compare):
            ops = [type(op).__name__ for op in node.ops]
            comp_ops.extend(ops)
            try:
                comp_contexts.append(f"L{node.lineno}:{ast.unparse(node)}")
            except Exception:
                comp_contexts.append(f"L{node.lineno}:{'/'.join(ops)}")
        elif isinstance(node, ast.If):
            try:
                if_conditions.append(ast.unparse(node.test))
            except Exception:
                if_conditions.append(f"if@L{node.lineno}")
        elif isinstance(node, ast.Raise):
            if node.exc is None:
                raise_stmts.append("raise")
            else:
                try:
                    raise_stmts.append(f"raise {ast.unparse(node.exc)}")
                except Exception:
                    raise_stmts.append("raise <expr>")
        elif isinstance(node, ast.Return):
            if node.value is None:
                return_exprs.append("return None")
            else:
                try:
                    return_exprs.append(f"return {ast.unparse(node.value)}")
                except Exception:
                    return_exprs.append("return <expr>")
        elif isinstance(node, ast.ExceptHandler):
            exc_name = "bare except"
            if isinstance(node.type, ast.Name):
                exc_name = f"except {node.type.id}"
            elif node.type is not None:
                exc_name = f"except {ast.unparse(node.type)}"
            is_broad = node.type is None or exc_name in {"except Exception", "except BaseException"}
            body_nodes = node.body
            swallowed = (
                len(body_nodes) == 1
                and (
                    isinstance(body_nodes[0], ast.Pass)
                    or (
                        isinstance(body_nodes[0], ast.Expr)
                        and isinstance(body_nodes[0].value, ast.Constant)
                        and body_nodes[0].value.value is Ellipsis
                    )
                    or (
                        isinstance(body_nodes[0], ast.Return)
                        and (
                            body_nodes[0].value is None
                            or (
                                isinstance(body_nodes[0].value, ast.Constant)
                                and body_nodes[0].value.value in (None, 0, 0.0, "")
                            )
                        )
                    )
                )
            )
            if is_broad or swallowed:
                detail = "swallowed (pass/empty return)" if swallowed else "broad catch"
                broad_excepts.append(f"L{node.lineno}: {exc_name} [{detail}]")

    return {
        "comp_ops": comp_ops,
        "comp_contexts": comp_contexts,
        "if_conditions": if_conditions,
        "raise_stmts": raise_stmts,
        "return_exprs": return_exprs,
        "broad_excepts": broad_excepts,
        "try_count": sum(1 for n in ast.walk(fn_node) if isinstance(n, ast.Try)),
    }


def extract_functions(
    tree: ast.Module,
    masked_source: str,
    file_path: str,
    file_hash: str,
) -> list[FunctionRecord]:
    """Extract normalized FunctionRecord objects for top-level and method functions."""
    lines = masked_source.splitlines()
    records: list[FunctionRecord] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = max(1, node.lineno)
        end = max(start, getattr(node, "end_lineno", start) or start)
        snippet = "\n".join(lines[start - 1 : end])

        t1_tokens = _normalize_function_tokens(node, alpha_rename=False)
        t2_tokens = _normalize_function_tokens(node, alpha_rename=True)

        # Skip ultra-trivial stubs (e.g., `def f(): pass`).
        if len(t2_tokens) < 6:
            continue

        t1_sig = hashlib.sha256("|".join(t1_tokens).encode("utf-8")).hexdigest()
        t2_sig = hashlib.sha256("|".join(t2_tokens).encode("utf-8")).hexdigest()
        args = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
        doc = ast.get_docstring(node) or ""

        records.append(
            FunctionRecord(
                func_id=f"{file_path}:{node.name}@L{start}",
                name=node.name,
                file_path=file_path,
                lineno=start,
                end_lineno=end,
                args=args,
                defaults_count=len(node.args.defaults),
                has_vararg=node.args.vararg is not None,
                has_kwarg=node.args.kwarg is not None,
                docstring=doc,
                source_masked=snippet,
                raw_hash=file_hash,
                type1_sig=t1_sig,
                type2_sig=t2_sig,
                token_seq=t2_tokens,
                ast_features=_extract_ast_features(node),
            )
        )

    return records


def compute_behavioral_diff(func_a: FunctionRecord, func_b: FunctionRecord) -> BehavioralDiff:
    """Detect concrete behavioral divergences between two twin functions."""
    fa = func_a.ast_features
    fb = func_b.ast_features

    # 1. Flipped / mismatched comparison operators
    flipped: list[str] = []
    ops_a = fa.get("comp_ops", [])
    ops_b = fb.get("comp_ops", [])
    ctx_a = fa.get("comp_contexts", [])
    ctx_b = fb.get("comp_contexts", [])
    max_ops = max(len(ops_a), len(ops_b))
    for i in range(max_ops):
        oa = ops_a[i] if i < len(ops_a) else "<none>"
        ob = ops_b[i] if i < len(ops_b) else "<none>"
        if oa != ob:
            ca = ctx_a[i] if i < len(ctx_a) else ""
            cb = ctx_b[i] if i < len(ctx_b) else ""
            flipped.append(
                f"{func_a.name} ({oa} {ca}) vs {func_b.name} ({ob} {cb})".strip()
            )

    # 2. Missing checks / guard branches / raises
    missing_checks: list[str] = []
    if len(fa.get("if_conditions", [])) != len(fb.get("if_conditions", [])):
        missing_checks.append(
            f"If-branch count differs: {func_a.name}={len(fa.get('if_conditions', []))} "
            f"vs {func_b.name}={len(fb.get('if_conditions', []))}"
        )
    raises_a = fa.get("raise_stmts", [])
    raises_b = fb.get("raise_stmts", [])
    if len(raises_a) != len(raises_b):
        missing_checks.append(
            f"Validation raise mismatch: {func_a.name} has {len(raises_a)} raise(s), "
            f"{func_b.name} has {len(raises_b)} raise(s)"
        )
    elif raises_a != raises_b:
        missing_checks.append(f"Raise expressions differ: {raises_a} vs {raises_b}")

    # 3. Altered return expressions
    altered_returns: list[str] = []
    ret_a = fa.get("return_exprs", [])
    ret_b = fb.get("return_exprs", [])
    if len(ret_a) != len(ret_b):
        altered_returns.append(
            f"Return statement count differs: {func_a.name}={len(ret_a)} vs {func_b.name}={len(ret_b)}"
        )
    elif ret_a != ret_b and func_a.type2_sig != func_b.type2_sig:
        for idx, (ra, rb) in enumerate(zip(ret_a, ret_b), start=1):
            if ra != rb:
                altered_returns.append(f"Return #{idx}: {func_a.name} -> {ra} | {func_b.name} -> {rb}")

    # 4. Broad / swallowed exception handlers
    broad_excepts: list[str] = []
    for item in fa.get("broad_excepts", []):
        broad_excepts.append(f"{func_a.name} {item}")
    for item in fb.get("broad_excepts", []):
        broad_excepts.append(f"{func_b.name} {item}")

    # 5. Real unified diff on masked snippets
    diff_lines = list(
        difflib.unified_diff(
            func_a.source_masked.splitlines(),
            func_b.source_masked.splitlines(),
            fromfile=f"{func_a.file_path}:{func_a.name}",
            tofile=f"{func_b.file_path}:{func_b.name}",
            lineterm="",
        )
    )
    unified = "\n".join(diff_lines[:120])

    return BehavioralDiff(
        twin_a_id=func_a.func_id,
        twin_b_id=func_b.func_id,
        flipped_operators=flipped,
        missing_checks=missing_checks,
        altered_returns=altered_returns,
        broad_excepts=broad_excepts,
        unified_diff=unified,
    )


def detect_twins(
    functions: list[FunctionRecord],
    similarity_threshold: float = 0.75,
    min_tokens: int = 20,
) -> tuple[list[TwinPair], list[TwinCluster]]:
    """Detect Type-1, Type-2, and Type-3 duplicate function pairs and group into clusters."""
    candidates = [f for f in functions if len(f.token_seq) >= min_tokens]
    pairs: list[TwinPair] = []
    pair_idx = 0

    for i in range(len(candidates)):
        fa = candidates[i]
        for j in range(i + 1, len(candidates)):
            fb = candidates[j]
            if fa.type1_sig == fb.type1_sig:
                clone_type = "Type-1"
                sim = 1.0
            elif fa.type2_sig == fb.type2_sig:
                clone_type = "Type-2"
                sim = 1.0
            else:
                sim = difflib.SequenceMatcher(None, fa.token_seq, fb.token_seq).ratio()
                if sim < similarity_threshold:
                    continue
                clone_type = "Type-3"

            pair_idx += 1
            diff = compute_behavioral_diff(fa, fb)
            pairs.append(
                TwinPair(
                    pair_id=f"PAIR_{pair_idx}",
                    clone_type=clone_type,
                    similarity=sim,
                    func_a=fa,
                    func_b=fb,
                    behavioral_diff=diff,
                )
            )

    # Union-Find clustering
    parent: dict[str, str] = {}

    def _find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: str, b: str) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    by_id = {f.func_id: f for f in functions}
    for p in pairs:
        _union(p.func_a.func_id, p.func_b.func_id)

    groups: dict[str, list[FunctionRecord]] = {}
    for fid in parent:
        root = _find(fid)
        groups.setdefault(root, []).append(by_id[fid])

    clusters: list[TwinCluster] = []
    for idx, members in enumerate(
        sorted(groups.values(), key=lambda g: (sorted(m.func_id for m in g)[0])),
        start=1,
    ):
        members_sorted = sorted(members, key=lambda m: (m.file_path, m.lineno))
        member_ids = {m.func_id for m in members_sorted}
        rel_pairs = [
            p for p in pairs if p.func_a.func_id in member_ids and p.func_b.func_id in member_ids
        ]
        clone_types = sorted({p.clone_type for p in rel_pairs})
        min_sim = min((p.similarity for p in rel_pairs), default=1.0)
        diffs = [p.behavioral_diff for p in rel_pairs]
        clusters.append(
            TwinCluster(
                cluster_id=f"CLUSTER_{idx}",
                clone_types=clone_types,
                min_similarity=min_sim,
                members=members_sorted,
                diffs=diffs,
            )
        )

    return pairs, clusters