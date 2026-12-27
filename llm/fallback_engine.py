"""Tier-3 deterministic offline reasoning engine.

Works 100% offline with zero API keys, computing real AST/line diffs, behavioral
mismatch analysis, syntactically valid consolidated helper templates, and
unittest edge-case drafts matching Tier-1 JSON schemas exactly.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from security.egress import scan_ast_safety, scan_leftover_injection


def _choose_canonical_member(members: list[dict[str, Any]]) -> dict[str, Any]:
    """Select the safest, most explicit member function as refactoring baseline."""
    def _score(m: dict[str, Any]) -> tuple[int, int, int, str]:
        features = m.get("ast_features", {})
        broad_count = len(features.get("broad_excepts", []))
        raise_count = len(features.get("raise_stmts", []))
        inj_penalty = 1 if scan_leftover_injection(m.get("source_masked", "")) else 0
        has_defaults = 0 if m.get("defaults_count", 0) > 0 else 1
        return (inj_penalty, broad_count, -raise_count + has_defaults, str(m.get("name", "")))

    return sorted(members, key=_score)[0]


def _clean_source_lines(source: str) -> str:
    """Drop comments containing suspicious/injection text and blank excess whitespace."""
    cleaned: list[str] = []
    for line in source.splitlines():
        if line.lstrip().startswith("#") and scan_leftover_injection(line):
            continue
        cleaned.append(line)
    return "\n".join(cleaned)


def _strip_broad_try(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
    """Unwrap broad try/except Exception: pass blocks so the draft fails loudly."""
    new_body: list[ast.stmt] = []
    for stmt in fn_node.body:
        if isinstance(stmt, ast.Try):
            has_broad = any(
                (h.type is None)
                or (isinstance(h.type, ast.Name) and h.type.id in {"Exception", "BaseException"})
                for h in stmt.handlers
            )
            if has_broad and stmt.body:
                new_body.extend(stmt.body)
                continue
        new_body.append(stmt)
    return new_body


def _build_helper_code(
    canonical_name: str,
    baseline: dict[str, Any],
    members: list[dict[str, Any]],
    differences: list[str],
    verifier_feedback: list[dict[str, Any]] | None = None,
) -> str:
    """Synthesize a clean, AST-parseable consolidated Python helper function."""
    cleaned_src = _clean_source_lines(str(baseline.get("source_masked", "")))
    replaced_names = sorted({str(m.get("name", "")) for m in members if m.get("name")})

    try:
        mod = ast.parse(cleaned_src)
        fn = next(
            (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))),
            None,
        )
    except SyntaxError:
        fn = None

    args_list: list[str] = list(baseline.get("args", []))
    defaults_count = int(baseline.get("defaults_count", 0))
    doc_lines = [
        f"Consolidated helper replacing: {', '.join(replaced_names)}.",
        "",
        "Generated offline by CopyTwin (DRAFT — verify boundary rules before merging).",
    ]
    if differences:
        doc_lines.append("")
        doc_lines.append("Resolved divergences to review:")
        triple_dq = chr(34) * 3
        triple_sq = chr(39) * 3
        for diff_item in differences[:6]:
            safe_line = diff_item.replace(triple_dq, triple_sq).strip()
            doc_lines.append(f"- {safe_line}")

    if fn is not None:
        fn.name = canonical_name
        body_stmts = _strip_broad_try(fn)
        if (
            body_stmts
            and isinstance(body_stmts[0], ast.Expr)
            and isinstance(body_stmts[0].value, ast.Constant)
            and isinstance(body_stmts[0].value.value, str)
        ):
            body_stmts = body_stmts[1:]

        has_none_guard = any(
            isinstance(n, ast.Compare)
            and any(isinstance(op, (ast.Is, ast.IsNot)) for op in n.ops)
            for n in body_stmts
        )
        required_args = [
            a.arg for a in fn.args.args[: max(0, len(fn.args.args) - len(fn.args.defaults))]
        ]
        guard_stmts: list[ast.stmt] = []
        if not has_none_guard and required_args:
            for req in required_args[:3]:
                guard_src = (
                    f"if {req} is None:\n"
                    f"    raise ValueError('{req} must not be None')"
                )
                guard_stmts.extend(ast.parse(guard_src).body)

        if verifier_feedback:
            codes = {str(item.get("code", "")) for item in verifier_feedback}
            if "E_CALLER_SIG_MISMATCH" in codes and fn.args.vararg is None:
                extra_defaults = len(fn.args.args) - len(fn.args.defaults)
                if extra_defaults > 1:
                    fn.args.defaults.insert(0, ast.Constant(value=None))

        doc_node = ast.Expr(value=ast.Constant(value="\n".join(doc_lines)))
        fn.body = [doc_node] + guard_stmts + body_stmts

        code = ast.unparse(fn)
        if not scan_ast_safety(code) and not scan_leftover_injection(code):
            header = (
                "# DRAFT ONLY — Review before replacing existing functions.\n"
                "# Source baseline: "
                + f"{baseline.get('file_path', 'unknown')}:{baseline.get('name', canonical_name)}\n\n"
            )
            return header + code + "\n"

    sig_parts: list[str] = []
    req_count = max(0, len(args_list) - defaults_count)
    for idx, arg_name in enumerate(args_list):
        safe_arg = re.sub(r"[^a-zA-Z0-9_]", "_", arg_name) or f"arg_{idx}"
        if idx >= req_count:
            sig_parts.append(f"{safe_arg}=None")
        else:
            sig_parts.append(safe_arg)
    signature = ", ".join(sig_parts)
    guards = "\n".join(
        f"    if {re.sub(r'[^a-zA-Z0-9_]', '_', a) or 'arg'} is None:\n"
        f"        raise ValueError('{a} must not be None')"
        for a in args_list[:req_count][:3]
    )
    if not guards:
        guards = "    # Validate inputs explicitly here."

    docstring_block = "\n    ".join(doc_lines)
    return (
        "# DRAFT ONLY — Review before replacing existing functions.\n\n"
        f"def {canonical_name}({signature}):\n"
        f'    """{docstring_block}\n    """\n'
        f"{guards}\n"
        "    raise NotImplementedError('Fill in verified business logic after human review')\n"
    )


def _build_unittest_draft(
    helper_name: str,
    baseline: dict[str, Any],
) -> str:
    """Draft a syntactically valid unittest.TestCase covering happy path and edge cases."""
    args_list: list[str] = list(baseline.get("args", []))
    defaults_count = int(baseline.get("defaults_count", 0))
    req_count = max(0, len(args_list) - defaults_count)

    happy_args: list[str] = []
    for arg in args_list[:req_count]:
        low = arg.lower()
        if any(k in low for k in ("price", "amount", "cost", "total", "rate")):
            happy_args.append("50.0")
        elif any(k in low for k in ("qty", "quantity", "count", "num")):
            happy_args.append("3")
        elif any(k in low for k in ("discount", "pct", "percent", "tax")):
            happy_args.append("10.0")
        elif any(k in low for k in ("flag", "vip", "is_", "enabled", "preferred")):
            happy_args.append("False")
        elif any(k in low for k in ("name", "text", "label", "code")):
            happy_args.append("'sample'")
        else:
            happy_args.append("10")

    if not happy_args and args_list:
        happy_args = ["10"]

    happy_call = ", ".join(happy_args)
    none_args = ", ".join(["None"] * max(1, req_count)) if req_count else ""
    empty_args = ", ".join(["''"] * max(1, req_count)) if req_count else ""
    zero_args = ", ".join(["0"] * max(1, req_count)) if req_count else ""
    neg_args = ", ".join(["-1"] * max(1, req_count)) if req_count else ""

    optional_test = ""
    if defaults_count >= 1:
        opt_args = ", ".join(happy_args + ["True"])
        optional_test = (
            "\n"
            "    def test_happy_path_with_optional_flag(self) -> None:\n"
            f"        result = target_helper({opt_args})\n"
            "        self.assertIsNotNone(result)\n"
        )

    class_name = "Test" + "".join(part.capitalize() for part in helper_name.split("_") if part)
    if not class_name.isidentifier():
        class_name = "TestConsolidatedHelper"

    return (
        '"""EdgeHunt Draft Tests (SAVED AS .py.txt — NEVER AUTO-EXECUTED).\n\n'
        f"Before running manually, replace `target_helper` with an import of `{helper_name}`.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        "import unittest\n\n\n"
        "def target_helper(*args, **kwargs):\n"
        f'    """Placeholder binding for manual review — import {helper_name} here."""\n'
        f"    raise NotImplementedError('Wire import for {helper_name} before running tests')\n\n\n"
        f"class {class_name}(unittest.TestCase):\n"
        "    def test_happy_path(self) -> None:\n"
        f"        result = target_helper({happy_call})\n"
        "        self.assertIsNotNone(result)\n"
        f"{optional_test}\n"
        "    def test_edge_none_input(self) -> None:\n"
        "        with self.assertRaises((TypeError, ValueError)):\n"
        f"            target_helper({none_args})\n\n"
        "    def test_edge_empty_input(self) -> None:\n"
        "        with self.assertRaises((TypeError, ValueError)):\n"
        f"            target_helper({empty_args})\n\n"
        "    def test_edge_zero_input(self) -> None:\n"
        "        try:\n"
        f"            result = target_helper({zero_args})\n"
        "        except ValueError:\n"
        "            return\n"
        "        self.assertIsNotNone(result)\n\n"
        "    def test_edge_negative_input(self) -> None:\n"
        "        with self.assertRaises((TypeError, ValueError)):\n"
        f"            target_helper({neg_args})\n\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    )


def run_offline_reasoning(stage: str, context: dict[str, Any]) -> dict[str, Any]:
    """Deterministic Tier-3 reasoning matching Tier-1 JSON schemas exactly."""
    if stage == "triage":
        cluster_id = str(context["cluster_id"])
        clone_types = list(context.get("clone_types", []))
        min_sim = float(context.get("min_similarity", 1.0))
        members = list(context.get("members", []))
        diffs = list(context.get("diffs", []))
        injection_count = int(context.get("injection_alerts_count", 0))

        differences: list[str] = []
        has_high_risk = False
        has_medium_risk = False

        for d in diffs:
            for item in d.get("flipped_operators", []):
                differences.append(f"Flipped operator: {item}")
                has_high_risk = True
            for item in d.get("broad_excepts", []):
                differences.append(f"Broad/swallowed exception: {item}")
                has_high_risk = True
            for item in d.get("missing_checks", []):
                differences.append(f"Missing guard/check: {item}")
                has_high_risk = True
            for item in d.get("altered_returns", []):
                differences.append(f"Altered return: {item}")
                has_medium_risk = True

        unique_diffs: list[str] = list(dict.fromkeys(differences))
        baseline = _choose_canonical_member(members) if members else {"name": "consolidated_helper"}
        canonical_name = str(baseline.get("name", "consolidated_helper"))

        if has_high_risk or injection_count > 0:
            risk_level = "HIGH"
        elif has_medium_risk or "Type-3" in clone_types:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        clone_label = "/".join(clone_types) if clone_types else "Type-3"
        summary = (
            f"{len(members)} duplicate functions ({clone_label}, min similarity {min_sim:.2f}). "
            f"Detected {len(unique_diffs)} behavioral divergence(s) and {injection_count} prompt-injection alert(s)."
        )
        recommendation = (
            f"Consolidate into '{canonical_name}' using strict validation without broad/swallowed exceptions; "
            "confirm boundary operator semantics (e.g., > vs >=) with repository owners before migrating callers."
        )
        return {
            "cluster_id": cluster_id,
            "clone_classification": clone_label,
            "risk_level": risk_level,
            "behavioral_summary": summary,
            "differences": unique_diffs[:20],
            "recommendation": recommendation,
            "canonical_name": canonical_name,
            "injection_alerts_count": injection_count,
        }

    if stage == "draft":
        cluster_id = str(context["cluster_id"])
        members = list(context.get("members", []))
        canonical_name = str(context.get("canonical_name", "consolidated_helper"))
        differences = list(context.get("differences", []))
        doc_refs = list(context.get("doc_refs", []))
        verifier_feedback = context.get("verifier_feedback")

        baseline = _choose_canonical_member(members) if members else {"name": canonical_name, "args": []}
        helper_code = _build_helper_code(
            canonical_name=canonical_name,
            baseline=baseline,
            members=members,
            differences=differences,
            verifier_feedback=verifier_feedback,
        )
        test_code = _build_unittest_draft(helper_name=canonical_name, baseline=baseline)

        doc_updates: list[str] = []
        seen_updates: set[str] = set()
        for ref in doc_refs:
            sym = str(ref.get("symbol", ""))
            if sym and sym != canonical_name:
                msg = (
                    f"{ref.get('file_path', 'doc')}:L{ref.get('line', 0)} ({ref.get('source_kind', 'doc')}): "
                    f"replace stale reference '{sym}' with '{canonical_name}'."
                )
                if msg not in seen_updates:
                    seen_updates.add(msg)
                    doc_updates.append(msg)

        if not doc_updates:
            doc_updates.append(f"No stale doc references require updating for '{canonical_name}'.")

        return {
            "cluster_id": cluster_id,
            "helper_name": canonical_name,
            "helper_code": helper_code,
            "test_code": test_code,
            "doc_updates": doc_updates,
            "attempt": int(context.get("attempt", 0)),
        }

    raise ValueError(f"unsupported offline stage: {stage}")