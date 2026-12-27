"""VerifierAgent (Evaluator-Optimizer): static AST verification with fail-closed gate."""

from __future__ import annotations

import ast
from typing import Any

from schemas import AgentEnvelope
from security.audit import AuditLogger
from security.egress import rescan_secrets, scan_ast_safety, scan_leftover_injection
from security.ingress import SecretVault
from security.policy_gate import PolicyGate


ROLE = "verifier_agent"


def _check_caller_compatibility(
    helper_code: str,
    helper_name: str,
    callers: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Verify static caller argument counts fit the drafted helper signature."""
    issues: list[dict[str, Any]] = []
    try:
        tree = ast.parse(helper_code)
    except SyntaxError:
        return issues

    fn_node = next(
        (
            n for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == helper_name
        ),
        None,
    )
    if fn_node is None:
        issues.append(
            {
                "code": "E_MISSING_HELPER_DEF",
                "target": "helper_code",
                "message": f"drafted helper '{helper_name}' definition not found",
            }
        )
        return issues

    pos_args = fn_node.args.posonlyargs + fn_node.args.args
    total_pos = len(pos_args)
    defaults_count = len(fn_node.args.defaults)
    min_required = max(0, total_pos - defaults_count)
    has_vararg = fn_node.args.vararg is not None
    has_kwarg = fn_node.args.kwarg is not None
    allowed_kw = {a.arg for a in fn_node.args.args + fn_node.args.kwonlyargs}

    for caller in callers:
        pos_count = int(caller.get("arg_count", 0))
        kw_names = list(caller.get("kwarg_names", []))
        total_supplied = pos_count + len(kw_names)
        loc = f"{caller.get('caller_file', '?')}:L{caller.get('caller_line', '?')}"

        if not has_vararg and total_supplied > total_pos and not has_kwarg:
            issues.append(
                {
                    "code": "E_CALLER_SIG_MISMATCH",
                    "target": loc,
                    "message": f"caller passes {total_supplied} args, helper accepts at most {total_pos}",
                }
            )
        elif total_supplied < min_required:
            issues.append(
                {
                    "code": "E_CALLER_SIG_MISMATCH",
                    "target": loc,
                    "message": f"caller passes {total_supplied} args, helper requires at least {min_required}",
                }
            )
        if not has_kwarg:
            unknown_kw = [k for k in kw_names if k not in allowed_kw]
            if unknown_kw:
                issues.append(
                    {
                        "code": "E_CALLER_SIG_MISMATCH",
                        "target": loc,
                        "message": f"caller uses renamed keyword arg(s) {unknown_kw} not in helper signature",
                    }
                )
    return issues


def run_verifier(
    *,
    draft_envelope: AgentEnvelope,
    callers: list[dict[str, Any]],
    vault: SecretVault,
    policy: PolicyGate,
    audit: AuditLogger,
    max_retries: int = 1,
) -> AgentEnvelope:
    """Validate drafted helper and unittest drafts without executing them."""
    draft = policy.verify_envelope(draft_envelope, expected_recipient=ROLE, expected_stage="draft")

    cluster_id = str(draft["cluster_id"])
    helper_name = str(draft["helper_name"])
    helper_code = str(draft["helper_code"])
    test_code = str(draft["test_code"])
    attempt = int(draft["attempt"])

    issues: list[dict[str, Any]] = []

    for label, src in (("helper_code", helper_code), ("test_code", test_code)):
        # 1. Syntax check via ast.parse() (zero execution)
        try:
            ast.parse(src)
        except SyntaxError as exc:
            issues.append(
                {
                    "code": "E_SYNTAX",
                    "target": label,
                    "message": f"SyntaxError at line {exc.lineno}: {exc.msg}",
                }
            )
            continue

        # 2. Unsafe AST import/call banlist
        for hit in scan_ast_safety(src):
            issues.append(
                {
                    "code": "E_UNSAFE_AST",
                    "target": label,
                    "message": hit,
                }
            )

        # 3. Secret leak re-scan
        for leak in rescan_secrets(src, vault=vault):
            issues.append(
                {
                    "code": "E_SECRET_LEAK",
                    "target": label,
                    "message": f"detected unmasked secret pattern: {leak}",
                }
            )

        # 4. Leftover prompt-injection commands
        for inj in scan_leftover_injection(src):
            issues.append(
                {
                    "code": "E_INJECTION_LEFTOVER",
                    "target": label,
                    "message": f"leftover injection signature matched: {inj}",
                }
            )

    # 5. Caller parameter compatibility
    issues.extend(_check_caller_compatibility(helper_code, helper_name, callers))

    passed = len(issues) == 0
    if passed:
        status = "VERIFIED"
    elif attempt < max_retries:
        status = "RETRY"
    else:
        status = "NEEDS_HUMAN_REVIEW"

    payload: dict[str, Any] = {
        "cluster_id": cluster_id,
        "passed": passed,
        "status": status,
        "issues": issues,
        "checked_callers": len(callers),
        "attempt": attempt,
    }

    audit.log(
        "agent_verifier_completed",
        ROLE,
        {
            "cluster_id": cluster_id,
            "status": status,
            "attempt": attempt,
            "issue_codes": [i["code"] for i in issues],
        },
    )

    return policy.sign_envelope(
        sender=ROLE,
        recipient="orchestrator",
        stage="verify",
        payload=payload,
    )