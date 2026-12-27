"""DraftAgent: produces 1 consolidated helper, unittest edge-case drafts, and DocTruth updates."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from llm.router import LLMRouter
from schemas import AgentEnvelope, TwinCluster
from security.audit import AuditLogger
from security.ingress import wrap_untrusted
from security.policy_gate import PolicyGate


ROLE = "draft_agent"

_SYSTEM_PROMPT = (
    "You are CopyTwin DraftAgent. Produce safe Python draft artifacts only — never import os, "
    "subprocess, shutil, builtins, pickle, socket, or importlib, and never call eval/exec/compile/"
    "__import__. Output strict JSON matching keys: cluster_id, helper_name, helper_code, test_code, "
    "doc_updates (list[str]), attempt (int)."
)


def run_draft(
    *,
    repo_id: str,
    cluster: TwinCluster,
    triage_payload: dict[str, Any],
    impact_envelope: AgentEnvelope | None,
    impact_payload: dict[str, Any] | None,
    router: LLMRouter,
    policy: PolicyGate,
    audit: AuditLogger,
    attempt: int = 0,
    verifier_feedback: list[dict[str, Any]] | None = None,
) -> tuple[AgentEnvelope, str]:
    """Execute DraftAgent (supports retry with structured verifier error codes)."""
    if impact_envelope is not None:
        verified_impact = policy.verify_envelope(
            impact_envelope, expected_recipient=ROLE, expected_stage="impact"
        )
    elif impact_payload is not None:
        verified_impact = impact_payload
    else:
        raise ValueError("either impact_envelope or impact_payload must be supplied")

    cluster_hash = hashlib.sha256(
        "|".join(sorted(m.raw_hash + ":" + m.func_id for m in cluster.members)).encode("utf-8")
    ).hexdigest()
    delimiter_nonce = hashlib.sha256(
        f"{repo_id}:{cluster_hash}:draft:{attempt}".encode("utf-8")
    ).hexdigest()[:12]

    feedback_block = (
        json.dumps(verifier_feedback, ensure_ascii=True)
        if verifier_feedback
        else "None"
    )
    user_prompt = (
        f"Cluster: {cluster.cluster_id} | Attempt: {attempt}\n"
        f"Canonical helper name: {triage_payload['canonical_name']}\n"
        f"Behavioral differences: {json.dumps(triage_payload['differences'], ensure_ascii=True)}\n"
        f"Doc references: {wrap_untrusted('docs', json.dumps(verified_impact['doc_refs'], ensure_ascii=True), delimiter_nonce)}\n"
        f"Verifier feedback: {feedback_block}\n"
    )

    offline_context: dict[str, Any] = {
        "cluster_id": cluster.cluster_id,
        "canonical_name": triage_payload["canonical_name"],
        "differences": list(triage_payload["differences"]),
        "doc_refs": list(verified_impact["doc_refs"]),
        "attempt": attempt,
        "verifier_feedback": verifier_feedback,
        "members": [
            {
                "func_id": m.func_id,
                "name": m.name,
                "file_path": m.file_path,
                "args": list(m.args),
                "defaults_count": m.defaults_count,
                "source_masked": m.source_masked,
                "ast_features": m.ast_features,
            }
            for m in cluster.members
        ],
    }

    payload, tier_used = router.route(
        repo_id=repo_id,
        file_hash=cluster_hash,
        stage="draft",
        system_prompt=_SYSTEM_PROMPT,
        user_prompt=user_prompt,
        offline_context=offline_context,
    )
    # Keep attempt counter authoritative.
    payload["attempt"] = int(attempt)

    audit.log(
        "agent_draft_completed",
        ROLE,
        {
            "cluster_id": cluster.cluster_id,
            "helper_name": payload["helper_name"],
            "attempt": attempt,
            "tier_used": tier_used,
        },
    )

    envelope = policy.sign_envelope(
        sender=ROLE,
        recipient="verifier_agent",
        stage="draft",
        payload=payload,
    )
    return envelope, tier_used