"""ImpactAgent: bounded read-only tool-calling loop (max_steps=6) over static findings."""

from __future__ import annotations

from typing import Any, Callable

from schemas import AgentEnvelope, TwinCluster
from security.audit import AuditLogger
from security.policy_gate import PolicyGate
from storage import Storage


ROLE = "impact_agent"


def run_impact(
    *,
    run_id: str,
    cluster: TwinCluster,
    triage_envelope: AgentEnvelope,
    tool_registry: dict[str, Callable[[set[str]], list[dict[str, Any]]]],
    dynamic_caveats: list[str],
    storage: Storage,
    policy: PolicyGate,
    audit: AuditLogger,
    max_steps: int = 6,
) -> AgentEnvelope:
    """Verify triage handoff, execute bounded read-only tools, emit signed impact envelope."""
    policy.verify_envelope(triage_envelope, expected_recipient=ROLE, expected_stage="triage")

    target_names = {m.name for m in cluster.members}
    plan: list[str] = ["get_callers", "get_unused_refs", "get_doc_refs"]

    collected: dict[str, list[dict[str, Any]]] = {
        "get_callers": [],
        "get_unused_refs": [],
        "get_doc_refs": [],
    }

    steps_used = 0
    for tool_name in plan:
        if steps_used >= max_steps:
            audit.log("agent_impact_max_steps_reached", ROLE, {"cluster_id": cluster.cluster_id, "steps": steps_used})
            break
        policy.authorize_tool(ROLE, tool_name)
        tool_fn = tool_registry[tool_name]
        collected[tool_name] = tool_fn(target_names)
        steps_used += 1

    # Read persisted findings via SQLite read-only URI connection (?mode=ro).
    if steps_used < max_steps:
        ro_rows = storage.get_findings_ro(run_id=run_id)
        steps_used += 1
        audit.log(
            "agent_impact_storage_ro_read",
            ROLE,
            {"cluster_id": cluster.cluster_id, "rows_seen": len(ro_rows)},
        )

    callers = collected["get_callers"]
    unused_refs = collected["get_unused_refs"]
    doc_refs = collected["get_doc_refs"]

    caller_count = len(callers)
    if caller_count >= 5 or len({c.get("caller_file") for c in callers}) >= 3:
        blast_level = "HIGH"
    elif caller_count >= 2:
        blast_level = "MEDIUM"
    else:
        blast_level = "LOW"

    payload: dict[str, Any] = {
        "cluster_id": cluster.cluster_id,
        "callers": callers,
        "blast_radius_count": caller_count,
        "blast_radius_level": blast_level,
        "unused_refs": unused_refs,
        "doc_refs": doc_refs,
        "dynamic_caveats": list(dynamic_caveats),
        "tool_steps_used": steps_used,
    }

    audit.log(
        "agent_impact_completed",
        ROLE,
        {
            "cluster_id": cluster.cluster_id,
            "blast_radius_count": caller_count,
            "unused_refs": len(unused_refs),
            "doc_refs": len(doc_refs),
            "steps_used": steps_used,
        },
    )

    return policy.sign_envelope(
        sender=ROLE,
        recipient="draft_agent",
        stage="impact",
        payload=payload,
    )