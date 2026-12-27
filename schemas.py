"""Typed dataclasses and strict runtime schema specs for CopyTwin."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class SecretFinding:
    placeholder: str
    kind: str
    line: int
    file_path: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class InjectionFinding:
    file_path: str
    line: int
    pattern_name: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FunctionRecord:
    func_id: str
    name: str
    file_path: str
    lineno: int
    end_lineno: int
    args: list[str]
    defaults_count: int
    has_vararg: bool
    has_kwarg: bool
    docstring: str
    source_masked: str
    raw_hash: str
    type1_sig: str
    type2_sig: str
    token_seq: list[str]
    ast_features: dict[str, Any] = field(default_factory=dict)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "func_id": self.func_id,
            "name": self.name,
            "file_path": self.file_path,
            "lineno": self.lineno,
            "end_lineno": self.end_lineno,
            "args": list(self.args),
            "defaults_count": self.defaults_count,
            "has_vararg": self.has_vararg,
            "has_kwarg": self.has_kwarg,
            "raw_hash": self.raw_hash,
        }


@dataclass
class BehavioralDiff:
    twin_a_id: str
    twin_b_id: str
    flipped_operators: list[str]
    missing_checks: list[str]
    altered_returns: list[str]
    broad_excepts: list[str]
    unified_diff: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TwinPair:
    pair_id: str
    clone_type: str  # "Type-1" | "Type-2" | "Type-3"
    similarity: float
    func_a: FunctionRecord
    func_b: FunctionRecord
    behavioral_diff: BehavioralDiff


@dataclass
class TwinCluster:
    cluster_id: str
    clone_types: list[str]
    min_similarity: float
    members: list[FunctionRecord]
    diffs: list[BehavioralDiff]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "clone_types": list(self.clone_types),
            "min_similarity": round(self.min_similarity, 4),
            "members": [m.to_summary_dict() for m in self.members],
            "diffs": [d.to_dict() for d in self.diffs],
        }


@dataclass(frozen=True)
class CallerRecord:
    target_func: str
    caller_file: str
    caller_line: int
    call_expr: str
    arg_count: int
    kwarg_names: list[str]
    resolved_module: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DeadCodeRecord:
    symbol: str
    file_path: str
    lineno: int
    kind: str  # "unused_import" | "unreferenced_duplicate"
    needs_manual_check: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DocRefRecord:
    file_path: str
    line: int
    symbol: str
    context: str
    source_kind: str  # "markdown" | "docstring"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AgentEnvelope:
    """HMAC-SHA256 signed inter-agent handoff envelope."""

    envelope_id: str
    sender: str
    recipient: str
    stage: str
    payload: dict[str, Any]
    timestamp: str
    nonce: str
    signature: str

    def body_dict(self) -> dict[str, Any]:
        return {
            "envelope_id": self.envelope_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "stage": self.stage,
            "payload": self.payload,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.body_dict()
        body["signature"] = self.signature
        return body


# Strict runtime schema definitions enforced by security/policy_gate.py.
# Every dict payload MUST contain exactly the declared keys with exact types.
SCHEMA_SPECS: dict[str, dict[str, Any]] = {
    "triage": {
        "cluster_id": str,
        "clone_classification": str,
        "risk_level": str,
        "behavioral_summary": str,
        "differences": [str],
        "recommendation": str,
        "canonical_name": str,
        "injection_alerts_count": int,
    },
    "impact": {
        "cluster_id": str,
        "callers": [dict],
        "blast_radius_count": int,
        "blast_radius_level": str,
        "unused_refs": [dict],
        "doc_refs": [dict],
        "dynamic_caveats": [str],
        "tool_steps_used": int,
    },
    "draft": {
        "cluster_id": str,
        "helper_name": str,
        "helper_code": str,
        "test_code": str,
        "doc_updates": [str],
        "attempt": int,
    },
    "verify": {
        "cluster_id": str,
        "passed": bool,
        "status": str,
        "issues": [dict],
        "checked_callers": int,
        "attempt": int,
    },
}