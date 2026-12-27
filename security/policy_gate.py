"""Policy gate: least-privilege role->tool allowlist, strict schemas, HMAC envelopes."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets
from typing import Any

from schemas import AgentEnvelope, SCHEMA_SPECS
from security.audit import AuditLogger


class PolicyViolationError(PermissionError):
    """Raised when an agent violates tool, schema, or HMAC envelope policy."""


# Static least-privilege role -> allowed read-only tool names.
ROLE_TOOL_ALLOWLIST: dict[str, frozenset[str]] = {
    "orchestrator": frozenset(),
    "triage_agent": frozenset(),
    "impact_agent": frozenset({"get_callers", "get_unused_refs", "get_doc_refs"}),
    "draft_agent": frozenset(),
    "verifier_agent": frozenset(),
}

ENVELOPE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"envelope_id", "sender", "recipient", "stage", "payload", "timestamp", "nonce", "signature"}
)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _check_value(value: Any, spec: Any, path: str) -> None:
    if isinstance(spec, list):
        if len(spec) != 1:
            raise PolicyViolationError(f"invalid list schema spec at {path}")
        if not isinstance(value, list):
            raise PolicyViolationError(f"schema error at {path}: expected list, got {type(value).__name__}")
        elem_spec = spec[0]
        for idx, item in enumerate(value):
            _check_value(item, elem_spec, f"{path}[{idx}]")
        return

    if spec is int:
        # Reject bool masquerading as int in Python.
        if isinstance(value, bool) or not isinstance(value, int):
            raise PolicyViolationError(f"schema error at {path}: expected int, got {type(value).__name__}")
        return

    if spec is bool:
        if not isinstance(value, bool):
            raise PolicyViolationError(f"schema error at {path}: expected bool, got {type(value).__name__}")
        return

    if not isinstance(value, spec):
        raise PolicyViolationError(
            f"schema error at {path}: expected {spec.__name__}, got {type(value).__name__}"
        )


def validate_schema(schema_name: str, data: Any) -> dict[str, Any]:
    """Validate payload dict strictly against SCHEMA_SPECS[schema_name]."""
    spec = SCHEMA_SPECS.get(schema_name)
    if spec is None:
        raise PolicyViolationError(f"unknown schema: {schema_name}")
    if not isinstance(data, dict):
        raise PolicyViolationError(f"schema {schema_name}: expected dict, got {type(data).__name__}")

    expected_keys = set(spec.keys())
    actual_keys = set(data.keys())
    unknown = actual_keys - expected_keys
    if unknown:
        raise PolicyViolationError(f"schema {schema_name}: unknown keys {sorted(unknown)}")
    missing = expected_keys - actual_keys
    if missing:
        raise PolicyViolationError(f"schema {schema_name}: missing keys {sorted(missing)}")

    for key, field_spec in spec.items():
        _check_value(data[key], field_spec, f"{schema_name}.{key}")

    return data


class PolicyGate:
    """Enforces HMAC-SHA256 handoff integrity, replay protection, schemas, and tool ACLs."""

    def __init__(self, secret_key: bytes, audit: AuditLogger) -> None:
        if len(secret_key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._secret_key = secret_key
        self.audit = audit
        self._seen_nonces: set[str] = set()

    def _compute_sig(self, body: dict[str, Any]) -> str:
        return hmac.new(self._secret_key, _canonical_json(body), hashlib.sha256).hexdigest()

    def authorize_tool(self, role: str, tool_name: str) -> None:
        """Allow only tools explicitly whitelisted for the given agent role."""
        allowed = ROLE_TOOL_ALLOWLIST.get(role)
        if allowed is None or tool_name not in allowed:
            self.audit.log(
                "policy_tool_denied",
                role,
                {"tool": tool_name, "reason": "not in static role allowlist"},
            )
            raise PolicyViolationError(f"role '{role}' is not authorized to invoke tool '{tool_name}'")
        self.audit.log("policy_tool_allowed", role, {"tool": tool_name})

    def sign_envelope(
        self,
        sender: str,
        recipient: str,
        stage: str,
        payload: dict[str, Any],
    ) -> AgentEnvelope:
        """Validate payload schema and wrap inside an ephemeral HMAC-SHA256 envelope."""
        validate_schema(stage, payload)
        body = {
            "envelope_id": secrets.token_hex(8),
            "sender": sender,
            "recipient": recipient,
            "stage": stage,
            "payload": payload,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "nonce": secrets.token_hex(12),
        }
        sig = self._compute_sig(body)
        return AgentEnvelope(
            envelope_id=body["envelope_id"],
            sender=sender,
            recipient=recipient,
            stage=stage,
            payload=payload,
            timestamp=body["timestamp"],
            nonce=body["nonce"],
            signature=sig,
        )

    def verify_envelope(
        self,
        envelope: AgentEnvelope,
        expected_recipient: str,
        expected_stage: str,
    ) -> dict[str, Any]:
        """Verify envelope keys, recipient, stage, nonce uniqueness, HMAC, and schema."""
        if not isinstance(envelope, AgentEnvelope):
            self.audit.log("policy_hmac_rejected", expected_recipient, {"reason": "invalid envelope object"})
            raise PolicyViolationError("invalid envelope object")

        raw = envelope.to_dict()
        if set(raw.keys()) != ENVELOPE_REQUIRED_KEYS:
            self.audit.log("policy_hmac_rejected", expected_recipient, {"reason": "unexpected envelope keys"})
            raise PolicyViolationError("unexpected envelope keys")

        if envelope.recipient != expected_recipient:
            self.audit.log(
                "policy_hmac_rejected",
                expected_recipient,
                {"reason": f"recipient mismatch: {envelope.recipient}"},
            )
            raise PolicyViolationError(
                f"envelope recipient mismatch: expected {expected_recipient}, got {envelope.recipient}"
            )

        if envelope.stage != expected_stage:
            self.audit.log(
                "policy_hmac_rejected",
                expected_recipient,
                {"reason": f"stage mismatch: {envelope.stage}"},
            )
            raise PolicyViolationError(
                f"envelope stage mismatch: expected {expected_stage}, got {envelope.stage}"
            )

        if envelope.nonce in self._seen_nonces:
            self.audit.log("policy_hmac_rejected", expected_recipient, {"reason": "replayed nonce"})
            raise PolicyViolationError("replayed envelope nonce detected")

        expected_sig = self._compute_sig(envelope.body_dict())
        if not hmac.compare_digest(expected_sig, envelope.signature):
            self.audit.log(
                "policy_hmac_rejected",
                expected_recipient,
                {"reason": "HMAC signature verification failed", "envelope_id": envelope.envelope_id},
            )
            raise PolicyViolationError("HMAC-SHA256 envelope verification failed")

        try:
            validated = validate_schema(expected_stage, envelope.payload)
        except PolicyViolationError as exc:
            self.audit.log(
                "policy_schema_rejected",
                expected_recipient,
                {"stage": expected_stage, "reason": str(exc)},
            )
            raise

        self._seen_nonces.add(envelope.nonce)
        return validated