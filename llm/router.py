"""3-tier LLM router with thread-safe Circuit Breaker (Closed -> Open -> Half-Open)."""

from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Callable

from config import Config
from llm.fallback_engine import run_offline_reasoning
from llm.live_client import LiveClientError, LiveLLMClient
from security.audit import AuditLogger
from security.policy_gate import PolicyViolationError, validate_schema
from storage import Storage


class CircuitBreaker:
    """Protects runs against repeated live LLM failures (429/5xx/timeout/missing key)."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"

    def __init__(
        self,
        failure_threshold: int = 2,
        recovery_timeout: float = 60.0,
        audit: AuditLogger | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.audit = audit
        self._clock = clock
        self._lock = threading.Lock()
        self.state: str = self.CLOSED
        self.consecutive_failures: int = 0
        self.opened_at: float | None = None

    def _transition(self, new_state: str, reason: str) -> None:
        old_state = self.state
        if old_state == new_state:
            return
        self.state = new_state
        if self.audit is not None:
            self.audit.log(
                "circuit_breaker_transition",
                "llm_router",
                {
                    "from": old_state,
                    "to": new_state,
                    "reason": reason,
                    "consecutive_failures": self.consecutive_failures,
                },
            )

    def allow_request(self) -> bool:
        """Check whether a Tier-1 live attempt is permitted right now."""
        with self._lock:
            if self.state == self.CLOSED:
                return True
            if self.state == self.OPEN:
                if self.opened_at is not None and (self._clock() - self.opened_at) >= self.recovery_timeout:
                    self._transition(self.HALF_OPEN, "recovery_timeout_elapsed")
                    return True
                return False
            return True

    def record_success(self) -> None:
        with self._lock:
            self.consecutive_failures = 0
            self.opened_at = None
            if self.state == self.HALF_OPEN:
                self._transition(self.CLOSED, "half_open_probe_succeeded")

    def record_failure(self, reason: str) -> None:
        with self._lock:
            self.consecutive_failures += 1
            if self.state == self.HALF_OPEN:
                self.opened_at = self._clock()
                self._transition(self.OPEN, f"half_open_probe_failed:{reason}")
                return
            if self.state == self.CLOSED and self.consecutive_failures >= self.failure_threshold:
                self.opened_at = self._clock()
                self._transition(self.OPEN, f"threshold_reached:{reason}")


class LLMRouter:
    """Routes LLM calls across Tier 1 (live), Tier 2 (SQLite cache), and Tier 3 (offline)."""

    def __init__(
        self,
        cfg: Config,
        storage: Storage,
        audit: AuditLogger,
        live_client: LiveLLMClient | None = None,
        circuit: CircuitBreaker | None = None,
    ) -> None:
        self.cfg = cfg
        self.storage = storage
        self.audit = audit
        self.live_client = live_client or LiveLLMClient(cfg)
        self.circuit = circuit or CircuitBreaker(
            failure_threshold=cfg.circuit_failure_threshold,
            recovery_timeout=cfg.circuit_recovery_seconds,
            audit=audit,
        )
        self.tier_stats: dict[str, int] = {
            "tier1_live": 0,
            "tier2_cache": 0,
            "tier3_fallback": 0,
        }

    def route(
        self,
        *,
        repo_id: str,
        file_hash: str,
        stage: str,
        system_prompt: str,
        user_prompt: str,
        offline_context: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        """Return (validated_payload, tier_used). Never crashes on live failures."""
        prompt_sha = hashlib.sha256(f"{system_prompt}\n{user_prompt}".encode("utf-8")).hexdigest()

        # Tier 2 first: repeated identical runs consume 0 API tokens.
        cached = self.storage.get_cached_response(repo_id, file_hash, prompt_sha, stage)
        if cached is not None:
            cached_payload, orig_tier = cached
            try:
                validated = validate_schema(stage, cached_payload)
                self.tier_stats["tier2_cache"] += 1
                self.audit.log(
                    "llm_cache_hit",
                    "llm_router",
                    {"stage": stage, "prompt_sha256": prompt_sha[:12], "orig_tier": orig_tier},
                )
                return validated, "tier2_cache"
            except PolicyViolationError:
                self.audit.log("llm_cache_schema_invalid", "llm_router", {"stage": stage})

        # Mock mode bypasses Tier 1 completely (100% offline).
        if self.cfg.mode == "mock":
            result = run_offline_reasoning(stage, offline_context)
            validated = validate_schema(stage, result)
            self.storage.set_cached_response(repo_id, file_hash, prompt_sha, stage, validated, "tier3_fallback")
            self.tier_stats["tier3_fallback"] += 1
            return validated, "tier3_fallback"

        # Auto / Live mode: consult circuit breaker before Tier 1.
        if self.circuit.allow_request():
            try:
                raw_resp = self.live_client.generate_json(system_prompt, user_prompt, stage=stage)
                validated = validate_schema(stage, raw_resp)
                self.circuit.record_success()
                self.storage.set_cached_response(repo_id, file_hash, prompt_sha, stage, validated, "tier1_live")
                self.tier_stats["tier1_live"] += 1
                self.audit.log("llm_tier1_success", "llm_router", {"stage": stage})
                return validated, "tier1_live"
            except (LiveClientError, PolicyViolationError, ValueError, RuntimeError, OSError) as exc:
                self.circuit.record_failure(type(exc).__name__)
                self.audit.log(
                    "llm_tier1_failed_routed_offline",
                    "llm_router",
                    {"stage": stage, "error": str(exc)[:200], "circuit_state": self.circuit.state},
                )
        else:
            self.audit.log(
                "llm_circuit_open_skipped_live",
                "llm_router",
                {"stage": stage, "circuit_state": self.circuit.state},
            )

        # Tier 3 deterministic fallback guarantees zero-crash completion.
        result = run_offline_reasoning(stage, offline_context)
        validated = validate_schema(stage, result)
        self.storage.set_cached_response(repo_id, file_hash, prompt_sha, stage, validated, "tier3_fallback")
        self.tier_stats["tier3_fallback"] += 1
        return validated, "tier3_fallback"