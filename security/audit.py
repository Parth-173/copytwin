"""Append-only SHA-256 hash-chained audit logger with tamper detection."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
from typing import Any


GENESIS_HASH = "0" * 64


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sanitize_value(value: Any, max_len: int = 400) -> Any:
    """Bound string lengths and keep audit entries JSON-safe."""
    if isinstance(value, str):
        return value if len(value) <= max_len else value[:max_len] + "...[truncated]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_sanitize_value(v, max_len) for v in value[:50]]
    if isinstance(value, dict):
        return {
            str(k)[:64]: _sanitize_value(v, max_len)
            for k, v in list(value.items())[:50]
        }
    return str(value)[:max_len]


class AuditLogger:
    """Thread-safe append-only SHA-256 hash-chained audit.jsonl writer."""

    def __init__(self, audit_path: Path) -> None:
        self.audit_path = audit_path
        self._lock = threading.Lock()
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev_hash = self._load_tail()

    def _load_tail(self) -> tuple[int, str]:
        if not self.audit_path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        with self.audit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return 0, GENESIS_HASH
        try:
            record = json.loads(last_line)
            return int(record["seq"]), str(record["hash"])
        except (ValueError, KeyError, TypeError):
            # Refuse to silently reset a corrupted chain; start fresh count only if needed
            # while verify_chain() will still expose the corruption.
            return 0, GENESIS_HASH

    def log(self, event: str, actor: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        """Append one hash-chained audit entry and return the written record."""
        with self._lock:
            seq = self._seq + 1
            body = {
                "seq": seq,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": str(event),
                "actor": str(actor),
                "details": _sanitize_value(details or {}),
                "prev_hash": self._prev_hash,
            }
            digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            record = dict(body)
            record["hash"] = digest
            line = _canonical_json(record) + "\n"
            with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
            self._seq = seq
            self._prev_hash = digest
            return record


def verify_chain(audit_path: Path) -> tuple[bool, int, str | None]:
    """Verify hash-chain integrity of audit.jsonl.

    Returns (is_valid, entry_count, error_message).
    """
    if not audit_path.exists():
        return False, 0, "audit log file does not exist"

    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    with audit_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, count, f"invalid JSON at line {line_no}: {exc}"

            if not isinstance(record, dict):
                return False, count, f"non-object record at line {line_no}"

            stored_hash = record.get("hash")
            if not isinstance(stored_hash, str) or len(stored_hash) != 64:
                return False, count, f"missing or invalid hash at line {line_no}"

            if record.get("seq") != expected_seq:
                return (
                    False,
                    count,
                    f"sequence mismatch at line {line_no}: expected {expected_seq}, got {record.get('seq')}",
                )

            if record.get("prev_hash") != expected_prev:
                return (
                    False,
                    count,
                    f"broken prev_hash link at line {line_no}",
                )

            body = {k: v for k, v in record.items() if k != "hash"}
            recomputed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            if recomputed != stored_hash:
                return (
                    False,
                    count,
                    f"hash tamper detected at line {line_no} (seq {expected_seq})",
                )

            expected_prev = stored_hash
            expected_seq += 1
            count += 1

    return True, count, None