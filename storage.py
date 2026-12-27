"""SQLite storage layer: Tier-2 LLM cache and untrusted finding store.

Uses parameterized SQL exclusively and enforces read-only URI mode (?mode=ro)
for all agent read paths.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator


class Storage:
    """Local SQLite persistence with strict read-only URI read helpers."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect_rw(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                yield conn
        finally:
            conn.close()

    def open_readonly(self) -> sqlite3.Connection:
        """Open SQLite strictly in read-only URI mode (?mode=ro)."""
        uri = f"{self.db_path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect_rw() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS llm_cache (
                    repo_id       TEXT NOT NULL,
                    file_hash     TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    stage         TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    tier_source   TEXT NOT NULL,
                    trust_level   TEXT NOT NULL DEFAULT 'untrusted',
                    created_at    TEXT NOT NULL,
                    PRIMARY KEY (repo_id, file_hash, prompt_sha256, stage)
                );

                CREATE TABLE IF NOT EXISTS scan_runs (
                    run_id      TEXT PRIMARY KEY,
                    repo_id     TEXT NOT NULL,
                    mode        TEXT NOT NULL,
                    file_count  INTEGER NOT NULL,
                    twin_count  INTEGER NOT NULL,
                    trust_level TEXT NOT NULL DEFAULT 'untrusted',
                    created_at  TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id       TEXT NOT NULL,
                    repo_id      TEXT NOT NULL,
                    file_hash    TEXT NOT NULL,
                    kind         TEXT NOT NULL,
                    symbol       TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    trust_level  TEXT NOT NULL DEFAULT 'untrusted',
                    created_at   TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES scan_runs (run_id)
                );
                """
            )

    def get_cached_response(
        self,
        repo_id: str,
        file_hash: str,
        prompt_sha256: str,
        stage: str,
    ) -> tuple[dict[str, Any], str] | None:
        """Read cached validated LLM response using read-only SQLite URI mode."""
        conn = self.open_readonly()
        try:
            row = conn.execute(
                """
                SELECT response_json, tier_source
                FROM llm_cache
                WHERE repo_id = ? AND file_hash = ? AND prompt_sha256 = ? AND stage = ?
                """,
                (repo_id, file_hash, prompt_sha256, stage),
            ).fetchone()
        finally:
            conn.close()

        if row is None:
            return None
        parsed = json.loads(row["response_json"])
        if not isinstance(parsed, dict):
            return None
        return parsed, str(row["tier_source"])

    def set_cached_response(
        self,
        repo_id: str,
        file_hash: str,
        prompt_sha256: str,
        stage: str,
        response: dict[str, Any],
        tier_source: str,
    ) -> None:
        """Persist validated response JSON keyed by (repo_id, file_hash, prompt_sha256, stage)."""
        now = datetime.now(timezone.utc).isoformat()
        payload = json.dumps(response, sort_keys=True, ensure_ascii=True)
        with self._connect_rw() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO llm_cache
                    (repo_id, file_hash, prompt_sha256, stage, response_json, tier_source, trust_level, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'untrusted', ?)
                """,
                (repo_id, file_hash, prompt_sha256, stage, payload, tier_source, now),
            )

    def record_scan_run(
        self,
        run_id: str,
        repo_id: str,
        mode: str,
        file_count: int,
        twin_count: int,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect_rw() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_runs
                    (run_id, repo_id, mode, file_count, twin_count, trust_level, created_at)
                VALUES (?, ?, ?, ?, ?, 'untrusted', ?)
                """,
                (run_id, repo_id, mode, int(file_count), int(twin_count), now),
            )

    def record_finding(
        self,
        run_id: str,
        repo_id: str,
        file_hash: str,
        kind: str,
        symbol: str,
        payload: dict[str, Any],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=True)
        with self._connect_rw() as conn:
            conn.execute(
                """
                INSERT INTO findings
                    (run_id, repo_id, file_hash, kind, symbol, payload_json, trust_level, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'untrusted', ?)
                """,
                (run_id, repo_id, file_hash, kind, symbol, payload_json, now),
            )

    def get_findings_ro(
        self,
        run_id: str,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """Agent read path: fetch findings strictly over ?mode=ro URI connection."""
        conn = self.open_readonly()
        try:
            if kind is None:
                rows = conn.execute(
                    """
                    SELECT repo_id, file_hash, kind, symbol, payload_json, trust_level
                    FROM findings
                    WHERE run_id = ?
                    ORDER BY id ASC
                    """,
                    (run_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT repo_id, file_hash, kind, symbol, payload_json, trust_level
                    FROM findings
                    WHERE run_id = ? AND kind = ?
                    ORDER BY id ASC
                    """,
                    (run_id, kind),
                ).fetchall()
        finally:
            conn.close()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "repo_id": str(row["repo_id"]),
                    "file_hash": str(row["file_hash"]),
                    "kind": str(row["kind"]),
                    "symbol": str(row["symbol"]),
                    "payload": json.loads(row["payload_json"]),
                    "trust_level": str(row["trust_level"]),
                }
            )
        return results