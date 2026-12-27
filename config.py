"""Configuration and security limits for CopyTwin (stdlib-only)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path


def _load_env_file(env_path: Path | None = None) -> None:
    """Load KEY=VALUE pairs from .env without overriding existing OS env vars."""
    path = env_path or (Path(__file__).resolve().parent / ".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)

_load_env_file()

@dataclass(frozen=True)
class Config:
    """Immutable runtime configuration enforcing hard security bounds."""

    # Scanner & AST safety bounds
    max_file_bytes: int = 256 * 1024  # 256 KB per source/doc file
    max_ast_nodes: int = 5000
    max_ast_depth: int = 60
    similarity_threshold: float = 0.75

    # LLM client & router bounds
    mode: str = "auto"  # "auto" | "live" | "mock"
    api_key: str = ""
    api_url: str = ""
    model: str = "gpt-4o-mini"
    ssl_cert_file: str = ""
    http_timeout_seconds: float = 15.0
    max_response_bytes: int = 256 * 1024  # 256 KB bounded read
    max_live_requests: int = 20
    max_token_budget: int = 20000

    # Circuit breaker settings
    circuit_failure_threshold: int = 2
    circuit_recovery_seconds: float = 60.0

    # Agentic loop bounds
    impact_max_steps: int = 6
    verifier_max_retries: int = 1

    # Storage & egress paths
    db_filename: str = ".copytwin_cache.db"
    audit_filename: str = "audit.jsonl"
    suggestions_dirname: str = "suggestions"

    # Optional API limits
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_max_body_bytes: int = 64 * 1024
    allowed_repo_root: str = ""

    @classmethod
    def from_env(cls, mode: str | None = None) -> "Config":
        """Build configuration from environment variables with safe defaults."""
        chosen_mode = (mode or os.environ.get("COPYTWIN_MODE", "auto")).strip().lower()
        if chosen_mode not in {"auto", "live", "mock"}:
            chosen_mode = "auto"
        return cls(
            mode=chosen_mode,
            api_key=os.environ.get("COPYTWIN_API_KEY", "").strip(),
            api_url=os.environ.get("COPYTWIN_API_URL", "").strip(),
            model=os.environ.get("COPYTWIN_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
            ssl_cert_file=os.environ.get("SSL_CERT_FILE", "").strip(),
            allowed_repo_root=os.environ.get("ALLOWED_REPO_ROOT", "").strip(),
        )


def resolve_allowed_root(cfg: Config, fallback: Path) -> Path:
    """Resolve the jailed root directory permitted for API-triggered scans."""
    raw = cfg.allowed_repo_root
    if raw:
        return Path(raw).resolve()
    return fallback.resolve()