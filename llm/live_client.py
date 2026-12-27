"""Tier-1 live LLM REST client using stdlib urllib.request only.

Enforces HTTPS (HTTP only for loopback), corporate CA via SSL_CERT_FILE (never
disables TLS verification), 15s timeout, 256 KB bounded reads, and per-run
request/token budgets.
"""

from __future__ import annotations

import json
import ssl
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from config import Config


class LiveClientError(RuntimeError):
    """Raised on missing key, network failure, HTTP 429/5xx, timeout, or bad response."""


class BudgetExceededError(LiveClientError):
    """Raised when per-run request or token budget is exhausted."""


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def _extract_json_object(content: str) -> dict[str, Any]:
    """Parse strict JSON object from LLM message content (handles optional code fences)."""
    stripped = content.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            stripped = "\n".join(lines[1:-1]).strip()
    parsed = json.loads(stripped)
    if not isinstance(parsed, dict):
        raise LiveClientError("LLM response JSON root must be an object")
    return parsed


class LiveLLMClient:
    """Bounded, TLS-verified REST client compatible with OpenAI-style chat endpoints."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.requests_used = 0
        self.tokens_used = 0

    def _validate_endpoint(self) -> str:
        url = self.cfg.api_url.strip()
        if not url:
            raise LiveClientError("COPYTWIN_API_URL is not configured")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme == "https":
            return url
        if parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS:
            return url
        raise LiveClientError(
            f"insecure endpoint rejected ({parsed.scheme}://{parsed.hostname}); HTTPS required"
        )

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self.cfg.ssl_cert_file:
            # Corporate CA bundle supplied explicitly; TLS verification stays enabled.
            return ssl.create_default_context(cafile=self.cfg.ssl_cert_file)
        return ssl.create_default_context()

    def generate_json(self, system_prompt: str, user_prompt: str, stage: str) -> dict[str, Any]:
        """Execute one bounded LLM chat completion request and return parsed JSON."""
        if not self.cfg.api_key:
            raise LiveClientError("COPYTWIN_API_KEY is missing")

        url = self._validate_endpoint()

        if self.requests_used >= self.cfg.max_live_requests:
            raise BudgetExceededError(
                f"per-run live request cap reached ({self.cfg.max_live_requests})"
            )

        est_prompt_tokens = _estimate_tokens(system_prompt) + _estimate_tokens(user_prompt)
        if self.tokens_used + est_prompt_tokens > self.cfg.max_token_budget:
            raise BudgetExceededError(
                f"per-run token budget exceeded ({self.tokens_used + est_prompt_tokens} > {self.cfg.max_token_budget})"
            )

        body = {
            "model": self.cfg.model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        payload_bytes = json.dumps(body, ensure_ascii=True).encode("utf-8")

        req = urllib.request.Request(
            url=url,
            data=payload_bytes,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.cfg.api_key}",
                "User-Agent": "CopyTwin/1.0 (stdlib-only)",
            },
        )

        self.requests_used += 1
        ssl_ctx = self._build_ssl_context() if url.startswith("https://") else None

        try:
            with urllib.request.urlopen(
                req,
                timeout=self.cfg.http_timeout_seconds,
                context=ssl_ctx,
            ) as resp:
                status = getattr(resp, "status", 200)
                if status == 429 or status >= 500:
                    raise LiveClientError(f"upstream HTTP {status} during stage={stage}")
                raw = resp.read(self.cfg.max_response_bytes + 1)
                if len(raw) > self.cfg.max_response_bytes:
                    raise LiveClientError(
                        f"response exceeded bounded limit ({self.cfg.max_response_bytes} bytes)"
                    )
        except urllib.error.HTTPError as exc:
            raise LiveClientError(f"HTTP error {exc.code} during stage={stage}") from exc
        except urllib.error.URLError as exc:
            raise LiveClientError(f"network/TLS error during stage={stage}: {exc.reason}") from exc
        except TimeoutError as exc:
            raise LiveClientError(f"request timed out after {self.cfg.http_timeout_seconds}s") from exc

        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LiveClientError(f"invalid JSON from live endpoint: {exc}") from exc

        usage = envelope.get("usage")
        if isinstance(usage, dict) and isinstance(usage.get("total_tokens"), int):
            self.tokens_used += int(usage["total_tokens"])
        else:
            self.tokens_used += est_prompt_tokens + _estimate_tokens(raw.decode("utf-8", errors="replace"))

        try:
            content = envelope["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LiveClientError("unexpected chat-completions response envelope") from exc

        if not isinstance(content, str):
            raise LiveClientError("assistant message content must be a string")

        try:
            return _extract_json_object(content)
        except json.JSONDecodeError as exc:
            raise LiveClientError(f"assistant content was not valid JSON: {exc}") from exc