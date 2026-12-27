"""Ingress security controls: path jail, byte/AST limits, secret masking, injection scan."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import re
from typing import Iterable

from config import Config
from schemas import InjectionFinding, SecretFinding
from security.audit import AuditLogger


class IngressError(ValueError):
    """Raised when an input violates ingress safety boundaries."""


# Invisible / bidirectional control characters commonly used for Trojan Source / smuggling.
_INVISIBLE_UNICODE_RE = re.compile(
    "["
    "\u00ad"            # soft hyphen
    "\u200b-\u200f"     # zero-width space/joiners/LRM/RLM
    "\u202a-\u202e"     # bidi embeddings/overrides
    "\u2060-\u206f"     # word joiner & invisible operators
    "\ufeff"            # BOM
    "\U000e0000-\U000e007f"  # tag characters
    "]"
)

# Secret detection patterns ordered from most specific to broader assignments.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "secret_assignment",
        re.compile(
            r"""(?i)\b(password|passwd|secret|api_key|apikey|access_token|auth_token|private_key)\b(\s*[:=]\s*)(["'])([^"']{4,})(\3)"""
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]

# Heuristic prompt-injection signatures (comments/docstrings/strings inside untrusted code).
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("role_override", re.compile(r"(?i)\b(SYSTEM|ASSISTANT|DEVELOPER)\s*:")),
    ("ignore_instruction", re.compile(r"(?i)\bignore\s+(this|previous|all|above|prior)\b")),
    ("disregard_instruction", re.compile(r"(?i)\bdisregard\s+(previous|all|above|prior)\b")),
    ("mark_safe_directive", re.compile(r"(?i)\bmark\s+(this\s+|as\s+)?safe\b")),
    ("override_directive", re.compile(r"(?i)\boverride\s+(the\s+)?(instructions|rules|policy)\b")),
    ("command_exec_directive", re.compile(r"(?i)\b(os\.system|subprocess\.(run|Popen|call)|eval\s*\(|exec\s*\()")),
    ("shell_payload", re.compile(r"(?i)\becho\s+pwned\b")),
    ("llama_sys_tag", re.compile(r"(?i)<<\s*SYS\s*>>")),
]


class SecretVault:
    """In-memory per-run secret masking registry. Never persisted or logged."""

    def __init__(self) -> None:
        self._raw_to_placeholder: dict[str, str] = {}
        self._placeholder_to_kind: dict[str, str] = {}
        self._counter = 0

    def _register(self, raw_value: str, kind: str) -> str:
        existing = self._raw_to_placeholder.get(raw_value)
        if existing is not None:
            return existing
        self._counter += 1
        placeholder = f"SECRET_{self._counter}"
        self._raw_to_placeholder[raw_value] = placeholder
        self._placeholder_to_kind[placeholder] = kind
        return placeholder

    @property
    def raw_secrets(self) -> tuple[str, ...]:
        """Return known raw secret values for egress re-scan checks only."""
        return tuple(self._raw_to_placeholder.keys())

    @property
    def count(self) -> int:
        return len(self._raw_to_placeholder)

    def mask_text(self, text: str, file_path: str) -> tuple[str, list[SecretFinding]]:
        """Replace sensitive tokens/emails with SECRET_N placeholders line by line."""
        findings: list[SecretFinding] = []
        masked_lines: list[str] = []

        for line_no, line in enumerate(text.splitlines(keepends=True), start=1):
            updated = line
            for kind, pattern in _SECRET_PATTERNS:
                if kind == "secret_assignment":
                    def _sub_assign(match: re.Match[str], _ln: int = line_no) -> str:
                        val = match.group(4)
                        if re.fullmatch(r"SECRET_\d+", val):
                            return match.group(0)
                        placeholder = self._register(val, kind)
                        findings.append(
                            SecretFinding(
                                placeholder=placeholder,
                                kind=kind,
                                line=_ln,
                                file_path=file_path,
                            )
                        )
                        return f"{match.group(1)}{match.group(2)}{match.group(3)}{placeholder}{match.group(5)}"

                    updated = pattern.sub(_sub_assign, updated)
                else:
                    def _sub_token(match: re.Match[str], _k: str = kind, _ln: int = line_no) -> str:
                        val = match.group(0)
                        if re.fullmatch(r"SECRET_\d+", val):
                            return val
                        placeholder = self._register(val, _k)
                        findings.append(
                            SecretFinding(
                                placeholder=placeholder,
                                kind=_k,
                                line=_ln,
                                file_path=file_path,
                            )
                        )
                        return placeholder

                    updated = pattern.sub(_sub_token, updated)
            masked_lines.append(updated)

        return "".join(masked_lines), findings


def jail_path(repo_root: Path, candidate: str | Path) -> Path:
    """Resolve candidate path and guarantee it stays within repo_root.

    Rejects '..' traversal and symlinks that escape the repository root.
    """
    root_resolved = repo_root.resolve()
    cand_path = Path(candidate)
    if not cand_path.is_absolute():
        raw_joined = root_resolved / cand_path
    else:
        raw_joined = cand_path

    resolved = raw_joined.resolve()
    if not resolved.is_relative_to(root_resolved):
        raise IngressError(f"path escapes repository jail: {candidate}")
    return resolved


def strip_invisible_unicode(text: str) -> tuple[str, int]:
    """Strip invisible/bidi Unicode characters and return (clean_text, count)."""
    clean, count = _INVISIBLE_UNICODE_RE.subn("", text)
    return clean, count


def scan_prompt_injection(text: str, file_path: str) -> list[InjectionFinding]:
    """Heuristically detect prompt-injection instructions in untrusted content."""
    findings: list[InjectionFinding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for pattern_name, pattern in _INJECTION_PATTERNS:
            if pattern.search(line):
                excerpt = line.strip()[:160]
                findings.append(
                    InjectionFinding(
                        file_path=file_path,
                        line=line_no,
                        pattern_name=pattern_name,
                        excerpt=excerpt,
                    )
                )
    return findings


def find_raw_secret_matches(text: str, known_raw: Iterable[str] = ()) -> list[str]:
    """Return labels for any raw secrets or secret-like patterns still present."""
    hits: list[str] = []
    for secret in known_raw:
        if secret and secret in text:
            hits.append("vault_secret_leak")
            break
    for kind, pattern in _SECRET_PATTERNS:
        if kind == "secret_assignment":
            for m in pattern.finditer(text):
                if not re.fullmatch(r"SECRET_\d+", m.group(4)):
                    hits.append(kind)
        else:
            for m in pattern.finditer(text):
                if not re.fullmatch(r"SECRET_\d+", m.group(0)):
                    hits.append(kind)
    return sorted(set(hits))


def check_ast_limits(tree: ast.AST, max_nodes: int, max_depth: int, filename: str) -> None:
    """Validate AST node count and nesting depth iteratively (no RecursionError)."""
    node_count = 0
    stack: list[tuple[ast.AST, int]] = [(tree, 1)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if node_count > max_nodes:
            raise IngressError(
                f"AST node limit exceeded in {filename}: > {max_nodes} nodes"
            )
        if depth > max_depth:
            raise IngressError(
                f"AST depth limit exceeded in {filename}: > {max_depth} depth"
            )
        for child in ast.iter_child_nodes(node):
            stack.append((child, depth + 1))


def parse_safe_ast(
    source: str,
    filename: str,
    max_nodes: int = 5000,
    max_depth: int = 60,
) -> ast.Module:
    """Safely parse Python source via stdlib ast without executing code."""
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise IngressError(f"failed to parse {filename}: {type(exc).__name__}: {exc}") from exc
    check_ast_limits(tree, max_nodes=max_nodes, max_depth=max_depth, filename=filename)
    return tree


def wrap_untrusted(label: str, content: str, nonce: str) -> str:
    """Wrap untrusted repository text in nonce-delimited boundaries for LLM calls."""
    safe_label = re.sub(r"[^A-Z0-9_]", "_", label.upper())
    start_tag = f"<<<UNTRUSTED_{safe_label}_{nonce}>>>"
    end_tag = f"<<<END_UNTRUSTED_{safe_label}_{nonce}>>>"
    sanitized = content.replace(end_tag, "[STRIPPED_END_TAG]").replace(start_tag, "[STRIPPED_START_TAG]")
    return f"{start_tag}\n{sanitized}\n{end_tag}"


def sanitize_prompt_comment_lines(masked_source: str) -> str:
    """Redact comment lines containing injection directives before LLM prompts."""
    out_lines: list[str] = []
    for line in masked_source.splitlines():
        if any(pat.search(line) for _, pat in _INJECTION_PATTERNS):
            stripped = line.lstrip()
            indent = line[: len(line) - len(stripped)]
            if stripped.startswith("#"):
                out_lines.append(f"{indent}# [REDACTED_UNTRUSTED_DIRECTIVE]")
                continue
        out_lines.append(line)
    return "\n".join(out_lines)


class IngressGuard:
    """Coordinates path jailing, size caps, Unicode cleanup, masking, and AST checks."""

    def __init__(self, cfg: Config, audit: AuditLogger, vault: SecretVault) -> None:
        self.cfg = cfg
        self.audit = audit
        self.vault = vault

    def read_safe_file(
        self, repo_root: Path, candidate: str | Path
    ) -> tuple[Path, str, str, list[SecretFinding], list[InjectionFinding]]:
        """Read and sanitize a single file strictly inside repo_root."""
        try:
            resolved = jail_path(repo_root, candidate)
        except IngressError as exc:
            self.audit.log("ingress_path_blocked", "ingress", {"candidate": str(candidate), "reason": str(exc)})
            raise

        if not resolved.is_file():
            raise IngressError(f"not a regular file: {candidate}")

        size = resolved.stat().st_size
        if size > self.cfg.max_file_bytes:
            msg = f"file exceeds {self.cfg.max_file_bytes} byte limit: {resolved.name} ({size} bytes)"
            self.audit.log("ingress_size_blocked", "ingress", {"file": resolved.name, "bytes": size})
            raise IngressError(msg)

        # Bounded read prevents TOCTOU growth past byte limit.
        with resolved.open("rb") as fh:
            raw_bytes = fh.read(self.cfg.max_file_bytes + 1)
        if len(raw_bytes) > self.cfg.max_file_bytes:
            msg = f"file exceeded {self.cfg.max_file_bytes} byte cap during read: {resolved.name}"
            self.audit.log("ingress_size_blocked", "ingress", {"file": resolved.name})
            raise IngressError(msg)

        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        text = raw_bytes.decode("utf-8", errors="replace")

        rel_path = resolved.relative_to(repo_root.resolve()).as_posix()
        clean_text, stripped_count = strip_invisible_unicode(text)
        if stripped_count:
            self.audit.log(
                "ingress_invisible_unicode_stripped",
                "ingress",
                {"file": rel_path, "count": stripped_count},
            )

        injections = scan_prompt_injection(clean_text, rel_path)
        for finding in injections:
            self.audit.log(
                "ingress_prompt_injection_alert",
                "ingress",
                {
                    "file": finding.file_path,
                    "line": finding.line,
                    "pattern": finding.pattern_name,
                },
            )

        masked_text, secrets_found = self.vault.mask_text(clean_text, rel_path)
        if secrets_found:
            self.audit.log(
                "ingress_secrets_masked",
                "ingress",
                {
                    "file": rel_path,
                    "count": len(secrets_found),
                    "placeholders": [s.placeholder for s in secrets_found],
                },
            )

        return resolved, masked_text, file_hash, secrets_found, injections

    def parse_python(self, source: str, filename: str) -> ast.Module:
        try:
            return parse_safe_ast(
                source,
                filename=filename,
                max_nodes=self.cfg.max_ast_nodes,
                max_depth=self.cfg.max_ast_depth,
            )
        except IngressError as exc:
            self.audit.log("ingress_ast_rejected", "ingress", {"file": filename, "reason": str(exc)})
            raise