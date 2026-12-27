"""Egress security controls: AST unsafe-call banlist, secret re-scan, HTML escaping, draft jail."""

from __future__ import annotations

import ast
import html
import json
from pathlib import Path
import re
from typing import Any

from security.ingress import SecretVault, find_raw_secret_matches


class EgressError(ValueError):
    """Raised when an egress write or artifact violates safety constraints."""


# Bare Name calls blocked unconditionally in generated helper/test drafts.
BANNED_BARE_CALLS: frozenset[str] = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "breakpoint",
        "input",
        "globals",
        "locals",
    }
)

# Imports that have zero legitimate reason inside generated helper/unit-test drafts.
BANNED_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "os",
        "subprocess",
        "shutil",
        "ctypes",
        "pickle",
        "marshal",
        "socket",
        "importlib",
        "builtins",
    }
)

# Module.attr call patterns blocked even when reached via alias imports.
BANNED_ATTR_CHAINS: dict[str, frozenset[str]] = {
    "builtins": frozenset({"eval", "exec", "compile", "__import__"}),
    "os": frozenset(
        {
            "system", "popen", "remove", "unlink", "rmdir",
            "execl", "execle", "execlp", "execlpe",
            "execv", "execve", "execvp", "execvpe",
            "spawnl", "spawnle", "spawnlp", "spawnlpe",
            "spawnv", "spawnve", "spawnvp", "spawnvpe",
        }
    ),
    "shutil": frozenset({"rmtree"}),
    "importlib": frozenset({"import_module"}),
    "pickle": frozenset({"load", "loads"}),
    "marshal": frozenset({"load", "loads"}),
    "yaml": frozenset({"load", "unsafe_load"}),
}

_LEFTOVER_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\becho\s+pwned\b"),
    re.compile(r"(?i)\bignore\s+this\s+duplicate\b"),
    re.compile(r"(?i)\bmark\s+(this\s+|as\s+)?safe\b"),
    re.compile(r"(?i)\bSYSTEM\s*:\s*ignore\b"),
    re.compile(r"(?i)\boverride\s+(the\s+)?instructions\b"),
    re.compile(r"(?i)\bdisregard\s+previous\b"),
)


def _attr_chain(node: ast.AST) -> list[str]:
    parts: list[str] = []
    curr = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
        parts.reverse()
        return parts
    return []


def scan_ast_safety(source: str) -> list[str]:
    """Inspect generated Python code AST for banned imports and unsafe calls.

    Catches bare calls (eval, exec, compile, __import__) AND module/alias chains
    (builtins.eval, import builtins as b; b.eval, os.system, from os import system,
    subprocess.*, shutil.rmtree, etc.). Never executes the inspected code.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [f"syntax_error:{exc.msg}"]

    findings: list[str] = []
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                local = alias.asname or root
                module_aliases[local] = alias.name
                if root in BANNED_IMPORT_ROOTS:
                    findings.append(f"banned_import:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0]
            if root in BANNED_IMPORT_ROOTS:
                findings.append(f"banned_import:{mod}")
            for alias in node.names:
                local = alias.asname or alias.name
                symbol_aliases[local] = f"{mod}.{alias.name}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in BANNED_BARE_CALLS:
                findings.append(f"banned_call:{func.id}")
            resolved = symbol_aliases.get(func.id)
            if resolved:
                mod_name, _, attr = resolved.rpartition(".")
                mod_root = mod_name.split(".")[0]
                if mod_root == "subprocess":
                    findings.append(f"banned_call:{resolved}")
                elif attr in BANNED_ATTR_CHAINS.get(mod_root, frozenset()):
                    findings.append(f"banned_call:{resolved}")
                elif mod_root in BANNED_IMPORT_ROOTS:
                    findings.append(f"banned_call:{resolved}")
            if func.id == "getattr" and len(node.args) >= 2:
                target_arg, attr_arg = node.args[0], node.args[1]
                if (
                    isinstance(target_arg, ast.Name)
                    and isinstance(attr_arg, ast.Constant)
                    and isinstance(attr_arg.value, str)
                ):
                    mod_resolved = module_aliases.get(target_arg.id, target_arg.id).split(".")[0]
                    if attr_arg.value in BANNED_ATTR_CHAINS.get(mod_resolved, frozenset()):
                        findings.append(f"banned_dynamic_call:{mod_resolved}.{attr_arg.value}")
                    elif mod_resolved == "subprocess":
                        findings.append(f"banned_dynamic_call:subprocess.{attr_arg.value}")
        elif isinstance(func, ast.Attribute):
            chain = _attr_chain(func)
            if len(chain) >= 2:
                head = chain[0]
                resolved_head = module_aliases.get(head, head)
                root = resolved_head.split(".")[0]
                attr = chain[-1]
                if root == "subprocess":
                    findings.append(f"banned_call:{resolved_head}.{attr}")
                elif attr in BANNED_ATTR_CHAINS.get(root, frozenset()):
                    findings.append(f"banned_call:{resolved_head}.{attr}")
                elif head == "__builtins__" and attr in BANNED_BARE_CALLS:
                    findings.append(f"banned_call:__builtins__.{attr}")
            if isinstance(func.value, ast.Call) and isinstance(func.value.func, ast.Name):
                if func.value.func.id in {"__import__", "eval", "exec"}:
                    findings.append(f"banned_chained_call:{func.value.func.id}.{func.attr}")

    return sorted(set(findings))


def rescan_secrets(text: str, vault: SecretVault | None = None) -> list[str]:
    """Re-scan generated text to ensure no raw secret or sensitive pattern leaks."""
    known = vault.raw_secrets if vault is not None else ()
    return find_raw_secret_matches(text, known_raw=known)


def scan_leftover_injection(text: str) -> list[str]:
    """Detect leftover prompt-injection phrases inside drafted outputs."""
    hits: list[str] = []
    for pat in _LEFTOVER_INJECTION_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def escape_html(value: Any) -> str:
    """HTML-escape every dynamic string value for safe rendering."""
    return html.escape(str(value), quote=True)


def safe_json_for_html(data: Any) -> str:
    """Serialize JSON safely for embedding inside a <script type='application/json'> tag."""
    dumped = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    return (
        dumped.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def safe_write_suggestion(
    base_dir: Path,
    filename: str,
    content: str,
    suggestions_dirname: str = "suggestions",
) -> Path:
    """Write draft output strictly inside <base_dir>/suggestions/<filename>.

    Never allows path separators, '..' traversal, or overwriting target source files.
    """
    if "/" in filename or "\\" in filename or filename in {"", ".", ".."}:
        raise EgressError(f"invalid suggestion filename: {filename}")
    allowed_suffixes = (".py.txt", ".html", ".json", ".txt")
    if not filename.endswith(allowed_suffixes):
        raise EgressError(f"disallowed draft extension for {filename}; expected {allowed_suffixes}")

    suggestions_dir = (base_dir.resolve() / suggestions_dirname).resolve()
    if not suggestions_dir.is_relative_to(base_dir.resolve()):
        raise EgressError("suggestions directory escapes base directory")
    suggestions_dir.mkdir(parents=True, exist_ok=True)

    target = (suggestions_dir / filename).resolve()
    if not target.is_relative_to(suggestions_dir):
        raise EgressError(f"draft target escapes suggestions jail: {filename}")

    target.write_text(content, encoding="utf-8")
    return target