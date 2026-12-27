# CopyTwin

**Offline-capable, zero-trust safe refactoring copilot for Python repositories.**

CopyTwin combines six static-first, agentic engineering checks into one cohesive engine using **zero third-party `pip install` packages** in the core (100% Python 3.12+ standard library).

## Capabilities

1. **CopyTwin (Core)** — Parses Python via stdlib `ast` (never executing target code), normalizes identifiers to `VAR_N` and literals to `CONST_TYPE`, detects **Type-1** (exact), **Type-2** (renamed), and **Type-3** (near-miss similarity >= 0.75) clones, and flags subtle behavioral divergences (flipped operators, missing checks, altered returns, broad/swallowed `except` blocks).
2. **BlastCheck** — Static AST call graph with import resolution mapping every caller file and line.
3. **EdgeHunt** — Plain-text `unittest` happy-path and edge-case (`None`, empty, zero, negative) drafts saved strictly as `.py.txt`, never auto-executed.
4. **DeadCodeMap** — Unused imports and unreferenced duplicate symbols, flagging dynamic lookups (`getattr`, `globals`, `import_module`) as `needs manual check`.
5. **DocTruth (Lite)** — Scans `README.md` and docstrings for stale references to duplicate function names.
6. **Secret Guard (Ingress)** — Masks API keys, tokens, passwords, and emails locally as `SECRET_1`, `SECRET_2`, ... before any LLM call or report export.

## Quickstart (100% Offline, Zero Installs)

```bash
# Run built-in test suite
python -m unittest discover -s tests -v

# Scan sample_repo completely offline (Tier 3 engine + Tier 2 SQLite cache)
python main.py --repo ./sample_repo --mode mock --approve

# Verify tamper-evident SHA-256 hash-chained audit log
python main.py --repo ./sample_repo --verify-audit
```

Draft outputs are written strictly inside `sample_repo/suggestions/`:
- `suggested_helper.py.txt`
- `suggested_tests.py.txt`
- `copytwin_report.html` (self-contained offline dashboard, zero CDN/npm dependencies)

Target source files are **never modified**.

## Optional Single-API-Key Live Mode

Set environment variables for one company-provided OpenAI-compatible chat endpoint:

```bash
# Windows PowerShell example
$env:COPYTWIN_API_KEY="your-company-key"
$env:COPYTWIN_API_URL="https://llm-gateway.corp.internal/v1/chat/completions"
$env:COPYTWIN_MODEL="gpt-4o-mini"
$env:SSL_CERT_FILE="C:\certs\corp-ca-bundle.pem"   # Optional corporate CA; TLS is never disabled

python main.py --repo ./sample_repo --mode auto
```

Repeated runs hit the local SQLite cache (`.copytwin_cache.db`) for 0 API tokens. After 2 consecutive live failures (HTTP 429/5xx/timeout/missing key), the Circuit Breaker opens for 60s and routes seamlessly offline (`Closed -> Open -> Half-Open`), logging every transition to `audit.jsonl`.

## Optional Local FastAPI Layer

```bash
pip install -r requirements-optional.txt
python api.py
```

`api.py` binds strictly to `127.0.0.1:8000`, enforces `ALLOWED_REPO_ROOT`, strict CORS, per-run random `X-CopyTwin-Token` on `POST` routes, 64 KB body-size limit, and strict security headers (`X-Content-Type-Options: nosniff`, `Content-Security-Policy`). Core CLI `main.py` continues working cleanly even when FastAPI is not installed.

## Security Architecture (OWASP Agentic & LLM Aligned)

- **Ingress (`security/ingress.py`)**: Canonical path jail (`Path.resolve().is_relative_to()`), 256 KB byte cap, iterative AST node/depth limits, invisible Unicode stripping, prompt-injection alert logging & nonce-delimited untrusted blocks, local `SecretVault` masking.
- **Policy Gate (`security/policy_gate.py`)**: Static least-privilege role→tool allowlist, strict runtime schema validation (rejecting unknown keys, wrong types, bool-as-int), per-run ephemeral `HMAC-SHA256` envelopes with nonce replay protection.
- **Storage (`storage.py`)**: Parameterized SQL exclusively; SQLite opened in `?mode=ro` URI mode for agent read paths; rows tagged `trust_level="untrusted"`.
- **Egress (`security/egress.py`)**: AST unsafe-call banlist catching bare calls (`eval`, `exec`, `compile`, `__import__`) AND aliased attribute chains (`builtins.eval`, `os.system`, `subprocess.*`, `shutil.rmtree`); secret re-scan; leftover injection scan; HTML/JSON escaping and `textContent`-only DOM rendering in `static/index.html`; draft-only jail under `suggestions/`.
- **Audit (`security/audit.py`)**: Append-only SHA-256 hash-chained `audit.jsonl` with `verify_chain()` tamper detection.