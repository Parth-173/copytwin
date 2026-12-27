"""Optional FastAPI wrapper around CopyTwinOrchestrator (binds strictly to 127.0.0.1).

Install optional dependencies only if you want the local web API:
    pip install -r requirements-optional.txt

Run:
    python api.py
"""

from __future__ import annotations

import hmac
import os
import io
from pathlib import Path
import secrets
import sys
from typing import Any
import zipfile

from config import Config, resolve_allowed_root
from orchestrator import CopyTwinOrchestrator, PendingRun
from security.audit import verify_chain
from security.egress import escape_html
from security.ingress import IngressError, jail_path

try:
    from fastapi import FastAPI, HTTPException, Request, Response
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
    from pydantic import BaseModel, Field
except ImportError as exc:  # pragma: no cover - optional dependency
    raise SystemExit(
        "Optional dependency missing: install 'fastapi' and 'uvicorn' via "
        "`pip install -r requirements.txt` to run api.py. "
        "Core CLI `main.py` works without them."
    ) from exc


_CFG = Config.from_env(mode="auto")
_CSRF_TOKEN = os.environ.get("COPYTWIN_ACCESS_TOKEN", "").strip() or secrets.token_urlsafe(32)
_ALLOWED_ROOT = resolve_allowed_root(_CFG, Path.cwd())
_CSRF_TOKEN = secrets.token_urlsafe(32)
_PENDING_RUNS: dict[str, PendingRun] = {}


class ScanRequest(BaseModel):
    repo_path: str = Field(default="./sample_repo", max_length=512)
    mode: str = Field(default="mock", pattern="^(auto|live|mock)$")


class ApproveRequest(BaseModel):
    run_id: str = Field(min_length=4, max_length=64)


app = FastAPI(title="CopyTwin Local API", docs_url=None, redoc_url=None, openapi_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[f"http://{_CFG.api_host}:{_CFG.api_port}"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-CopyTwin-Token"],
)


@app.middleware("http")
async def security_and_size_middleware(request: Request, call_next: Any) -> Response:
    # Request body size cap
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > _CFG.api_max_body_bytes:
                return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})

    if request.method == "POST":
        body = await request.body()
        if len(body) > _CFG.api_max_body_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        token = request.headers.get("X-CopyTwin-Token", "")
        if not hmac.compare_digest(token, _CSRF_TOKEN):
            return JSONResponse(status_code=403, content={"detail": "Invalid or missing X-CopyTwin-Token"})

    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'none'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    )
    return response


@app.get("/", response_class=HTMLResponse)
def serve_dashboard() -> HTMLResponse:
    static_path = Path(__file__).resolve().parent / "static" / "index.html"
    html_text = static_path.read_text(encoding="utf-8")
    token_meta = f'<meta name="copytwin-token" content="{escape_html(_CSRF_TOKEN)}">'
    html_text = html_text.replace("<!--COPYTWIN_CSRF_META-->", token_meta)
    html_text = html_text.replace("<!--COPYTWIN_REPO_TITLE-->", "Local Workspace")
    return HTMLResponse(content=html_text)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "bind": f"{_CFG.api_host}:{_CFG.api_port}",
        "allowed_root": _ALLOWED_ROOT.name,
    }


@app.post("/api/scan")
def run_scan(req: ScanRequest) -> dict[str, Any]:
    try:
        target = jail_path(_ALLOWED_ROOT, req.repo_path)
    except IngressError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    if not target.is_dir():
        raise HTTPException(status_code=404, detail="Repository directory not found")

    cfg = Config.from_env(mode=req.mode)
    orchestrator = CopyTwinOrchestrator(cfg)
    try:
        pending = orchestrator.run_scan(target, output_dir=target)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc

    _PENDING_RUNS[pending.run_id] = pending
    return {
        "run_id": pending.run_id,
        "approved": pending.approved,
        "report": pending.to_report_dict(),
    }


@app.post("/api/approve")
def approve_run(req: ApproveRequest) -> dict[str, Any]:
    pending = _PENDING_RUNS.get(req.run_id)
    if pending is None:
        raise HTTPException(status_code=404, detail="Unknown or expired run_id")
    if pending.approved:
        return {"run_id": pending.run_id, "status": "already_approved", "written": []}

    cfg = Config.from_env(mode=pending.mode)
    orchestrator = CopyTwinOrchestrator(cfg)
    written = orchestrator.approve_and_write(pending)
    return {
        "run_id": pending.run_id,
        "status": "approved",
        "written": [p.name for p in written],
        "suggestions_dir": (pending.output_dir / cfg.suggestions_dirname).name,
    }


@app.get("/api/audit/verify")
def audit_verify(repo_path: str = "./sample_repo") -> dict[str, Any]:
    try:
        target = jail_path(_ALLOWED_ROOT, repo_path)
    except IngressError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    audit_path = target / _CFG.audit_filename
    valid, count, err = verify_chain(audit_path)
    return {"valid": valid, "entries": count, "error": err}

_DEMO_REPOS = frozenset({"sample_repo", "sample_repo_extended", "sample_repo_security"})


def _resolve_demo_repo(repo_name: str) -> Path:
    if repo_name not in _DEMO_REPOS:
        raise HTTPException(status_code=400, detail="Invalid demo repo")
    try:
        target = jail_path(_ALLOWED_ROOT, repo_name)
    except IngressError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if not target.is_dir():
        raise HTTPException(status_code=404, detail="Repository directory not found")
    return target


@app.get("/api/outputs/{repo_name}/report", response_class=HTMLResponse)
def view_report(repo_name: str) -> HTMLResponse:
    """Open copytwin_report.html directly in the browser."""
    target = _resolve_demo_repo(repo_name)
    target_resolved = target.resolve()
    suggestions_raw = target / _CFG.suggestions_dirname
    suggestions_dir = suggestions_raw.resolve()
    report_path = suggestions_dir / "copytwin_report.html"
    if (
        suggestions_raw.is_symlink()
        or not suggestions_dir.is_relative_to(target_resolved)
        or report_path.is_symlink()
        or not report_path.is_file()
        or not report_path.resolve().is_relative_to(suggestions_dir)
    ):
        raise HTTPException(
            status_code=404,
            detail="Report not generated yet. Run Scan and click Approve first.",
        )
    return HTMLResponse(content=report_path.read_text(encoding="utf-8"))


@app.get("/api/outputs/{repo_name}/download")
def download_outputs_zip(repo_name: str) -> StreamingResponse:
    """Bundle all generated suggestions/ files and audit.jsonl into an in-memory ZIP."""
    target = _resolve_demo_repo(repo_name)
    target_resolved = target.resolve()
    found_files: list[tuple[str, Path]] = []

    suggestions_raw = target / _CFG.suggestions_dirname
    suggestions_dir = suggestions_raw.resolve()
    if (
        not suggestions_raw.is_symlink()
        and suggestions_dir.is_dir()
        and suggestions_dir.is_relative_to(target_resolved)
    ):
        for path in sorted(suggestions_dir.iterdir()):
            if (
                path.is_file()
                and not path.is_symlink()
                and path.resolve().is_relative_to(suggestions_dir)
            ):
                found_files.append((f"{_CFG.suggestions_dirname}/{path.name}", path))

    audit_path = target / _CFG.audit_filename
    if (
        audit_path.is_file()
        and not audit_path.is_symlink()
        and audit_path.resolve().is_relative_to(target_resolved)
    ):
        found_files.append((_CFG.audit_filename, audit_path))

    if not found_files:
        raise HTTPException(
            status_code=404,
            detail="No generated files found. Run Scan and click Approve first.",
        )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, full_path in found_files:
            zf.writestr(arcname, full_path.read_bytes())
    buffer.seek(0)

    return StreamingResponse(
        buffer,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{repo_name}_copytwin_outputs.zip"'
        },
    )


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    print(f"CopyTwin API binding strictly to http://{_CFG.api_host}:{_CFG.api_port}")
    print(f"ALLOWED_REPO_ROOT : {_ALLOWED_ROOT}")
    print(f"X-CopyTwin-Token  : {_CSRF_TOKEN}")
    uvicorn.run(app, host=_CFG.api_host, port=_CFG.api_port)