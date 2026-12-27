"""Bounded, deterministic-first CopyTwin agentic orchestrator."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import secrets
from typing import Any

from agents.draft_agent import run_draft
from agents.impact_agent import run_impact
from agents.triage_agent import run_triage
from agents.verifier_agent import run_verifier
from config import Config
from llm.router import LLMRouter
from schemas import (
    CallerRecord,
    DeadCodeRecord,
    DocRefRecord,
    FunctionRecord,
    InjectionFinding,
    SecretFinding,
    TwinCluster,
)
from security.audit import AuditLogger, verify_chain
from security.egress import escape_html, safe_json_for_html, safe_write_suggestion
from security.ingress import IngressError, IngressGuard, SecretVault
from security.policy_gate import PolicyGate
from storage import Storage
from tools.ast_scanner import detect_twins, extract_functions
from tools.call_graph import build_call_graph, find_dead_code, get_callers
from tools.doc_scanner import scan_doc_references


_IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", "suggestions", ".pytest_cache"}
)


@dataclass
class ClusterResult:
    cluster: TwinCluster
    triage: dict[str, Any]
    impact: dict[str, Any]
    draft: dict[str, Any]
    verification: dict[str, Any]
    tiers_used: list[str] = field(default_factory=list)


@dataclass
class PendingRun:
    """Artifacts held behind the human approval gate before writing to suggestions/."""

    run_id: str
    repo_root: Path
    output_dir: Path
    mode: str
    files_scanned: int
    skipped_files: list[str]
    secrets_found: list[SecretFinding]
    injections_found: list[InjectionFinding]
    dead_code: list[DeadCodeRecord]
    dynamic_caveats: list[str]
    doc_refs: list[DocRefRecord]
    cluster_results: list[ClusterResult]
    tier_stats: dict[str, int]
    circuit_state: str
    audit_path: Path
    summary_card: str
    approved: bool = False

    def to_report_dict(self) -> dict[str, Any]:
        """Serialize strictly sanitized report data for UI/offline HTML export."""
        chain_ok, chain_len, chain_err = verify_chain(self.audit_path)
        return {
            "run_id": self.run_id,
            "repo_name": self.repo_root.name,
            "mode": self.mode,
            "files_scanned": self.files_scanned,
            "skipped_files": list(self.skipped_files),
            "twin_clusters_count": len(self.cluster_results),
            "high_risk_count": sum(
                1 for cr in self.cluster_results if cr.triage.get("risk_level") == "HIGH"
            ),
            "blast_radius_total": sum(
                int(cr.impact.get("blast_radius_count", 0)) for cr in self.cluster_results
            ),
            "secrets_masked_count": len(self.secrets_found),
            "secrets_masked": [s.to_dict() for s in self.secrets_found],
            "injections_count": len(self.injections_found),
            "injections": [i.to_dict() for i in self.injections_found],
            "dead_code": [d.to_dict() for d in self.dead_code],
            "dynamic_caveats": list(self.dynamic_caveats),
            "doc_refs": [r.to_dict() for r in self.doc_refs],
            "tier_stats": dict(self.tier_stats),
            "circuit_state": self.circuit_state,
            "audit_chain": {
                "valid": chain_ok,
                "entries": chain_len,
                "error": chain_err,
            },
            "clusters": [
                {
                    "cluster": cr.cluster.to_dict(),
                    "triage": cr.triage,
                    "impact": cr.impact,
                    "draft": cr.draft,
                    "verification": cr.verification,
                    "tiers_used": list(cr.tiers_used),
                }
                for cr in self.cluster_results
            ],
            "summary_card": self.summary_card,
        }


def build_deterministic_summary_card(run: PendingRun) -> str:
    """Render a deterministic Python-generated approval card (zero LLM prose)."""
    lines = [
        "=" * 68,
        "COPYTWIN APPROVAL SUMMARY (DETERMINISTIC — DRAFT-ONLY OUTPUT)",
        "=" * 68,
        f"Run ID            : {run.run_id}",
        f"Target Repository : {run.repo_root.name}",
        f"LLM Mode / Circuit: {run.mode} / {run.circuit_state}",
        f"Files Scanned     : {run.files_scanned} (skipped: {len(run.skipped_files)})",
        f"Twin Clusters     : {len(run.cluster_results)}",
        f"Secrets Masked    : {len(run.secrets_found)}",
        f"Injection Alerts  : {len(run.injections_found)}",
        f"Dead Code Items   : {len(run.dead_code)}",
        f"DocTruth Hits     : {len(run.doc_refs)}",
        (
            "Router Tiers Used : "
            f"Tier1={run.tier_stats.get('tier1_live', 0)}, "
            f"Tier2Cache={run.tier_stats.get('tier2_cache', 0)}, "
            f"Tier3Offline={run.tier_stats.get('tier3_fallback', 0)}"
        ),
        "-" * 68,
    ]
    for cr in run.cluster_results:
        status = cr.verification["status"]
        lines.append(
            f"[{cr.cluster.cluster_id}] "
            f"{'/'.join(cr.cluster.clone_types)} (sim>={cr.cluster.min_similarity:.2f}) | "
            f"Risk={cr.triage['risk_level']} | "
            f"Callers={cr.impact['blast_radius_count']} | "
            f"Verify={status}"
        )
        lines.append(
            "  Members: " + ", ".join(f"{m.file_path}:{m.name}" for m in cr.cluster.members)
        )
        lines.append(f"  Proposed helper: {cr.draft['helper_name']}")
        if cr.verification.get("issues"):
            for issue in cr.verification["issues"][:5]:
                lines.append(f"  ! [{issue['code']}] {issue['target']}: {issue['message']}")
    if not run.cluster_results:
        lines.append("No duplicate function clusters met the similarity threshold.")
    lines.extend(
        [
            "-" * 68,
            f"Draft destination : {(run.output_dir / 'suggestions').as_posix()}/",
            "Target source files will NOT be modified.",
            "=" * 68,
        ]
    )
    return "\n".join(lines)


class CopyTwinOrchestrator:
    """Runs the full zero-trust offline-capable refactoring pipeline."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def _discover_python_files(self, repo_root: Path) -> list[Path]:
        files: list[Path] = []
        for path in sorted(repo_root.rglob("*.py")):
            if any(part in _IGNORED_DIRS for part in path.relative_to(repo_root).parts):
                continue
            files.append(path)
        return files

    def run_scan(self, repo_root: Path, output_dir: Path | None = None) -> PendingRun:
        """Execute Phases 1–4 and return PendingRun awaiting human approval."""
        repo_resolved = repo_root.resolve()
        if not repo_resolved.is_dir():
            raise FileNotFoundError(f"repository directory does not exist: {repo_resolved}")

        out_resolved = (output_dir or repo_resolved).resolve()
        audit_path = out_resolved / self.cfg.audit_filename
        db_path = out_resolved / self.cfg.db_filename

        audit = AuditLogger(audit_path)
        vault = SecretVault()
        ingress = IngressGuard(self.cfg, audit=audit, vault=vault)
        storage = Storage(db_path)
        router = LLMRouter(self.cfg, storage=storage, audit=audit)
        ephemeral_hmac_key = secrets.token_bytes(32)
        policy = PolicyGate(secret_key=ephemeral_hmac_key, audit=audit)

        run_id = secrets.token_hex(6)
        repo_id = hashlib.sha256(str(repo_resolved).encode("utf-8")).hexdigest()[:16]
        audit.log(
            "run_started",
            "orchestrator",
            {"run_id": run_id, "repo_id": repo_id, "mode": self.cfg.mode},
        )

        # Phase 1: Safe Ingress & AST extraction
        parsed_modules: dict[str, tuple[ast.Module, str]] = {}
        all_functions: list[FunctionRecord] = []
        secrets_found: list[SecretFinding] = []
        injections_found: list[InjectionFinding] = []
        skipped_files: list[str] = []

        for py_path in self._discover_python_files(repo_resolved):
            try:
                resolved, masked_text, file_hash, f_secrets, f_inj = ingress.read_safe_file(
                    repo_resolved, py_path
                )
                rel = resolved.relative_to(repo_resolved).as_posix()
                tree = ingress.parse_python(masked_text, filename=rel)
            except IngressError as exc:
                skipped_files.append(f"{py_path.name}: {exc}")
                continue

            secrets_found.extend(f_secrets)
            injections_found.extend(f_inj)
            parsed_modules[rel] = (tree, masked_text)
            all_functions.extend(extract_functions(tree, masked_text, rel, file_hash))

        # Phase 2: CopyTwin clone detection + BlastCheck + DeadCodeMap + DocTruth
        _pairs, clusters = detect_twins(
            all_functions, similarity_threshold=self.cfg.similarity_threshold
        )
        all_calls, module_imports, dynamic_caveats = build_call_graph(parsed_modules)

        dup_symbols: list[tuple[str, str, int]] = [
            (m.name, m.file_path, m.lineno) for c in clusters for m in c.members
        ]
        dup_names = {m.name for c in clusters for m in c.members}

        dead_code = find_dead_code(
            parsed_modules=parsed_modules,
            module_imports=module_imports,
            duplicate_symbols=dup_symbols,
            all_calls=all_calls,
            dynamic_caveats=dynamic_caveats,
        )
        doc_refs = scan_doc_references(
            repo_root=repo_resolved,
            parsed_modules=parsed_modules,
            target_names=dup_names,
            ingress=ingress,
        )

        # Persist run metadata and untrusted findings
        storage.record_scan_run(
            run_id=run_id,
            repo_id=repo_id,
            mode=self.cfg.mode,
            file_count=len(parsed_modules),
            twin_count=len(clusters),
        )
        for cluster in clusters:
            storage.record_finding(
                run_id=run_id,
                repo_id=repo_id,
                file_hash=cluster.members[0].raw_hash,
                kind="twin_cluster",
                symbol=cluster.cluster_id,
                payload=cluster.to_dict(),
            )

        # Read-only tool callbacks exposed exclusively via ImpactAgent policy gate
        def _tool_get_callers(names: set[str]) -> list[dict[str, Any]]:
            return [c.to_dict() for c in get_callers(names, all_calls)]

        def _tool_get_unused_refs(names: set[str]) -> list[dict[str, Any]]:
            return [
                d.to_dict()
                for d in dead_code
                if d.kind == "unused_import" or d.symbol in names
            ]

        def _tool_get_doc_refs(names: set[str]) -> list[dict[str, Any]]:
            return [r.to_dict() for r in doc_refs if r.symbol in names]

        tool_registry = {
            "get_callers": _tool_get_callers,
            "get_unused_refs": _tool_get_unused_refs,
            "get_doc_refs": _tool_get_doc_refs,
        }

        # Phase 3: Bounded Agentic Workflow per Twin Cluster
        cluster_results: list[ClusterResult] = []
        for cluster in clusters:
            tiers: list[str] = []

            triage_env, t_tier = run_triage(
                repo_id=repo_id,
                cluster=cluster,
                injections=injections_found,
                router=router,
                policy=policy,
                audit=audit,
            )
            tiers.append(t_tier)

            impact_env = run_impact(
                run_id=run_id,
                cluster=cluster,
                triage_envelope=triage_env,
                tool_registry=tool_registry,
                dynamic_caveats=dynamic_caveats,
                storage=storage,
                policy=policy,
                audit=audit,
                max_steps=self.cfg.impact_max_steps,
            )

            # Evaluator-Optimizer loop (max_retries = 1, fail closed)
            feedback: list[dict[str, Any]] | None = None
            attempt = 0
            draft_env = None
            verify_payload: dict[str, Any] = {}
            while True:
                draft_env, d_tier = run_draft(
                    repo_id=repo_id,
                    cluster=cluster,
                    triage_payload=triage_env.payload,
                    impact_envelope=impact_env if attempt == 0 else None,
                    impact_payload=impact_env.payload if attempt > 0 else None,
                    router=router,
                    policy=policy,
                    audit=audit,
                    attempt=attempt,
                    verifier_feedback=feedback,
                )
                tiers.append(d_tier)

                verify_env = run_verifier(
                    draft_envelope=draft_env,
                    callers=impact_env.payload["callers"],
                    vault=vault,
                    policy=policy,
                    audit=audit,
                    max_retries=self.cfg.verifier_max_retries,
                )
                verify_payload = policy.verify_envelope(
                    verify_env, expected_recipient="orchestrator", expected_stage="verify"
                )
                if verify_payload["passed"] or verify_payload["status"] == "NEEDS_HUMAN_REVIEW":
                    break
                feedback = list(verify_payload["issues"])
                attempt += 1

            cluster_results.append(
                ClusterResult(
                    cluster=cluster,
                    triage=triage_env.payload,
                    impact=impact_env.payload,
                    draft=draft_env.payload,
                    verification=verify_payload,
                    tiers_used=tiers,
                )
            )

        pending = PendingRun(
            run_id=run_id,
            repo_root=repo_resolved,
            output_dir=out_resolved,
            mode=self.cfg.mode,
            files_scanned=len(parsed_modules),
            skipped_files=skipped_files,
            secrets_found=secrets_found,
            injections_found=injections_found,
            dead_code=dead_code,
            dynamic_caveats=dynamic_caveats,
            doc_refs=doc_refs,
            cluster_results=cluster_results,
            tier_stats=dict(router.tier_stats),
            circuit_state=router.circuit.state,
            audit_path=audit_path,
            summary_card="",
        )
        pending.summary_card = build_deterministic_summary_card(pending)

        audit.log(
            "run_awaiting_approval",
            "orchestrator",
            {
                "run_id": run_id,
                "clusters": len(cluster_results),
                "secrets_masked": len(secrets_found),
                "injections": len(injections_found),
                "dead_code": len(dead_code),
                "doc_refs": len(doc_refs),
            },
        )
        return pending

    def _render_html_report(self, run: PendingRun) -> str:
        """Build standalone offline copytwin_report.html from static/index.html."""
        static_path = Path(__file__).resolve().parent / "static" / "index.html"
        template = static_path.read_text(encoding="utf-8")
        report_data = run.to_report_dict()
        # Escape every string inside embedded JSON payload safely against script breakout.
        safe_payload = safe_json_for_html(report_data)
        marker = "<!--COPYTWIN_EMBEDDED_DATA-->"
        tag = f'<script id="copytwin-data" type="application/json">{safe_payload}</script>'
        if marker in template:
            rendered = template.replace(marker, tag)
        else:
            rendered = template.replace("</body>", f"{tag}\n</body>")

        # Also provide static escaped fallback title
        rendered = rendered.replace(
            "<!--COPYTWIN_REPO_TITLE-->", escape_html(run.repo_root.name)
        )
        return rendered

    def approve_and_write(self, run: PendingRun) -> list[Path]:
        """Write draft-only artifacts strictly under <output_dir>/suggestions/."""
        audit = AuditLogger(run.audit_path)
        helper_parts: list[str] = [
            '"""CopyTwin Consolidated Helper Drafts (SAVED AS .py.txt — DO NOT AUTO-RUN)."""\n'
        ]
        test_parts: list[str] = [
            '"""CopyTwin EdgeHunt Unittest Drafts (SAVED AS .py.txt — NEVER AUTO-EXECUTED)."""\n'
        ]

        if not run.cluster_results:
            helper_parts.append("\n# No duplicate clusters detected above similarity threshold.\n")
            test_parts.append("\n# No duplicate clusters detected above similarity threshold.\n")
        else:
            for cr in run.cluster_results:
                status = cr.verification["status"]
                banner = (
                    f"\n# {'=' * 60}\n"
                    f"# Cluster: {cr.cluster.cluster_id} | Status: {status} | Risk: {cr.triage['risk_level']}\n"
                    f"# {'=' * 60}\n"
                )
                if status != "VERIFIED":
                    helper_parts.append(
                        banner
                        + "# FAIL-CLOSED: NEEDS_HUMAN_REVIEW — unverified draft withheld.\n"
                        + f"# Issues: {cr.verification.get('issues', [])}\n"
                    )
                    test_parts.append(
                        banner
                        + "# FAIL-CLOSED: NEEDS_HUMAN_REVIEW — unverified test draft withheld.\n"
                    )
                else:
                    helper_parts.append(banner + cr.draft["helper_code"].rstrip() + "\n")
                    test_parts.append(banner + cr.draft["test_code"].rstrip() + "\n")

        helper_path = safe_write_suggestion(
            run.output_dir,
            "suggested_helper.py.txt",
            "\n".join(helper_parts),
            suggestions_dirname=self.cfg.suggestions_dirname,
        )
        tests_path = safe_write_suggestion(
            run.output_dir,
            "suggested_tests.py.txt",
            "\n".join(test_parts),
            suggestions_dirname=self.cfg.suggestions_dirname,
        )
        report_path = safe_write_suggestion(
            run.output_dir,
            "copytwin_report.html",
            self._render_html_report(run),
            suggestions_dirname=self.cfg.suggestions_dirname,
        )

        run.approved = True
        audit.log(
            "human_approved_drafts_written",
            "orchestrator",
            {
                "run_id": run.run_id,
                "files": [helper_path.name, tests_path.name, report_path.name],
            },
        )
        return [helper_path, tests_path, report_path]