"""Core functional tests for CopyTwin, BlastCheck, DeadCodeMap, DocTruth, Router, and E2E."""

from __future__ import annotations

import ast
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.verifier_agent import run_verifier
from config import Config
from llm.live_client import LiveClientError
from llm.router import CircuitBreaker, LLMRouter
from orchestrator import CopyTwinOrchestrator
from security.audit import AuditLogger, verify_chain
from security.ingress import IngressGuard, SecretVault, parse_safe_ast
from security.policy_gate import PolicyGate
from storage import Storage
from tools.ast_scanner import detect_twins, extract_functions
from tools.call_graph import build_call_graph, find_dead_code, get_callers
from tools.doc_scanner import scan_doc_references


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class FailingLiveClient:
    def __init__(self, fail_times: int = 5) -> None:
        self.calls = 0
        self.fail_times = fail_times

    def generate_json(self, system_prompt: str, user_prompt: str, stage: str) -> dict:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise LiveClientError("simulated HTTP 429 rate limit")
        return {
            "cluster_id": "CLUSTER_1",
            "clone_classification": "Type-3",
            "risk_level": "HIGH",
            "behavioral_summary": "recovered live",
            "differences": [],
            "recommendation": "consolidate",
            "canonical_name": "helper_fn",
            "injection_alerts_count": 0,
        }


class TestCoreEngine(unittest.TestCase):
    def test_type1_type2_type3_clone_detection_and_diff(self) -> None:
        src_a = (
            "def price_one(price, qty, pct):\n"
            "    # comment A\n"
            "    total = price * qty\n"
            "    if total > 100:\n"
            "        total = total - (total * pct / 100)\n"
            "    return round(total, 2)\n"
        )
        src_b_type1 = (
            "def price_one(price, qty, pct):\n"
            '    """Extra docstring ignored in Type-1."""\n'
            "    total = price * qty\n\n"
            "    if total > 100:\n"
            "        total = total - (total * pct / 100)\n"
            "    return round(total, 2)\n"
        )
        src_c_type2 = (
            "def compute_cost(amount, count, rate):\n"
            "    subtotal = amount * count\n"
            "    if subtotal > 50:\n"
            "        subtotal = subtotal - (subtotal * rate / 50)\n"
            "    return round(subtotal, 3)\n"
        )
        src_d_type3 = (
            "def calc_cost_v2(amount, count, rate):\n"
            "    subtotal = amount * count\n"
            "    try:\n"
            "        if subtotal >= 100:\n"
            "            subtotal = subtotal - (subtotal * rate / 100)\n"
            "    except Exception:\n"
            "        pass\n"
            "    return round(subtotal, 2)\n"
        )

        funcs = []
        for fname, src in [
            ("a.py", src_a),
            ("b.py", src_b_type1),
            ("c.py", src_c_type2),
            ("d.py", src_d_type3),
        ]:
            tree = parse_safe_ast(src, fname)
            funcs.extend(extract_functions(tree, src, fname, f"hash_{fname}"))

        pairs, clusters = detect_twins(funcs, similarity_threshold=0.75)
        types_found = {p.clone_type for p in pairs}
        self.assertIn("Type-1", types_found)
        self.assertIn("Type-2", types_found)
        self.assertIn("Type-3", types_found)
        self.assertEqual(len(clusters), 1)

        # Verify flipped operator + broad except detected between a.py and d.py
        pair_ad = next(
            p for p in pairs if {p.func_a.file_path, p.func_b.file_path} == {"a.py", "d.py"}
        )
        self.assertTrue(pair_ad.behavioral_diff.flipped_operators)
        self.assertTrue(pair_ad.behavioral_diff.broad_excepts)

    def test_blastcheck_deadcodemap_and_doctruth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            mod_a = "def legacy_fn(x):\n    return x + 1\n"
            mod_b = (
                "import csv\n"
                "from mod_a import legacy_fn as lf\n"
                "def run(v):\n"
                "    return lf(v) + getattr(object(), 'x', 0)\n"
            )
            (td / "mod_a.py").write_text(mod_a, encoding="utf-8")
            (td / "mod_b.py").write_text(mod_b, encoding="utf-8")
            (td / "README.md").write_text("Docs mention legacy_fn here.\n", encoding="utf-8")

            parsed = {
                "mod_a.py": (parse_safe_ast(mod_a, "mod_a.py"), mod_a),
                "mod_b.py": (parse_safe_ast(mod_b, "mod_b.py"), mod_b),
            }
            calls, imports, caveats = build_call_graph(parsed)
            callers = get_callers({"legacy_fn"}, calls)
            self.assertEqual(len(callers), 1)
            self.assertEqual(callers[0].caller_file, "mod_b.py")
            self.assertTrue(any("getattr" in c for c in caveats))

            dead = find_dead_code(parsed, imports, [("unused_dup", "mod_a.py", 1)], calls, caveats)
            kinds = {d.symbol: d for d in dead}
            self.assertIn("csv", kinds)
            self.assertTrue(kinds["csv"].needs_manual_check)
            self.assertIn("unused_dup", kinds)
            self.assertTrue(kinds["unused_dup"].needs_manual_check)

            cfg = Config.from_env(mode="mock")
            audit = AuditLogger(td / "audit.jsonl")
            guard = IngressGuard(cfg, audit=audit, vault=SecretVault())
            doc_refs = scan_doc_references(td, parsed, {"legacy_fn"}, guard)
            self.assertEqual(len(doc_refs), 1)
            self.assertEqual(doc_refs[0].source_kind, "markdown")

    def test_circuit_breaker_transitions_and_audit_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            audit = AuditLogger(audit_path)
            clock = FakeClock(100.0)
            cb = CircuitBreaker(failure_threshold=2, recovery_timeout=60.0, audit=audit, clock=clock)

            self.assertEqual(cb.state, CircuitBreaker.CLOSED)
            self.assertTrue(cb.allow_request())
            cb.record_failure("http_429")
            self.assertEqual(cb.state, CircuitBreaker.CLOSED)
            cb.record_failure("http_500")
            self.assertEqual(cb.state, CircuitBreaker.OPEN)
            self.assertFalse(cb.allow_request())

            # Advance clock 60s -> HALF_OPEN probe allowed
            clock.now += 60.0
            self.assertTrue(cb.allow_request())
            self.assertEqual(cb.state, CircuitBreaker.HALF_OPEN)

            # Probe failure -> back to OPEN
            cb.record_failure("timeout")
            self.assertEqual(cb.state, CircuitBreaker.OPEN)

            # Advance clock again -> HALF_OPEN -> probe success -> CLOSED
            clock.now += 61.0
            self.assertTrue(cb.allow_request())
            self.assertEqual(cb.state, CircuitBreaker.HALF_OPEN)
            cb.record_success()
            self.assertEqual(cb.state, CircuitBreaker.CLOSED)

            ok, count, err = verify_chain(audit_path)
            self.assertTrue(ok, err)
            self.assertEqual(count, 5)

    def test_sqlite_cache_hit_consumes_zero_live_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            cfg = Config(mode="auto", api_key="k", api_url="https://example.invalid/v1/chat")
            audit = AuditLogger(td / "audit.jsonl")
            storage = Storage(td / "cache.db")
            live = FailingLiveClient(fail_times=0)
            router = LLMRouter(cfg=cfg, storage=storage, audit=audit, live_client=live)

            offline_ctx = {"cluster_id": "CLUSTER_1"}
            out1, tier1 = router.route(
                repo_id="r1",
                file_hash="fh1",
                stage="triage",
                system_prompt="sys",
                user_prompt="usr",
                offline_context=offline_ctx,
            )
            self.assertEqual(tier1, "tier1_live")
            self.assertEqual(live.calls, 1)

            # Simulate live AI becoming unavailable on the second call -> Tier-2 cache fallback.
            fallback_live = FailingLiveClient(fail_times=1)
            fallback_router = LLMRouter(cfg=cfg, storage=storage, audit=audit, live_client=fallback_live)
            out2, tier2 = fallback_router.route(
                repo_id="r1",
                file_hash="fh1",
                stage="triage",
                system_prompt="sys",
                user_prompt="usr",
                offline_context=offline_ctx,
            )
            self.assertEqual(tier2, "tier2_cache")
            self.assertEqual(fallback_live.calls, 1)
            self.assertEqual(out1, out2)

    def test_verifier_fail_closed_needs_human_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditLogger(Path(tmp) / "audit.jsonl")
            policy = PolicyGate(secrets.token_bytes(32), audit=audit)
            vault = SecretVault()

            bad_draft = {
                "cluster_id": "CLUSTER_1",
                "helper_name": "h",
                "helper_code": "import os\ndef h(x):\n    return os.system(x)\n",
                "test_code": "import unittest\n",
                "doc_updates": [],
                "attempt": 0,
            }
            env0 = policy.sign_envelope("draft_agent", "verifier_agent", "draft", bad_draft)
            v0 = run_verifier(
                draft_envelope=env0,
                callers=[],
                vault=vault,
                policy=policy,
                audit=audit,
                max_retries=1,
            )
            self.assertEqual(v0.payload["status"], "RETRY")
            self.assertFalse(v0.payload["passed"])

            # Attempt 1 still unsafe -> fail closed NEEDS_HUMAN_REVIEW
            bad_draft_retry = {**bad_draft, "attempt": 1}
            env1 = policy.sign_envelope("draft_agent", "verifier_agent", "draft", bad_draft_retry)
            v1 = run_verifier(
                draft_envelope=env1,
                callers=[],
                vault=vault,
                policy=policy,
                audit=audit,
                max_retries=1,
            )
            self.assertEqual(v1.payload["status"], "NEEDS_HUMAN_REVIEW")
            self.assertFalse(v1.payload["passed"])

    def test_full_offline_end_to_end_on_sample_repo(self) -> None:
        sample_src = ROOT / "sample_repo"
        with tempfile.TemporaryDirectory() as tmp:
            repo_copy = Path(tmp) / "sample_repo"
            shutil.copytree(sample_src, repo_copy)

            orig_billing = (repo_copy / "billing.py").read_text(encoding="utf-8")
            cfg = Config.from_env(mode="mock")
            orch = CopyTwinOrchestrator(cfg)

            pending = orch.run_scan(repo_copy)
            self.assertEqual(pending.files_scanned, 4)
            self.assertEqual(len(pending.cluster_results), 1)
            cr = pending.cluster_results[0]
            self.assertEqual(len(cr.cluster.members), 3)
            self.assertEqual(cr.triage["risk_level"], "HIGH")
            self.assertEqual(cr.impact["blast_radius_count"], 3)
            self.assertEqual(cr.verification["status"], "VERIFIED")
            self.assertGreaterEqual(len(pending.secrets_found), 2)
            self.assertGreaterEqual(len(pending.injections_found), 1)
            self.assertTrue(any(d.symbol == "ET" for d in pending.dead_code))
            self.assertTrue(len(pending.doc_refs) >= 2)

            written = orch.approve_and_write(pending)
            names = {p.name for p in written}
            self.assertEqual(
                names,
                {"suggested_helper.py.txt", "suggested_tests.py.txt", "copytwin_report.html"},
            )

            helper_txt = (repo_copy / "suggestions" / "suggested_helper.py.txt").read_text(encoding="utf-8")
            tests_txt = (repo_copy / "suggestions" / "suggested_tests.py.txt").read_text(encoding="utf-8")
            report_html = (repo_copy / "suggestions" / "copytwin_report.html").read_text(encoding="utf-8")

            # Drafts parse cleanly via AST without executing
            ast.parse(helper_txt)
            ast.parse(tests_txt)

            # No raw fake API key leaked anywhere in outputs or audit log
            fake_key = "sk-TESTFAKE1234567890abcdef"
            self.assertNotIn(fake_key, helper_txt)
            self.assertNotIn(fake_key, tests_txt)
            self.assertNotIn(fake_key, report_html)
            audit_text = (repo_copy / "audit.jsonl").read_text(encoding="utf-8")
            self.assertNotIn(fake_key, audit_text)

            # Target source untouched
            self.assertEqual((repo_copy / "billing.py").read_text(encoding="utf-8"), orig_billing)

            # Audit chain valid
            ok, count, err = verify_chain(repo_copy / "audit.jsonl")
            self.assertTrue(ok, err)
            self.assertGreater(count, 5)

            # Second run hits Tier-2 SQLite cache with 0 live requests
            pending2 = orch.run_scan(repo_copy)
            self.assertEqual(pending2.tier_stats["tier2_cache"], 0)
            self.assertGreaterEqual(pending2.tier_stats["tier3_fallback"], 2)


if __name__ == "__main__":
    unittest.main()