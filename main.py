"""CopyTwin CLI entry point (100% Python standard library — zero pip installs)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from config import Config
from orchestrator import CopyTwinOrchestrator
from security.audit import verify_chain


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="copytwin",
        description="Offline-capable, zero-trust safe refactoring copilot for Python repositories.",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("./sample_repo"),
        help="Path to target Python repository (default: ./sample_repo).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output directory for SQLite cache, audit.jsonl, and suggestions/ (default: --repo).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "live", "mock"),
        default="auto",
        help="LLM routing mode: auto (cache->live->offline), live (circuit-protected), mock (100%% offline).",
    )
    parser.add_argument(
        "--approve",
        action="store_true",
        help="Explicitly approve writing draft-only artifacts under suggestions/ without interactive prompt.",
    )
    parser.add_argument(
        "--verify-audit",
        action="store_true",
        help="Verify SHA-256 hash-chain integrity of audit.jsonl and exit.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON summary instead of plain text card.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    target_dir = (args.output or args.repo).resolve()
    cfg = Config.from_env(mode=args.mode)

    if args.verify_audit:
        audit_path = target_dir / cfg.audit_filename
        valid, count, err = verify_chain(audit_path)
        if valid:
            print(f"OK: audit chain intact ({count} entries verified) at {audit_path}")
            return 0
        print(f"FAIL: audit chain invalid after {count} entries: {err}", file=sys.stderr)
        return 1

    orchestrator = CopyTwinOrchestrator(cfg)
    try:
        pending = orchestrator.run_scan(args.repo, output_dir=args.output)
    except Exception as exc:
        print(f"ERROR: CopyTwin scan failed: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(pending.to_report_dict(), indent=2))
    else:
        print(pending.summary_card)

    approved = bool(args.approve)
    if not approved:
        if sys.stdin.isatty():
            reply = input(
                f"\nWrite draft-only artifacts to {(pending.output_dir / cfg.suggestions_dirname)}/? [y/N]: "
            ).strip().lower()
            approved = reply in {"y", "yes"}
        else:
            print("\nNon-interactive session without --approve: no draft files written.")

    if approved:
        written = orchestrator.approve_and_write(pending)
        print("\nDraft files written (target source files untouched):")
        for path in written:
            print(f"  - {path}")
    else:
        print("Approval declined. Audit log and cache recorded; no files written to suggestions/.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())