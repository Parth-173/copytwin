"""List all files in the project directory (summarizing bulky venv/cache folders)."""

from __future__ import annotations

import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SUMMARIZE_DIRS = {
    "copyTwinVenv",
    ".venv",
    "venv",
    "__pycache__",
    ".git",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
}


def format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def count_files(folder: Path) -> int:
    total = 0
    for _, _, files in os.walk(folder):
        total += len(files)
    return total


def main() -> None:
    show_all = "--all" in sys.argv[1:]
    entries: list[str] = []
    skipped_dirs: list[tuple[str, int]] = []

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames.sort()
        filenames.sort()
        current = Path(dirpath)

        if not show_all:
            kept_dirs: list[str] = []
            for d in dirnames:
                if d in SUMMARIZE_DIRS:
                    full = current / d
                    rel = full.relative_to(ROOT).as_posix()
                    skipped_dirs.append((rel, count_files(full)))
                else:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

        for fname in filenames:
            full = current / fname
            rel = full.relative_to(ROOT).as_posix()
            try:
                size = format_size(full.stat().st_size)
            except OSError:
                size = "unreadable"
            entries.append(f"{rel}  ({size})")

    print(f"Root: {ROOT}")
    print(f"\nFiles ({len(entries)}):")
    for item in entries:
        print(f"  {item}")

    if skipped_dirs:
        print(f"\nSummarized folders ({len(skipped_dirs)}) — pass --all to expand:")
        for rel, n in skipped_dirs:
            print(f"  {rel}/  ({n} files)")


if __name__ == "__main__":
    main()