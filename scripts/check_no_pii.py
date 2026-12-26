#!/usr/bin/env python3
"""Fail-closed PII guard for public LedgerComb commits.

Checks tracked text files for:
- Real-looking Luhn-valid 13-19 digit payment card PANs (hex-bounded so SHA-256
  lockfile hashes and Git commit SHAs never trigger false positives).
- US SSN patterns (AAA-GG-SSSS with non-placeholder groups).
- Local private filesystem paths or private repo markers.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

PAN_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F-])\d(?:[ -]?\d){12,18}(?![0-9a-fA-F-])")
NUMERIC_RUN_RE = re.compile(r"(?<![0-9a-fA-F-])\d+(?:[ -]\d+)*(?![0-9a-fA-F-])")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
PRIVATE_PATH_RE = re.compile(
    r"(?:/Users/[a-zA-Z0-9._-]+/|/home/(?!runner/work\b)[a-zA-Z0-9._-]+/|self-pri[v]ate)"
)
MAX_PAN_DIGITS = 19
HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")

EXCLUDED_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff2", ".pdf"})


def luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check digit."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _any_luhn_candidate(candidate: str) -> bool:
    """Check the whole match and every contiguous run of its separator-delimited groups.

    The candidate regex is greedy, so a PAN followed by a space-delimited numeric
    field would otherwise be rejected as one over-long non-Luhn number.
    """
    groups = re.split(r"[ -]", candidate)
    for start in range(len(groups)):
        digits = ""
        for group in groups[start:]:
            digits += group
            if len(digits) > MAX_PAN_DIGITS:
                break  # longer windows can never be a PAN; keeps work linear
            if luhn_valid(digits):
                return True
    return False


def _any_overlapping_luhn(numeric_run: str) -> bool:
    """Check whether a numeric run ends in a Luhn-valid 13-19 digit PAN.

    Handles date-prefixed numeric fields (e.g. 'YYYYMMDD' + PAN with no separator)
    by checking the trailing 13-19 digits only. Interior windows are not checked,
    so a long benign numeric field is not flagged merely because some embedded
    window happens to pass Luhn.
    """
    digits = re.sub(r"[ -]", "", numeric_run)
    return any(luhn_valid(digits[-length:]) for length in range(13, 20) if length <= len(digits))


def decode_for_scan(data: bytes) -> str:
    """Decode bytes for scanning without letting UTF-16/NUL padding hide patterns."""
    if b"\x00" in data:
        # UTF-16 (with or without BOM) interleaves NULs between ASCII characters.
        data = data.replace(b"\x00", b"")
    return data.decode("utf-8-sig", errors="replace")


def scan_text(text: str, rel_path: str) -> list[str]:
    """Scan a single text payload and return human-readable violation strings."""
    findings: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = HASH_LINE_RE.sub("", raw_line)
        scanned_run_ends: set[int] = set()
        for match in PAN_CANDIDATE_RE.finditer(line):
            # Also scan the full numeric run from the match start so a PAN that follows
            # other numeric fields (e.g. a date) is not truncated by the greedy match.
            # Runs sharing an end are suffixes of one another, so scan each only once.
            run = NUMERIC_RUN_RE.match(line, match.start())
            candidates = [match.group(0)]
            if run and run.end() not in scanned_run_ends:
                scanned_run_ends.add(run.end())
                candidates.append(run.group(0))
            if any(_any_luhn_candidate(c) for c in candidates):
                findings.append(f"{rel_path}:{lineno}: possible Luhn-valid payment card number")
                break
        else:
            # Check for overlapping PANs in numeric runs longer than 19 digits,
            # but only if immediately preceded by a 4-digit year pattern (YYYY).
            # This targets date-prefixed sequences like YYYY-MM-DD + PAN.
            for run_match in NUMERIC_RUN_RE.finditer(line):
                run_text = run_match.group(0)
                digits_only = re.sub(r"[ -]", "", run_text)
                # Only check if >19 digits and starts with year-like pattern (19xx or 20xx).
                if len(digits_only) > 19:
                    year_prefix = int(digits_only[:4])
                    if 1900 <= year_prefix < 2100 and _any_overlapping_luhn(run_text):
                        msg = f"{rel_path}:{lineno}: possible Luhn-valid payment card number"
                        findings.append(msg)
                        break
        if SSN_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: possible US SSN pattern")
        if PRIVATE_PATH_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: private local path or repo reference")
    return findings


IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        "mutants",
        "build",
        "dist",
    }
)


def list_tracked_files(root: Path) -> list[Path]:
    """Return all git-tracked files under root, or walk non-ignored dirs if git is absent."""
    if shutil.which("git") is None or not (root / ".git").exists():
        found: list[Path] = []
        for path in sorted(root.rglob("*")):
            rel_parts = path.relative_to(root).parts
            if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in rel_parts):
                continue
            if path.is_file():
                found.append(path)
        return found
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
    )
    items = proc.stdout.decode("utf-8", errors="replace").split("\0")
    return [root / item for item in items if item]


def main(argv: Sequence[str] | None = None) -> int:
    """Run PII checks across tracked repository files."""
    parser = argparse.ArgumentParser(description="Fail-closed Zero-PII repository scanner.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    violations: list[str] = []
    for path in list_tracked_files(root):
        if path.suffix.lower() in EXCLUDED_SUFFIXES or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        # Fail closed: scan non-UTF-8 files too instead of skipping them.
        content = decode_for_scan(path.read_bytes())
        violations.extend(scan_text(content, rel))

    if violations:
        for item in violations:
            sys.stderr.write(f"PII CHECK FAILED: {item}\n")
        return 1
    sys.stdout.write("OK: zero PII patterns detected.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
