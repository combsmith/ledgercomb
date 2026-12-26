"""Command-line interface for LedgerComb (bootstrap scaffold)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from ledgercomb import __version__


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="ledgercomb",
        description=(
            "ToS-compliant BYOT financial-data extractor and atomic Beancount / "
            "plain-text ledger writer. Software utility only — not tax, "
            "investment, accounting, assurance, or legal advice."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ledgercomb {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the LedgerComb CLI entry point."""
    parser = build_parser()
    parser.parse_args(argv)
    sys.stdout.write(
        f"LedgerComb {__version__} bootstrap scaffold. Sync commands arrive in v0.1.0.\n"
    )
    return 0
