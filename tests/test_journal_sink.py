"""Unit and CLI tests for hledger and Ledger-CLI JournalSink."""

from __future__ import annotations

import stat
import subprocess
import sys
from datetime import date
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

import pytest

from ledgercomb import cli
from ledgercomb.exceptions import ConfigurationError, LedgerRollbackError
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizedDataset,
)
from ledgercomb.rules import parse_mapping_ruleset
from ledgercomb.sinks.journal_sink import (
    JournalSink,
    _sanitize_journal_text,
    _validate_journal_include_target,
    stage_and_validate_journal,
)


def _sample_dataset() -> NormalizedDataset:
    conn = Connection(
        source="simplefin",
        conn_id="bank-demo",
        institution="Example Bank",
        status="ok",
    )
    acct_chk = CanonicalAccount(
        source="simplefin",
        conn_id="bank-demo",
        id="acct-chk",
        name="Checking",
        institution="Example Bank",
        account_type="checking",
        currency="USD",
        balance_mode="cash_only",
        cash_balance=Decimal("1000.00"),
        total_value=Decimal("1000.00"),
        available_balance=Decimal("1000.00"),
        balance_date=date(2026, 12, 20),
    )
    acct_brk = CanonicalAccount(
        source="simplefin",
        conn_id="bank-demo",
        id="acct-brk",
        name="Brokerage",
        institution="Example Bank",
        account_type="brokerage",
        currency="USD",
        balance_mode="total_value",
        cash_balance=Decimal("100.00"),
        total_value=Decimal("600.00"),
        available_balance=Decimal("100.00"),
        balance_date=date(2026, 12, 20),
    )
    snaps = (
        BalanceSnapshot(
            source="simplefin",
            conn_id="bank-demo",
            account_id="acct-chk",
            as_of_date=date(2026, 12, 20),
            balance=Decimal("1000.00"),
            currency="USD",
            unit_type="cash",
        ),
    )
    txs = (
        CanonicalTransaction(
            source="simplefin",
            conn_id="bank-demo",
            tx_id="tx-1",
            account_id="acct-chk",
            posted_date=date(2026, 12, 18),
            transacted_date=date(2026, 12, 18),
            amount=Decimal("-42.50"),
            currency="USD",
            status="posted",
            payee="Corner Grocer\ninclude evil.journal; injected | note",
            memo="Weekly produce",
            raw_description="CORNER GROCER",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="bank-demo",
            tx_id="tx-pend",
            account_id="acct-chk",
            posted_date=None,
            transacted_date=date(2026, 12, 20),
            amount=Decimal("-10.00"),
            currency="USD",
            status="pending",
            payee="Coffee Stand",
            memo="Pending hold",
            raw_description="COFFEE STAND",
        ),
    )
    holdings = (
        HoldingLot(
            source="simplefin",
            conn_id="bank-demo",
            account_id="acct-brk",
            holding_id="h-1",
            commodity="VTI",
            raw_symbol="VTI",
            description="Total Stock Market ETF",
            shares=Decimal("2.0"),
            cost_basis=None,
            purchase_price=None,
            market_value=Decimal("500.00"),
            market_value_currency="USD",
            cost_currency=None,
            fx_rate=None,
            implied_price=Decimal("250.00"),
            lot_tier=3,
            basis_source="none",
            as_of_date=date(2026, 12, 20),
            acquisition_date=None,
        ),
    )
    return NormalizedDataset(
        connections=(conn,),
        accounts=(acct_chk, acct_brk),
        snapshots=snaps,
        transactions=txs,
        holdings=holdings,
        warnings=(),
    )


def _sample_ruleset() -> object:
    return parse_mapping_ruleset(
        {
            "accounts": {
                "bank-demo:acct-chk": "Assets:Bank:Checking",
                "bank-demo:acct-brk": "Assets:Brokerage:Main",
            },
            "rules": [
                {
                    "pattern": "Corner Grocer",
                    "account": "Expenses:Food:Groceries",
                }
            ],
        }
    )


def test_journal_sink_render_write_and_idempotence(tmp_path: Path) -> None:
    ruleset = _sample_ruleset()
    ds = _sample_dataset()
    sink = JournalSink(
        tmp_path,
        ruleset,  # type: ignore[arg-type]
        dialect="hledger",
        emit_pending_journal=True,
        include_pending_in_main=True,
    )
    assert sink.name == "hledger"
    changed_dry = sink.write(ds, dry_run=True)
    assert "main.journal" in changed_dry
    assert not (tmp_path / "main.journal").exists()

    changed = sink.write(ds, dry_run=False)
    assert set(changed) == {
        "main.journal",
        "accounts.journal",
        "balances.journal",
        "pending.journal",
        "prices.journal",
        "transactions.journal",
    }
    tx_text = (tmp_path / "transactions.journal").read_text(encoding="utf-8")
    assert "Expenses:Food:Groceries" in tx_text
    assert "\ninclude evil.journal" not in tx_text
    assert "include pending.journal" in (tmp_path / "main.journal").read_text(encoding="utf-8")
    assert "P 2026-12-20 VTI 250.0000 USD" in (tmp_path / "prices.journal").read_text(
        encoding="utf-8"
    )
    assert "= 1000.00 USD" in (tmp_path / "balances.journal").read_text(encoding="utf-8")
    assert "= 2 VTI" in (tmp_path / "balances.journal").read_text(encoding="utf-8")

    # Second run is byte-identical.
    assert sink.write(ds, dry_run=False) == []

    # Hand-edited entry is preserved and emits HAND_EDITED_ENTRY_PRESERVED warning.
    edited = tx_text.replace("Expenses:Food:Groceries", "Expenses:Food:Custom")
    (tmp_path / "transactions.journal").write_text(edited, encoding="utf-8")
    assert sink.write(ds, dry_run=False) == []
    assert any(w.code == "HAND_EDITED_ENTRY_PRESERVED" for w in sink.last_warnings)
    assert "Expenses:Food:Custom" in (tmp_path / "transactions.journal").read_text(encoding="utf-8")


def test_journal_sink_toggles_pending_include_and_sanitizes(tmp_path: Path) -> None:
    assert _sanitize_journal_text("a\nb;c|d\x1b[31m") == "a b,c/d"
    assert _validate_journal_include_target("prices.journal") == "prices.journal"
    for bad in ("../secret.journal", "/etc/passwd", "*.journal", "sub\\file.journal", ""):
        with pytest.raises(ConfigurationError):
            _validate_journal_include_target(bad)

    with pytest.raises(ConfigurationError):
        JournalSink(tmp_path / "unused", _sample_ruleset(), dialect="beancount")  # type: ignore[arg-type]


def test_journal_staging_cli_validation_and_rollback(tmp_path: Path) -> None:
    files = {
        "main.journal": b"include accounts.journal\n",
        "accounts.journal": b"account Assets:Cash\n",
    }
    fail_proc = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="bad journal")
    with patch("subprocess.run", return_value=fail_proc):
        with pytest.raises(LedgerRollbackError, match="bad journal"):
            stage_and_validate_journal(
                tmp_path,
                files,
                dialect="ledger",
                validate_with_cli=True,
                dry_run=False,
                cli_executable="/usr/bin/ledger",
            )
    assert not (tmp_path / "main.journal").exists()

    ok_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    with patch("subprocess.run", return_value=ok_proc):
        changed = stage_and_validate_journal(
            tmp_path,
            files,
            dialect="hledger",
            validate_with_cli=True,
            dry_run=False,
            cli_executable="/usr/bin/hledger",
        )
    assert changed == ["accounts.journal", "main.journal"]
    assert (tmp_path / "main.journal").is_file()


def test_journal_promotion_writes_owner_only_files(tmp_path: Path) -> None:
    existing = tmp_path / "main.journal"
    existing.write_text("; old\n", encoding="utf-8")
    existing.chmod(0o644)
    files = {
        "main.journal": b"include accounts.journal\n",
        "accounts.journal": b"account Assets:Cash\n",
    }

    changed = stage_and_validate_journal(tmp_path, files, dry_run=False)

    assert changed == ["accounts.journal", "main.journal"]
    for name, content in files.items():
        assert (tmp_path / name).read_bytes() == content
        if sys.platform != "win32":
            assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600


def test_journal_staging_rejects_bom_and_symlink(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="BOM"):
        stage_and_validate_journal(
            tmp_path,
            {"main.journal": b"\xef\xbb\xbfaccount Assets:Cash\n"},
            dry_run=True,
        )

    target = tmp_path / "outside.journal"
    target.write_text("account Assets:Cash\n", encoding="utf-8")
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    (ledger_dir / "link.journal").symlink_to(target)
    with pytest.raises(ConfigurationError, match="Symlink"):
        stage_and_validate_journal(
            ledger_dir,
            {"main.journal": b"account Assets:Cash\n"},
            dry_run=True,
        )


def test_cli_sync_supports_hledger_format(tmp_path: Path) -> None:
    fixture_dir = Path(__file__).parent / "fixtures" / "synthetic"
    ledger_out = tmp_path / "journal"
    rc = cli.main(
        [
            "sync",
            "--snapshot",
            str(fixture_dir / "simplefin_snapshot.json"),
            "--rules",
            str(fixture_dir / "beancount_map.yaml"),
            "--format",
            "hledger",
            "--ledger-dir",
            str(ledger_out),
            "--write",
        ]
    )
    assert rc in (0, 2)
    assert (ledger_out / "main.journal").is_file()
    assert (ledger_out / "transactions.journal").is_file()
    assert (ledger_out / "prices.journal").is_file()


def test_journal_sink_pending_toggle_and_tombstone(tmp_path: Path) -> None:
    ruleset = _sample_ruleset()
    ds = _sample_dataset()
    (tmp_path / "main.journal").write_text(
        "include accounts.journal\ninclude pending.journal\n", encoding="utf-8"
    )
    (tmp_path / "transactions.journal").write_text(
        "; existing\n    ; ledgercomb_ignore: simplefin:bank-demo:acct-chk:tx-1\n",
        encoding="utf-8",
    )
    sink = JournalSink(
        tmp_path,
        ruleset,  # type: ignore[arg-type]
        dialect="ledger",
        emit_pending_journal=False,
        include_pending_in_main=False,
    )
    sink.write(ds, dry_run=False)
    assert "include pending.journal" not in (tmp_path / "main.journal").read_text(encoding="utf-8")
    assert sink.last_reconciliation is not None
    assert sink.last_reconciliation.suppressed_tombstones == 1

    sink_pending = JournalSink(
        tmp_path,
        ruleset,  # type: ignore[arg-type]
        dialect="hledger",
        emit_pending_journal=True,
        include_pending_in_main=True,
    )
    sink_pending.write(ds, dry_run=False)
    assert "include pending.journal" in (tmp_path / "main.journal").read_text(encoding="utf-8")
    assert (tmp_path / "pending.journal").is_file()


def test_journal_staging_timeout_and_missing_cli(tmp_path: Path) -> None:
    files = {
        "main.journal": b"include accounts.journal\n",
        "accounts.journal": b"account Assets:Cash\n",
    }
    with patch("shutil.which", return_value=None):
        with pytest.raises(ConfigurationError, match="not found"):
            stage_and_validate_journal(
                tmp_path,
                files,
                dialect="hledger",
                validate_with_cli=True,
                dry_run=True,
            )
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="hledger", timeout=1)):
        with pytest.raises(LedgerRollbackError, match="validation failed"):
            stage_and_validate_journal(
                tmp_path,
                files,
                dialect="hledger",
                validate_with_cli=True,
                dry_run=False,
                cli_executable="/usr/bin/hledger",
            )
    with pytest.raises(ConfigurationError, match="entry file"):
        stage_and_validate_journal(
            tmp_path,
            {"accounts.journal": b"account Assets:Cash\n"},
            entry_file="missing.journal",
            dry_run=True,
        )
    with pytest.raises(ConfigurationError, match="traversal"):
        stage_and_validate_journal(
            tmp_path,
            {"main.journal": b"account Assets:Cash\n", "../escape.journal": b"x\n"},
            dry_run=True,
        )
    with pytest.raises(ConfigurationError, match="Unsupported journal dialect"):
        stage_and_validate_journal(
            tmp_path,
            {"main.journal": b"account Assets:Cash\n"},
            dialect="csv",  # type: ignore[arg-type]
            dry_run=True,
        )


def test_journal_sink_formats_and_existing_include_scan(tmp_path: Path) -> None:
    from ledgercomb.sinks.journal_sink import _fmt_decimal, _format_amount

    assert _fmt_decimal(Decimal("0"), min_decimals=0) == "0"
    assert _fmt_decimal(Decimal("12"), min_decimals=2) == "12.00"
    assert _fmt_decimal(Decimal("12.3"), min_decimals=2) == "12.30"
    assert _format_amount(Decimal("5"), "USD") == "5.00 USD"

    (tmp_path / "main.journal").write_text("include ../bad.journal\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Unsafe journal include"):
        stage_and_validate_journal(
            tmp_path,
            {"accounts.journal": b"account Assets:Cash\n"},
            dry_run=True,
        )


def test_stage_and_validate_journal_nonexistent_root_enforces_guards(tmp_path: Path) -> None:
    brand_new = tmp_path / "first_run_ledger"
    assert not brand_new.exists()

    with pytest.raises(ConfigurationError, match="Path traversal"):
        stage_and_validate_journal(
            brand_new,
            {"main.journal": b"\n", "../escape.journal": b"x\n"},
            dry_run=True,
        )

    with pytest.raises(ConfigurationError, match="UTF-8 BOM"):
        stage_and_validate_journal(
            brand_new,
            {"main.journal": "\ufeff; bom\n".encode("utf-8")},
            dry_run=True,
        )

    with pytest.raises(ConfigurationError, match="Unsafe journal include"):
        stage_and_validate_journal(
            brand_new,
            {"main.journal": b"include ../secret.journal\n"},
            dry_run=True,
        )
