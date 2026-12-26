"""Tests for BeancountSink rendering, idempotency, hand-edit safety, lots, and bean-check."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from ledgercomb.exceptions import PluginRefusedError
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizedDataset,
)
from ledgercomb.protocols import LedgerSink
from ledgercomb.rules import CategoryRule, MappingRuleset, validate_safe_regex
from ledgercomb.sinks.beancount_sink import BeancountSink


def _sample_ruleset() -> MappingRuleset:
    return MappingRuleset(
        accounts={
            "northwind:chk-1": "Assets:Checking:Northwind",
            "northwind:sav-1": "Assets:Savings:Northwind",
            "contoso:cc-1": "Liabilities:Credit:Contoso",
            "summit:brk-1": "Assets:Invest:Summit",
        },
        rules=(
            CategoryRule(
                pattern=validate_safe_regex("fresh market"),
                raw_pattern="fresh market",
                target_account="Expenses:Groceries",
                payee_override="Fresh Market",
                tags=("food",),
            ),
            CategoryRule(
                pattern=validate_safe_regex("payroll"),
                raw_pattern="payroll",
                target_account="Income:Salary",
            ),
        ),
    )


def _base_dataset() -> NormalizedDataset:
    conns = (
        Connection(source="simplefin", conn_id="northwind", institution="Northwind Bank"),
        Connection(source="simplefin", conn_id="contoso", institution="Contoso Credit"),
        Connection(source="simplefin", conn_id="summit", institution="Summit Brokerage"),
    )
    accounts = (
        CanonicalAccount(
            source="simplefin",
            conn_id="northwind",
            id="chk-1",
            name="Checking",
            institution="Northwind Bank",
            account_type="checking",
            currency="USD",
            balance_mode="cash_only",
            cash_balance=Decimal("2450.00"),
            total_value=Decimal("2450.00"),
            balance_date=date(2026, 1, 15),
        ),
        CanonicalAccount(
            source="simplefin",
            conn_id="northwind",
            id="sav-1",
            name="Savings",
            institution="Northwind Bank",
            account_type="savings",
            currency="USD",
            balance_mode="cash_only",
            cash_balance=Decimal("5500.00"),
            total_value=Decimal("5500.00"),
            balance_date=date(2026, 1, 15),
        ),
        CanonicalAccount(
            source="simplefin",
            conn_id="contoso",
            id="cc-1",
            name="Card",
            institution="Contoso Credit",
            account_type="credit_card",
            currency="USD",
            balance_mode="cash_only",
            cash_balance=Decimal("-125.50"),
            total_value=Decimal("-125.50"),
            balance_date=date(2026, 1, 15),
        ),
        CanonicalAccount(
            source="simplefin",
            conn_id="summit",
            id="brk-1",
            name="Brokerage",
            institution="Summit Brokerage",
            account_type="brokerage",
            currency="USD",
            balance_mode="total_value",
            cash_balance=Decimal("300.00"),
            total_value=Decimal("2400.00"),
            balance_date=date(2026, 1, 15),
        ),
    )
    snapshots = (
        BalanceSnapshot(
            source="simplefin",
            conn_id="northwind",
            account_id="chk-1",
            as_of_date=date(2026, 1, 15),
            balance=Decimal("2450.00"),
            currency="USD",
            unit_type="cash",
        ),
        BalanceSnapshot(
            source="simplefin",
            conn_id="northwind",
            account_id="sav-1",
            as_of_date=date(2026, 1, 15),
            balance=Decimal("5500.00"),
            currency="USD",
            unit_type="cash",
        ),
        BalanceSnapshot(
            source="simplefin",
            conn_id="contoso",
            account_id="cc-1",
            as_of_date=date(2026, 1, 15),
            balance=Decimal("-125.50"),
            currency="USD",
            unit_type="cash",
        ),
        BalanceSnapshot(
            source="simplefin",
            conn_id="summit",
            account_id="brk-1",
            as_of_date=date(2026, 1, 15),
            balance=Decimal("300.00"),
            currency="USD",
            unit_type="cash",
        ),
    )
    txs = (
        CanonicalTransaction(
            source="simplefin",
            conn_id="northwind",
            tx_id="tx-pay-1",
            account_id="chk-1",
            posted_date=date(2026, 1, 10),
            transacted_date=date(2026, 1, 10),
            amount=Decimal("1000.00"),
            currency="USD",
            status="posted",
            payee="Northwind Payroll",
            memo="Direct deposit",
            raw_description="PAYROLL NORTHWIND",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="northwind",
            tx_id="tx-xfer-out",
            account_id="chk-1",
            posted_date=date(2026, 1, 12),
            transacted_date=date(2026, 1, 12),
            amount=Decimal("-500.00"),
            currency="USD",
            status="posted",
            payee="Transfer to Savings",
            memo="Monthly transfer",
            raw_description="TRANSFER TO SAVINGS",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="northwind",
            tx_id="tx-xfer-in",
            account_id="sav-1",
            posted_date=date(2026, 1, 13),
            transacted_date=date(2026, 1, 13),
            amount=Decimal("500.00"),
            currency="USD",
            status="posted",
            payee="Transfer from Checking",
            memo="Monthly transfer",
            raw_description="TRANSFER FROM CHECKING",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="contoso",
            tx_id="tx-groc-1",
            account_id="cc-1",
            posted_date=date(2026, 1, 14),
            transacted_date=date(2026, 1, 14),
            amount=Decimal("-45.25"),
            currency="USD",
            status="posted",
            payee="FRESH MARKET #12",
            memo="Weekly groceries",
            raw_description="FRESH MARKET #12",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="contoso",
            tx_id="tx-pend-1",
            account_id="cc-1",
            posted_date=None,
            transacted_date=date(2026, 1, 15),
            amount=Decimal("-18.00"),
            currency="USD",
            status="pending",
            payee="Corner Cafe",
            memo="Coffee",
            raw_description="CORNER CAFE",
        ),
    )
    holdings = (
        HoldingLot(
            source="simplefin",
            conn_id="summit",
            account_id="brk-1",
            holding_id="lot-vti-1",
            commodity="VTI",
            raw_symbol="VTI",
            description="Total Stock ETF",
            shares=Decimal("10"),
            cost_basis=Decimal("2000.00"),
            purchase_price=Decimal("200.00"),
            market_value=Decimal("2100.00"),
            market_value_currency="USD",
            cost_currency="USD",
            fx_rate=None,
            implied_price=Decimal("210.00"),
            lot_tier=1,
            basis_source="verified_lot",
            as_of_date=date(2026, 1, 15),
            acquisition_date=date(2025, 6, 10),
        ),
    )
    return NormalizedDataset(
        connections=conns,
        accounts=accounts,
        snapshots=snapshots,
        transactions=txs,
        holdings=holdings,
        warnings=(),
    )


def _assert_bean_check_ok(ledger_dir: Path) -> None:
    bean_check = shutil.which("bean-check")
    if bean_check is None:
        return
    proc = subprocess.run(  # noqa: S603 - resolved bean-check binary, no shell
        [bean_check, str(ledger_dir / "main.bean")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"bean-check failed:\n{proc.stderr}\n{proc.stdout}"


def test_sink_satisfies_protocol_and_idempotent_zero_byte_diff(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    assert isinstance(sink, LedgerSink)
    assert sink.name == "beancount"

    dataset = _base_dataset()
    planned = sink.write(dataset, dry_run=True)
    assert not ledger.exists()
    assert sorted(planned) == [
        "accounts.bean",
        "balances.bean",
        "holdings_units.bean",
        "main.bean",
        "prices.bean",
        "transactions.bean",
    ]

    written = sink.write(dataset, dry_run=False)
    assert sorted(written) == planned
    assert not (ledger / "pending.bean").exists()
    assert sink.last_reconciliation is not None
    assert len(sink.last_reconciliation.settled_transactions) == 4
    assert len(sink.last_reconciliation.pending_transactions) == 1
    assert sink.last_transfers is not None
    assert len(sink.last_transfers.decisions) == 2

    tx_text = (ledger / "transactions.bean").read_text(encoding="utf-8")
    assert "Equity:Transfers" in tx_text
    assert "^xfer-" in tx_text
    assert "#food" in tx_text
    assert "Corner Cafe" not in tx_text
    assert "lot_tier: 1" in (ledger / "holdings_units.bean").read_text(encoding="utf-8")
    assert "2026-01-16 balance Assets:Invest:Summit 10 VTI" in (
        ledger / "holdings_units.bean"
    ).read_text(encoding="utf-8")
    assert "2026-01-15 price VTI 210.00 USD" in (ledger / "prices.bean").read_text(encoding="utf-8")
    _assert_bean_check_ok(ledger)

    snapshot_before = {p.name: p.read_bytes() for p in ledger.iterdir() if p.is_file()}
    assert sink.write(dataset, dry_run=False) == []
    snapshot_after = {p.name: p.read_bytes() for p in ledger.iterdir() if p.is_file()}
    assert snapshot_before == snapshot_after


def test_pending_bean_and_manual_file_protection(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    manual_accounts = ledger / "manual_accounts.bean"
    manual_content = (
        "2024-01-01 commodity USD\n"
        "2024-01-01 open Equity:Opening-Balances\n"
        "2024-01-01 open Assets:Checking:Northwind\n"
        "2024-01-01 pad Assets:Checking:Northwind Equity:Opening-Balances\n"
    )
    manual_accounts.write_text(manual_content, encoding="utf-8")

    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        emit_pending_bean=True,
        include_pending_in_main=True,
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    written = sink.write(_base_dataset(), dry_run=False)
    assert "pending.bean" in written
    assert manual_accounts.read_text(encoding="utf-8") == manual_content

    accounts_text = (ledger / "accounts.bean").read_text(encoding="utf-8")
    assert "open Assets:Checking:Northwind" not in accounts_text
    assert "commodity USD" not in accounts_text
    balances_text = (ledger / "balances.bean").read_text(encoding="utf-8")
    assert "pad Assets:Checking:Northwind" not in balances_text

    pending_text = (ledger / "pending.bean").read_text(encoding="utf-8")
    assert pending_text.startswith("; AUTO-GENERATED BY LEDGERCOMB")
    assert "!" in pending_text
    assert "Corner Cafe" in pending_text

    main_text = (ledger / "main.bean").read_text(encoding="utf-8")
    assert 'include "manual_accounts.bean"' in main_text
    assert 'include "pending.bean"' in main_text
    _assert_bean_check_ok(ledger)


def test_hand_edit_preservation_and_deferred_transfer_linking(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    base = _base_dataset()
    # First sync has ONLY the outflow leg (no partner inflow yet).
    outflow_only = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(base.transactions[1],),
        holdings=(),
        warnings=(),
    )
    sink.write(outflow_only, dry_run=False)
    tx_path = ledger / "transactions.bean"
    first_text = tx_path.read_text(encoding="utf-8")
    assert "Expenses:Uncategorized" in first_text
    assert "^xfer-" not in first_text

    # Second sync introduces the inflow leg -> unedited outflow gets linked to Equity:Transfers!
    both_legs = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(base.transactions[1], base.transactions[2]),
        holdings=(),
        warnings=(),
    )
    sink.write(both_legs, dry_run=False)
    linked_text = tx_path.read_text(encoding="utf-8")
    assert linked_text.count("Equity:Transfers") == 2
    assert linked_text.count("^xfer-") == 2
    _assert_bean_check_ok(ledger)

    # Third test: hand-edited outflow blocks mutation on BOTH legs.
    ledger2 = tmp_path / "ledger2"
    ledger2.mkdir()
    # Ensure manual account is opened and included before main.bean is generated.
    (ledger2 / "manual_accounts.bean").write_text(
        "2026-01-01 open Expenses:Manual-Choice\n",
        encoding="utf-8",
    )
    sink2 = BeancountSink(
        ledger2,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink2.write(outflow_only, dry_run=False)
    tx_path2 = ledger2 / "transactions.bean"
    edited = tx_path2.read_text(encoding="utf-8").replace(
        "Expenses:Uncategorized",
        "Expenses:Manual-Choice",
    )
    tx_path2.write_text(edited, encoding="utf-8")

    sink2.write(both_legs, dry_run=False)
    after_edit = tx_path2.read_text(encoding="utf-8")
    assert "Expenses:Manual-Choice" in after_edit
    assert "^xfer-" not in after_edit
    assert any(w.code == "HAND_EDITED_TRANSFER_PROPOSAL" for w in sink2.last_warnings)
    _assert_bean_check_ok(ledger2)


def test_tombstone_suppression_preserves_comment(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    tombstone = "; ledgercomb-ignore-tx: simplefin:contoso:cc-1:tx-groc-1\n"
    (ledger / "transactions.bean").write_text(tombstone, encoding="utf-8")

    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink.write(_base_dataset(), dry_run=False)
    tx_text = (ledger / "transactions.bean").read_text(encoding="utf-8")
    assert tombstone in tx_text
    assert "tx-groc-1" not in tx_text.replace(tombstone, "")
    assert "Fresh Market" not in tx_text


def test_tiered_holdings_tier3_to_tier1_transition_and_quarantine(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ruleset = _sample_ruleset()
    acct = CanonicalAccount(
        source="simplefin",
        conn_id="summit",
        id="brk-1",
        name="Brokerage",
        institution="Summit Brokerage",
        account_type="brokerage",
        currency="USD",
        balance_mode="holdings_only",
        cash_balance=Decimal("0"),
        total_value=Decimal("2100.00"),
        balance_date=date(2026, 1, 15),
    )
    tier3_lot = HoldingLot(
        source="simplefin",
        conn_id="summit",
        account_id="brk-1",
        holding_id="h-vti",
        commodity="VTI",
        raw_symbol="VTI",
        description="Total Stock ETF",
        shares=Decimal("10"),
        cost_basis=Decimal("1800.00"),
        purchase_price=None,
        market_value=Decimal("2100.00"),
        market_value_currency="USD",
        cost_currency="USD",
        fx_rate=None,
        implied_price=Decimal("210.00"),
        lot_tier=3,
        basis_source="aggregate_cost_basis",
        as_of_date=date(2026, 1, 15),
        acquisition_date=None,
    )
    tier2_lot = HoldingLot(
        source="simplefin",
        conn_id="summit",
        account_id="brk-1",
        holding_id="h-vxus",
        commodity="VXUS",
        raw_symbol="VXUS",
        description="Intl ETF",
        shares=Decimal("5.5"),
        cost_basis=Decimal("330.00"),
        purchase_price=Decimal("60.00"),
        market_value=Decimal("357.50"),
        market_value_currency="USD",
        cost_currency="USD",
        fx_rate=None,
        implied_price=Decimal("65.00"),
        lot_tier=2,
        basis_source="estimated_avg_purchase_price",
        as_of_date=date(2026, 1, 15),
        acquisition_date=None,
    )
    # holdings_only cash snapshot must be skipped in balances.bean.
    cash_snap = BalanceSnapshot(
        source="simplefin",
        conn_id="summit",
        account_id="brk-1",
        as_of_date=date(2026, 1, 15),
        balance=Decimal("999.00"),
        currency="USD",
        unit_type="cash",
    )
    sink = BeancountSink(
        ledger,
        ruleset,
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    ds_t3 = NormalizedDataset(
        connections=(),
        accounts=(acct,),
        snapshots=(cash_snap,),
        transactions=(),
        holdings=(tier3_lot, tier2_lot),
        warnings=(),
    )
    sink.write(ds_t3, dry_run=False)
    accounts_t3 = (ledger / "accounts.bean").read_text(encoding="utf-8")
    assert '2026-01-15 open Assets:Invest:Summit "NONE"' in accounts_t3
    holdings_t3 = (ledger / "holdings_units.bean").read_text(encoding="utf-8")
    assert "lot_tier: 3" in holdings_t3
    assert "lot_tier: 2" in holdings_t3
    assert "estimated_cost_basis:" in holdings_t3
    assert "aggregate_cost_basis:" in holdings_t3
    assert "pad" not in (ledger / "balances.bean").read_text(encoding="utf-8")
    assert "999.00" not in (ledger / "balances.bean").read_text(encoding="utf-8")
    _assert_bean_check_ok(ledger)

    # Quarantined empty holdings preserves prior positions verbatim.
    quarantined_acct = CanonicalAccount(
        source="simplefin",
        conn_id="summit",
        id="brk-1",
        name="Brokerage",
        institution="Summit Brokerage",
        account_type="brokerage",
        currency="USD",
        balance_mode="holdings_only",
        cash_balance=Decimal("0"),
        total_value=Decimal("2100.00"),
        balance_date=date(2026, 1, 16),
        quarantined_empty_holdings=True,
    )
    ds_q = NormalizedDataset(
        connections=(),
        accounts=(quarantined_acct,),
        snapshots=(),
        transactions=(),
        holdings=(),
        warnings=(),
    )
    sink.write(ds_q, dry_run=False)
    assert (ledger / "holdings_units.bean").read_text(encoding="utf-8") == holdings_t3
    accounts_q = (ledger / "accounts.bean").read_text(encoding="utf-8")
    assert "2026-01-15 commodity VTI" in accounts_q
    assert "2026-01-15 commodity VXUS" in accounts_q
    assert '2026-01-15 open Assets:Invest:Summit "NONE"' in accounts_q
    assert "2026-01-15 open Equity:Opening-Balances:Holdings" in accounts_q
    _assert_bean_check_ok(ledger)

    # Upgrading to strictly Tier 1 drops "NONE" and books exact costed lots without double-count.
    tier1_lot = HoldingLot(
        source="simplefin",
        conn_id="summit",
        account_id="brk-1",
        holding_id="h-vti-lot1",
        commodity="VTI",
        raw_symbol="VTI",
        description="Total Stock ETF",
        shares=Decimal("10"),
        cost_basis=Decimal("1800.00"),
        purchase_price=Decimal("180.00"),
        market_value=Decimal("2100.00"),
        market_value_currency="USD",
        cost_currency="USD",
        fx_rate=None,
        implied_price=Decimal("210.00"),
        lot_tier=1,
        basis_source="csv_lot_overlay",
        as_of_date=date(2026, 1, 16),
        acquisition_date=date(2025, 3, 1),
    )
    ds_t1 = NormalizedDataset(
        connections=(),
        accounts=(acct,),
        snapshots=(),
        transactions=(),
        holdings=(tier1_lot,),
        warnings=(),
    )
    sink.write(ds_t1, dry_run=False)
    accounts_t1 = (ledger / "accounts.bean").read_text(encoding="utf-8")
    assert '"NONE"' not in accounts_t1
    holdings_t1 = (ledger / "holdings_units.bean").read_text(encoding="utf-8")
    assert "lot_tier: 1" in holdings_t1
    assert "lot_tier: 3" not in holdings_t1
    assert "{180.00 USD, 2025-03-01}" in holdings_t1
    _assert_bean_check_ok(ledger)


def test_directive_injection_escaped_and_plugin_refused_in_dry_run(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ds = _base_dataset()
    evil_tx = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id='tx-evil-"1"\nplugin "x"',
        account_id="chk-1",
        posted_date=date(2026, 1, 11),
        transacted_date=date(2026, 1, 11),
        amount=Decimal("-5.00"),
        currency="USD",
        status="posted",
        payee='Cafe "Quote"\n2026-01-12 open Assets:Evil',
        memo="Line1\nLine2",
        raw_description="raw",
    )
    evil_ds = NormalizedDataset(
        connections=ds.connections,
        accounts=ds.accounts,
        snapshots=(),
        transactions=(evil_tx,),
        holdings=(),
        warnings=(),
    )
    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink.write(evil_ds, dry_run=False)
    tx_text = (ledger / "transactions.bean").read_text(encoding="utf-8")
    assert "\nplugin " not in tx_text
    assert "\n2026-01-12 open Assets:Evil" not in tx_text
    _assert_bean_check_ok(ledger)

    # Dry-run refuses plugin present in main.bean.
    (ledger / "main.bean").write_text(
        'plugin "beancount.plugins.auto_accounts"\n',
        encoding="utf-8",
    )
    with pytest.raises(PluginRefusedError):
        sink.write(evil_ds, dry_run=True)


def test_account_key_encoding_and_quarantined_cost_currency(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    tricky_id = "brk 1\n2026-01-01 open Assets:Injected"
    ruleset = MappingRuleset(
        accounts={f"summit:{tricky_id}": "Assets:Invest:Summit"},
    )
    acct = CanonicalAccount(
        source="simplefin",
        conn_id="summit",
        id=tricky_id,
        name="Brokerage",
        institution="Summit Brokerage",
        account_type="brokerage",
        currency="USD",
        balance_mode="holdings_only",
        cash_balance=Decimal("0"),
        total_value=Decimal("1000.00"),
        balance_date=date(2026, 1, 15),
    )
    eur_lot = HoldingLot(
        source="simplefin",
        conn_id="summit",
        account_id=tricky_id,
        holding_id="lot-eur-1",
        commodity="EUNL",
        raw_symbol="EUNL",
        description="Euro ETF",
        shares=Decimal("5"),
        cost_basis=Decimal("450.00"),
        purchase_price=Decimal("90.00"),
        market_value=Decimal("500.00"),
        market_value_currency="EUR",
        cost_currency="EUR",
        fx_rate=None,
        implied_price=Decimal("100.00"),
        lot_tier=1,
        basis_source="verified_lot",
        as_of_date=date(2026, 1, 15),
        acquisition_date=date(2025, 4, 1),
    )
    sink = BeancountSink(
        ledger,
        ruleset,
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    ds_initial = NormalizedDataset(
        connections=(),
        accounts=(acct,),
        snapshots=(),
        transactions=(),
        holdings=(eur_lot,),
        warnings=(),
    )
    sink.write(ds_initial, dry_run=False)
    holdings_initial = (ledger / "holdings_units.bean").read_text(encoding="utf-8")
    assert "\n2026-01-01 open Assets:Injected" not in holdings_initial
    assert "brk%201%0A2026-01-01%20open%20Assets%3AInjected" in holdings_initial
    _assert_bean_check_ok(ledger)

    # Quarantine keeps the block verbatim AND keeps EUR cost_currency declared in accounts.bean.
    quarantined_acct = CanonicalAccount(
        source="simplefin",
        conn_id="summit",
        id=tricky_id,
        name="Brokerage",
        institution="Summit Brokerage",
        account_type="brokerage",
        currency="USD",
        balance_mode="holdings_only",
        cash_balance=Decimal("0"),
        total_value=Decimal("1000.00"),
        balance_date=date(2026, 1, 16),
        quarantined_empty_holdings=True,
    )
    ds_q = NormalizedDataset(
        connections=(),
        accounts=(quarantined_acct,),
        snapshots=(),
        transactions=(),
        holdings=(),
        warnings=(),
    )
    sink.write(ds_q, dry_run=False)
    assert (ledger / "holdings_units.bean").read_text(encoding="utf-8") == holdings_initial
    accounts_q = (ledger / "accounts.bean").read_text(encoding="utf-8")
    assert "2025-04-01 commodity EUR" in accounts_q
    assert "2025-04-01 commodity EUNL" in accounts_q
    _assert_bean_check_ok(ledger)


def test_hand_edit_sticky_on_duplicate_deleted_key_and_duplicate_digest(tmp_path: Path) -> None:
    base = _base_dataset()
    outflow_tx = base.transactions[1]
    inflow_tx = base.transactions[2]
    outflow_only = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(outflow_tx,),
        holdings=(),
        warnings=(),
    )
    both_legs = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(outflow_tx, inflow_tx),
        holdings=(),
        warnings=(),
    )

    # Case 1: Deleted ledgercomb_key: on edited block still blocks partner leg mutation.
    ledger1 = tmp_path / "deleted_key"
    ledger1.mkdir()
    (ledger1 / "manual_accounts.bean").write_text(
        "2026-01-01 open Expenses:Manual-Choice\n",
        encoding="utf-8",
    )
    sink1 = BeancountSink(
        ledger1,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink1.write(outflow_only, dry_run=False)
    tx_path1 = ledger1 / "transactions.bean"
    original1 = tx_path1.read_text(encoding="utf-8")
    without_key = (
        "\n".join(
            line
            for line in original1.splitlines()
            if not line.strip().startswith("ledgercomb_key:")
        ).replace("Expenses:Uncategorized", "Expenses:Manual-Choice")
        + "\n"
    )
    tx_path1.write_text(without_key, encoding="utf-8")
    sink1.write(both_legs, dry_run=False)
    after1 = tx_path1.read_text(encoding="utf-8")
    assert "Expenses:Manual-Choice" in after1
    assert "^xfer-" not in after1
    assert any(w.code == "HAND_EDITED_TRANSFER_PROPOSAL" for w in sink1.last_warnings)
    _assert_bean_check_ok(ledger1)

    # Case 2: Hand-edited block followed by unedited duplicate block keeps hand-edited status.
    ledger2 = tmp_path / "duplicate_key"
    ledger2.mkdir()
    (ledger2 / "manual_accounts.bean").write_text(
        "2026-01-01 open Expenses:Manual-Choice\n",
        encoding="utf-8",
    )
    sink2 = BeancountSink(
        ledger2,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink2.write(outflow_only, dry_run=False)
    tx_path2 = ledger2 / "transactions.bean"
    orig_block2 = tx_path2.read_text(encoding="utf-8")
    edited_block2 = orig_block2.replace("Expenses:Uncategorized", "Expenses:Manual-Choice")
    tx_path2.write_text(edited_block2 + "\n" + orig_block2, encoding="utf-8")
    sink2.write(both_legs, dry_run=False)
    after2 = tx_path2.read_text(encoding="utf-8")
    assert "Expenses:Manual-Choice" in after2
    assert "^xfer-" not in after2
    assert any(w.code == "HAND_EDITED_TRANSFER_PROPOSAL" for w in sink2.last_warnings)
    _assert_bean_check_ok(ledger2)

    # Case 3: Duplicate ledgercomb_digest: lines mark block as hand-edited.
    ledger3 = tmp_path / "duplicate_digest"
    sink3 = BeancountSink(
        ledger3,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink3.write(outflow_only, dry_run=False)
    tx_path3 = ledger3 / "transactions.bean"
    lines3 = tx_path3.read_text(encoding="utf-8").splitlines()
    rebuilt3: list[str] = []
    for line in lines3:
        rebuilt3.append(line)
        if line.strip().startswith("ledgercomb_digest:"):
            rebuilt3.append(line)
    tx_path3.write_text("\n".join(rebuilt3) + "\n", encoding="utf-8")
    sink3.write(both_legs, dry_run=False)
    after3 = tx_path3.read_text(encoding="utf-8")
    assert "^xfer-" not in after3
    assert any(w.code == "HAND_EDITED_TRANSFER_PROPOSAL" for w in sink3.last_warnings)
    # Beancount itself rejects duplicate metadata keys, so ledger3 only asserts
    # hand-edit preservation (no _assert_bean_check_ok call on the injected file).


def test_identical_same_source_transactions_distinct_ids_both_written(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    base = _base_dataset()
    coffee_1 = CanonicalTransaction(
        source="simplefin",
        conn_id="contoso",
        tx_id="TX-1",
        account_id="cc-1",
        posted_date=date(2026, 1, 14),
        transacted_date=date(2026, 1, 14),
        amount=Decimal("-5.25"),
        currency="USD",
        status="posted",
        payee="Corner Coffee",
        memo="Latte",
        raw_description="CORNER COFFEE",
    )
    coffee_2 = CanonicalTransaction(
        source="simplefin",
        conn_id="contoso",
        tx_id="TX-2",
        account_id="cc-1",
        posted_date=date(2026, 1, 14),
        transacted_date=date(2026, 1, 14),
        amount=Decimal("-5.25"),
        currency="USD",
        status="posted",
        payee="Corner Coffee",
        memo="Latte",
        raw_description="CORNER COFFEE",
    )
    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    ds_one = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(coffee_1,),
        holdings=(),
        warnings=(),
    )
    sink.write(ds_one, dry_run=False)
    ds_two = NormalizedDataset(
        connections=base.connections,
        accounts=base.accounts,
        snapshots=(),
        transactions=(coffee_1, coffee_2),
        holdings=(),
        warnings=(),
    )
    sink.write(ds_two, dry_run=False)
    tx_text = (ledger / "transactions.bean").read_text(encoding="utf-8")
    assert "simplefin:contoso:cc-1:TX-1" in tx_text
    assert "simplefin:contoso:cc-1:TX-2" in tx_text
    assert tx_text.count("Corner Coffee") == 2
    _assert_bean_check_ok(ledger)


def test_write_recovers_interrupted_staging_before_rendering(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    staging = ledger / ".ledgercomb-staging"
    staging.mkdir(parents=True, mode=0o700)
    (ledger / "main.bean").write_text("; partial main\n", encoding="utf-8")
    (ledger / "transactions.bean").write_text(
        '2026-01-01 * "Ghost Tx" "Uncommitted"\n'
        '  ledgercomb_key: "simplefin:northwind:chk-1:ghost-1"\n'
        "  Assets:Checking:Northwind  -1.00 USD\n"
        "  Expenses:Uncategorized  1.00 USD\n",
        encoding="utf-8",
    )
    (staging / "manifest.json").write_text(
        json.dumps(
            {
                "files": [
                    {"rel_path": "main.bean", "existed": False, "backup_name": ""},
                    {"rel_path": "transactions.bean", "existed": False, "backup_name": ""},
                ]
            }
        ),
        encoding="utf-8",
    )
    sink = BeancountSink(
        ledger,
        _sample_ruleset(),
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    written = sink.write(_base_dataset(), dry_run=False)
    assert "main.bean" in written
    assert not staging.exists()
    main_text = (ledger / "main.bean").read_text(encoding="utf-8")
    assert 'include "accounts.bean"' in main_text
    assert 'include "transactions.bean"' in main_text
    tx_text = (ledger / "transactions.bean").read_text(encoding="utf-8")
    assert "ghost-1" not in tx_text
    assert "Ghost Tx" not in tx_text
    _assert_bean_check_ok(ledger)


def test_existing_main_bean_toggles_pending_include_safely(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main_path = ledger / "main.bean"
    custom_main = (
        "; Custom household header\n"
        '; include "pending.bean"\n'
        'option "title" "My Custom Ledger"\n'
        'option "operating_currency" "USD"\n'
        'include "accounts.bean"\n'
        'include "transactions.bean"\n'
        'include "balances.bean"\n'
        'include "holdings_units.bean"\n'
        'include "prices.bean"\n'
    )
    main_path.write_text(custom_main, encoding="utf-8")

    base = _base_dataset()
    sink_on = BeancountSink(
        ledger,
        _sample_ruleset(),
        emit_pending_bean=True,
        include_pending_in_main=True,
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink_on.write(base, dry_run=False)
    on_text = main_path.read_text(encoding="utf-8")
    assert on_text == custom_main + 'include "pending.bean"\n'
    _assert_bean_check_ok(ledger)

    # Re-running with include_pending_in_main=True is a 0-byte diff on main.bean.
    assert "main.bean" not in sink_on.write(base, dry_run=False)

    # Switching include_pending_in_main=False removes only the active include line.
    sink_off = BeancountSink(
        ledger,
        _sample_ruleset(),
        emit_pending_bean=False,
        include_pending_in_main=False,
        validate_with_bean_check=shutil.which("bean-check") is not None,
        reference_date=date(2026, 1, 15),
    )
    sink_off.write(base, dry_run=False)
    assert main_path.read_text(encoding="utf-8") == custom_main
    assert "main.bean" not in sink_off.write(base, dry_run=False)
    _assert_bean_check_ok(ledger)
