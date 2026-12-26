"""Hypothesis property and fuzz tests for Ring 3 invariants."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    NormalizedDataset,
)
from ledgercomb.normalizer import _allocate_market_values
from ledgercomb.reconcile import TombstoneSet, reconcile_transactions
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import quote_beancount_string

_FORBIDDEN_CONTROL_CHARS: frozenset[str] = frozenset(
    chr(cp)
    for cp in (
        *range(0x00, 0x20),
        *range(0x7F, 0xA0),
        0x061C,
        0x200E,
        0x200F,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
        0x2028,
        0x2029,
    )
)

_INJECTION_SEEDS: tuple[str, ...] = (
    '2026-01-01 plugin "evil"',
    'Acme\n2026-01-01 plugin "evil"',
    "Acme\r\n; forged comment",
    "\x1b]52;c;ZmFrZQ==\x07Coffee",
    'Back\\slash and "quote" and \\"escaped\\"',
    "Line\u2028Sep\u2029Next",
    "Controls\x00\x01\x0b\x0c\x1f\x7f\x85\x9b31m!",
)

_SAFE_TEXT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 -_"

_PAYEE_STRATEGY = st.text(alphabet=_SAFE_TEXT_ALPHABET, min_size=1, max_size=24).filter(
    lambda s: bool(s.strip())
)
_CENT_AMOUNT_STRATEGY = st.decimals(
    min_value=Decimal("-50000.00"),
    max_value=Decimal("50000.00"),
    allow_nan=False,
    allow_infinity=False,
    places=2,
)
_TX_DATE_STRATEGY = st.dates(min_value=date(2025, 1, 1), max_value=date(2026, 12, 31))


def _is_valid_beancount_quoted_literal(quoted: str) -> bool:
    """Verify balanced surrounding quotes, no unescaped interior quotes, and no control chars."""
    if len(quoted) < 2 or quoted[0] != '"' or quoted[-1] != '"':
        return False
    interior = quoted[1:-1]
    if any(ch in _FORBIDDEN_CONTROL_CHARS for ch in interior):
        return False
    escaped = False
    for ch in interior:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
        elif ch == '"':
            return False
    return not escaped


@st.composite
def _reconcile_batch_strategy(
    draw: st.DrawFn,
) -> tuple[list[CanonicalTransaction], TombstoneSet]:
    count = draw(st.integers(min_value=0, max_value=20))
    txs: list[CanonicalTransaction] = []
    pending_ids: list[str] = []
    for idx in range(count):
        source = draw(st.sampled_from(("simplefin", "csv", "ofx")))
        conn_id = draw(st.sampled_from(("nw", "cc")))
        account_id = draw(st.sampled_from(("ACCT-1", "ACCT-2")))
        status = draw(st.sampled_from(("posted", "pending")))
        tx_id = f"TX-{idx:03d}"
        tx_date = draw(_TX_DATE_STRATEGY)
        amount = draw(_CENT_AMOUNT_STRATEGY)
        payee = draw(_PAYEE_STRATEGY)
        pending_ref: str | None = None
        if status == "posted" and pending_ids and draw(st.booleans()):
            pending_ref = draw(st.sampled_from(pending_ids))
        elif status == "pending":
            pending_ids.append(tx_id)
        txs.append(
            CanonicalTransaction(
                source=source,
                conn_id=conn_id,
                tx_id=tx_id,
                account_id=account_id,
                posted_date=None if status == "pending" else tx_date,
                transacted_date=tx_date,
                amount=amount,
                currency="USD",
                status=status,
                payee=payee,
                memo="",
                raw_description=payee,
                pending_ref=pending_ref,
            )
        )
    all_ids = [tx.tx_id for tx in txs]
    ignored_ids = (
        draw(st.sets(st.sampled_from(all_ids), max_size=min(4, len(all_ids)))) if all_ids else set()
    )
    return txs, TombstoneSet(ignored_tx_keys=frozenset(ignored_ids))


@st.composite
def _settled_batch_strategy(draw: st.DrawFn) -> list[CanonicalTransaction]:
    count = draw(st.integers(min_value=1, max_value=8))
    txs: list[CanonicalTransaction] = []
    for idx in range(count):
        tx_date = draw(_TX_DATE_STRATEGY)
        amount = draw(_CENT_AMOUNT_STRATEGY.filter(lambda val: val != 0))
        payee = draw(_PAYEE_STRATEGY).strip()
        memo = draw(st.text(alphabet=_SAFE_TEXT_ALPHABET, min_size=0, max_size=24)).strip()
        txs.append(
            CanonicalTransaction(
                source="simplefin",
                conn_id="northwind-bank",
                tx_id=f"TX-PROP-{idx:03d}",
                account_id="ACCT-CHK-01",
                posted_date=tx_date,
                transacted_date=tx_date,
                amount=amount,
                currency="USD",
                status="posted",
                payee=payee,
                memo=memo,
                raw_description=payee,
            )
        )
    return txs


@given(
    raw=st.one_of(
        st.sampled_from(_INJECTION_SEEDS),
        st.text(max_size=120),
        st.tuples(st.sampled_from(_INJECTION_SEEDS), st.text(max_size=40)).map(
            lambda pair: f"{pair[0]}{pair[1]}"
        ),
    )
)
@settings(max_examples=50, deadline=None)
def test_quote_beancount_string_prevents_directive_injection(raw: str) -> None:
    quoted = quote_beancount_string(raw)
    assert _is_valid_beancount_quoted_literal(quoted), f"Unsafe quoted literal: {quoted!r}"
    assert "\n" not in quoted
    assert "\r" not in quoted
    assert "\t" not in quoted


def test_quote_beancount_string_injection_payloads_pass_bean_check() -> None:
    bean_check = shutil.which("bean-check")
    if bean_check is None:
        pytest.skip("bean-check executable not available in PATH")

    lines = [
        'option "operating_currency" "USD"',
        "2026-01-01 open Assets:Checking:Northwind USD",
        "2026-01-01 open Expenses:Uncategorized USD",
    ]
    for idx, payload in enumerate(_INJECTION_SEEDS, start=1):
        safe = quote_beancount_string(payload)
        lines.extend(
            [
                f"2026-01-{idx:02d} * {safe} {safe}",
                "  Assets:Checking:Northwind  -1.00 USD",
                "  Expenses:Uncategorized      1.00 USD",
            ]
        )

    with tempfile.TemporaryDirectory() as tmp:
        bean_path = Path(tmp) / "injection.bean"
        bean_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        proc = subprocess.run(  # noqa: S603
            [bean_check, str(bean_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    assert proc.returncode == 0, f"bean-check failed:\n{proc.stdout}\n{proc.stderr}"


@given(data=_reconcile_batch_strategy())
@settings(max_examples=50, deadline=None)
def test_reconcile_pending_isolation_and_decimal_conservation(
    data: tuple[list[CanonicalTransaction], TombstoneSet],
) -> None:
    txs, tombstones = data
    original_amounts = {tx.compound_key: tx.amount for tx in txs}

    result = reconcile_transactions(txs, tombstones=tombstones)

    assert all(tx.status == "posted" for tx in result.settled_transactions)
    assert all(tx.status == "pending" for tx in result.pending_transactions)

    pending_keys = {tx.compound_key for tx in result.pending_transactions}
    for tx in txs:
        if tx.status != "pending":
            continue
        assert (
            tx.compound_key in pending_keys
            or tx.compound_key in result.matched_pending_to_posted
            or tx.tx_id in tombstones.ignored_tx_keys
        )

    for tx in result.settled_transactions + result.pending_transactions:
        assert isinstance(tx.amount, Decimal)
        assert tx.amount == original_amounts[tx.compound_key]


@given(
    market_value=st.decimals(
        min_value=Decimal("-1000000.00"),
        max_value=Decimal("1000000.00"),
        allow_nan=False,
        allow_infinity=False,
        places=4,
    ).filter(lambda val: val != 0),
    lot_shares=st.lists(
        st.decimals(
            min_value=Decimal("0.0001"),
            max_value=Decimal("10000.0000"),
            allow_nan=False,
            allow_infinity=False,
            places=4,
        ),
        min_size=1,
        max_size=12,
    ),
)
@settings(max_examples=50, deadline=None)
def test_allocate_market_values_sum_and_sign_invariant(
    market_value: Decimal,
    lot_shares: list[Decimal],
) -> None:
    total_shares = sum(lot_shares, Decimal("0"))
    allocated = _allocate_market_values(market_value, lot_shares, total_shares)

    assert len(allocated) == len(lot_shares)
    expected_total = market_value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    assert sum(allocated, Decimal("0.00")) == expected_total
    if market_value > 0:
        assert all(val >= 0 for val in allocated)
    else:
        assert all(val <= 0 for val in allocated)


@given(txs=_settled_batch_strategy())
@settings(max_examples=50, deadline=None)
def test_beancount_sink_idempotent_zero_byte_diff(
    txs: list[CanonicalTransaction],
) -> None:
    from ledgercomb.sinks.beancount_sink import BeancountSink

    dataset = NormalizedDataset(
        connections=(
            Connection(
                source="simplefin",
                conn_id="northwind-bank",
                institution="Northwind Bank",
            ),
        ),
        accounts=(
            CanonicalAccount(
                source="simplefin",
                conn_id="northwind-bank",
                id="ACCT-CHK-01",
                name="Northwind Checking",
                institution="Northwind Bank",
                account_type="checking",
                currency="USD",
                balance_mode="cash_only",
                cash_balance=Decimal("1000.00"),
                total_value=Decimal("1000.00"),
                balance_date=date(2026, 12, 20),
            ),
        ),
        snapshots=(
            BalanceSnapshot(
                source="simplefin",
                conn_id="northwind-bank",
                account_id="ACCT-CHK-01",
                as_of_date=date(2026, 12, 20),
                balance=Decimal("1000.00"),
                currency="USD",
                unit_type="cash",
            ),
        ),
        transactions=tuple(txs),
        holdings=(),
        warnings=(),
    )
    ruleset = MappingRuleset(accounts={"ACCT-CHK-01": "Assets:Checking:Northwind"})

    with tempfile.TemporaryDirectory() as tmp:
        ledger_dir = Path(tmp) / "ledger"
        ledger_dir.mkdir()
        sink = BeancountSink(ledger_dir=ledger_dir, ruleset=ruleset)
        sink.write(dataset, dry_run=False)
        pass_one = {
            path.relative_to(ledger_dir).as_posix(): path.read_bytes()
            for path in sorted(ledger_dir.rglob("*.bean"))
        }
        assert pass_one

        sink.write(dataset, dry_run=False)
        pass_two = {
            path.relative_to(ledger_dir).as_posix(): path.read_bytes()
            for path in sorted(ledger_dir.rglob("*.bean"))
        }
        assert pass_two == pass_one
