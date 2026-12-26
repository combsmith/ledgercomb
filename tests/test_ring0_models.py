"""Unit tests for Ring 0 canonical models and Protocol seams."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
    VerifiedLotInput,
    require_decimal,
)
from ledgercomb.protocols import Enricher, LedgerSink, Notifier, SourceConnector

_TODAY = date(2026, 12, 26)


@pytest.mark.parametrize(
    "bad_value",
    [
        True,
        False,
        1.25,
        0.0,
        "1.25",
        10,
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
    ],
)
def test_require_decimal_rejects_invalid_values(bad_value: Any) -> None:
    with pytest.raises(ValueError):
        require_decimal(bad_value, "amount")


def test_require_decimal_accepts_none_and_finite_decimal() -> None:
    assert require_decimal(None, "amount") is None
    assert require_decimal(Decimal("0.00"), "amount") == Decimal("0.00")
    assert require_decimal(Decimal("-123.45"), "amount") == Decimal("-123.45")


def test_canonical_account_compound_key_and_immutability() -> None:
    account = CanonicalAccount(
        source="simplefin",
        conn_id="conn-01",
        id="ACT-CHK-001",
        name="Household Checking",
        institution="Example Credit Union",
        account_type="checking",
        currency="USD",
        balance_mode="total_value",
        cash_balance=Decimal("1200.50"),
        total_value=Decimal("1200.50"),
        available_balance=Decimal("1150.50"),
        balance_date=_TODAY,
    )
    assert account.compound_key == ("simplefin", "conn-01", "ACT-CHK-001")
    assert account.quarantined_empty_holdings is False
    with pytest.raises(FrozenInstanceError):
        account.total_value = Decimal("0.00")  # type: ignore[misc]


def test_canonical_account_rejects_float_and_bad_mode() -> None:
    with pytest.raises(ValueError, match="cash_balance"):
        CanonicalAccount(
            source="simplefin",
            conn_id="conn-01",
            id="ACT-CHK-001",
            name="Checking",
            institution="Example Bank",
            account_type="checking",
            currency="USD",
            balance_mode="total_value",
            cash_balance=10.5,  # type: ignore[arg-type]
            total_value=Decimal("10.50"),
        )
    with pytest.raises(ValueError, match="balance_mode"):
        CanonicalAccount(
            source="simplefin",
            conn_id="conn-01",
            id="ACT-CHK-001",
            name="Checking",
            institution="Example Bank",
            account_type="checking",
            currency="USD",
            balance_mode="guess",  # type: ignore[arg-type]
            cash_balance=Decimal("10.50"),
            total_value=Decimal("10.50"),
        )


def test_balance_snapshot_validation() -> None:
    snap = BalanceSnapshot(
        source="simplefin",
        conn_id="conn-01",
        account_id="ACT-IRA-001",
        as_of_date=_TODAY,
        balance=Decimal("50.00"),
        currency="USD",
        unit_type="cash",
    )
    assert snap.balance == Decimal("50.00")
    with pytest.raises(ValueError, match="unit_type"):
        BalanceSnapshot(
            source="simplefin",
            conn_id="conn-01",
            account_id="ACT-IRA-001",
            as_of_date=_TODAY,
            balance=Decimal("50.00"),
            currency="USD",
            unit_type="approx",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="balance"):
        BalanceSnapshot(
            source="simplefin",
            conn_id="conn-01",
            account_id="ACT-IRA-001",
            as_of_date=_TODAY,
            balance=Decimal("Infinity"),
            currency="USD",
            unit_type="total",
        )


def test_canonical_transaction_compound_key_and_invariants() -> None:
    tx = CanonicalTransaction(
        source="simplefin",
        conn_id="conn-01",
        tx_id="TX-001",
        account_id="ACT-CHK-001",
        posted_date=_TODAY,
        transacted_date=_TODAY,
        amount=Decimal("-42.19"),
        currency="USD",
        status="posted",
        payee="Example Grocer",
        memo="Weekly groceries",
        raw_description="EXAMPLE GROCER #101",
    )
    assert tx.compound_key == ("simplefin", "conn-01", "ACT-CHK-001", "TX-001")
    assert tx.pending_ref is None
    with pytest.raises(ValueError, match="status"):
        CanonicalTransaction(
            source="simplefin",
            conn_id="conn-01",
            tx_id="TX-002",
            account_id="ACT-CHK-001",
            posted_date=None,
            transacted_date=_TODAY,
            amount=Decimal("-10.00"),
            currency="USD",
            status="settled",  # type: ignore[arg-type]
            payee="Test",
            memo="",
            raw_description="TEST",
        )


def test_holding_lot_rejects_bool_tier_and_nan_decimals() -> None:
    lot = HoldingLot(
        source="simplefin",
        conn_id="conn-01",
        account_id="ACT-IRA-001",
        holding_id="H-001",
        commodity="VTI",
        raw_symbol="VTI",
        description="Total Stock Index ETF",
        shares=Decimal("10.000000"),
        cost_basis=None,
        purchase_price=None,
        market_value=Decimal("2800.00"),
        market_value_currency="USD",
        cost_currency=None,
        fx_rate=None,
        implied_price=Decimal("280.000000"),
        lot_tier=3,
        basis_source="none",
        as_of_date=_TODAY,
    )
    assert lot.acquisition_date is None

    with pytest.raises(ValueError, match="lot_tier"):
        HoldingLot(
            source="simplefin",
            conn_id="conn-01",
            account_id="ACT-IRA-001",
            holding_id="H-001",
            commodity="VTI",
            raw_symbol="VTI",
            description="Total Stock Index ETF",
            shares=Decimal("10"),
            cost_basis=None,
            purchase_price=None,
            market_value=Decimal("2800.00"),
            market_value_currency="USD",
            cost_currency=None,
            fx_rate=None,
            implied_price=Decimal("280.000000"),
            lot_tier=True,  # type: ignore[arg-type]
            basis_source="none",
            as_of_date=_TODAY,
        )

    with pytest.raises(ValueError, match="fx_rate"):
        HoldingLot(
            source="simplefin",
            conn_id="conn-01",
            account_id="ACT-IRA-001",
            holding_id="H-001",
            commodity="VXUS",
            raw_symbol="VXUS",
            description="Total Intl ETF",
            shares=Decimal("10"),
            cost_basis=None,
            purchase_price=None,
            market_value=Decimal("600.00"),
            market_value_currency="GBP",
            cost_currency=None,
            fx_rate=Decimal("NaN"),
            implied_price=Decimal("60.000000"),
            lot_tier=3,
            basis_source="none",
            as_of_date=_TODAY,
        )


def test_holding_lot_tier_cross_field_invariants() -> None:
    def _make_lot(**overrides: Any) -> HoldingLot:
        base: dict[str, Any] = {
            "source": "simplefin",
            "conn_id": "conn-01",
            "account_id": "ACT-IRA-001",
            "holding_id": "H-001",
            "commodity": "VTI",
            "raw_symbol": "VTI",
            "description": "Total Stock Index ETF",
            "shares": Decimal("10"),
            "cost_basis": Decimal("2500.00"),
            "purchase_price": Decimal("250.00"),
            "market_value": Decimal("2800.00"),
            "market_value_currency": "USD",
            "cost_currency": "USD",
            "fx_rate": None,
            "implied_price": Decimal("280.000000"),
            "lot_tier": 1,
            "basis_source": "verified_lot",
            "as_of_date": _TODAY,
            "acquisition_date": date(2024, 1, 15),
        }
        base.update(overrides)
        return HoldingLot(**base)

    # Valid Tier 1, Tier 2, Tier 3
    assert _make_lot().lot_tier == 1
    assert _make_lot(basis_source="csv_lot_overlay").lot_tier == 1
    assert (
        _make_lot(
            lot_tier=2,
            basis_source="estimated_avg_purchase_price",
            acquisition_date=None,
        ).lot_tier
        == 2
    )
    assert (
        _make_lot(
            lot_tier=3,
            basis_source="aggregate_cost_basis",
            acquisition_date=None,
        ).lot_tier
        == 3
    )

    # Tier 1 rejections
    for bad_t1 in (
        {"acquisition_date": None},
        {"basis_source": "none"},
        {"basis_source": "aggregate_cost_basis"},
        {"basis_source": "estimated_avg_purchase_price"},
        {"cost_basis": None},
        {"cost_basis": Decimal("0.00")},
        {"cost_basis": Decimal("-10.00")},
        {"cost_currency": None},
        {"cost_currency": ""},
        {"shares": Decimal("0")},
        {"shares": Decimal("-1")},
    ):
        with pytest.raises(ValueError, match="lot_tier=1"):
            _make_lot(**bad_t1)

    # Tier 2 rejections
    t2_base: dict[str, Any] = {
        "lot_tier": 2,
        "basis_source": "estimated_avg_purchase_price",
        "acquisition_date": None,
    }
    for bad_t2 in (
        {"basis_source": "verified_lot"},
        {"cost_basis": None},
        {"cost_basis": Decimal("0.00")},
        {"purchase_price": None},
        {"purchase_price": Decimal("0.00")},
        {"cost_currency": None},
        {"shares": Decimal("0")},
    ):
        with pytest.raises(ValueError, match="lot_tier=2"):
            _make_lot(**{**t2_base, **bad_t2})

    # Tier 3 rejections
    t3_base: dict[str, Any] = {
        "lot_tier": 3,
        "basis_source": "none",
        "acquisition_date": None,
    }
    for bad_t3 in (
        {"basis_source": "verified_lot"},
        {"basis_source": "csv_lot_overlay"},
        {"basis_source": "estimated_avg_purchase_price"},
        {"acquisition_date": date(2024, 1, 15)},
    ):
        with pytest.raises(ValueError, match="lot_tier=3"):
            _make_lot(**{**t3_base, **bad_t3})


def test_verified_lot_input_and_normalized_dataset() -> None:
    lot_input = VerifiedLotInput(
        account_id="ACT-IRA-001",
        holding_id_or_symbol="VTI",
        acquisition_date=date(2024, 3, 15),
        shares=Decimal("5.5"),
        per_unit_cost=Decimal("240.12"),
        cost_currency="USD",
        conn_id="conn-01",
    )
    assert lot_input.source == "csv_lot_overlay"
    assert lot_input.conn_id == "conn-01"

    with pytest.raises(ValueError, match="per_unit_cost"):
        VerifiedLotInput(
            account_id="ACT-IRA-001",
            holding_id_or_symbol="VTI",
            acquisition_date=date(2024, 3, 15),
            shares=Decimal("5.5"),
            per_unit_cost=240.12,  # type: ignore[arg-type]
            cost_currency="USD",
        )

    for bad_shares in (Decimal("0"), Decimal("-1.5")):
        with pytest.raises(ValueError, match="shares must be positive"):
            VerifiedLotInput(
                account_id="ACT-IRA-001",
                holding_id_or_symbol="VTI",
                acquisition_date=date(2024, 3, 15),
                shares=bad_shares,
                per_unit_cost=Decimal("240.12"),
                cost_currency="USD",
            )

    for bad_cost in (Decimal("0.00"), Decimal("-10.00")):
        with pytest.raises(ValueError, match="per_unit_cost must be positive"):
            VerifiedLotInput(
                account_id="ACT-IRA-001",
                holding_id_or_symbol="VTI",
                acquisition_date=date(2024, 3, 15),
                shares=Decimal("1"),
                per_unit_cost=bad_cost,
                cost_currency="USD",
            )

    conn = Connection(source="simplefin", conn_id="conn-01", institution="Example Brokerage")
    warn = NormalizationWarning(
        code="SHORT_POSITION_REVIEW",
        account_key="conn-01:ACT-IRA-001",
        detail="negative shares",
    )
    ds = NormalizedDataset(
        connections=(conn,),
        accounts=(),
        snapshots=(),
        transactions=(),
        holdings=(),
        warnings=(warn,),
    )
    assert ds.connections[0].status == "ok"
    assert ds.connections[0].error_codes == ()
    assert ds.warnings == (warn,)


def test_runtime_checkable_protocols() -> None:
    empty = NormalizedDataset(
        connections=(),
        accounts=(),
        snapshots=(),
        transactions=(),
        holdings=(),
        warnings=(),
    )

    class DummyConnector:
        name = "dummy-src"

        def fetch(self) -> NormalizedDataset:
            return empty

    class DummyEnricher:
        @property
        def name(self) -> str:
            return "dummy-enricher"

        def enrich(self, dataset: NormalizedDataset) -> NormalizedDataset:
            return dataset

    class DummySink:
        name = "dummy-sink"

        def write(self, dataset: NormalizedDataset, *, dry_run: bool = True) -> list[str]:
            return [] if dry_run else [f"accounts={len(dataset.accounts)}"]

    class DummyNotifier:
        name = "dummy-notifier"

        def notify(self, status_payload: dict[str, object]) -> bool:
            return bool(status_payload)

    assert isinstance(DummyConnector(), SourceConnector)
    assert isinstance(DummyEnricher(), Enricher)
    assert isinstance(DummySink(), LedgerSink)
    assert isinstance(DummyNotifier(), Notifier)
    assert not isinstance(DummyConnector(), LedgerSink)
