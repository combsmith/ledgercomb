"""Unit tests for Ring 0 Decimal-exact schema normalizer and POC quirks."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from ledgercomb.exceptions import ConfigurationError, MalformedImportError
from ledgercomb.models import VerifiedLotInput
from ledgercomb.normalizer import (
    NormalizerConfig,
    compute_account_total,
    normalize_holding,
    parse_decimal_strict,
    resolve_commodity,
    should_quarantine_empty_holdings,
    split_packed_symbol,
    zero_as_none,
)

_TODAY = date(2026, 12, 26)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (Decimal("12.34"), Decimal("12.34")),
        (0, Decimal("0")),
        (-7, Decimal("-7")),
        ("0.00", Decimal("0.00")),
        (" 250.1250 ", Decimal("250.1250")),
        ("-1234.56", Decimal("-1234.56")),
        ("1e-6", Decimal("0.000001")),
        (".5", Decimal("0.5")),
        ("5.", Decimal("5")),
    ],
)
def test_parse_decimal_strict_valid(raw: Any, expected: Decimal) -> None:
    assert parse_decimal_strict(raw, field="amt") == expected


def test_parse_decimal_strict_allow_none() -> None:
    assert parse_decimal_strict(None, allow_none=True) is None
    assert parse_decimal_strict("   ", allow_none=True) is None
    with pytest.raises(MalformedImportError):
        parse_decimal_strict(None, allow_none=False)
    with pytest.raises(MalformedImportError):
        parse_decimal_strict("", allow_none=False)


@pytest.mark.parametrize(
    "bad",
    [
        True,
        False,
        1.5,
        0.0,
        "NaN",
        "sNaN",
        "Infinity",
        "-Infinity",
        "Inf",
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
        "12,34",
        "1_000.00",
        "abc",
        "$10.00",
        [],
        {},
    ],
)
def test_parse_decimal_strict_rejects_invalid(bad: Any) -> None:
    with pytest.raises(MalformedImportError):
        parse_decimal_strict(bad, field="price")


def test_zero_as_none() -> None:
    assert zero_as_none(None) is None
    assert zero_as_none(Decimal("0")) is None
    assert zero_as_none(Decimal("0.00")) is None
    assert zero_as_none(Decimal("-0.00")) is None
    assert zero_as_none(Decimal("0.01")) == Decimal("0.01")


def test_quirk_1_packed_clearing_symbol() -> None:
    assert split_packed_symbol("ACME ACME CORP COM", "", {}) == ("ACME", "ACME CORP COM")
    assert split_packed_symbol("BRK.B BERKSHIRE HATHAWAY", "", {}) == (
        "BRK.B",
        "BERKSHIRE HATHAWAY",
    )
    assert split_packed_symbol("ACME CORP", "Acme Common", {}) == ("ACME CORP", "Acme Common")
    assert split_packed_symbol("Target Enrollment 2030 Portfo", "", {}) == (
        "Target Enrollment 2030 Portfo",
        "",
    )


def test_quirk_2_multi_token_ticker_override_before_split() -> None:
    overrides = {"BRK B": "BRK.B", "BRK": "WRONG"}
    assert split_packed_symbol("BRK B BERKSHIRE HATHAWAY", "", overrides) == (
        "BRK.B",
        "BERKSHIRE HATHAWAY",
    )
    assert split_packed_symbol("BRK B", "Berkshire Class B", overrides) == (
        "BRK.B",
        "Berkshire Class B",
    )
    assert split_packed_symbol("brk b berkshire", "", overrides) == (
        "BRK.B",
        "berkshire",
    )
    # Token boundary: "BRK B" must not match prefix inside "BRK BAR"
    assert split_packed_symbol("BRK BAR EXAMPLE FUND", "", {"BRK B": "BRK.B"}) == (
        "BRK",
        "BAR EXAMPLE FUND",
    )


def test_quirk_3_cash_only_ira_and_cash_sweep_exclusion() -> None:
    cfg = NormalizerConfig(cash_sweep_keys=frozenset({"SWEEP-USD", "Money Market Sweep"}))
    sweep_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-clr",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-SWEEP",
            "symbol": "SWEEP-USD",
            "description": "Money Market Sweep",
            "shares": "50.00",
            "market_value": "50.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=cfg,
    )
    equity_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-clr",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-ACME",
            "symbol": "ACME ACME CORP COM",
            "description": "",
            "shares": "500",
            "market_value": "125000.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=cfg,
    )
    cash, total, warnings = compute_account_total(
        Decimal("50.00"),
        [*sweep_lots, *equity_lots],
        "cash_only",
        cfg.cash_sweep_keys,
        cfg.discrepancy_epsilon,
    )
    assert cash == Decimal("50.00")
    assert total == Decimal("125050.00")
    assert warnings == []
    assert equity_lots[0].commodity == "ACME"
    assert equity_lots[0].description == "ACME CORP COM"
    assert equity_lots[0].implied_price == Decimal("250.000000")


def test_compute_account_total_modes_and_discrepancy_warning() -> None:
    cfg = NormalizerConfig()
    lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-BRK-001",
        raw_holding={
            "id": "H-1",
            "symbol": "VTI",
            "description": "Total Stock ETF",
            "shares": "10",
            "market_value": "1005.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=cfg,
    )
    cash, total, warnings = compute_account_total(
        Decimal("1000.00"),
        lots,
        "total_value",
        frozenset(),
        Decimal("1.00"),
    )
    assert cash == Decimal("0.00")
    assert total == Decimal("1000.00")
    assert [w.code for w in warnings] == ["HOLDINGS_EXCEED_ACCOUNT_BALANCE"]

    # Empty holdings on overdraft checking preserves negative cash balance
    chk_cash, chk_total, chk_warnings = compute_account_total(
        Decimal("-50.00"),
        [],
        "total_value",
        frozenset(),
        Decimal("1.00"),
        account_key="conn-1:ACT-CHK-001",
    )
    assert chk_cash == Decimal("-50.00")
    assert chk_total == Decimal("-50.00")
    assert chk_warnings == []

    # holdings_only mode ignores account_balance
    ho_cash, ho_total, ho_warnings = compute_account_total(
        Decimal("999.00"),
        lots,
        "holdings_only",
        frozenset(),
        Decimal("1.00"),
    )
    assert ho_cash == Decimal("0.00")
    assert ho_total == Decimal("1005.00")
    assert ho_warnings == []


def test_quirk_4_and_5_retail_purchase_price_and_zero_cost_basis() -> None:
    raw = {
        "id": "H-VTI",
        "symbol": "VTI",
        "description": "Total Stock Market ETF",
        "shares": "4",
        "cost_basis": "0.00",
        "purchase_price": "250.1250",
        "market_value": "1120.00",
        "currency": "USD",
    }
    # Default: Tier 3 even when purchase_price > 0; "0.00" cost_basis treated as None
    default_lots, default_warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-ret",
        account_id="ACT-RET-001",
        raw_holding=raw,
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert len(default_lots) == 1
    assert default_lots[0].lot_tier == 3
    assert default_lots[0].basis_source == "none"
    assert default_lots[0].cost_basis is None
    assert default_lots[0].cost_currency is None
    assert default_lots[0].purchase_price == Decimal("250.1250")
    assert default_warnings == []

    # Opt-in Tier 2
    opt_in_cfg = NormalizerConfig(
        allow_estimated_avg_basis_accounts=frozenset({"conn-ret:ACT-RET-001"})
    )
    tier2_lots, tier2_warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-ret",
        account_id="ACT-RET-001",
        raw_holding=raw,
        as_of_date=_TODAY,
        account_currency="USD",
        config=opt_in_cfg,
    )
    assert len(tier2_lots) == 1
    assert tier2_lots[0].lot_tier == 2
    assert tier2_lots[0].basis_source == "estimated_avg_purchase_price"
    assert tier2_lots[0].cost_basis == Decimal("1000.50")
    assert tier2_lots[0].cost_currency == "USD"
    assert tier2_lots[0].acquisition_date is None
    assert [w.code for w in tier2_warnings] == ["ESTIMATED_AVG_BASIS_NON_FIFO"]


def test_quirk_6_and_7_blank_401k_and_truncated_529_symbols() -> None:
    symbol_map = {
        "conn-401k:ACT-401K-001:H-CORE": "COREBOND2045",
        "Target Enrollment 2030 Portfo": "EDU2030",
        "H-ID-ONLY": "INTLIDX",
        "ACT-401K-001:H-ACCT": "SMALLCAP",
    }
    assert (
        resolve_commodity("conn-401k", "ACT-401K-001", "H-CORE", "", "Core Bond", symbol_map)
        == "COREBOND2045"
    )
    assert (
        resolve_commodity("conn-401k", "ACT-401K-001", "H-ACCT", "", "Small Cap", symbol_map)
        == "SMALLCAP"
    )
    assert (
        resolve_commodity("conn-401k", "ACT-401K-001", "H-ID-ONLY", "", "Intl", symbol_map)
        == "INTLIDX"
    )
    assert (
        resolve_commodity(
            "conn-529",
            "ACT-529-001",
            "H-529",
            "Target Enrollment 2030 Portfo",
            "Target Enrollment 2030 Portfo",
            symbol_map,
        )
        == "EDU2030"
    )

    # Unmapped blank 401(k) and unmapped 29-char truncated 529 fall back deterministically
    fallback_a = resolve_commodity(
        "conn-529", "ACT-529-001", "H-99", "Target Enrollment 2030 Portfo", "", {}
    )
    fallback_b = resolve_commodity(
        "conn-529", "ACT-529-001", "H-99", "Target Enrollment 2030 Portfo", "", {}
    )
    assert fallback_a == fallback_b
    assert fallback_a.startswith("HOLD-")
    assert len(fallback_a) == 13
    assert " " not in fallback_a

    # Invalid mapped value fails closed with ConfigurationError
    with pytest.raises(ConfigurationError):
        resolve_commodity("c", "a", "h", "VTI", "", {"h": "BAD SYMBOL!"})


def test_multi_currency_holding_preserves_explicit_currencies_and_fx() -> None:
    lots, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-eu",
        account_id="ACT-GBP-001",
        raw_holding={
            "id": "H-EU",
            "symbol": "VXUS",
            "description": "Global Equity ETF",
            "shares": "10",
            "cost_basis": "550.00",
            "market_value": "600.00",
            "currency": "EUR",
            "cost_currency": "USD",
            "fx_rate": "0.8500",
        },
        as_of_date=_TODAY,
        account_currency="GBP",
        config=NormalizerConfig(),
    )
    assert warnings == []
    assert len(lots) == 1
    lot = lots[0]
    assert lot.market_value_currency == "EUR"
    assert lot.cost_currency == "USD"
    assert lot.fx_rate == Decimal("0.8500")
    assert lot.implied_price == Decimal("60.000000")
    # Aggregate cost_basis without acquisition_date stays Tier 3 metadata only
    assert lot.lot_tier == 3
    assert lot.basis_source == "aggregate_cost_basis"
    assert lot.cost_basis == Decimal("550.00")


def test_zero_and_negative_shares() -> None:
    zero_lots, zero_warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-0",
            "symbol": "VTI",
            "description": "Closed Position",
            "shares": "0",
            "market_value": "0.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert zero_lots[0].implied_price is None
    assert zero_warnings == []

    short_lots, short_warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-SHORT",
            "symbol": "ACME",
            "description": "Short ACME",
            "shares": "-5",
            "market_value": "-500.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert short_lots[0].implied_price is None
    assert [w.code for w in short_warnings] == ["SHORT_POSITION_REVIEW"]


def test_tier_1_csv_lot_overlay_and_upstream_acquisition_date() -> None:
    overlay = (
        VerifiedLotInput(
            account_id="ACT-IRA-001",
            holding_id_or_symbol="VTI",
            acquisition_date=date(2023, 1, 10),
            shares=Decimal("2"),
            per_unit_cost=Decimal("200.00"),
            cost_currency="USD",
            source="csv_lot_overlay",
        ),
        VerifiedLotInput(
            account_id="ACT-IRA-001",
            holding_id_or_symbol="VTI",
            acquisition_date=date(2025, 6, 15),
            shares=Decimal("1"),
            per_unit_cost=Decimal("260.00"),
            cost_currency="USD",
            source="csv_lot_overlay",
        ),
    )
    lots, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-VTI",
            "symbol": "VTI",
            "description": "Total Stock ETF",
            "shares": "3",
            "cost_basis": "660.00",
            "market_value": "850.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=overlay,
    )
    assert warnings == []
    assert len(lots) == 2
    assert all(lot.lot_tier == 1 for lot in lots)
    assert all(lot.basis_source == "csv_lot_overlay" for lot in lots)
    assert lots[0].acquisition_date == date(2023, 1, 10)
    assert lots[1].acquisition_date == date(2025, 6, 15)
    assert lots[0].cost_basis == Decimal("400.00")
    assert lots[1].cost_basis == Decimal("260.00")
    assert sum((lot.market_value or Decimal("0.00") for lot in lots), Decimal("0.00")) == Decimal(
        "850.00"
    )

    # Upstream acquisition_date with non-zero cost_basis -> Tier 1 verified_lot
    up_lots, up_warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-VXUS",
            "symbol": "VXUS",
            "description": "Intl ETF",
            "shares": "10",
            "cost_basis": "550.00",
            "market_value": "610.00",
            "currency": "USD",
            "acquisition_date": "2024-05-01",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert up_warnings == []
    assert up_lots[0].lot_tier == 1
    assert up_lots[0].basis_source == "verified_lot"
    assert up_lots[0].acquisition_date == date(2024, 5, 1)
    assert up_lots[0].purchase_price == Decimal("55.000000")

    # Upstream acquisition_date with "0.00" cost_basis MUST NOT become Tier 1
    zero_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-ZERO",
            "symbol": "VXUS",
            "description": "Intl ETF",
            "shares": "10",
            "cost_basis": "0.00",
            "market_value": "610.00",
            "currency": "USD",
            "acquisition_date": "2024-05-01",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert zero_lots[0].lot_tier == 3
    assert zero_lots[0].basis_source == "none"


def test_should_quarantine_empty_holdings() -> None:
    prior = frozenset({"conn-1:ACT-IRA-001", "ACT-529-001"})
    assert should_quarantine_empty_holdings("conn-1:ACT-IRA-001", "ira", 0, prior) is True
    assert should_quarantine_empty_holdings("conn-2:ACT-529-001", "529", 0, prior) is True
    assert should_quarantine_empty_holdings("conn-1:ACT-IRA-001", "ira", 2, prior) is False
    assert should_quarantine_empty_holdings("conn-1:ACT-NEW-IRA", "ira", 0, prior) is False
    assert should_quarantine_empty_holdings("conn-1:ACT-IRA-001", "checking", 0, prior) is False
    with pytest.raises(ValueError):
        should_quarantine_empty_holdings("conn-1:ACT-IRA-001", "ira", -1, prior)


def test_lot_share_mismatch_and_mixed_currencies_warn() -> None:
    overlay = (
        VerifiedLotInput(
            account_id="ACT-IRA-001",
            holding_id_or_symbol="VTI",
            acquisition_date=date(2024, 1, 1),
            shares=Decimal("2"),
            per_unit_cost=Decimal("200.00"),
            cost_currency="USD",
        ),
    )
    lots, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-VTI",
            "symbol": "VTI",
            "description": "Total Stock ETF",
            "shares": "5",
            "market_value": "1400.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=overlay,
    )
    assert [w.code for w in warnings] == ["LOT_SHARE_MISMATCH"]
    assert lots[0].lot_tier == 1
    assert lots[0].market_value == Decimal("560.00")

    eu_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-EU",
            "symbol": "EWG",
            "description": "Euro ETF",
            "shares": "1",
            "market_value": "100.00",
            "currency": "EUR",
        },
        as_of_date=_TODAY,
        account_currency="EUR",
        config=NormalizerConfig(),
    )
    _, _, total_warnings = compute_account_total(
        Decimal("0.00"),
        [*lots, *eu_lots],
        "holdings_only",
        frozenset(),
        Decimal("1.00"),
    )
    assert [w.code for w in total_warnings] == ["MIXED_HOLDING_CURRENCIES"]
