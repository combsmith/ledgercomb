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
        "1e9999",
        "1e50",
        "1e-50",
        "0e9999",
        "1" * 101,
        Decimal("1e50"),
        Decimal("1e-50"),
        10**30,
        10**200,
        [],
        {},
    ],
)
def test_parse_decimal_strict_rejects_invalid(bad: Any) -> None:
    with pytest.raises(MalformedImportError):
        parse_decimal_strict(bad, field="price")


def test_bounded_decimal_arithmetic_overflow_raises_malformed() -> None:
    with pytest.raises(MalformedImportError, match="overflow"):
        normalize_holding(
            source="simplefin",
            conn_id="conn-1",
            account_id="ACT-1",
            raw_holding={
                "id": "H-OVF",
                "symbol": "OVF",
                "shares": "1e-28",
                "market_value": "1e28",
                "currency": "USD",
            },
            as_of_date=_TODAY,
            account_currency="USD",
            config=NormalizerConfig(),
        )

    cfg = NormalizerConfig(allow_estimated_avg_basis_accounts=frozenset({"conn-1:ACT-1"}))
    with pytest.raises(MalformedImportError, match="overflow"):
        normalize_holding(
            source="simplefin",
            conn_id="conn-1",
            account_id="ACT-1",
            raw_holding={
                "id": "H-OVF2",
                "symbol": "OVF",
                "shares": "1e28",
                "purchase_price": "1e28",
                "currency": "USD",
            },
            as_of_date=_TODAY,
            account_currency="USD",
            config=cfg,
        )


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
    assert cash == Decimal("-5.00")
    assert total == Decimal("1000.00")
    assert [w.code for w in warnings] == [
        "HOLDINGS_EXCEED_ACCOUNT_BALANCE",
        "NEGATIVE_CASH_RESIDUAL",
    ]

    # Within discrepancy epsilon still preserves negative residual with warning
    within_cash, within_total, within_warnings = compute_account_total(
        Decimal("1004.50"),
        lots,
        "total_value",
        frozenset(),
        Decimal("1.00"),
    )
    assert within_cash == Decimal("-0.50")
    assert within_total == Decimal("1004.50")
    assert [w.code for w in within_warnings] == ["NEGATIVE_CASH_RESIDUAL"]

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
    assert [w.code for w in warnings] == [
        "LOT_SHARE_MISMATCH",
        "LOT_SHARE_MISMATCH_DOWNGRADED",
    ]
    assert lots[0].lot_tier == 3
    assert lots[0].basis_source == "none"
    assert lots[0].shares == Decimal("5")
    assert lots[0].market_value == Decimal("1400.00")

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
    _, ho_total, total_warnings = compute_account_total(
        Decimal("0.00"),
        [*lots, *eu_lots],
        "holdings_only",
        frozenset(),
        Decimal("1.00"),
        account_currency="USD",
    )
    # Refuses to mix EUR into USD total
    assert ho_total == Decimal("1400.00")
    assert [w.code for w in total_warnings] == [
        "MIXED_HOLDING_CURRENCIES",
        "CROSS_CURRENCY_HOLDINGS_SKIPPED",
    ]

    # When account_currency is omitted, infers first holding MV currency and still refuses mixing
    _, inferred_total, inferred_warnings = compute_account_total(
        Decimal("0.00"),
        [*lots, *eu_lots],
        "holdings_only",
        frozenset(),
        Decimal("1.00"),
    )
    assert inferred_total == Decimal("1400.00")
    assert [w.code for w in inferred_warnings] == [
        "MIXED_HOLDING_CURRENCIES",
        "CROSS_CURRENCY_HOLDINGS_SKIPPED",
    ]

    # Missing holding market_value emits MISSING_HOLDING_MARKET_VALUE
    no_mv_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-IRA-001",
        raw_holding={
            "id": "H-NOMV",
            "symbol": "BND",
            "shares": "2",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    _, nomv_total, nomv_warnings = compute_account_total(
        Decimal("0.00"),
        no_mv_lots,
        "holdings_only",
        frozenset(),
        Decimal("1.00"),
    )
    assert nomv_total == Decimal("0.00")
    assert [w.code for w in nomv_warnings] == ["MISSING_HOLDING_MARKET_VALUE"]


def test_largest_remainder_multi_lot_allocation() -> None:
    equal_lots = tuple(
        VerifiedLotInput(
            conn_id="conn-1",
            account_id="ACT-1",
            holding_id_or_symbol="H-BIG",
            acquisition_date=date(2025, 1, idx + 1),
            shares=Decimal("100000"),
            per_unit_cost=Decimal("0.000001"),
            cost_currency="USD",
        )
        for idx in range(10)
    )
    lots, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-BIG",
            "symbol": "PENNY",
            "shares": "1000000",
            "market_value": "1.50",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=equal_lots,
    )
    assert warnings == []
    assert [lot.market_value for lot in lots] == [Decimal("0.15")] * 10
    assert sum((lot.market_value or Decimal("0.00") for lot in lots), Decimal("0.00")) == Decimal(
        "1.50"
    )

    three_lots = tuple(
        VerifiedLotInput(
            conn_id="conn-1",
            account_id="ACT-1",
            holding_id_or_symbol="H-3",
            acquisition_date=date(2025, 2, idx + 1),
            shares=Decimal("1"),
            per_unit_cost=Decimal("1.00"),
            cost_currency="USD",
        )
        for idx in range(3)
    )
    split_pos, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-3",
            "symbol": "TINY",
            "shares": "3",
            "market_value": "0.01",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=three_lots,
    )
    assert [lot.market_value for lot in split_pos] == [
        Decimal("0.01"),
        Decimal("0.00"),
        Decimal("0.00"),
    ]
    assert all((lot.market_value or Decimal("0.00")) >= 0 for lot in split_pos)

    split_neg, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-3",
            "symbol": "TINY",
            "shares": "3",
            "market_value": "-1.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=three_lots,
    )
    assert [lot.market_value for lot in split_neg] == [
        Decimal("-0.34"),
        Decimal("-0.33"),
        Decimal("-0.33"),
    ]

    split_zero, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-3",
            "symbol": "TINY",
            "shares": "3",
            "market_value": "0.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=three_lots,
    )
    assert [lot.market_value for lot in split_zero] == [Decimal("0.00")] * 3

    split_none, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-3",
            "symbol": "TINY",
            "shares": "3",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=three_lots,
    )
    assert [lot.market_value for lot in split_none] == [None, None, None]


def test_scoped_verified_lots_and_cash_sweep_keys() -> None:
    overlay = (
        VerifiedLotInput(
            conn_id="conn-other",
            account_id="ACT-1",
            holding_id_or_symbol="H-VTI",
            acquisition_date=date(2022, 1, 1),
            shares=Decimal("2"),
            per_unit_cost=Decimal("100.00"),
            cost_currency="USD",
        ),
        VerifiedLotInput(
            conn_id=None,
            account_id="ACT-1",
            holding_id_or_symbol="H-VTI",
            acquisition_date=date(2023, 1, 1),
            shares=Decimal("2"),
            per_unit_cost=Decimal("150.00"),
            cost_currency="USD",
        ),
        VerifiedLotInput(
            conn_id="conn-1",
            account_id="ACT-1",
            holding_id_or_symbol="H-VTI",
            acquisition_date=date(2024, 1, 1),
            shares=Decimal("2"),
            per_unit_cost=Decimal("200.00"),
            cost_currency="USD",
        ),
    )
    # conn-1 matches its own conn_id lot (2024 / $200), ignoring conn-other and unscoped
    matched, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-VTI",
            "symbol": "VTI",
            "shares": "2",
            "market_value": "500.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=overlay,
    )
    assert warnings == []
    assert matched[0].acquisition_date == date(2024, 1, 1)
    assert matched[0].purchase_price == Decimal("200.00")

    # Two holdings sharing symbol VTI do not double-consume the same overlay lot
    shared_sym_overlay = (
        VerifiedLotInput(
            conn_id="conn-1",
            account_id="ACT-1",
            holding_id_or_symbol="VTI",
            acquisition_date=date(2024, 6, 1),
            shares=Decimal("3"),
            per_unit_cost=Decimal("210.00"),
            cost_currency="USD",
        ),
    )
    consumed: set[int] = set()
    first_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={"id": "H-1", "symbol": "VTI", "shares": "3", "currency": "USD"},
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=shared_sym_overlay,
        consumed_lot_indices=consumed,
    )
    second_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={"id": "H-2", "symbol": "VTI", "shares": "3", "currency": "USD"},
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=shared_sym_overlay,
        consumed_lot_indices=consumed,
    )
    assert first_lots[0].lot_tier == 1
    assert second_lots[0].lot_tier == 3

    # Scoped cash_sweep_keys only exclude the matching connection/account
    sweep_keys = frozenset({"conn-1:ACT-1:SWEEP", "ACT-1:ACT2-NO"})
    h_match, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-S1",
            "symbol": "SWEEP",
            "shares": "50",
            "market_value": "50.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    h_other_conn, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-2",
        account_id="ACT-1",
        raw_holding={
            "id": "H-S2",
            "symbol": "SWEEP",
            "shares": "50",
            "market_value": "50.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    h_colon_desc, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-2",
        account_id="ACT-2",
        raw_holding={
            "id": "H-S3",
            "symbol": "VTI",
            "description": "ACT-1:ACT2-NO",
            "shares": "1",
            "market_value": "100.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    _, total_match, _ = compute_account_total(
        Decimal("50.00"), h_match, "cash_only", sweep_keys, Decimal("1.00")
    )
    _, total_other_conn, _ = compute_account_total(
        Decimal("50.00"), h_other_conn, "cash_only", sweep_keys, Decimal("1.00")
    )
    _, total_colon_desc, _ = compute_account_total(
        Decimal("0.00"), h_colon_desc, "cash_only", sweep_keys, Decimal("1.00")
    )
    assert total_match == Decimal("50.00")
    assert total_other_conn == Decimal("100.00")
    assert total_colon_desc == Decimal("100.00")


def test_negative_basis_price_mismatch_and_zero_quantized_tier_downgrades() -> None:
    # Upstream acquisition_date with negative cost_basis clears basis and falls back to Tier 3
    neg_t1, neg_t1_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-NEG",
            "symbol": "VTI",
            "shares": "2",
            "cost_basis": "-10.00",
            "acquisition_date": "2024-05-01",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert neg_t1[0].lot_tier == 3
    assert neg_t1[0].cost_basis is None
    assert neg_t1[0].basis_source == "none"
    assert [w.code for w in neg_t1_warn] == ["INVALID_NEGATIVE_COST_BASIS"]

    # Tier 3 negative cost_basis cleared to None
    neg_t3, neg_t3_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-NEG3",
            "symbol": "VTI",
            "shares": "2",
            "cost_basis": "-50.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert neg_t3[0].lot_tier == 3
    assert neg_t3[0].cost_basis is None
    assert [w.code for w in neg_t3_warn] == ["INVALID_NEGATIVE_COST_BASIS"]

    # purchase_price vs cost_basis/shares discrepancy > 1% warns; <= 1% does not
    _, mismatch_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-MM",
            "symbol": "VTI",
            "shares": "10",
            "cost_basis": "1000.00",
            "purchase_price": "102.00",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert [w.code for w in mismatch_warn] == ["COST_BASIS_PRICE_MISMATCH"]

    _, ok_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-OK",
            "symbol": "VTI",
            "shares": "10",
            "cost_basis": "1000.00",
            "purchase_price": "100.50",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert ok_warn == []

    # Tier 2 where quantized estimated_basis == 0.00 downgrades to Tier 3
    opt_in = NormalizerConfig(allow_estimated_avg_basis_accounts=frozenset({"conn-1:ACT-1"}))
    tiny_t2, tiny_t2_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-TINY",
            "symbol": "VTI",
            "shares": "0.0001",
            "purchase_price": "0.01",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=opt_in,
    )
    assert tiny_t2[0].lot_tier == 3
    assert tiny_t2[0].basis_source == "none"
    assert tiny_t2_warn == []

    # Tier 1 verified lot whose quantized cost_basis rounds to 0.00 downgrades to Tier 3
    tiny_lot = (
        VerifiedLotInput(
            conn_id="conn-1",
            account_id="ACT-1",
            holding_id_or_symbol="H-TINY1",
            acquisition_date=date(2025, 1, 1),
            shares=Decimal("0.0001"),
            per_unit_cost=Decimal("0.01"),
            cost_currency="USD",
        ),
    )
    tiny_t1, tiny_t1_warn = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": "H-TINY1",
            "symbol": "VTI",
            "shares": "0.0001",
            "currency": "USD",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=tiny_lot,
    )
    assert tiny_t1[0].lot_tier == 3
    assert [w.code for w in tiny_t1_warn] == ["ZERO_LOT_COST_BASIS_DOWNGRADED"]


def test_ticker_overrides_unicode_validation_duplicates_and_lowercase_split() -> None:
    # Invalid replacement fails closed
    with pytest.raises(ConfigurationError, match="ticker_overrides"):
        split_packed_symbol("BRK B", "", {"BRK B": "BAD SYMBOL!"})

    # Collapsed duplicate keys fail closed
    with pytest.raises(ConfigurationError, match="Duplicate collapsed ticker_overrides"):
        split_packed_symbol("BRK B", "", {"brk b": "BRK.B", "BRK  B": "BRK.A"})

    # Non-ASCII "ß" must NOT match "SS" or slice mid-token
    assert split_packed_symbol("SS abc", "", {"ß": "X"}) == ("SS", "abc")
    # Exact non-ASCII token still matches cleanly
    assert split_packed_symbol("ß abc", "", {"ß": "X"}) == ("X", "abc")
    # Non-ASCII leading token without override does not match ASCII ticker regex
    assert split_packed_symbol("ß abc", "", {}) == ("ß abc", "")
    # Lowercase packed symbol splits and uppercases leading ticker
    assert split_packed_symbol("acme acme corp com", "", {}) == ("ACME", "acme corp com")


def test_holding_id_none_and_blank_currency_fallback() -> None:
    lots, warnings = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "id": None,
            "holding_id": None,
            "symbol": "EWG",
            "shares": "1",
            "market_value": "100.00",
            "currency": "   ",
            "market_value_currency": "EUR",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert warnings == []
    assert lots[0].holding_id == ""
    assert lots[0].market_value_currency == "EUR"

    blank_lots, _ = normalize_holding(
        source="simplefin",
        conn_id="conn-1",
        account_id="ACT-1",
        raw_holding={
            "holding_id": None,
            "symbol": "EWG",
            "shares": "1",
            "currency": "",
            "market_value_currency": "GBP",
        },
        as_of_date=_TODAY,
        account_currency="USD",
        config=NormalizerConfig(),
    )
    assert blank_lots[0].holding_id == ""
    assert blank_lots[0].market_value_currency == "GBP"
