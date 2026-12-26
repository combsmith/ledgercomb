"""Tests for Ring 2 safe regex validation, category rules, and ruleset loaders."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from ledgercomb.exceptions import ConfigurationError, InputLimitError
from ledgercomb.models import CanonicalTransaction
from ledgercomb.rules import (
    DEFAULT_TRANSFER_KEYWORDS,
    CategoryRule,
    MappingRuleset,
    load_mapping_ruleset,
    parse_mapping_ruleset,
    validate_safe_regex,
)

_TODAY = date(2026, 12, 20)


def _make_tx(
    *,
    conn_id: str = "northwind",
    account_id: str = "CHK-101",
    tx_id: str = "TX-001",
    amount: str = "-12.50",
    payee: str = "Acme Coffee",
    memo: str = "",
    raw_description: str = "ACME COFFEE #102",
) -> CanonicalTransaction:
    return CanonicalTransaction(
        source="simplefin",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=account_id,
        posted_date=_TODAY,
        transacted_date=_TODAY,
        amount=Decimal(amount),
        currency="USD",
        status="posted",
        payee=payee,
        memo=memo,
        raw_description=raw_description,
    )


@pytest.mark.parametrize(
    "pattern",
    [
        r"acme\s+coffee",
        r"^northwind\s+(?:bank|credit)$",
        r"(?:foo|bar)+",
        r"(?:foo|far)+",
        r"(?:ab|ac)+",
        r"[a-z]+[0-9]+",
        r"\S+\s+\S+",
        r"\D+\d+",
        r"\W+\w+",
        r"(?:a{1})+b",
        r"(?=(?:abc))abc",
        r"coffee|tea",
        r"(?-i:Acme)\s+Coffee",
        r"((?:a|b))+",
        r"([a-z]|A)+",
        r"(a|b){2}",
        r"(?>abc)+",
        r"\d+[a-z]+",
        r"\d+\s+",
        r"\D+5+",
        r"\W+a+",
        r"[^a]",
        r"(?:foo|bar)",
        r"[\u00e0-\u00ff]",
        r"^acme\s+coffee",
        r"trader\s*joe'?s",
        r"grocery|supermarket",
        r"coffee\s+shop",
        r"starbucks[a-z\s]*#\d+",
        r"(?:a+){1}b",
        r"(?:northwind|nw)(?: bank)?",
        r"^sq[\s*_\-/.,:;#'&+]+synthetic[\s*_\-/.,:;#'&+]+cafe",
    ],
)
def test_validate_safe_regex_accepts_safe_patterns(pattern: str) -> None:
    compiled = validate_safe_regex(pattern)
    assert compiled.flags & re.IGNORECASE


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "(unclosed",
        r"(a+)+",
        r"(a*)+",
        r"(a{1,5})+",
        r"(a{2}){2}",
        r"(a?)+",
        r"(a++)+",
        r"(a|aa)+",
        r"(ab|a)+",
        r"(a+|b)+",
        r"([a-z]|a1)+",
        r"(ab|a[a-z]c)+",
        r"(foo|foobar)+",
        r"\S+\s*\S+",
        r"(?=a+)a",
        r"(?!\w+)\w",
        r"(a)\1",
        r"(?P<x>a)(?P=x)",
        r".*.*",
        r"\w+\w+",
        r"[a-z]+\s*[a-z]+",
        r"a+A+",
        r"\S+\S+",
        r"(?:.+)+",
        r"(?:[^a])+\w+",
        r"\d+\w+",
        r"(?:[\u00e0-\u00ff]|x\u00e1)+",
        r"(?:a|b\s*)+",
        r"(?:a|(?:\w\w))+",
        r"(?:(?>a+))+",
        r"(?>a+)+",
        r"(?:[a-z]|[a-m]1)+",
        r"(?:a|[^a]b)+",
        r"(?:(?:a)|(?:ab))+",
        r"a+(?:b+)?a+",
        r"(?:a)+a+",
        r"(?>a)+a+",
        r"\D+a+",
        r"\W+ +",
        "(?:i|\u0130\u0130)+$",
        "(?:[a-z]|\u0130\u0130)+$",
        "i+\u0130+$",
        "(?:\u00b2|\\D\u00b2)+$",
        "\\D+\u00b2+$",
        "(?-i:(?:\u00b2|\\D\u00b2)+$)",
        "(?-i:\\D+\u00b2+$)",
        "(a+)" * 10 + "b",
        "a+" + "(?:b|a+)" * 6 + "c",
        "a+aa+aa+Z",
        "a+aa+Z",
        r"\w+x\w+",
        r"starbucks.*#\d+",
        "a+(?:aa+)",
        "(?:a+){1}" * 6 + "b",
        "a{0,50}" * 7 + "b",
        "a{0,50}a{0,50}",
        "(?:a|aa)" * 24 + "b",
    ],
)
def test_validate_safe_regex_rejects_unsafe_or_invalid_patterns(pattern: str) -> None:
    with pytest.raises(ConfigurationError):
        validate_safe_regex(pattern)


def test_validate_safe_regex_rejects_bad_types_and_bounds() -> None:
    with pytest.raises(ConfigurationError):
        validate_safe_regex("x" * 257)
    with pytest.raises(ConfigurationError):
        validate_safe_regex(123)  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        validate_safe_regex("abc", max_length=0)
    with pytest.raises(ConfigurationError):
        validate_safe_regex("abc", max_length=True)


def test_category_rule_validation() -> None:
    pat = validate_safe_regex("acme")
    rule = CategoryRule(
        pattern=pat,
        raw_pattern="acme",
        target_account="Expenses:Dining:Coffee",
        min_amount=Decimal("5.00"),
        max_amount=Decimal("50.00"),
        tags=("coffee", "daily"),
    )
    assert rule.target_account == "Expenses:Dining:Coffee"

    with pytest.raises(ValueError, match="account"):
        CategoryRule(pattern=pat, raw_pattern="acme", target_account="BadAccount")
    with pytest.raises(ValueError, match="tag"):
        CategoryRule(
            pattern=pat,
            raw_pattern="acme",
            target_account="Expenses:Food",
            tags=("bad tag",),
        )
    with pytest.raises(ValueError, match="min_amount"):
        CategoryRule(
            pattern=pat,
            raw_pattern="acme",
            target_account="Expenses:Food",
            min_amount=Decimal("20.00"),
            max_amount=Decimal("10.00"),
        )


def test_mapping_ruleset_resolve_account_and_tolerance() -> None:
    rs = MappingRuleset(
        accounts={
            "northwind:CHK-101": "Assets:Bank:Northwind:Checking",
            "SAV-202": "Assets:Bank:Savings",
        },
        amount_tolerances={
            "northwind:CRD-303": Decimal("25.00"),
            "CRD-404": Decimal("10.00"),
        },
        default_amount_tolerance=Decimal("1.00"),
    )
    assert rs.resolve_account("northwind", "CHK-101") == "Assets:Bank:Northwind:Checking"
    assert rs.resolve_account("contoso", "SAV-202") == "Assets:Bank:Savings"
    assert (
        rs.resolve_account("northwind", "NEW-1", "checking", "northwind checking!!")
        == "Assets:Unmapped:Northwind-Checking"
    )
    assert (
        rs.resolve_account("contoso", "CRD-99", "credit_card", "contoso sapphire")
        == "Liabilities:Unmapped:Contoso-Sapphire"
    )
    assert rs.resolve_account("contoso", "UNK-1", "checking", "---") == "Assets:Unmapped:Account"
    assert rs.amount_tolerance_for("northwind", "CRD-303") == Decimal("25.00")
    assert rs.amount_tolerance_for("other", "CRD-404") == Decimal("10.00")
    assert rs.amount_tolerance_for("other", "CHK-999") == Decimal("1.00")
    assert rs.transfer_keywords == DEFAULT_TRANSFER_KEYWORDS


def test_mapping_ruleset_validation_errors() -> None:
    with pytest.raises(ValueError, match="accounts key"):
        MappingRuleset(accounts={"": "Assets:Cash"})
    with pytest.raises(ValueError, match="default_amount_tolerance"):
        MappingRuleset(default_amount_tolerance=Decimal("-0.01"))
    with pytest.raises(ValueError, match="window_days"):
        MappingRuleset(transfer_window_days=True)


def test_match_transaction_ordering_filters_and_fallback() -> None:
    rs = parse_mapping_ruleset(
        {
            "rules": [
                {
                    "pattern": "acme",
                    "account": "Expenses:Dining:Large-Acme",
                    "payee": "Acme Catering",
                    "account_filter": "northwind:CHK-101",
                    "min_amount": "50.00",
                    "max_amount": "500.00",
                    "tags": ["work", "catering"],
                },
                {
                    "pattern": "acme",
                    "account": "Expenses:Dining:Coffee",
                    "tags": ["coffee"],
                },
            ]
        }
    )
    large_tx = _make_tx(amount="-75.00")
    assert rs.match_transaction(large_tx) == (
        "Expenses:Dining:Large-Acme",
        "Acme Catering",
        ("work", "catering"),
    )
    small_tx = _make_tx(amount="-6.00")
    assert rs.match_transaction(small_tx) == (
        "Expenses:Dining:Coffee",
        "Acme Coffee",
        ("coffee",),
    )
    other_acct_tx = _make_tx(account_id="CHK-999", amount="-75.00")
    assert rs.match_transaction(other_acct_tx) == (
        "Expenses:Dining:Coffee",
        "Acme Coffee",
        ("coffee",),
    )
    expense_tx = _make_tx(payee="Mystery Shop", raw_description="MYSTERY")
    assert rs.match_transaction(expense_tx) == ("Expenses:Uncategorized", "Mystery Shop", ())
    income_tx = _make_tx(amount="100.00", payee="Rebate", raw_description="REBATE")
    assert rs.match_transaction(income_tx) == ("Income:Uncategorized", "Rebate", ())
    memo_tx = _make_tx(payee="Unknown", memo="Acme purchase", raw_description="MISC")
    assert rs.match_transaction(memo_tx) == ("Expenses:Dining:Coffee", "Unknown", ("coffee",))


def test_parse_mapping_ruleset_legacy_keys_and_yaml_toml_loaders(tmp_path: Path) -> None:
    yaml_path = tmp_path / "beancount_map.yaml"
    yaml_path.write_text(
        """
accounts:
  "northwind:CHK-101": "Assets:Bank:Northwind:Checking"
categories:
  "fabrikam": "Expenses:Groceries"
  "woodgrove": "Expenses:Utilities"
commodities:
  "FUND1": "VTI"
symbol_map:
  "FUND1": "VOO"
ticker_overrides:
  "BRK B": "BRK-B"
cash_sweeps:
  - "SPAXX"
balance_modes:
  "brk:INV-1": "cash_only"
allow_estimated_avg_basis:
  - "brk:INV-1"
prior_investment_accounts:
  - "brk:INV-1"
discrepancy_epsilon: "0.50"
tip_tolerances:
  "northwind:CRD-1": "15.00"
amount_tolerances:
  "northwind:CRD-1": "20.00"
default_amount_tolerance: "0.25"
pending_correlation_window_days: 10
transfers:
  clearing_account: "Equity:Clearing"
  window_days: 4
  orphan_days: 9
  keywords:
    - "transfer"
    - "wire"
defaults:
  unmapped_expense: "Expenses:Review"
  unmapped_income: "Income:Review"
  opening_balances: "Equity:Open"
  holdings_equity: "Equity:Holdings"
""",
        encoding="utf-8",
    )
    rs = load_mapping_ruleset(yaml_path)
    assert rs.accounts["northwind:CHK-101"] == "Assets:Bank:Northwind:Checking"
    assert [r.raw_pattern for r in rs.rules] == ["fabrikam", "woodgrove"]
    assert rs.normalizer.symbol_map["FUND1"] == "VOO"
    assert rs.normalizer.balance_modes["brk:INV-1"] == "cash_only"
    assert rs.normalizer.discrepancy_epsilon == Decimal("0.50")
    assert rs.amount_tolerances["northwind:CRD-1"] == Decimal("20.00")
    assert rs.default_amount_tolerance == Decimal("0.25")
    assert rs.pending_correlation_window_days == 10
    assert rs.transfer_window_days == 4
    assert rs.orphan_transfer_days == 9
    assert rs.transfers_clearing_account == "Equity:Clearing"
    assert rs.transfer_keywords == ("transfer", "wire")
    assert rs.default_unmapped_expense == "Expenses:Review"

    toml_path = tmp_path / "rules.toml"
    toml_path.write_text(
        """
default_amount_tolerance = "0.50"
transfer_window_days = 3

[accounts]
CHK-1 = "Assets:Bank:Checking"

[payee_rules]
"tailspin" = "Expenses:Travel"
""",
        encoding="utf-8",
    )
    toml_rs = load_mapping_ruleset(toml_path)
    assert toml_rs.default_amount_tolerance == Decimal("0.50")
    assert toml_rs.transfer_window_days == 3
    assert toml_rs.rules[0].target_account == "Expenses:Travel"


@pytest.mark.parametrize(
    "bad_data",
    [
        "not-a-mapping",
        {"accounts": {"a": 1}},
        {"rules": "bad"},
        {"rules": ["not-dict"]},
        {"rules": [{"pattern": "ok"}]},
        {"rules": [{"pattern": "ok", "account": "Expenses:Food", "payee": 123}]},
        {"rules": [{"pattern": "ok", "account": "Expenses:Food", "account_filter": 99}]},
        {"rules": [{"pattern": "ok", "account": "Expenses:Food", "tags": "not-list"}]},
        {"rules": [{"pattern": "ok", "account": "Expenses:Food", "tags": [""]}]},
        {"rules": [{"pattern": "ok", "account": "Expenses:Food", "min_amount": 1.5}]},
        {
            "rules": [
                {"pattern": "ok", "account": "Expenses:Food", "min_amount": "5", "max_amount": "1"}
            ]
        },
        {"categories": {"ok": 123}},
        {"categories": {"ok": "InvalidAccount"}},
        {"balance_modes": {"a": "bogus"}},
        {"discrepancy_epsilon": "-1.00"},
        {"amount_tolerances": "not-dict"},
        {"amount_tolerances": {"": "1.00"}},
        {"transfers": "not-dict"},
        {"transfers": {"clearing_account": 42}},
        {"pending_correlation_window_days": -1},
        {"defaults": {"unmapped_expense": "Invalid"}},
    ],
)
def test_parse_mapping_ruleset_rejects_invalid_shapes(bad_data: Any) -> None:
    with pytest.raises(ConfigurationError):
        parse_mapping_ruleset(bad_data)


def test_load_mapping_ruleset_errors(tmp_path: Path) -> None:
    bad_ext = tmp_path / "rules.json"
    bad_ext.write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="Unsupported"):
        load_mapping_ruleset(bad_ext)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text(":\n  - [unclosed", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="YAML"):
        load_mapping_ruleset(bad_yaml)

    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="top-level mapping"):
        load_mapping_ruleset(list_yaml)

    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("invalid = [", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="TOML"):
        load_mapping_ruleset(bad_toml)

    sym_yaml = tmp_path / "link.yaml"
    sym_yaml.symlink_to(list_yaml)
    with pytest.raises(InputLimitError):
        load_mapping_ruleset(sym_yaml)

    empty_yaml = tmp_path / "empty.yaml"
    empty_yaml.write_text("", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="top-level mapping"):
        load_mapping_ruleset(empty_yaml)

    bad_utf8_toml = tmp_path / "bad_utf8.toml"
    bad_utf8_toml.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigurationError, match="TOML"):
        load_mapping_ruleset(bad_utf8_toml)

    bad_yaml_utf8 = tmp_path / "bad_utf8.yaml"
    bad_yaml_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigurationError, match="YAML"):
        load_mapping_ruleset(bad_yaml_utf8)
