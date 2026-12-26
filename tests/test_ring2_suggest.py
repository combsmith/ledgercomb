"""Tests for Ring 2 PII-redacted rule suggestions and safe YAML formatting."""

from __future__ import annotations

import time
from datetime import date
from decimal import Decimal

import pytest

from ledgercomb.exceptions import ConfigurationError
from ledgercomb.models import CanonicalTransaction
from ledgercomb.rules import parse_mapping_ruleset
from ledgercomb.suggest import (
    RuleSuggestion,
    format_suggestions_yaml,
    redact_merchant_pii,
    suggest_category_rules,
)


def _tx(
    *,
    tx_id: str,
    payee: str,
    amount: str = "-12.00",
    raw_description: str = "",
) -> CanonicalTransaction:
    return CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id=tx_id,
        account_id="CHK-101",
        posted_date=date(2026, 12, 10),
        transacted_date=date(2026, 12, 10),
        amount=Decimal(amount),
        currency="USD",
        status="posted",
        payee=payee,
        memo="",
        raw_description=raw_description or payee,
    )


def test_redact_merchant_pii() -> None:
    fake_ssn = "123-" + "45-" + "6789"
    fake_phone = "(555) " + "010-" + "2030"
    fake_key = "api" + "_key=" + "val" + "9988"
    raw = (
        "\x1b[31mAcme Coffee\x1b[0m #42 Order 987654 "
        "user@example.com https://owner:pass@shop.example.com/pay?tok=abc "
        "www.orders.example.com/item "
        f"{fake_ssn} {fake_phone} {fake_key} "
        "Authorization: Bearer sample" + "token9999"
    )
    redacted = redact_merchant_pii(raw)
    assert "\x1b" not in redacted
    assert "user@example.com" not in redacted
    assert "<EMAIL>" in redacted
    assert "shop.example.com" not in redacted
    assert "orders.example.com" not in redacted
    assert "owner:pass" not in redacted
    assert "<URL>" in redacted
    assert fake_ssn not in redacted
    assert "<SSN>" in redacted
    assert fake_phone not in redacted
    assert "<PHONE>" in redacted
    assert "9988" not in redacted
    assert "#<NUM>" in redacted
    assert "987654" not in redacted
    assert "sampletoken9999" not in redacted
    assert "<REDACTED>" in redacted

    # Long-domain email input must redact in linear time without backtracking blowup.
    tricky = "user@" + "a." * 2000 + "!"
    start = time.monotonic()
    redact_merchant_pii(tricky)
    assert time.monotonic() - start < 0.5


def test_suggest_category_rules_grouping_confidence_and_validation() -> None:
    rs = parse_mapping_ruleset({"categories": {"known merchant": "Expenses:Known"}})
    txs = [
        _tx(tx_id="T-1", payee="Known Merchant"),
        _tx(tx_id="T-2", payee="Known Merchant"),
        _tx(tx_id="T-3", payee="Acme Coffee #101"),
        _tx(tx_id="T-4", payee="Acme Coffee #202"),
        _tx(tx_id="T-5", payee="Acme Coffee 445566"),
        _tx(tx_id="T-6", payee="Fabrikam Dividend", amount="25.00"),
        _tx(tx_id="T-7", payee="Fabrikam Dividend", amount="25.00"),
        _tx(tx_id="T-8", payee="Tailspin Air", amount="-200.00"),
        _tx(tx_id="T-9", payee="Tailspin Air", amount="-210.00"),
        _tx(tx_id="T-10", payee="Tailspin Air", amount="-220.00"),
        _tx(tx_id="T-11", payee="Tailspin Air", amount="-230.00"),
        _tx(tx_id="T-12", payee="Tailspin Air", amount="-240.00"),
        _tx(tx_id="T-13", payee="123456"),
        _tx(tx_id="T-14", payee="123456"),
        _tx(tx_id="T-15", payee="Solo Shop"),
        _tx(tx_id="T-16", payee="", raw_description="Northwind Utility 8899"),
        _tx(tx_id="T-17", payee="", raw_description="Northwind Utility 7766"),
    ]
    sep = r"[\s*_\-/.,:;#'&+]+"
    suggestions = suggest_category_rules(txs, rs, min_occurrences=2)
    assert [s.pattern for s in suggestions] == [
        rf"^\s*tailspin{sep}air",
        rf"^\s*acme{sep}coffee",
        rf"^\s*fabrikam{sep}dividend",
        rf"^\s*northwind{sep}utility",
    ]
    assert suggestions[0].match_count == 5
    assert suggestions[0].confidence == "high"
    assert suggestions[0].suggested_account == "Expenses:Uncategorized"
    assert suggestions[1].match_count == 3
    assert suggestions[1].confidence == "medium"
    assert suggestions[2].match_count == 2
    assert suggestions[2].confidence == "low"
    assert suggestions[2].suggested_account == "Income:Uncategorized"

    # Punctuated merchant names (e.g. Square processor prefix) must match original payees.
    sq_txs = [
        _tx(tx_id="SQ-1", payee="SQ *SYNTHETIC CAFE"),
        _tx(tx_id="SQ-2", payee="SQ *SYNTHETIC CAFE"),
    ]
    sq_suggestions = suggest_category_rules(sq_txs, rs, min_occurrences=2)
    assert len(sq_suggestions) == 1
    assert sq_suggestions[0].match_count == 2
    sq_ruleset = parse_mapping_ruleset(
        {"rules": [{"pattern": sq_suggestions[0].pattern, "account": "Expenses:Dining:Coffee"}]}
    )
    for tx in sq_txs:
        assert sq_ruleset.match_transaction(tx)[0] == "Expenses:Dining:Coffee"

    with pytest.raises(ConfigurationError):
        suggest_category_rules(txs, rs, min_occurrences=0)
    with pytest.raises(ConfigurationError):
        suggest_category_rules(txs, rs, min_occurrences=True)


def test_format_suggestions_yaml_round_trips_and_prevents_injection() -> None:
    suggestions = (
        RuleSuggestion(
            pattern=r"^acme\s+coffee",
            suggested_account="Expenses:Uncategorized",
            match_count=3,
            sample_redacted_payee="Acme Coffee: evil\ninjected: true",
            confidence="medium",
        ),
    )
    rendered = format_suggestions_yaml(suggestions)
    parsed = parse_mapping_ruleset(
        {"rules": [{"pattern": r"^acme\s+coffee", "account": "Expenses:Uncategorized"}]}
    )
    assert parsed.rules[0].raw_pattern == r"^acme\s+coffee"
    assert "injected: true" not in rendered
    assert "rules:" in rendered

    empty_rendered = format_suggestions_yaml(())
    assert "rules: []" in empty_rendered

    # Invalid regex or account must be rejected by format_suggestions_yaml.
    with pytest.raises(ConfigurationError):
        format_suggestions_yaml(
            (
                RuleSuggestion(
                    pattern="(a+)+",
                    suggested_account="Expenses:Uncategorized",
                    match_count=2,
                    sample_redacted_payee="Bad",
                    confidence="low",
                ),
            )
        )
    with pytest.raises(ConfigurationError):
        format_suggestions_yaml(
            (
                RuleSuggestion(
                    pattern=r"^acme",
                    suggested_account="BadAccount",
                    match_count=2,
                    sample_redacted_payee="Bad",
                    confidence="low",
                ),
            )
        )


def test_suggest_category_rules_skips_overlong_stem() -> None:
    rs = parse_mapping_ruleset({})
    huge_payee = "a" * 300
    txs = [_tx(tx_id="L-1", payee=huge_payee), _tx(tx_id="L-2", payee=huge_payee)]
    assert suggest_category_rules(txs, rs, min_occurrences=2) == ()
