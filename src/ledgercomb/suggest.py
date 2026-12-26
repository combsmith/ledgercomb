"""PII-redacted category rule suggestion generator and safe YAML formatter."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

import yaml

from ledgercomb._safe_io import load_bounded_yaml
from ledgercomb.exceptions import ConfigurationError
from ledgercomb.models import CanonicalTransaction
from ledgercomb.rules import MappingRuleset, validate_safe_regex
from ledgercomb.sanitizers import (
    redact_secrets,
    terminal_safe_text,
    validate_beancount_account,
)

ConfidenceLevel = Literal["high", "medium", "low"]

_EMAIL_RE = re.compile(r"\b(?>[A-Za-z0-9._%+\-]+)@(?>[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(r"(?i)\b(?:token|api[_-]?key|secret|password)\s*[:=]\s*[^\s,;\"']+")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
)
_ORDER_ID_RE = re.compile(r"#\d+")
_LONG_DIGITS_RE = re.compile(r"(?<!\d)\d{4,}(?!\d)")
_MULTI_WS_RE = re.compile(r"\s+")
_STEM_PLACEHOLDER_RE = re.compile(r"<(?:num|email|url|ssn|phone|redacted)>")
_STEM_WORD_RE = re.compile(r"[a-z0-9]+")
_STEM_SEP_PATTERN = r"[\s*_\-/.,:;#'&+]+"


@dataclass(frozen=True, slots=True)
class RuleSuggestion:
    """Suggested safe regex rule derived from recurring uncategorized transactions."""

    pattern: str
    suggested_account: str
    match_count: int
    sample_redacted_payee: str
    confidence: ConfidenceLevel


def redact_merchant_pii(text: str) -> str:
    """Sanitize terminal escapes, URLs, secrets, emails, SSNs, phones, order IDs, and digits."""
    cleaned = terminal_safe_text(text)
    cleaned = _URL_RE.sub("<URL>", cleaned)
    cleaned = redact_secrets(cleaned)
    cleaned = _KV_SECRET_RE.sub("<REDACTED>", cleaned)
    cleaned = _EMAIL_RE.sub("<EMAIL>", cleaned)
    cleaned = _SSN_RE.sub("<SSN>", cleaned)
    cleaned = _PHONE_RE.sub("<PHONE>", cleaned)
    cleaned = _ORDER_ID_RE.sub("#<NUM>", cleaned)
    cleaned = _LONG_DIGITS_RE.sub("<NUM>", cleaned)
    return _MULTI_WS_RE.sub(" ", cleaned).strip()


def _merchant_stem(redacted_payee: str) -> tuple[str, ...]:
    scrubbed = _STEM_PLACEHOLDER_RE.sub(" ", redacted_payee.lower())
    words = _STEM_WORD_RE.findall(scrubbed)
    return tuple(words[:3])


def _confidence_for_count(count: int) -> ConfidenceLevel:
    if count >= 5:
        return "high"
    if count >= 3:
        return "medium"
    return "low"


def suggest_category_rules(
    transactions: Sequence[CanonicalTransaction],
    ruleset: MappingRuleset,
    *,
    min_occurrences: int = 2,
) -> tuple[RuleSuggestion, ...]:
    """Generate deterministic safe rule suggestions from uncategorized transactions."""
    if (
        isinstance(min_occurrences, bool)
        or not isinstance(min_occurrences, int)
        or min_occurrences < 1
    ):
        raise ConfigurationError(f"min_occurrences must be a positive int, got {min_occurrences!r}")

    unmapped_accounts = {ruleset.default_unmapped_expense, ruleset.default_unmapped_income}
    groups: dict[tuple[str, ...], list[tuple[bool, str, str]]] = {}
    for tx in transactions:
        matched_account, _, _ = ruleset.match_transaction(tx)
        if matched_account not in unmapped_accounts:
            continue
        redacted = redact_merchant_pii(tx.payee or tx.raw_description)
        stem = _merchant_stem(redacted)
        if not stem:
            continue
        haystack = f"{tx.payee} {tx.memo} {tx.raw_description}"
        groups.setdefault(stem, []).append((tx.amount < 0, redacted, haystack))

    suggestions: list[RuleSuggestion] = []
    for stem, entries in groups.items():
        if len(entries) < min_occurrences:
            continue
        pattern = r"^\s*" + _STEM_SEP_PATTERN.join(re.escape(word) for word in stem)
        if len(pattern) > 256:
            continue
        try:
            compiled = validate_safe_regex(pattern)
        except ConfigurationError:
            continue
        verified = [entry for entry in entries if compiled.search(entry[2])]
        count = len(verified)
        if count < min_occurrences:
            continue
        outflows = sum(1 for is_outflow, _, _ in verified if is_outflow)
        inflows = count - outflows
        suggested_account = validate_beancount_account(
            ruleset.default_unmapped_expense
            if outflows >= inflows
            else ruleset.default_unmapped_income
        )
        sample_payee = min(sample for _, sample, _ in verified)
        suggestions.append(
            RuleSuggestion(
                pattern=pattern,
                suggested_account=suggested_account,
                match_count=count,
                sample_redacted_payee=sample_payee,
                confidence=_confidence_for_count(count),
            )
        )

    suggestions.sort(key=lambda item: (-item.match_count, item.pattern))
    return tuple(suggestions)


def format_suggestions_yaml(suggestions: Sequence[RuleSuggestion]) -> str:
    """Render suggestions as safe, paste-ready YAML and verify bounded round-trip parsing."""
    validated_rules: list[dict[str, str]] = []
    for item in suggestions:
        validate_safe_regex(item.pattern)
        try:
            account = validate_beancount_account(item.suggested_account)
        except ValueError as exc:
            raise ConfigurationError(str(exc)) from exc
        validated_rules.append({"pattern": item.pattern, "account": account})
    payload = {"rules": validated_rules}
    body = yaml.safe_dump(payload, sort_keys=False, allow_unicode=False)
    rendered = (
        "# Suggested LedgerComb rules (TODO: refine target accounts before enabling)\n" + body
    )
    parsed = load_bounded_yaml(rendered)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("rules"), list):
        raise ConfigurationError("Rendered suggestions YAML failed round-trip validation")
    return rendered


__all__ = [
    "ConfidenceLevel",
    "RuleSuggestion",
    "format_suggestions_yaml",
    "redact_merchant_pii",
    "suggest_category_rules",
]
