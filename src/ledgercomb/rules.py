"""Safe regex validation, category mapping rules, and YAML/TOML ruleset loading."""

from __future__ import annotations

import importlib
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import yaml

from ledgercomb._safe_io import DEFAULT_MAX_YAML_BYTES, load_bounded_yaml, read_bounded_bytes
from ledgercomb.exceptions import ConfigurationError, InputLimitError, MalformedImportError
from ledgercomb.models import BalanceMode, CanonicalTransaction, require_decimal
from ledgercomb.normalizer import NormalizerConfig, parse_decimal_strict
from ledgercomb.sanitizers import validate_beancount_account, validate_beancount_tag_or_link

DEFAULT_TRANSFER_KEYWORDS: tuple[str, ...] = (
    "transfer",
    "xfer",
    "ach",
    "autopay",
    "payment thank you",
    "online payment",
    "zelle",
)

_LIABILITY_ACCOUNT_TYPES: frozenset[str] = frozenset(
    {
        "credit",
        "credit_card",
        "card",
        "loan",
        "mortgage",
        "liability",
        "debt",
        "heloc",
        "line_of_credit",
    }
)
_VALID_BALANCE_MODES: frozenset[str] = frozenset({"cash_only", "total_value", "holdings_only"})
_SLUG_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")

_re_parser: Any = importlib.import_module("re._parser")
_MAXREPEAT: int = _re_parser.MAXREPEAT
_OP_ANY: Any = _re_parser.ANY
_OP_ASSERT: Any = _re_parser.ASSERT
_OP_ASSERT_NOT: Any = _re_parser.ASSERT_NOT
_OP_AT: Any = _re_parser.AT
_OP_ATOMIC_GROUP: Any = _re_parser.ATOMIC_GROUP
_OP_BRANCH: Any = _re_parser.BRANCH
_OP_CATEGORY: Any = _re_parser.CATEGORY
_OP_IN: Any = _re_parser.IN
_OP_LITERAL: Any = _re_parser.LITERAL
_OP_MAX_REPEAT: Any = _re_parser.MAX_REPEAT
_OP_MIN_REPEAT: Any = _re_parser.MIN_REPEAT
_OP_NEGATE: Any = _re_parser.NEGATE
_OP_NOT_LITERAL: Any = _re_parser.NOT_LITERAL
_OP_POSSESSIVE_REPEAT: Any = getattr(_re_parser, "POSSESSIVE_REPEAT", None)
_OP_RANGE: Any = _re_parser.RANGE
_OP_SUBPATTERN: Any = _re_parser.SUBPATTERN
_OP_GROUPREF: Any = _re_parser.GROUPREF
_OP_GROUPREF_EXISTS: Any = _re_parser.GROUPREF_EXISTS
_SRE_FLAG_IGNORECASE: int = _re_parser.SRE_FLAG_IGNORECASE

_REPEAT_OPS: frozenset[Any] = frozenset(
    op for op in (_OP_MAX_REPEAT, _OP_MIN_REPEAT, _OP_POSSESSIVE_REPEAT) if op is not None
)
_GROUPREF_OPS: frozenset[Any] = frozenset({_OP_GROUPREF, _OP_GROUPREF_EXISTS})
_ASSERT_OPS: frozenset[Any] = frozenset({_OP_ASSERT, _OP_ASSERT_NOT})

_DIGIT_RE = re.compile(r"\d")
_SPACE_RE = re.compile(r"\s")
_WORD_RE = re.compile(r"\w")
_MAX_AMBIGUOUS_BRANCHES = 2


def _canonical_category(cat: Any) -> str:
    name = str(cat).upper()
    if "NOT_DIGIT" in name:
        return "not_digit"
    if "DIGIT" in name:
        return "digit"
    if "NOT_SPACE" in name:
        return "not_space"
    if "SPACE" in name:
        return "space"
    if "NOT_WORD" in name:
        return "not_word"
    if "WORD" in name:
        return "word"
    return "other"


@dataclass(frozen=True, slots=True)
class _CharMatcher:
    """Conservative character-class approximation for ReDoS overlap checks."""

    wildcard: bool = False
    chars: frozenset[int] = frozenset()
    ranges: tuple[tuple[int, int], ...] = ()
    categories: frozenset[str] = frozenset()


_WILDCARD_MATCHER = _CharMatcher(wildcard=True)


def _expand_char_codes(code: int, *, ignore_case: bool) -> frozenset[int] | None:
    if not ignore_case:
        return frozenset({code})
    if code > 127:
        return None
    ch = chr(code)
    lower = ch.lower()
    upper = ch.upper()
    if len(lower) != 1 or len(upper) != 1:
        return None
    return frozenset({code, ord(lower), ord(upper)})


def _expand_ranges(lo: int, hi: int, *, ignore_case: bool) -> tuple[tuple[int, int], ...] | None:
    if not ignore_case:
        return ((lo, hi),)
    if hi > 127:
        return None
    out: list[tuple[int, int]] = [(lo, hi)]
    upper_lo = max(lo, 65)
    upper_hi = min(hi, 90)
    if upper_lo <= upper_hi:
        out.append((upper_lo + 32, upper_hi + 32))
    lower_lo = max(lo, 97)
    lower_hi = min(hi, 122)
    if lower_lo <= lower_hi:
        out.append((lower_lo - 32, lower_hi - 32))
    return tuple(out)


def _merge_matchers(matchers: Sequence[_CharMatcher]) -> _CharMatcher:
    chars: set[int] = set()
    ranges: list[tuple[int, int]] = []
    categories: set[str] = set()
    for m in matchers:
        if m.wildcard:
            return _WILDCARD_MATCHER
        chars.update(m.chars)
        ranges.extend(m.ranges)
        categories.update(m.categories)
    return _CharMatcher(
        wildcard=False,
        chars=frozenset(chars),
        ranges=tuple(ranges),
        categories=frozenset(categories),
    )


def _item_matcher(op: Any, av: Any, *, ignore_case: bool) -> _CharMatcher:
    if op == _OP_LITERAL:
        expanded_chars = _expand_char_codes(int(av), ignore_case=ignore_case)
        return _WILDCARD_MATCHER if expanded_chars is None else _CharMatcher(chars=expanded_chars)
    if op == _OP_CATEGORY:
        cat = _canonical_category(av)
        return _WILDCARD_MATCHER if cat == "other" else _CharMatcher(categories=frozenset({cat}))
    if op == _OP_RANGE:
        expanded = _expand_ranges(int(av[0]), int(av[1]), ignore_case=ignore_case)
        return _WILDCARD_MATCHER if expanded is None else _CharMatcher(ranges=expanded)
    if op == _OP_IN:
        if av and av[0][0] == _OP_NEGATE:
            return _WILDCARD_MATCHER
        parts = [_item_matcher(sub_op, sub_av, ignore_case=ignore_case) for sub_op, sub_av in av]
        return _merge_matchers(parts)
    if op in (_OP_ANY, _OP_NOT_LITERAL):
        return _WILDCARD_MATCHER
    return _WILDCARD_MATCHER


def _ranges_overlap(r1: tuple[int, int], r2: tuple[int, int]) -> bool:
    return r1[0] <= r2[1] and r2[0] <= r1[1]


def _char_in_category(code: int, cat: str) -> bool:
    ch = chr(code)
    if cat == "digit":
        return _DIGIT_RE.fullmatch(ch) is not None
    if cat == "space":
        return _SPACE_RE.fullmatch(ch) is not None
    if cat == "word":
        return _WORD_RE.fullmatch(ch) is not None
    if cat == "not_digit":
        return _DIGIT_RE.fullmatch(ch) is None
    if cat == "not_space":
        return _SPACE_RE.fullmatch(ch) is None
    return _WORD_RE.fullmatch(ch) is None


_ASCII_DIGIT_RANGES: tuple[tuple[int, int], ...] = ((48, 57),)
_ASCII_SPACE_RANGES: tuple[tuple[int, int], ...] = ((9, 13), (32, 32))
_ASCII_WORD_RANGES: tuple[tuple[int, int], ...] = ((48, 57), (65, 90), (95, 95), (97, 122))


def _range_overlaps_category(lo: int, hi: int, cat: str) -> bool:
    if hi > 127:
        return True
    if cat == "digit":
        return any(_ranges_overlap((lo, hi), r) for r in _ASCII_DIGIT_RANGES)
    if cat == "space":
        return any(_ranges_overlap((lo, hi), r) for r in _ASCII_SPACE_RANGES)
    if cat == "word":
        return any(_ranges_overlap((lo, hi), r) for r in _ASCII_WORD_RANGES)
    if cat == "not_digit":
        return not any(lo >= r[0] and hi <= r[1] for r in _ASCII_DIGIT_RANGES)
    if cat == "not_space":
        return not any(lo >= r[0] and hi <= r[1] for r in _ASCII_SPACE_RANGES)
    return not any(lo >= r[0] and hi <= r[1] for r in _ASCII_WORD_RANGES)


def _categories_overlap(c1: str, c2: str) -> bool:
    if c1 == c2:
        return True
    pair = frozenset({c1, c2})
    disjoint_pairs = {
        frozenset({"digit", "space"}),
        frozenset({"word", "space"}),
        frozenset({"digit", "not_digit"}),
        frozenset({"space", "not_space"}),
        frozenset({"word", "not_word"}),
        frozenset({"digit", "not_word"}),
    }
    return pair not in disjoint_pairs


def _matchers_overlap(a: _CharMatcher, b: _CharMatcher) -> bool:
    if a.wildcard or b.wildcard:
        return True
    if a.chars & b.chars:
        return True
    for r1 in a.ranges:
        for r2 in b.ranges:
            if _ranges_overlap(r1, r2):
                return True
    for ch in a.chars:
        if any(r[0] <= ch <= r[1] for r in b.ranges):
            return True
        if any(_char_in_category(ch, cat) for cat in b.categories):
            return True
    for ch in b.chars:
        if any(r[0] <= ch <= r[1] for r in a.ranges):
            return True
        if any(_char_in_category(ch, cat) for cat in a.categories):
            return True
    for r in a.ranges:
        if any(_range_overlaps_category(r[0], r[1], cat) for cat in b.categories):
            return True
    for r in b.ranges:
        if any(_range_overlaps_category(r[0], r[1], cat) for cat in a.categories):
            return True
    for c1 in a.categories:
        if any(_categories_overlap(c1, c2) for c2 in b.categories):
            return True
    return False


def _can_match_empty(seq: Sequence[Any]) -> bool:
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op in _REPEAT_OPS:
            if av[0] == 0 or _can_match_empty(av[2]):
                continue
            return False
        if op == _OP_SUBPATTERN:
            if _can_match_empty(av[3]):
                continue
            return False
        if op == _OP_ATOMIC_GROUP:
            if _can_match_empty(av):
                continue
            return False
        if op == _OP_BRANCH:
            if any(_can_match_empty(arm) for arm in av[1]):
                continue
            return False
        return False
    return True


def _contains_repeat_or_branch(seq: Sequence[Any]) -> bool:
    for op, av in seq:
        if op in _REPEAT_OPS or op == _OP_BRANCH:
            return True
        if op == _OP_SUBPATTERN and _contains_repeat_or_branch(av[3]):
            return True
        if op == _OP_ATOMIC_GROUP and _contains_repeat_or_branch(av):
            return True
        if op in _ASSERT_OPS and _contains_repeat_or_branch(av[1]):
            return True
    return False


def _sequence_first_matcher(seq: Sequence[Any], *, ignore_case: bool) -> _CharMatcher:
    parts: list[_CharMatcher] = []
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            parts.append(_sequence_first_matcher(av[3], ignore_case=sub_ic))
            if not _can_match_empty(av[3]):
                return _merge_matchers(parts)
            continue
        if op == _OP_ATOMIC_GROUP:
            parts.append(_sequence_first_matcher(av, ignore_case=ignore_case))
            if not _can_match_empty(av):
                return _merge_matchers(parts)
            continue
        if op == _OP_BRANCH:
            arm_matchers = [_sequence_first_matcher(arm, ignore_case=ignore_case) for arm in av[1]]
            parts.append(_merge_matchers(arm_matchers))
            if not any(_can_match_empty(arm) for arm in av[1]):
                return _merge_matchers(parts)
            continue
        if op in _REPEAT_OPS:
            parts.append(_sequence_first_matcher(av[2], ignore_case=ignore_case))
            if av[0] > 0 and not _can_match_empty(av[2]):
                return _merge_matchers(parts)
            continue
        parts.append(_item_matcher(op, av, ignore_case=ignore_case))
        return _merge_matchers(parts)
    return _WILDCARD_MATCHER if not parts else _merge_matchers(parts)


def _sequence_char_union(seq: Sequence[Any], *, ignore_case: bool) -> _CharMatcher:
    parts: list[_CharMatcher] = []
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            parts.append(_sequence_char_union(av[3], ignore_case=sub_ic))
        elif op == _OP_ATOMIC_GROUP:
            parts.append(_sequence_char_union(av, ignore_case=ignore_case))
        elif op == _OP_BRANCH:
            for arm in av[1]:
                parts.append(_sequence_char_union(arm, ignore_case=ignore_case))
        elif op in _REPEAT_OPS:
            parts.append(_sequence_char_union(av[2], ignore_case=ignore_case))
        else:
            parts.append(_item_matcher(op, av, ignore_case=ignore_case))
    return _WILDCARD_MATCHER if not parts else _merge_matchers(parts)


def _update_ignore_case(ignore_case: bool, add_flags: int, del_flags: int) -> bool:
    if add_flags & _SRE_FLAG_IGNORECASE:
        ignore_case = True
    if del_flags & _SRE_FLAG_IGNORECASE:
        ignore_case = False
    return ignore_case


def _branch_is_ambiguous(arms: Sequence[Sequence[Any]], *, ignore_case: bool) -> bool:
    if len(arms) < 2:
        return False
    arm_matchers: list[_CharMatcher] = []
    for arm in arms:
        if _can_match_empty(arm):
            return True
        arm_matchers.append(_sequence_first_matcher(arm, ignore_case=ignore_case))
    for idx, lhs in enumerate(arm_matchers):
        for rhs in arm_matchers[idx + 1 :]:
            if _matchers_overlap(lhs, rhs):
                return True
    return False


def _filter_active_vars(
    active_vars: frozenset[_CharMatcher],
    consumed: _CharMatcher,
) -> frozenset[_CharMatcher]:
    """Retain only preceding variable-length repeat matchers able to consume ``consumed``."""
    if not active_vars:
        return active_vars
    return frozenset(v for v in active_vars if _matchers_overlap(v, consumed))


def _add_active_var(
    active_vars: frozenset[_CharMatcher],
    matcher: _CharMatcher,
) -> frozenset[_CharMatcher]:
    if matcher.wildcard or _WILDCARD_MATCHER in active_vars:
        return frozenset({_WILDCARD_MATCHER})
    return active_vars | {matcher}


def _union_active_vars(*sets: frozenset[_CharMatcher]) -> frozenset[_CharMatcher]:
    out: set[_CharMatcher] = set()
    for items in sets:
        if _WILDCARD_MATCHER in items:
            return frozenset({_WILDCARD_MATCHER})
        out.update(items)
    return frozenset(out)


def _validate_ast_sequence(
    seq: Sequence[Any],
    *,
    incoming_vars: frozenset[_CharMatcher],
    inside_repeat: bool,
    inside_assert: bool,
    ignore_case: bool,
    ambiguous_branch_count: list[int],
) -> frozenset[_CharMatcher]:
    active = incoming_vars

    for op, av in seq:
        if op in _GROUPREF_OPS:
            raise ConfigurationError("Regex backreferences are forbidden in mapping rules")

        if op in _ASSERT_OPS:
            _validate_ast_sequence(
                av[1],
                incoming_vars=frozenset(),
                inside_repeat=inside_repeat,
                inside_assert=True,
                ignore_case=ignore_case,
                ambiguous_branch_count=ambiguous_branch_count,
            )
            continue

        if op in _REPEAT_OPS:
            min_count, max_count, body = av
            is_unbounded = max_count == _MAXREPEAT
            is_multi = is_unbounded or max_count > 1
            is_variable = min_count != max_count
            if inside_assert and is_unbounded:
                raise ConfigurationError(
                    "Unbounded repeats inside lookarounds are forbidden in mapping rules"
                )
            if inside_repeat and (is_multi or min_count == 0):
                raise ConfigurationError("Nested quantifiers are forbidden in mapping rules")
            if max_count == 0:
                continue
            if is_variable:
                body_matcher = _sequence_char_union(body, ignore_case=ignore_case)
                for prev in active:
                    if _matchers_overlap(prev, body_matcher):
                        raise ConfigurationError(
                            "Adjacent overlapping variable-length repeats are forbidden in "
                            "mapping rules"
                        )
                body_out = _validate_ast_sequence(
                    body,
                    incoming_vars=active,
                    inside_repeat=inside_repeat or is_multi,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                    ambiguous_branch_count=ambiguous_branch_count,
                )
                if min_count == 0:
                    active = _union_active_vars(
                        active,
                        body_out,
                        frozenset({body_matcher}),
                    )
                else:
                    active = _add_active_var(body_out, body_matcher)
            else:
                active = _validate_ast_sequence(
                    body,
                    incoming_vars=active,
                    inside_repeat=inside_repeat or is_multi,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                    ambiguous_branch_count=ambiguous_branch_count,
                )
            continue

        if op == _OP_BRANCH:
            arms: Sequence[Sequence[Any]] = av[1]
            is_ambiguous = _branch_is_ambiguous(arms, ignore_case=ignore_case)
            if inside_repeat and len(arms) >= 2:
                if any(_can_match_empty(arm) for arm in arms):
                    raise ConfigurationError(
                        "Repeated alternation with an empty branch is forbidden"
                    )
                if any(_contains_repeat_or_branch(arm) for arm in arms):
                    raise ConfigurationError(
                        "Repeated alternation with nested repeats or branches is forbidden"
                    )
                if is_ambiguous:
                    raise ConfigurationError(
                        "Overlapping repeated alternation is forbidden in mapping rules"
                    )
            if is_ambiguous:
                ambiguous_branch_count[0] += 1
                if ambiguous_branch_count[0] > _MAX_AMBIGUOUS_BRANCHES:
                    raise ConfigurationError(
                        "Too many overlapping or empty-matching alternations in mapping rules"
                    )
            arm_outs = [
                _validate_ast_sequence(
                    arm,
                    incoming_vars=active,
                    inside_repeat=inside_repeat,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                    ambiguous_branch_count=ambiguous_branch_count,
                )
                for arm in arms
            ]
            active = _union_active_vars(*arm_outs)
            continue

        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            active = _validate_ast_sequence(
                av[3],
                incoming_vars=active,
                inside_repeat=inside_repeat,
                inside_assert=inside_assert,
                ignore_case=sub_ic,
                ambiguous_branch_count=ambiguous_branch_count,
            )
            continue

        if op == _OP_ATOMIC_GROUP:
            active = _validate_ast_sequence(
                av,
                incoming_vars=active,
                inside_repeat=inside_repeat,
                inside_assert=inside_assert,
                ignore_case=ignore_case,
                ambiguous_branch_count=ambiguous_branch_count,
            )
            continue

        if op == _OP_AT:
            continue

        consumed = _item_matcher(op, av, ignore_case=ignore_case)
        active = _filter_active_vars(active, consumed)

    return active


def validate_safe_regex(pattern: str, *, max_length: int = 256) -> re.Pattern[str]:
    """Validate regex against ReDoS hazards and compile with ``re.IGNORECASE``."""
    if isinstance(max_length, bool) or max_length <= 0:
        raise ConfigurationError(f"max_length must be a positive int, got {max_length!r}")
    if not isinstance(pattern, str) or not pattern:
        raise ConfigurationError("Regex pattern must be a non-empty string")
    if len(pattern) > max_length:
        raise ConfigurationError(f"Regex pattern exceeds maximum length of {max_length} characters")
    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ConfigurationError(f"Invalid regex pattern {pattern!r}: {exc}") from exc

    _validate_ast_sequence(
        parsed,
        incoming_vars=frozenset(),
        inside_repeat=False,
        inside_assert=False,
        ignore_case=True,
        ambiguous_branch_count=[0],
    )
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ConfigurationError(f"Failed to compile regex pattern {pattern!r}: {exc}") from exc


def _require_non_negative_decimal(value: Decimal, field_name: str) -> Decimal:
    checked = require_decimal(value, field_name)
    if checked is None or checked < 0:
        raise ValueError(f"{field_name} must be a non-negative finite Decimal, got {value!r}")
    return checked


def _require_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative int, got {value!r}")
    return value


@dataclass(frozen=True, slots=True)
class CategoryRule:
    """Ordered categorization rule matching canonical transactions."""

    pattern: re.Pattern[str]
    raw_pattern: str
    target_account: str
    payee_override: str | None = None
    account_filter: str | None = None
    min_amount: Decimal | None = None
    max_amount: Decimal | None = None
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_beancount_account(self.target_account)
        for tag in self.tags:
            validate_beancount_tag_or_link(tag)
        min_amt = require_decimal(self.min_amount, "min_amount")
        max_amt = require_decimal(self.max_amount, "max_amount")
        if min_amt is not None and max_amt is not None and min_amt > max_amt:
            raise ValueError(f"min_amount ({min_amt}) must not exceed max_amount ({max_amt})")


@dataclass(frozen=True, slots=True)
class MappingRuleset:
    """Validated account mapping, categorization rules, tolerances, and transfer settings."""

    accounts: dict[str, str] = field(default_factory=dict)
    default_unmapped_expense: str = "Expenses:Uncategorized"
    default_unmapped_income: str = "Income:Uncategorized"
    opening_balances_account: str = "Equity:Opening-Balances"
    holdings_equity_account: str = "Equity:Opening-Balances:Holdings"
    transfers_clearing_account: str = "Equity:Transfers"
    rules: tuple[CategoryRule, ...] = ()
    normalizer: NormalizerConfig = field(default_factory=NormalizerConfig)
    amount_tolerances: dict[str, Decimal] = field(default_factory=dict)
    default_amount_tolerance: Decimal = Decimal("0.00")
    pending_correlation_window_days: int = 14
    auto_correlate_fuzzy_pending_accounts: frozenset[str] = field(default_factory=frozenset)
    transfer_window_days: int = 5
    orphan_transfer_days: int = 7
    transfer_keywords: tuple[str, ...] = DEFAULT_TRANSFER_KEYWORDS

    def __post_init__(self) -> None:
        for key, account in self.accounts.items():
            if not isinstance(key, str) or not key:
                raise ValueError(f"accounts key must be a non-empty str, got {key!r}")
            validate_beancount_account(account)
        validate_beancount_account(self.default_unmapped_expense)
        validate_beancount_account(self.default_unmapped_income)
        validate_beancount_account(self.opening_balances_account)
        validate_beancount_account(self.holdings_equity_account)
        validate_beancount_account(self.transfers_clearing_account)
        for key, tol in self.amount_tolerances.items():
            _require_non_negative_decimal(tol, f"amount_tolerances[{key!r}]")
        _require_non_negative_decimal(self.default_amount_tolerance, "default_amount_tolerance")
        _require_non_negative_int(
            self.pending_correlation_window_days, "pending_correlation_window_days"
        )
        _require_non_negative_int(self.transfer_window_days, "transfer_window_days")
        _require_non_negative_int(self.orphan_transfer_days, "orphan_transfer_days")

    def resolve_account(
        self,
        conn_id: str,
        account_id: str,
        account_type: str = "checking",
        name: str = "",
    ) -> str:
        """Resolve a canonical account to its mapped or deterministic unmapped Beancount account."""
        compound = f"{conn_id}:{account_id}"
        if compound in self.accounts:
            return self.accounts[compound]
        if account_id in self.accounts:
            return self.accounts[account_id]
        raw_slug = _SLUG_NON_ALNUM_RE.sub("-", name or account_id).strip("-")
        segments = [part[:1].upper() + part[1:] for part in raw_slug.split("-") if part]
        slug = "-".join(segments) if segments else "Account"
        root = (
            "Liabilities:Unmapped"
            if account_type.strip().lower() in _LIABILITY_ACCOUNT_TYPES
            else "Assets:Unmapped"
        )
        return validate_beancount_account(f"{root}:{slug}")

    def amount_tolerance_for(self, conn_id: str, account_id: str) -> Decimal:
        """Return configured non-negative amount tolerance for an account."""
        compound = f"{conn_id}:{account_id}"
        if compound in self.amount_tolerances:
            return self.amount_tolerances[compound]
        if account_id in self.amount_tolerances:
            return self.amount_tolerances[account_id]
        return self.default_amount_tolerance

    def match_transaction(self, tx: CanonicalTransaction) -> tuple[str, str, tuple[str, ...]]:
        """Return ``(target_account, payee, tags)`` using top-to-bottom first match."""
        abs_amount = abs(tx.amount)
        compound_acct = f"{tx.conn_id}:{tx.account_id}"
        haystack = f"{tx.payee} {tx.memo} {tx.raw_description}"
        for rule in self.rules:
            if rule.account_filter is not None and rule.account_filter not in (
                tx.account_id,
                compound_acct,
            ):
                continue
            if rule.min_amount is not None and abs_amount < rule.min_amount:
                continue
            if rule.max_amount is not None and abs_amount > rule.max_amount:
                continue
            if rule.pattern.search(haystack):
                return (rule.target_account, rule.payee_override or tx.payee, rule.tags)
        fallback = self.default_unmapped_expense if tx.amount < 0 else self.default_unmapped_income
        return (fallback, tx.payee, ())


def _parse_str_dict(raw: Any, *, field_name: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConfigurationError(f"{field_name} must be a mapping")
    result: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise ConfigurationError(f"{field_name} keys and values must be strings")
        result[key] = val
    return result


def _parse_str_list(raw: Any, *, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ConfigurationError(f"{field_name} must be a list of strings")
    items: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigurationError(f"{field_name} entries must be non-empty strings")
        items.append(item.strip())
    return tuple(items)


def _parse_optional_decimal_field(raw: Any, *, field_name: str) -> Decimal | None:
    if raw is None:
        return None
    try:
        return parse_decimal_strict(raw, field=field_name, allow_none=True)
    except MalformedImportError as exc:
        raise ConfigurationError(str(exc)) from exc


def _parse_non_negative_decimal_field(
    raw: Any,
    *,
    field_name: str,
    default: Decimal,
) -> Decimal:
    if raw is None:
        return default
    parsed = _parse_optional_decimal_field(raw, field_name=field_name)
    if parsed is None or parsed < 0:
        raise ConfigurationError(f"{field_name} must be a non-negative finite Decimal")
    return parsed


def _parse_tolerances(raw: Any, *, field_name: str) -> dict[str, Decimal]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConfigurationError(f"{field_name} must be a mapping")
    out: dict[str, Decimal] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not key:
            raise ConfigurationError(f"{field_name} keys must be non-empty strings")
        out[key] = _parse_non_negative_decimal_field(
            val,
            field_name=f"{field_name}[{key!r}]",
            default=Decimal("0.00"),
        )
    return out


def _parse_rule_entry(entry: Any, *, field_name: str) -> CategoryRule:
    if not isinstance(entry, Mapping):
        raise ConfigurationError(f"{field_name} entries must be mappings")
    raw_pattern = entry.get("pattern")
    target_account = entry.get("account")
    if not isinstance(raw_pattern, str) or not isinstance(target_account, str):
        raise ConfigurationError(f"{field_name} entries require string 'pattern' and 'account'")
    payee_raw = entry.get("payee")
    if payee_raw is not None and not isinstance(payee_raw, str):
        raise ConfigurationError(f"{field_name}.payee must be a string or None")
    acct_filter_raw = entry.get("account_filter")
    if acct_filter_raw is not None and not isinstance(acct_filter_raw, str):
        raise ConfigurationError(f"{field_name}.account_filter must be a string or None")
    min_amount = _parse_optional_decimal_field(
        entry.get("min_amount"), field_name=f"{field_name}.min_amount"
    )
    max_amount = _parse_optional_decimal_field(
        entry.get("max_amount"), field_name=f"{field_name}.max_amount"
    )
    tags = _parse_str_list(entry.get("tags"), field_name=f"{field_name}.tags")
    compiled = validate_safe_regex(raw_pattern)
    try:
        return CategoryRule(
            pattern=compiled,
            raw_pattern=raw_pattern,
            target_account=target_account,
            payee_override=payee_raw,
            account_filter=acct_filter_raw,
            min_amount=min_amount,
            max_amount=max_amount,
            tags=tags,
        )
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


def _parse_rules_section(raw: Any, *, field_name: str) -> list[CategoryRule]:
    if raw is None:
        return []
    if isinstance(raw, Mapping):
        rules: list[CategoryRule] = []
        for pattern, account in raw.items():
            if not isinstance(pattern, str) or not isinstance(account, str):
                raise ConfigurationError(f"{field_name} mapping keys and values must be strings")
            compiled = validate_safe_regex(pattern)
            try:
                rules.append(
                    CategoryRule(
                        pattern=compiled,
                        raw_pattern=pattern,
                        target_account=account,
                    )
                )
            except ValueError as exc:
                raise ConfigurationError(str(exc)) from exc
        return rules
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ConfigurationError(f"{field_name} must be a list of rule mappings or a mapping")
    return [
        _parse_rule_entry(item, field_name=f"{field_name}[{idx}]") for idx, item in enumerate(raw)
    ]


def _parse_balance_modes(raw: Any) -> dict[str, BalanceMode]:
    parsed = _parse_str_dict(raw, field_name="balance_modes")
    result: dict[str, BalanceMode] = {}
    for key, mode in parsed.items():
        if mode not in _VALID_BALANCE_MODES:
            raise ConfigurationError(f"balance_modes[{key!r}] has invalid mode: {mode!r}")
        result[key] = cast(BalanceMode, mode)
    return result


def _parse_window_days(raw: Any, *, field_name: str, default: int) -> int:
    if raw is None:
        return default
    try:
        return _require_non_negative_int(raw, field_name)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


def parse_mapping_ruleset(data: Mapping[str, Any]) -> MappingRuleset:
    """Parse and strictly validate a mapping ruleset dictionary."""
    if not isinstance(data, Mapping):
        raise ConfigurationError("Mapping ruleset root must be a mapping")

    accounts = _parse_str_dict(data.get("accounts"), field_name="accounts")
    rules: list[CategoryRule] = []
    for section_name in ("rules", "payee_rules", "categories"):
        if section_name in data and data[section_name] is not None:
            rules.extend(_parse_rules_section(data[section_name], field_name=section_name))

    symbol_map = _parse_str_dict(data.get("commodities"), field_name="commodities")
    symbol_map.update(_parse_str_dict(data.get("symbol_map"), field_name="symbol_map"))
    ticker_overrides = _parse_str_dict(data.get("ticker_overrides"), field_name="ticker_overrides")
    cash_sweep_keys = frozenset(_parse_str_list(data.get("cash_sweeps"), field_name="cash_sweeps"))
    balance_modes = _parse_balance_modes(data.get("balance_modes"))
    allow_estimated_avg_basis = frozenset(
        _parse_str_list(
            data.get("allow_estimated_avg_basis"), field_name="allow_estimated_avg_basis"
        )
    )
    prior_investment_accounts = frozenset(
        _parse_str_list(
            data.get("prior_investment_accounts"), field_name="prior_investment_accounts"
        )
    )
    discrepancy_epsilon = _parse_non_negative_decimal_field(
        data.get("discrepancy_epsilon"),
        field_name="discrepancy_epsilon",
        default=Decimal("1.00"),
    )

    amount_tolerances = _parse_tolerances(data.get("tip_tolerances"), field_name="tip_tolerances")
    amount_tolerances.update(
        _parse_tolerances(data.get("amount_tolerances"), field_name="amount_tolerances")
    )
    default_amount_tolerance = _parse_non_negative_decimal_field(
        data.get("default_amount_tolerance"),
        field_name="default_amount_tolerance",
        default=Decimal("0.00"),
    )

    defaults_raw = data.get("defaults")
    defaults = _parse_str_dict(defaults_raw, field_name="defaults")

    transfers_raw = data.get("transfers")
    if transfers_raw is not None and not isinstance(transfers_raw, Mapping):
        raise ConfigurationError("transfers must be a mapping")
    transfers = transfers_raw if isinstance(transfers_raw, Mapping) else {}

    clearing_raw = transfers.get("clearing_account", defaults.get("transfers_clearing"))
    if clearing_raw is not None and not isinstance(clearing_raw, str):
        raise ConfigurationError("transfers.clearing_account must be a string")

    transfer_keywords = DEFAULT_TRANSFER_KEYWORDS
    if "keywords" in transfers and transfers["keywords"] is not None:
        transfer_keywords = _parse_str_list(transfers["keywords"], field_name="transfers.keywords")

    pending_window_days = _parse_window_days(
        data.get("pending_correlation_window_days"),
        field_name="pending_correlation_window_days",
        default=14,
    )
    auto_correlate_fuzzy_pending = frozenset(
        _parse_str_list(
            data.get("auto_correlate_fuzzy_pending"),
            field_name="auto_correlate_fuzzy_pending",
        )
    )
    raw_transfer_window = data.get("transfer_window_days")
    if raw_transfer_window is None:
        raw_transfer_window = transfers.get("window_days")
    transfer_window_days = _parse_window_days(
        raw_transfer_window,
        field_name="transfer_window_days",
        default=5,
    )
    raw_orphan_days = data.get("orphan_transfer_days")
    if raw_orphan_days is None:
        raw_orphan_days = transfers.get("orphan_days")
    orphan_transfer_days = _parse_window_days(
        raw_orphan_days,
        field_name="orphan_transfer_days",
        default=7,
    )

    try:
        normalizer = NormalizerConfig(
            balance_modes=balance_modes,
            cash_sweep_keys=cash_sweep_keys,
            ticker_overrides=ticker_overrides,
            symbol_map=symbol_map,
            allow_estimated_avg_basis_accounts=allow_estimated_avg_basis,
            prior_investment_accounts=prior_investment_accounts,
            discrepancy_epsilon=discrepancy_epsilon,
        )
        return MappingRuleset(
            accounts=accounts,
            default_unmapped_expense=defaults.get("unmapped_expense", "Expenses:Uncategorized"),
            default_unmapped_income=defaults.get("unmapped_income", "Income:Uncategorized"),
            opening_balances_account=defaults.get("opening_balances", "Equity:Opening-Balances"),
            holdings_equity_account=defaults.get(
                "holdings_equity", "Equity:Opening-Balances:Holdings"
            ),
            transfers_clearing_account=(
                clearing_raw if clearing_raw is not None else "Equity:Transfers"
            ),
            rules=tuple(rules),
            normalizer=normalizer,
            amount_tolerances=amount_tolerances,
            default_amount_tolerance=default_amount_tolerance,
            pending_correlation_window_days=pending_window_days,
            auto_correlate_fuzzy_pending_accounts=auto_correlate_fuzzy_pending,
            transfer_window_days=transfer_window_days,
            orphan_transfer_days=orphan_transfer_days,
            transfer_keywords=transfer_keywords,
        )
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc


def load_mapping_ruleset(path: Path) -> MappingRuleset:
    """Load and validate a YAML (``.yaml``/``.yml``) or TOML (``.toml``) mapping ruleset."""
    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        try:
            loaded = load_bounded_yaml(path)
        except (ConfigurationError, InputLimitError):
            raise
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise ConfigurationError(f"Failed to parse YAML ruleset {path}: {exc}") from exc
    elif suffix == ".toml":
        raw = read_bounded_bytes(path, limit=DEFAULT_MAX_YAML_BYTES)
        try:
            loaded = tomllib.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ConfigurationError(f"Failed to parse TOML ruleset {path}: {exc}") from exc
    else:
        raise ConfigurationError(
            f"Unsupported mapping ruleset extension {suffix!r}; expected .yaml, .yml, or .toml"
        )

    if not isinstance(loaded, Mapping):
        raise ConfigurationError(f"Mapping ruleset {path} must contain a top-level mapping")
    return parse_mapping_ruleset(loaded)


__all__ = [
    "DEFAULT_TRANSFER_KEYWORDS",
    "CategoryRule",
    "MappingRuleset",
    "load_mapping_ruleset",
    "parse_mapping_ruleset",
    "validate_safe_regex",
]
