"""Decimal-exact schema normalizer handling real-world brokerage quirks."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import (
    ROUND_HALF_UP,
    Context,
    Decimal,
    DivisionByZero,
    InvalidOperation,
    Overflow,
    localcontext,
)
from fractions import Fraction
from typing import Any

from ledgercomb.exceptions import ConfigurationError, MalformedImportError
from ledgercomb.models import (
    BalanceMode,
    BasisSource,
    HoldingLot,
    NormalizationWarning,
    VerifiedLotInput,
    require_decimal,
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RE = re.compile(r"\s+")
_STRICT_DECIMAL_RE = re.compile(
    r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d{1,4})?$",
    re.ASCII,
)
_LEADING_TICKER_RE = re.compile(r"^[A-Z][A-Z0-9.\-]{0,9}$", re.ASCII)
_COMMODITY_RE = re.compile(r"^[A-Z][A-Z0-9'._-]{0,23}$", re.ASCII)
_CENT = Decimal("0.01")
_PRICE_QUANT = Decimal("0.000001")
_ZERO = Decimal("0.00")
_MAX_DECIMAL_LEN = 100
_MAX_DECIMAL_ABS_EXP = 28
_DECIMAL_PREC = 38
_MAX_INT_BITS = 97  # 10**29 - 1 fits in 97 bits; bounds Decimal(int) allocation.

_INVESTMENT_ACCOUNT_TYPES: frozenset[str] = frozenset(
    {
        "401k",
        "403b",
        "457b",
        "529",
        "annuity",
        "asset",
        "brokerage",
        "custodial",
        "equity",
        "hsa",
        "investment",
        "ira",
        "pension",
        "retirement",
        "roth",
        "roth_ira",
        "sep_ira",
        "simple_ira",
        "stock",
        "taxable",
        "traditional_ira",
        "trust",
    }
)


def _clean_inline(text: str) -> str:
    """Strip ASCII control characters and collapse runs of whitespace."""
    without_ctrl = _CONTROL_CHAR_RE.sub(" ", text)
    return _WHITESPACE_RE.sub(" ", without_ctrl).strip()


def _normalize_currency(raw: object, *, field: str) -> str:
    if not isinstance(raw, str):
        raise MalformedImportError(f"{field} must be a non-empty currency string")
    cleaned = _clean_inline(raw).upper()
    if not _COMMODITY_RE.fullmatch(cleaned):
        raise MalformedImportError(f"{field} has invalid currency/commodity syntax: {cleaned!r}")
    return cleaned


def _normalize_optional_currency(raw: object, *, field: str) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, str) and not _clean_inline(raw):
        return None
    return _normalize_currency(raw, field=field)


def _parse_optional_date(raw: object, *, field: str) -> date | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        raise MalformedImportError(f"{field} must be a date or ISO date string, not datetime")
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return None
        try:
            return date.fromisoformat(cleaned)
        except ValueError as exc:
            raise MalformedImportError(f"{field} must be ISO YYYY-MM-DD, got {cleaned!r}") from exc
    raise MalformedImportError(f"{field} must be a date, ISO string, or None")


def _account_in_set(conn_id: str, account_id: str, keys: frozenset[str]) -> bool:
    compound = f"{conn_id}:{account_id}"
    return compound in keys or account_id in keys


@contextmanager
def _bounded_decimal_context() -> Iterator[Context]:
    with localcontext() as ctx:
        ctx.prec = _DECIMAL_PREC
        yield ctx


def _check_decimal_bounds(value: Decimal, *, field: str) -> Decimal:
    if not value.is_finite():
        raise MalformedImportError(f"{field} must be a finite Decimal, got {value!r}")
    if abs(value.adjusted()) > _MAX_DECIMAL_ABS_EXP:
        raise MalformedImportError(
            f"{field} exceeds supported decimal magnitude (|exp| <= {_MAX_DECIMAL_ABS_EXP}): "
            f"{value!r}"
        )
    return value


def _quantize_value(value: Decimal, quantum: Decimal, *, field: str) -> Decimal:
    with _bounded_decimal_context():
        try:
            return value.quantize(quantum, rounding=ROUND_HALF_UP)
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError(f"{field} arithmetic overflow/invalid operation") from exc


def _quantize_product(lhs: Decimal, rhs: Decimal, quantum: Decimal, *, field: str) -> Decimal:
    with _bounded_decimal_context():
        try:
            return (lhs * rhs).quantize(quantum, rounding=ROUND_HALF_UP)
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError(f"{field} arithmetic overflow/invalid operation") from exc


def _quantize_quotient(
    numerator: Decimal, denominator: Decimal, quantum: Decimal, *, field: str
) -> Decimal:
    with _bounded_decimal_context():
        try:
            return (numerator / denominator).quantize(quantum, rounding=ROUND_HALF_UP)
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError(f"{field} arithmetic overflow/invalid operation") from exc


def _allocate_market_values(
    market_value: Decimal,
    lot_shares: Sequence[Decimal],
    total_shares: Decimal,
) -> list[Decimal]:
    """Allocate ``market_value`` across lots in cents via exact largest-remainder rounding.

    Preserves the sign of ``market_value`` on every lot (never producing negative residual
    lots for positive values) and guarantees the allocated cents sum strictly to
    ``market_value`` rounded to ``0.01``.
    """
    abs_mv = abs(market_value)
    sign = -1 if market_value < 0 else 1
    rounded_abs_mv = _quantize_value(abs_mv, _CENT, field="market_value")
    with _bounded_decimal_context():
        try:
            total_cents = int((rounded_abs_mv / _CENT).to_integral_exact())
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError("market_value exceeds allocatable cent range") from exc
    if total_cents == 0:
        return [_ZERO] * len(lot_shares)

    try:
        denom_frac = Fraction(total_shares)
        exact_cents = [
            Fraction(total_cents) * Fraction(shares) / denom_frac for shares in lot_shares
        ]
    except (ZeroDivisionError, ValueError) as exc:
        raise MalformedImportError("invalid lot shares for market_value allocation") from exc

    floors = [ec.numerator // ec.denominator for ec in exact_cents]
    leftover = total_cents - sum(floors)
    order = sorted(
        range(len(exact_cents)),
        key=lambda idx: (-(exact_cents[idx] - floors[idx]), idx),
    )
    for idx in order[:leftover]:
        floors[idx] += 1

    return [_ZERO if cents == 0 else Decimal(sign * cents) * _CENT for cents in floors]


def _is_cash_sweep(holding: HoldingLot, cash_sweep_keys: frozenset[str]) -> bool:
    """Return ``True`` when a holding matches a scoped or explicit global sweep key.

    Entries containing ``":"`` match only account-scoped keys of the form
    ``"{conn_id}:{account_id}:{key}"`` or ``"{account_id}:{key}"``. Entries without
    ``":"`` act as explicit global matches on ``holding_id``, ``commodity``,
    ``raw_symbol``, or ``description``.
    """
    if not cash_sweep_keys:
        return False
    fields = (
        holding.holding_id,
        holding.commodity,
        holding.raw_symbol,
        holding.description,
    )
    scoped_prefixes = (
        f"{holding.conn_id}:{holding.account_id}:",
        f"{holding.account_id}:",
    )
    for prefix in scoped_prefixes:
        for value in fields:
            if value and f"{prefix}{value}" in cash_sweep_keys:
                return True
    for value in fields:
        if value and ":" not in value and value in cash_sweep_keys:
            return True
    return False


def _match_verified_lots(
    conn_id: str,
    account_id: str,
    holding_id: str,
    commodity: str,
    parsed_symbol: str,
    verified_lots: Sequence[VerifiedLotInput],
    *,
    consumed_lot_indices: set[int] | None = None,
) -> list[VerifiedLotInput]:
    """Match verified lots strictly scoped to connection, account, and holding identity."""
    compound_account = f"{conn_id}:{account_id}"
    symbol_targets = {s.upper() for s in (commodity, parsed_symbol) if s}

    tier_conn_id: list[int] = []
    tier_acct_id: list[int] = []
    tier_conn_sym: list[int] = []
    tier_acct_sym: list[int] = []

    for idx, lot in enumerate(verified_lots):
        if consumed_lot_indices is not None and idx in consumed_lot_indices:
            continue
        if lot.conn_id is not None and lot.conn_id != conn_id:
            continue
        is_conn_scoped = lot.conn_id == conn_id or lot.account_id == compound_account
        if lot.account_id not in (account_id, compound_account):
            continue
        ref = _clean_inline(lot.holding_id_or_symbol)
        if not ref:
            continue
        if holding_id and ref == holding_id:
            (tier_conn_id if is_conn_scoped else tier_acct_id).append(idx)
        elif ref.upper() in symbol_targets:
            (tier_conn_sym if is_conn_scoped else tier_acct_sym).append(idx)

    for bucket in (tier_conn_id, tier_acct_id, tier_conn_sym, tier_acct_sym):
        if bucket:
            if consumed_lot_indices is not None:
                consumed_lot_indices.update(bucket)
            return [verified_lots[idx] for idx in bucket]
    return []


def _resolve_verified_basis_source(raw_source: str) -> BasisSource:
    if raw_source == "verified_lot":
        return "verified_lot"
    if raw_source == "csv_lot_overlay":
        return "csv_lot_overlay"
    raise MalformedImportError(
        f"VerifiedLotInput.source must be 'verified_lot' or 'csv_lot_overlay', got {raw_source!r}"
    )


def parse_decimal_strict(
    raw: Any,
    *,
    field: str = "value",
    allow_none: bool = False,
) -> Decimal | None:
    """Strictly parse a finite ``Decimal`` from ``Decimal``, ``int``, or numeric ``str``.

    Rejects ``bool``, ``float``, ``NaN``, ``sNaN``, ``Infinity``, locale commas,
    underscores, and malformed strings by raising ``MalformedImportError``.
    """
    if raw is None:
        if allow_none:
            return None
        raise MalformedImportError(f"{field} is required (got None)")
    if isinstance(raw, bool):
        raise MalformedImportError(f"{field} must not be bool")
    if isinstance(raw, float):
        raise MalformedImportError(f"{field} must not be float; pass str or Decimal")
    if isinstance(raw, Decimal):
        return _check_decimal_bounds(raw, field=field)
    if isinstance(raw, int):
        if raw.bit_length() > _MAX_INT_BITS:
            raise MalformedImportError(
                f"{field} exceeds supported decimal magnitude (|exp| <= {_MAX_DECIMAL_ABS_EXP})"
            )
        return _check_decimal_bounds(Decimal(raw), field=field)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            if allow_none:
                return None
            raise MalformedImportError(f"{field} must not be empty")
        if len(stripped) > _MAX_DECIMAL_LEN or not _STRICT_DECIMAL_RE.fullmatch(stripped):
            raise MalformedImportError(f"{field} is not a valid strict decimal: {stripped!r}")
        with _bounded_decimal_context():
            try:
                value = Decimal(stripped)
            except (InvalidOperation, Overflow) as exc:
                raise MalformedImportError(
                    f"{field} could not be parsed as Decimal: {stripped!r}"
                ) from exc
        return _check_decimal_bounds(value, field=field)
    raise MalformedImportError(f"{field} has unsupported type {type(raw).__name__}")


def _parse_required_decimal(raw: Any, *, field: str) -> Decimal:
    parsed = parse_decimal_strict(raw, field=field, allow_none=False)
    if parsed is None:
        raise MalformedImportError(f"{field} is required (got None)")
    return parsed


def zero_as_none(value: Decimal | None) -> Decimal | None:
    """Treat zero cost basis or purchase price (e.g., ``Decimal('0.00')``) as missing."""
    if value is None or value == 0:
        return None
    return value


@dataclass(frozen=True, slots=True)
class NormalizerConfig:
    """User-configured rules controlling canonical normalization."""

    balance_modes: dict[str, BalanceMode] = field(default_factory=dict)
    cash_sweep_keys: frozenset[str] = field(default_factory=frozenset)
    ticker_overrides: dict[str, str] = field(default_factory=dict)
    symbol_map: dict[str, str] = field(default_factory=dict)
    allow_estimated_avg_basis_accounts: frozenset[str] = field(default_factory=frozenset)
    prior_investment_accounts: frozenset[str] = field(default_factory=frozenset)
    discrepancy_epsilon: Decimal = Decimal("1.00")

    def __post_init__(self) -> None:
        epsilon = require_decimal(self.discrepancy_epsilon, "discrepancy_epsilon")
        if epsilon is None or epsilon < 0:
            raise ValueError("discrepancy_epsilon must be a non-negative finite Decimal")


def _token_fold(token: str) -> str:
    return token.upper() if token.isascii() else token


def _tokens_match(symbol_tokens: Sequence[str], key_tokens: Sequence[str]) -> bool:
    if len(symbol_tokens) < len(key_tokens):
        return False
    return all(
        st == kt or (st.isascii() and kt.isascii() and st.upper() == kt.upper())
        for st, kt in zip(symbol_tokens, key_tokens, strict=False)
    )


def _validate_ticker_overrides(
    ticker_overrides: Mapping[str, str],
) -> list[tuple[tuple[str, ...], str]]:
    seen_canonical: dict[tuple[str, ...], str] = {}
    validated: list[tuple[tuple[str, ...], str]] = []
    for raw_key, raw_value in ticker_overrides.items():
        clean_key = _clean_inline(raw_key)
        if not clean_key:
            continue
        replacement = _validate_mapped_commodity(
            raw_value, key=clean_key, mapping_name="ticker_overrides"
        )
        key_tokens = tuple(clean_key.split(" "))
        canonical = tuple(_token_fold(tok) for tok in key_tokens)
        if canonical in seen_canonical:
            raise ConfigurationError(
                f"Duplicate collapsed ticker_overrides key: {clean_key!r} "
                f"collides with {seen_canonical[canonical]!r}"
            )
        seen_canonical[canonical] = clean_key
        validated.append((key_tokens, replacement))
    validated.sort(key=lambda item: (len(item[0]), sum(len(tok) for tok in item[0])), reverse=True)
    return validated


def split_packed_symbol(
    raw_symbol: str,
    description: str,
    ticker_overrides: dict[str, str],
) -> tuple[str, str]:
    """Split clearing-custodian packed symbols after checking ticker overrides.

    Validates ``ticker_overrides`` replacements and rejects collapsed duplicate keys.
    Matches override prefixes longest-first using ASCII-safe token comparison so
    non-ASCII case-folding expansions never slice mid-token.
    """
    cleaned_symbol = _clean_inline(raw_symbol)
    cleaned_desc = _clean_inline(description)

    if ticker_overrides:
        ordered = _validate_ticker_overrides(ticker_overrides)
        if cleaned_symbol:
            symbol_tokens = cleaned_symbol.split(" ")
            for key_tokens, replacement in ordered:
                if _tokens_match(symbol_tokens, key_tokens):
                    remainder = " ".join(symbol_tokens[len(key_tokens) :])
                    if not remainder:
                        return (replacement, cleaned_desc)
                    return (replacement, cleaned_desc or remainder)

    if cleaned_symbol and not cleaned_desc and " " in cleaned_symbol:
        head, _, tail = cleaned_symbol.partition(" ")
        head_upper = head.upper()
        if (
            tail
            and head.isascii()
            and (head.isupper() or head.islower())
            and _LEADING_TICKER_RE.fullmatch(head_upper)
        ):
            return (head_upper, tail.strip())

    return (cleaned_symbol, cleaned_desc)


def _validate_mapped_commodity(value: str, *, key: str, mapping_name: str = "symbol_map") -> str:
    candidate = _clean_inline(value).upper()
    if not _COMMODITY_RE.fullmatch(candidate):
        raise ConfigurationError(
            f"{mapping_name}[{key!r}] is not a valid Beancount commodity: {candidate!r}"
        )
    return candidate


def resolve_commodity(
    conn_id: str,
    account_id: str,
    holding_id: str,
    parsed_symbol: str,
    full_description: str,
    symbol_map: dict[str, str],
) -> str:
    """Resolve a holding to a valid uppercase Beancount commodity identifier.

    Lookup priority:
      1. ``f"{conn_id}:{account_id}:{holding_id}"``
      2. ``f"{account_id}:{holding_id}"``
      3. ``holding_id``
      4. ``full_description``
      5. ``parsed_symbol``

    Unmapped values that already satisfy ``^[A-Z][A-Z0-9'._-]{0,23}$`` pass through
    uppercased. Blank, truncated, or non-conforming unmapped values fall back to a
    deterministic ``HOLD-<8HEX>`` identifier derived from SHA-256.
    """
    clean_holding_id = _clean_inline(holding_id)
    clean_symbol = _clean_inline(parsed_symbol)
    clean_desc = _clean_inline(full_description)

    lookup_keys: list[str] = []
    if clean_holding_id:
        lookup_keys.extend(
            (
                f"{conn_id}:{account_id}:{clean_holding_id}",
                f"{account_id}:{clean_holding_id}",
                clean_holding_id,
            )
        )
    if full_description:
        lookup_keys.append(full_description)
    if clean_desc and clean_desc != full_description:
        lookup_keys.append(clean_desc)
    if parsed_symbol:
        lookup_keys.append(parsed_symbol)
    if clean_symbol and clean_symbol != parsed_symbol:
        lookup_keys.append(clean_symbol)

    for key in lookup_keys:
        if key in symbol_map:
            return _validate_mapped_commodity(symbol_map[key], key=key)

    upper_symbol = clean_symbol.upper()
    if upper_symbol and _COMMODITY_RE.fullmatch(upper_symbol):
        return upper_symbol

    seed = "\x1f".join((conn_id, account_id, clean_holding_id, clean_symbol, clean_desc))
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()
    return f"HOLD-{digest}"


def normalize_holding(
    *,
    source: str,
    conn_id: str,
    account_id: str,
    raw_holding: Mapping[str, Any],
    as_of_date: date,
    account_currency: str,
    config: NormalizerConfig,
    verified_lots: Sequence[VerifiedLotInput] = (),
    consumed_lot_indices: set[int] | None = None,
) -> tuple[list[HoldingLot], list[NormalizationWarning]]:
    """Normalize one raw holding dict into one or more truthful ``HoldingLot`` records."""
    account_key = f"{conn_id}:{account_id}"
    warnings: list[NormalizationWarning] = []

    raw_hid = raw_holding.get("id")
    if raw_hid is None:
        raw_hid = raw_holding.get("holding_id")
    raw_holding_id = "" if raw_hid is None else raw_hid
    holding_id = _clean_inline(str(raw_holding_id))

    raw_symbol = _clean_inline(str(raw_holding.get("symbol") or ""))
    raw_description = _clean_inline(str(raw_holding.get("description") or ""))
    parsed_symbol, parsed_description = split_packed_symbol(
        raw_symbol, raw_description, config.ticker_overrides
    )
    description = parsed_description or raw_description
    lookup_description = description or parsed_symbol

    commodity = resolve_commodity(
        conn_id=conn_id,
        account_id=account_id,
        holding_id=holding_id,
        parsed_symbol=parsed_symbol,
        full_description=lookup_description,
        symbol_map=config.symbol_map,
    )

    shares = _parse_required_decimal(raw_holding.get("shares"), field="shares")
    raw_cost_basis = zero_as_none(
        parse_decimal_strict(raw_holding.get("cost_basis"), field="cost_basis", allow_none=True)
    )
    if raw_cost_basis is not None and raw_cost_basis < 0:
        warnings.append(
            NormalizationWarning(
                code="INVALID_NEGATIVE_COST_BASIS",
                account_key=account_key,
                detail=f"holding={holding_id or commodity} has negative cost_basis; cleared",
            )
        )
        cost_basis: Decimal | None = None
    else:
        cost_basis = raw_cost_basis

    purchase_price = zero_as_none(
        parse_decimal_strict(
            raw_holding.get("purchase_price"), field="purchase_price", allow_none=True
        )
    )
    market_value = parse_decimal_strict(
        raw_holding.get("market_value"), field="market_value", allow_none=True
    )
    fx_rate = parse_decimal_strict(raw_holding.get("fx_rate"), field="fx_rate", allow_none=True)
    acquisition_date = _parse_optional_date(
        raw_holding.get("acquisition_date"), field="acquisition_date"
    )

    norm_account_currency = _normalize_currency(account_currency, field="account_currency")
    market_value_currency = (
        _normalize_optional_currency(raw_holding.get("currency"), field="currency")
        or _normalize_optional_currency(
            raw_holding.get("market_value_currency"), field="market_value_currency"
        )
        or norm_account_currency
    )
    explicit_cost_currency = _normalize_optional_currency(
        raw_holding.get("cost_currency"), field="cost_currency"
    )
    basis_cost_currency = explicit_cost_currency or norm_account_currency

    implied_price: Decimal | None = None
    if shares > 0 and market_value is not None:
        implied_price = _quantize_quotient(
            market_value, shares, _PRICE_QUANT, field="implied_price"
        )
    elif shares < 0:
        warnings.append(
            NormalizationWarning(
                code="SHORT_POSITION_REVIEW",
                account_key=account_key,
                detail=f"holding={holding_id or commodity} has negative share count",
            )
        )

    if (
        shares > 0
        and cost_basis is not None
        and cost_basis > 0
        and purchase_price is not None
        and purchase_price > 0
    ):
        with _bounded_decimal_context():
            try:
                avg_cost = cost_basis / shares
                diff = abs(purchase_price - avg_cost)
                price_mismatch = diff * Decimal("100") > avg_cost
            except (InvalidOperation, DivisionByZero, Overflow) as exc:
                raise MalformedImportError(
                    f"cost_basis/purchase_price reconciliation overflow for {account_key}"
                ) from exc
        if price_mismatch:
            warnings.append(
                NormalizationWarning(
                    code="COST_BASIS_PRICE_MISMATCH",
                    account_key=account_key,
                    detail=(
                        f"holding={holding_id or commodity} purchase_price differs from "
                        "cost_basis/shares by more than 1%"
                    ),
                )
            )

    matched_lots = _match_verified_lots(
        conn_id=conn_id,
        account_id=account_id,
        holding_id=holding_id,
        commodity=commodity,
        parsed_symbol=parsed_symbol,
        verified_lots=verified_lots,
        consumed_lot_indices=consumed_lot_indices,
    )
    skip_higher_tiers = False
    if matched_lots:
        with _bounded_decimal_context():
            try:
                lot_sum = sum((lot.shares for lot in matched_lots), Decimal("0"))
            except (InvalidOperation, DivisionByZero, Overflow) as exc:
                raise MalformedImportError(
                    f"verified lot share sum overflow for {account_key}"
                ) from exc
        if lot_sum != shares:
            warnings.append(
                NormalizationWarning(
                    code="LOT_SHARE_MISMATCH",
                    account_key=account_key,
                    detail=(
                        f"holding={holding_id or commodity} verified lot shares differ from total"
                    ),
                )
            )
            warnings.append(
                NormalizationWarning(
                    code="LOT_SHARE_MISMATCH_DOWNGRADED",
                    account_key=account_key,
                    detail=(
                        f"holding={holding_id or commodity} downgraded to Tier 3 "
                        "due to lot share mismatch"
                    ),
                )
            )
            skip_higher_tiers = True
        else:
            lot_meta = [
                (
                    _normalize_currency(lot.cost_currency, field="cost_currency"),
                    _resolve_verified_basis_source(lot.source),
                    _quantize_product(lot.shares, lot.per_unit_cost, _CENT, field="lot_cost_basis"),
                )
                for lot in matched_lots
            ]
            if any(lot_cost_basis <= 0 for _, _, lot_cost_basis in lot_meta):
                warnings.append(
                    NormalizationWarning(
                        code="ZERO_LOT_COST_BASIS_DOWNGRADED",
                        account_key=account_key,
                        detail=(
                            f"holding={holding_id or commodity} verified lot cost_basis rounded "
                            "to zero; downgraded to Tier 3"
                        ),
                    )
                )
                skip_higher_tiers = True
            else:
                allocated_mvs: Sequence[Decimal | None]
                if len(matched_lots) == 1:
                    allocated_mvs = [market_value]
                elif market_value is None:
                    allocated_mvs = [None] * len(matched_lots)
                else:
                    allocated_mvs = _allocate_market_values(
                        market_value, [lot.shares for lot in matched_lots], lot_sum
                    )
                results = [
                    HoldingLot(
                        source=source,
                        conn_id=conn_id,
                        account_id=account_id,
                        holding_id=holding_id,
                        commodity=commodity,
                        raw_symbol=raw_symbol,
                        description=description,
                        shares=lot.shares,
                        cost_basis=lot_cost_basis,
                        purchase_price=lot.per_unit_cost,
                        market_value=lot_mv,
                        market_value_currency=market_value_currency,
                        cost_currency=lot_cost_currency,
                        fx_rate=fx_rate,
                        implied_price=implied_price,
                        lot_tier=1,
                        basis_source=lot_basis_source,
                        as_of_date=as_of_date,
                        acquisition_date=lot.acquisition_date,
                    )
                    for lot, (lot_cost_currency, lot_basis_source, lot_cost_basis), lot_mv in zip(
                        matched_lots, lot_meta, allocated_mvs, strict=True
                    )
                ]
                return (results, warnings)

    if (
        not skip_higher_tiers
        and acquisition_date is not None
        and cost_basis is not None
        and cost_basis > 0
        and shares > 0
    ):
        unit_cost = (
            purchase_price
            if purchase_price is not None
            else _quantize_quotient(cost_basis, shares, _PRICE_QUANT, field="purchase_price")
        )
        return (
            [
                HoldingLot(
                    source=source,
                    conn_id=conn_id,
                    account_id=account_id,
                    holding_id=holding_id,
                    commodity=commodity,
                    raw_symbol=raw_symbol,
                    description=description,
                    shares=shares,
                    cost_basis=cost_basis,
                    purchase_price=unit_cost,
                    market_value=market_value,
                    market_value_currency=market_value_currency,
                    cost_currency=basis_cost_currency,
                    fx_rate=fx_rate,
                    implied_price=implied_price,
                    lot_tier=1,
                    basis_source="verified_lot",
                    as_of_date=as_of_date,
                    acquisition_date=acquisition_date,
                )
            ],
            warnings,
        )

    opted_in_tier2 = not skip_higher_tiers and _account_in_set(
        conn_id, account_id, config.allow_estimated_avg_basis_accounts
    )
    if opted_in_tier2 and purchase_price is not None and purchase_price > 0 and shares > 0:
        estimated_basis = _quantize_product(
            shares, purchase_price, _CENT, field="estimated_cost_basis"
        )
        if estimated_basis > 0:
            warnings.append(
                NormalizationWarning(
                    code="ESTIMATED_AVG_BASIS_NON_FIFO",
                    account_key=account_key,
                    detail=(
                        f"holding={holding_id or commodity} uses opt-in blended purchase_price; "
                        "non-FIFO and may shift on DRIPs or sales"
                    ),
                )
            )
            return (
                [
                    HoldingLot(
                        source=source,
                        conn_id=conn_id,
                        account_id=account_id,
                        holding_id=holding_id,
                        commodity=commodity,
                        raw_symbol=raw_symbol,
                        description=description,
                        shares=shares,
                        cost_basis=estimated_basis,
                        purchase_price=purchase_price,
                        market_value=market_value,
                        market_value_currency=market_value_currency,
                        cost_currency=basis_cost_currency,
                        fx_rate=fx_rate,
                        implied_price=implied_price,
                        lot_tier=2,
                        basis_source="estimated_avg_purchase_price",
                        as_of_date=as_of_date,
                        acquisition_date=None,
                    )
                ],
                warnings,
            )

    if cost_basis is not None:
        tier3_basis_source: BasisSource = "aggregate_cost_basis"
        tier3_cost_currency: str | None = basis_cost_currency
    else:
        tier3_basis_source = "none"
        tier3_cost_currency = explicit_cost_currency

    return (
        [
            HoldingLot(
                source=source,
                conn_id=conn_id,
                account_id=account_id,
                holding_id=holding_id,
                commodity=commodity,
                raw_symbol=raw_symbol,
                description=description,
                shares=shares,
                cost_basis=cost_basis,
                purchase_price=purchase_price,
                market_value=market_value,
                market_value_currency=market_value_currency,
                cost_currency=tier3_cost_currency,
                fx_rate=fx_rate,
                implied_price=implied_price,
                lot_tier=3,
                basis_source=tier3_basis_source,
                as_of_date=as_of_date,
                acquisition_date=None,
            )
        ],
        warnings,
    )


def compute_account_total(
    account_balance: Decimal,
    holdings: Sequence[HoldingLot],
    balance_mode: BalanceMode,
    cash_sweep_keys: frozenset[str],
    discrepancy_epsilon: Decimal,
    *,
    account_key: str = "",
    account_currency: str | None = None,
) -> tuple[Decimal, Decimal, list[NormalizationWarning]]:
    """Compute ``(cash_balance, total_value, warnings)`` under explicit ``balance_mode``."""
    balance = require_decimal(account_balance, "account_balance")
    epsilon = require_decimal(discrepancy_epsilon, "discrepancy_epsilon")
    if balance is None:
        raise ValueError("account_balance must be a finite Decimal, got None")
    if epsilon is None or epsilon < 0:
        raise ValueError("discrepancy_epsilon must be a non-negative finite Decimal")
    norm_account_currency = _normalize_optional_currency(account_currency, field="account_currency")

    resolved_key = account_key or (
        f"{holdings[0].conn_id}:{holdings[0].account_id}" if holdings else ""
    )
    warnings: list[NormalizationWarning] = []

    missing_mv_count = sum(1 for h in holdings if h.market_value is None)
    if missing_mv_count:
        warnings.append(
            NormalizationWarning(
                code="MISSING_HOLDING_MARKET_VALUE",
                account_key=resolved_key,
                detail=f"{missing_mv_count} holding(s) missing market_value",
            )
        )

    mv_holdings = [h for h in holdings if h.market_value is not None]
    mv_currencies = {h.market_value_currency for h in mv_holdings}
    if len(mv_currencies) > 1:
        warnings.append(
            NormalizationWarning(
                code="MIXED_HOLDING_CURRENCIES",
                account_key=resolved_key,
                detail="holdings span multiple market_value currencies",
            )
        )

    if norm_account_currency is not None:
        target_currency: str | None = norm_account_currency
    elif mv_holdings:
        target_currency = mv_holdings[0].market_value_currency
    else:
        target_currency = None

    if target_currency is not None:
        included_mv_holdings = [
            h for h in mv_holdings if h.market_value_currency == target_currency
        ]
        skipped_count = len(mv_holdings) - len(included_mv_holdings)
        if skipped_count:
            warnings.append(
                NormalizationWarning(
                    code="CROSS_CURRENCY_HOLDINGS_SKIPPED",
                    account_key=resolved_key,
                    detail=(
                        f"skipped {skipped_count} holding(s) not denominated in {target_currency}"
                    ),
                )
            )
    else:
        included_mv_holdings = mv_holdings

    with _bounded_decimal_context():
        try:
            all_mv = sum(
                (h.market_value for h in included_mv_holdings if h.market_value is not None),
                _ZERO,
            )
            non_sweep_mv = sum(
                (
                    h.market_value
                    for h in included_mv_holdings
                    if h.market_value is not None and not _is_cash_sweep(h, cash_sweep_keys)
                ),
                _ZERO,
            )
            if balance_mode == "cash_only":
                return (balance, balance + non_sweep_mv, warnings)

            if balance_mode == "total_value":
                if not holdings:
                    return (balance, balance, warnings)
                if all_mv > balance + epsilon:
                    warnings.append(
                        NormalizationWarning(
                            code="HOLDINGS_EXCEED_ACCOUNT_BALANCE",
                            account_key=resolved_key,
                            detail=(
                                "holdings market value exceeds account balance beyond "
                                "discrepancy epsilon"
                            ),
                        )
                    )
                residual = balance - non_sweep_mv
                if residual < _ZERO:
                    warnings.append(
                        NormalizationWarning(
                            code="NEGATIVE_CASH_RESIDUAL",
                            account_key=resolved_key,
                            detail=(
                                f"computed negative cash residual {residual} "
                                "(account_balance - non_sweep_mv)"
                            ),
                        )
                    )
                return (residual, balance, warnings)

            if balance_mode == "holdings_only":
                return (_ZERO, all_mv, warnings)
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError(
                f"account total arithmetic overflow for {resolved_key}"
            ) from exc

    raise ValueError(f"Unsupported balance_mode: {balance_mode!r}")


def should_quarantine_empty_holdings(
    account_key: str,
    account_type: str,
    raw_holdings_count: int,
    prior_investment_accounts: frozenset[str],
) -> bool:
    """Return ``True`` when a previously populated investment account suddenly drops holdings."""
    if raw_holdings_count < 0:
        raise ValueError("raw_holdings_count must be non-negative")
    if raw_holdings_count > 0:
        return False
    if account_type.strip().lower() not in _INVESTMENT_ACCOUNT_TYPES:
        return False
    if account_key in prior_investment_accounts:
        return True
    if ":" in account_key:
        return account_key.split(":", 1)[1] in prior_investment_accounts
    return False


__all__ = [
    "NormalizerConfig",
    "compute_account_total",
    "normalize_holding",
    "parse_decimal_strict",
    "resolve_commodity",
    "should_quarantine_empty_holdings",
    "split_packed_symbol",
    "zero_as_none",
]
