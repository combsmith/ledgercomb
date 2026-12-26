"""Decimal-exact schema normalizer handling real-world brokerage quirks."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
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
_MAX_DECIMAL_LEN = 128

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


def _is_cash_sweep(holding: HoldingLot, cash_sweep_keys: frozenset[str]) -> bool:
    if not cash_sweep_keys:
        return False
    candidates = (
        f"{holding.conn_id}:{holding.account_id}:{holding.holding_id}"
        if holding.holding_id
        else "",
        f"{holding.account_id}:{holding.holding_id}" if holding.holding_id else "",
        holding.holding_id,
        holding.commodity,
        holding.raw_symbol,
        holding.description,
    )
    return any(candidate and candidate in cash_sweep_keys for candidate in candidates)


def _match_verified_lots(
    conn_id: str,
    account_id: str,
    holding_id: str,
    commodity: str,
    parsed_symbol: str,
    verified_lots: Sequence[VerifiedLotInput],
) -> list[VerifiedLotInput]:
    compound_account = f"{conn_id}:{account_id}"
    symbol_targets = {s.upper() for s in (commodity, parsed_symbol) if s}
    matched: list[VerifiedLotInput] = []
    for lot in verified_lots:
        if lot.account_id not in (account_id, compound_account):
            continue
        ref = _clean_inline(lot.holding_id_or_symbol)
        if not ref:
            continue
        if (holding_id and ref == holding_id) or ref.upper() in symbol_targets:
            matched.append(lot)
    return matched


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
        if not raw.is_finite():
            raise MalformedImportError(f"{field} must be a finite Decimal, got {raw!r}")
        return raw
    if isinstance(raw, int):
        return Decimal(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            if allow_none:
                return None
            raise MalformedImportError(f"{field} must not be empty")
        if len(stripped) > _MAX_DECIMAL_LEN or not _STRICT_DECIMAL_RE.fullmatch(stripped):
            raise MalformedImportError(f"{field} is not a valid strict decimal: {stripped!r}")
        try:
            value = Decimal(stripped)
        except InvalidOperation as exc:
            raise MalformedImportError(
                f"{field} could not be parsed as Decimal: {stripped!r}"
            ) from exc
        if not value.is_finite():
            raise MalformedImportError(f"{field} must be finite, got {stripped!r}")
        return value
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


def split_packed_symbol(
    raw_symbol: str,
    description: str,
    ticker_overrides: dict[str, str],
) -> tuple[str, str]:
    """Split clearing-custodian packed symbols after checking ticker overrides.

    Checks ``ticker_overrides`` prefix matches (longest first, token-boundary
    delimited, case-insensitive) before splitting a packed ``"<TICKER> <NAME>"``
    symbol when ``description`` is empty.
    """
    cleaned_symbol = _clean_inline(raw_symbol)
    cleaned_desc = _clean_inline(description)

    if cleaned_symbol and ticker_overrides:
        symbol_upper = cleaned_symbol.upper()
        ordered = sorted(
            ((_clean_inline(k), _clean_inline(v)) for k, v in ticker_overrides.items()),
            key=lambda pair: len(pair[0]),
            reverse=True,
        )
        for key, replacement in ordered:
            if not key:
                continue
            key_upper = key.upper()
            if symbol_upper == key_upper:
                return (replacement, cleaned_desc)
            if symbol_upper.startswith(key_upper + " "):
                remainder = cleaned_symbol[len(key) :].strip()
                return (replacement, cleaned_desc or remainder)

    if cleaned_symbol and not cleaned_desc and " " in cleaned_symbol:
        head, _, tail = cleaned_symbol.partition(" ")
        if tail and _LEADING_TICKER_RE.fullmatch(head):
            return (head, tail.strip())

    return (cleaned_symbol, cleaned_desc)


def _validate_mapped_commodity(value: str, *, key: str) -> str:
    candidate = _clean_inline(value).upper()
    if not _COMMODITY_RE.fullmatch(candidate):
        raise ConfigurationError(
            f"symbol_map[{key!r}] is not a valid Beancount commodity: {candidate!r}"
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
) -> tuple[list[HoldingLot], list[NormalizationWarning]]:
    """Normalize one raw holding dict into one or more truthful ``HoldingLot`` records."""
    account_key = f"{conn_id}:{account_id}"
    warnings: list[NormalizationWarning] = []

    raw_holding_id = raw_holding.get("id")
    if raw_holding_id is None:
        raw_holding_id = raw_holding.get("holding_id", "")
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
    cost_basis = zero_as_none(
        parse_decimal_strict(raw_holding.get("cost_basis"), field="cost_basis", allow_none=True)
    )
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
    raw_mv_currency = raw_holding.get("currency")
    if raw_mv_currency is None:
        raw_mv_currency = raw_holding.get("market_value_currency")
    market_value_currency = (
        _normalize_optional_currency(raw_mv_currency, field="market_value_currency")
        or norm_account_currency
    )
    explicit_cost_currency = _normalize_optional_currency(
        raw_holding.get("cost_currency"), field="cost_currency"
    )
    basis_cost_currency = explicit_cost_currency or norm_account_currency

    implied_price: Decimal | None = None
    if shares > 0 and market_value is not None:
        implied_price = (market_value / shares).quantize(_PRICE_QUANT, rounding=ROUND_HALF_UP)
    elif shares < 0:
        warnings.append(
            NormalizationWarning(
                code="SHORT_POSITION_REVIEW",
                account_key=account_key,
                detail=f"holding={holding_id or commodity} has negative share count",
            )
        )

    matched_lots = _match_verified_lots(
        conn_id=conn_id,
        account_id=account_id,
        holding_id=holding_id,
        commodity=commodity,
        parsed_symbol=parsed_symbol,
        verified_lots=verified_lots,
    )
    if matched_lots:
        lot_sum = sum((lot.shares for lot in matched_lots), Decimal("0"))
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
        results: list[HoldingLot] = []
        allocated_mv = _ZERO
        last_idx = len(matched_lots) - 1
        for idx, lot in enumerate(matched_lots):
            lot_cost_currency = _normalize_currency(lot.cost_currency, field="cost_currency")
            lot_basis_source = _resolve_verified_basis_source(lot.source)
            lot_cost_basis = (lot.shares * lot.per_unit_cost).quantize(
                _CENT, rounding=ROUND_HALF_UP
            )
            lot_mv: Decimal | None
            if len(matched_lots) == 1 and lot_sum == shares:
                lot_mv = market_value
            elif implied_price is not None:
                if idx == last_idx and lot_sum == shares and market_value is not None:
                    lot_mv = market_value - allocated_mv
                else:
                    lot_mv = (lot.shares * implied_price).quantize(_CENT, rounding=ROUND_HALF_UP)
                    allocated_mv += lot_mv
            else:
                lot_mv = None
            results.append(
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
            )
        return (results, warnings)

    if acquisition_date is not None and cost_basis is not None and shares > 0:
        unit_cost = (
            purchase_price
            if purchase_price is not None
            else (cost_basis / shares).quantize(_PRICE_QUANT, rounding=ROUND_HALF_UP)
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

    opted_in_tier2 = _account_in_set(conn_id, account_id, config.allow_estimated_avg_basis_accounts)
    if opted_in_tier2 and purchase_price is not None and purchase_price > 0 and shares > 0:
        estimated_basis = (shares * purchase_price).quantize(_CENT, rounding=ROUND_HALF_UP)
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
) -> tuple[Decimal, Decimal, list[NormalizationWarning]]:
    """Compute ``(cash_balance, total_value, warnings)`` under explicit ``balance_mode``."""
    balance = require_decimal(account_balance, "account_balance")
    epsilon = require_decimal(discrepancy_epsilon, "discrepancy_epsilon")
    if balance is None:
        raise ValueError("account_balance must be a finite Decimal, got None")
    if epsilon is None or epsilon < 0:
        raise ValueError("discrepancy_epsilon must be a non-negative finite Decimal")

    resolved_key = account_key or (
        f"{holdings[0].conn_id}:{holdings[0].account_id}" if holdings else ""
    )
    warnings: list[NormalizationWarning] = []

    mv_currencies = {h.market_value_currency for h in holdings if h.market_value is not None}
    if len(mv_currencies) > 1:
        warnings.append(
            NormalizationWarning(
                code="MIXED_HOLDING_CURRENCIES",
                account_key=resolved_key,
                detail="holdings span multiple market_value currencies",
            )
        )

    all_mv = sum((h.market_value for h in holdings if h.market_value is not None), _ZERO)
    non_sweep_mv = sum(
        (
            h.market_value
            for h in holdings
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
                        "holdings market value exceeds account balance beyond discrepancy epsilon"
                    ),
                )
            )
        residual = balance - non_sweep_mv
        cash_balance = residual if residual > _ZERO else _ZERO
        return (cash_balance, balance, warnings)

    if balance_mode == "holdings_only":
        return (_ZERO, all_mv, warnings)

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
