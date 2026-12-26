"""Decimal-exact canonical data models for LedgerComb."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from typing import Literal

BalanceMode = Literal["cash_only", "total_value", "holdings_only"]
UnitType = Literal["cash", "share", "total"]
TxStatus = Literal["posted", "pending"]
LotTier = Literal[1, 2, 3]
BasisSource = Literal[
    "verified_lot",
    "csv_lot_overlay",
    "aggregate_cost_basis",
    "estimated_avg_purchase_price",
    "none",
]

_VALID_BALANCE_MODES: frozenset[str] = frozenset({"cash_only", "total_value", "holdings_only"})
_VALID_UNIT_TYPES: frozenset[str] = frozenset({"cash", "share", "total"})
_VALID_TX_STATUSES: frozenset[str] = frozenset({"posted", "pending"})
_VALID_LOT_TIERS: frozenset[int] = frozenset({1, 2, 3})
_VALID_BASIS_SOURCES: frozenset[str] = frozenset(
    {
        "verified_lot",
        "csv_lot_overlay",
        "aggregate_cost_basis",
        "estimated_avg_purchase_price",
        "none",
    }
)


def require_decimal(value: Decimal | None, field: str) -> Decimal | None:
    """Validate that an optional numeric field is a finite ``Decimal`` or ``None``.

    Rejects ``bool``, ``float``, non-``Decimal`` objects, ``NaN``, ``sNaN``,
    ``Infinity``, and ``-Infinity``.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, Decimal):
        raise ValueError(f"{field} must be a Decimal or None, got {type(value).__name__}")
    if not value.is_finite():
        raise ValueError(f"{field} must be a finite Decimal, got {value!r}")
    return value


def _require_non_null_decimal(value: Decimal, field: str) -> None:
    if require_decimal(value, field) is None:
        raise ValueError(f"{field} must be a finite Decimal, got None")


@dataclass(frozen=True, slots=True)
class Connection:
    """One authenticated institution login from an upstream source."""

    source: str
    conn_id: str
    institution: str
    status: str = "ok"
    error_codes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CanonicalAccount:
    """Normalized Decimal-exact account record."""

    source: str
    conn_id: str
    id: str
    name: str
    institution: str
    account_type: str
    currency: str
    balance_mode: BalanceMode
    cash_balance: Decimal
    total_value: Decimal
    available_balance: Decimal | None = None
    balance_date: date | None = None
    quarantined_empty_holdings: bool = False

    def __post_init__(self) -> None:
        if self.balance_mode not in _VALID_BALANCE_MODES:
            raise ValueError(f"Invalid balance_mode: {self.balance_mode!r}")
        _require_non_null_decimal(self.cash_balance, "cash_balance")
        _require_non_null_decimal(self.total_value, "total_value")
        require_decimal(self.available_balance, "available_balance")

    @property
    def compound_key(self) -> tuple[str, str, str]:
        """Return globally unique ``(source, conn_id, id)`` account key."""
        return (self.source, self.conn_id, self.id)


@dataclass(frozen=True, slots=True)
class BalanceSnapshot:
    """Dated balance assertion record."""

    source: str
    conn_id: str
    account_id: str
    as_of_date: date
    balance: Decimal
    currency: str
    unit_type: UnitType

    def __post_init__(self) -> None:
        _require_non_null_decimal(self.balance, "balance")
        if self.unit_type not in _VALID_UNIT_TYPES:
            raise ValueError(f"Invalid unit_type: {self.unit_type!r}")


@dataclass(frozen=True, slots=True)
class CanonicalTransaction:
    """Normalized Decimal-exact transaction record."""

    source: str
    conn_id: str
    tx_id: str
    account_id: str
    posted_date: date | None
    transacted_date: date
    amount: Decimal
    currency: str
    status: TxStatus
    payee: str
    memo: str
    raw_description: str
    pending_ref: str | None = None

    def __post_init__(self) -> None:
        _require_non_null_decimal(self.amount, "amount")
        if self.status not in _VALID_TX_STATUSES:
            raise ValueError(f"Invalid status: {self.status!r}")

    @property
    def compound_key(self) -> tuple[str, str, str, str]:
        """Return globally unique ``(source, conn_id, account_id, tx_id)`` key."""
        return (self.source, self.conn_id, self.account_id, self.tx_id)


@dataclass(frozen=True, slots=True)
class HoldingLot:
    """Normalized investment position with explicit Truthful Lot Tier metadata."""

    source: str
    conn_id: str
    account_id: str
    holding_id: str
    commodity: str
    raw_symbol: str
    description: str
    shares: Decimal
    cost_basis: Decimal | None
    purchase_price: Decimal | None
    market_value: Decimal | None
    market_value_currency: str
    cost_currency: str | None
    fx_rate: Decimal | None
    implied_price: Decimal | None
    lot_tier: LotTier
    basis_source: BasisSource
    as_of_date: date
    acquisition_date: date | None = None

    def __post_init__(self) -> None:
        _require_non_null_decimal(self.shares, "shares")
        require_decimal(self.cost_basis, "cost_basis")
        require_decimal(self.purchase_price, "purchase_price")
        require_decimal(self.market_value, "market_value")
        require_decimal(self.fx_rate, "fx_rate")
        require_decimal(self.implied_price, "implied_price")
        if isinstance(self.lot_tier, bool) or self.lot_tier not in _VALID_LOT_TIERS:
            raise ValueError(f"Invalid lot_tier: {self.lot_tier!r}")
        if self.basis_source not in _VALID_BASIS_SOURCES:
            raise ValueError(f"Invalid basis_source: {self.basis_source!r}")
        if self.lot_tier == 1:
            if self.acquisition_date is None:
                raise ValueError("lot_tier=1 requires acquisition_date")
            if self.basis_source not in ("verified_lot", "csv_lot_overlay"):
                raise ValueError(
                    "lot_tier=1 requires basis_source in ('verified_lot', 'csv_lot_overlay'), "
                    f"got {self.basis_source!r}"
                )
            if self.cost_basis is None or self.cost_basis <= 0:
                raise ValueError("lot_tier=1 requires positive cost_basis")
            if not self.cost_currency:
                raise ValueError("lot_tier=1 requires cost_currency")
            if self.shares <= 0:
                raise ValueError("lot_tier=1 requires positive shares")
        elif self.lot_tier == 2:
            if self.basis_source != "estimated_avg_purchase_price":
                raise ValueError(
                    "lot_tier=2 requires basis_source='estimated_avg_purchase_price', "
                    f"got {self.basis_source!r}"
                )
            if self.cost_basis is None or self.cost_basis <= 0:
                raise ValueError("lot_tier=2 requires positive cost_basis")
            if self.purchase_price is None or self.purchase_price <= 0:
                raise ValueError("lot_tier=2 requires positive purchase_price")
            if not self.cost_currency:
                raise ValueError("lot_tier=2 requires cost_currency")
            if self.shares <= 0:
                raise ValueError("lot_tier=2 requires positive shares")
        else:
            if self.basis_source not in ("aggregate_cost_basis", "none"):
                raise ValueError(
                    "lot_tier=3 requires basis_source in ('aggregate_cost_basis', 'none'), "
                    f"got {self.basis_source!r}"
                )
            if self.acquisition_date is not None:
                raise ValueError("lot_tier=3 requires acquisition_date to be None")


@dataclass(frozen=True, slots=True)
class VerifiedLotInput:
    """Verified per-lot input (e.g., from a brokerage CSV lot overlay)."""

    account_id: str
    holding_id_or_symbol: str
    acquisition_date: date
    shares: Decimal
    per_unit_cost: Decimal
    cost_currency: str
    source: str = "csv_lot_overlay"
    conn_id: str | None = None

    def __post_init__(self) -> None:
        _require_non_null_decimal(self.shares, "shares")
        _require_non_null_decimal(self.per_unit_cost, "per_unit_cost")
        if self.shares <= 0:
            raise ValueError(f"shares must be positive, got {self.shares!r}")
        if self.per_unit_cost <= 0:
            raise ValueError(f"per_unit_cost must be positive, got {self.per_unit_cost!r}")


@dataclass(frozen=True, slots=True)
class NormalizationWarning:
    """Structured warning produced during normalization."""

    code: str
    account_key: str
    detail: str


@dataclass(frozen=True, slots=True)
class NormalizedDataset:
    """Immutable bundle of normalized records emitted by connectors and enrichers."""

    connections: tuple[Connection, ...]
    accounts: tuple[CanonicalAccount, ...]
    snapshots: tuple[BalanceSnapshot, ...]
    transactions: tuple[CanonicalTransaction, ...]
    holdings: tuple[HoldingLot, ...]
    warnings: tuple[NormalizationWarning, ...]


__all__ = [
    "BalanceMode",
    "BalanceSnapshot",
    "BasisSource",
    "CanonicalAccount",
    "CanonicalTransaction",
    "Connection",
    "HoldingLot",
    "LotTier",
    "NormalizationWarning",
    "NormalizedDataset",
    "TxStatus",
    "UnitType",
    "VerifiedLotInput",
    "require_decimal",
]
