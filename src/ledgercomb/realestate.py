"""ToS-compliant periodic real-estate valuation updater for ``manual_assets.bean``.

Supports strictly official, licensed, or user-supplied data sources — zero scraping,
CAPTCHA evasion, or WAF bypasses:
  - ``snapshot``: local CSV or JSON valuation snapshots provided by the user.
  - ``fhfa_hpi``: official Federal Housing Finance Agency House Price Index CSV data
    (local file or HTTPS fetch from ``www.fhfa.gov`` behind the SSRF guard).
  - ``rentcast``: optional BYOT licensed RentCast AVM REST API (API key from a mode-0600
    file, capped by ``RollingQuotaGuard`` at 10 requests per 30 days by default).
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

import yaml

from ledgercomb._safe_io import (
    PinnedDir,
    build_safe_opener,
    read_bounded_response,
    read_bounded_text,
    resolve_ledger_root,
    validate_endpoint_url,
)
from ledgercomb.exceptions import ConfigurationError, MalformedImportError, UnsafeEndpointError
from ledgercomb.quota import RollingQuotaGuard
from ledgercomb.rollback_gate import atomic_validated_commit
from ledgercomb.sanitizers import (
    quote_beancount_string,
    redact_secrets,
    terminal_safe_text,
    validate_beancount_account,
    validate_currency,
    validate_iso_date,
)

ValuationProvider = Literal["snapshot", "fhfa_hpi", "rentcast"]
GainTreatment = Literal["equity", "unrealized_income"]
DirectiveStyle = Literal["pad_balance", "transaction"]

_ALLOWED_PROVIDERS: frozenset[str] = frozenset({"snapshot", "fhfa_hpi", "rentcast"})
_ALLOWED_GAIN_TREATMENTS: frozenset[str] = frozenset({"equity", "unrealized_income"})
_ALLOWED_STYLES: frozenset[str] = frozenset({"pad_balance", "transaction"})
_ALLOWED_FHFA_HOSTS: frozenset[str] = frozenset({"www.fhfa.gov", "fhfa.gov"})
_RENTCAST_AVM_URL = "https://api.rentcast.io/v1/avm/value"
_RENTCAST_HOST = "api.rentcast.io"
_DEFAULT_EQUITY_GAIN_ACCOUNT = "Equity:Valuation-Adjustments:RealEstate"
_DEFAULT_INCOME_GAIN_ACCOUNT = "Income:Unrealized:RealEstate"
_DEFAULT_MONTHLY_WINDOW_SECONDS = 2_592_000  # 30 days
_DEFAULT_RENTCAST_MONTHLY_CAP = 10
_MAX_API_KEY_BYTES = 4_096
_MAX_CONFIG_BYTES = 1_048_576
_MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
_BALANCE_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+balance\s+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)\s+(-?\d+(?:\.\d+)?)\s+([A-Z][A-Z0-9'._-]{0,23})\b",
    re.MULTILINE,
)
_QUARTER_RE = re.compile(r"^[1-4]$")


@dataclass(frozen=True, slots=True)
class PropertyValuationConfig:
    """Validated configuration entry for a single residential or rental property."""

    account: str
    label: str
    currency: str
    provider: ValuationProvider
    anchor_date: date | None = None
    anchor_value: Decimal | None = None
    geography_type: str | None = None
    geography_code: str | None = None
    address: str | None = None
    api_key_file: Path | None = None
    gain_treatment: GainTreatment = "equity"
    gain_account: str = _DEFAULT_EQUITY_GAIN_ACCOUNT
    directive_style: DirectiveStyle = "pad_balance"
    min_change_amount: Decimal = Decimal("0.00")
    min_change_pct: Decimal = Decimal("0.00")


@dataclass(frozen=True, slots=True)
class ValuationEstimate:
    """Normalized valuation estimate produced by an approved provider."""

    account: str
    as_of_date: date
    estimated_value: Decimal
    currency: str
    provider: ValuationProvider
    source_note: str


@dataclass(frozen=True, slots=True)
class ValuationUpdateResult:
    """Summary of a valuation update run (dry-run or atomic write)."""

    updated_accounts: tuple[str, ...]
    skipped_accounts: tuple[str, ...]
    estimates: tuple[ValuationEstimate, ...]
    changed: bool
    target_file: str


def _parse_positive_decimal(raw: Any, field: str) -> Decimal:
    if isinstance(raw, bool) or raw is None:
        raise ConfigurationError(f"Valuation field {field!r} must be a positive number")
    try:
        dec = Decimal(str(raw).replace(",", "").strip())
    except InvalidOperation as exc:
        raise ConfigurationError(f"Invalid decimal for {field!r}: {raw!r}") from exc
    if not dec.is_finite() or dec <= 0:
        raise ConfigurationError(f"Valuation field {field!r} must be finite and > 0")
    return dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _parse_nonneg_decimal(raw: Any, field: str) -> Decimal:
    if raw is None:
        return Decimal("0.00")
    if isinstance(raw, bool):
        raise ConfigurationError(f"Valuation field {field!r} must be non-negative")
    try:
        dec = Decimal(str(raw).replace(",", "").strip())
    except InvalidOperation as exc:
        raise ConfigurationError(f"Invalid decimal for {field!r}: {raw!r}") from exc
    if not dec.is_finite() or dec < 0:
        raise ConfigurationError(f"Valuation field {field!r} must be finite and >= 0")
    return dec


def _parse_iso_date(raw: Any, field: str) -> date:
    if isinstance(raw, date):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigurationError(f"Valuation field {field!r} must be an ISO YYYY-MM-DD date")
    try:
        return date.fromisoformat(validate_iso_date(raw.strip()))
    except ValueError as exc:
        raise ConfigurationError(f"Invalid ISO date for {field!r}: {raw!r}") from exc


def _safe_note(value: object) -> str:
    cleaned = redact_secrets(terminal_safe_text(value))
    return " ".join(cleaned.replace("\r", " ").replace("\n", " ").split())[:160]


def _redact_address(address: str | None) -> str:
    if not address:
        return "property"
    return "<redacted-address>"


def load_valuation_config(path: Path) -> tuple[PropertyValuationConfig, ...]:
    """Load and strictly validate property valuation entries via ``yaml.safe_load``."""
    raw_text = read_bounded_text(path, limit=_MAX_CONFIG_BYTES)
    data = yaml.safe_load(raw_text)
    if not isinstance(data, Mapping):
        raise ConfigurationError("Valuation config root must be a YAML mapping")
    raw_props = data.get("properties")
    if not isinstance(raw_props, list) or not raw_props:
        raise ConfigurationError("Valuation config must define a non-empty 'properties' list")

    configs: list[PropertyValuationConfig] = []
    seen_accounts: set[str] = set()
    for idx, item in enumerate(raw_props):
        if not isinstance(item, Mapping):
            raise ConfigurationError(f"properties[{idx}] must be a mapping")
        acct = validate_beancount_account(str(item.get("account", "")).strip())
        if acct in seen_accounts:
            raise ConfigurationError(f"Duplicate property account in config: {acct}")
        seen_accounts.add(acct)
        label = _safe_note(item.get("label") or acct.rsplit(":", 1)[-1])
        currency = validate_currency(str(item.get("currency") or "USD").strip().upper())

        provider_raw = str(item.get("provider") or "snapshot").strip().lower()
        if provider_raw not in _ALLOWED_PROVIDERS:
            raise ConfigurationError(
                f"Unsupported provider {provider_raw!r} for {acct}; "
                f"allowed: {sorted(_ALLOWED_PROVIDERS)}"
            )
        provider: ValuationProvider = (
            "snapshot"
            if provider_raw == "snapshot"
            else ("fhfa_hpi" if provider_raw == "fhfa_hpi" else "rentcast")
        )

        gain_raw = str(item.get("gain_treatment") or "equity").strip().lower()
        if gain_raw not in _ALLOWED_GAIN_TREATMENTS:
            raise ConfigurationError(f"Invalid gain_treatment {gain_raw!r} for {acct}")
        gain_treatment: GainTreatment = "equity" if gain_raw == "equity" else "unrealized_income"
        default_gain_acct = (
            _DEFAULT_EQUITY_GAIN_ACCOUNT
            if gain_treatment == "equity"
            else _DEFAULT_INCOME_GAIN_ACCOUNT
        )
        gain_account = validate_beancount_account(
            str(item.get("gain_account") or default_gain_acct).strip()
        )

        style_raw = str(item.get("directive_style") or "pad_balance").strip().lower()
        if style_raw not in _ALLOWED_STYLES:
            raise ConfigurationError(f"Invalid directive_style {style_raw!r} for {acct}")
        style: DirectiveStyle = "pad_balance" if style_raw == "pad_balance" else "transaction"

        anchor_date = (
            _parse_iso_date(item["anchor_date"], f"properties[{idx}].anchor_date")
            if item.get("anchor_date") is not None
            else None
        )
        anchor_value = (
            _parse_positive_decimal(item["anchor_value"], f"properties[{idx}].anchor_value")
            if item.get("anchor_value") is not None
            else None
        )
        geo_type = (
            str(item["geography_type"]).strip().lower() if item.get("geography_type") else None
        )
        geo_code = str(item["geography_code"]).strip() if item.get("geography_code") else None
        address = str(item["address"]).strip() if item.get("address") else None
        api_key_file = (
            Path(str(item["api_key_file"])).expanduser() if item.get("api_key_file") else None
        )

        if provider == "fhfa_hpi":
            if anchor_date is None or anchor_value is None or not geo_type or not geo_code:
                raise ConfigurationError(
                    f"fhfa_hpi provider for {acct} requires anchor_date, anchor_value, "
                    "geography_type, and geography_code"
                )
        if provider == "rentcast" and (not address or api_key_file is None):
            raise ConfigurationError(
                f"rentcast provider for {acct} requires address and api_key_file"
            )

        configs.append(
            PropertyValuationConfig(
                account=acct,
                label=label,
                currency=currency,
                provider=provider,
                anchor_date=anchor_date,
                anchor_value=anchor_value,
                geography_type=geo_type,
                geography_code=geo_code,
                address=address,
                api_key_file=api_key_file,
                gain_treatment=gain_treatment,
                gain_account=gain_account,
                directive_style=style,
                min_change_amount=_parse_nonneg_decimal(
                    item.get("min_change_amount"), f"properties[{idx}].min_change_amount"
                ),
                min_change_pct=_parse_nonneg_decimal(
                    item.get("min_change_pct"), f"properties[{idx}].min_change_pct"
                ),
            )
        )
    return tuple(configs)


def load_snapshot_estimates(snapshot_path: Path) -> dict[str, ValuationEstimate]:
    """Load user-supplied JSON or CSV valuation snapshots."""
    text = read_bounded_text(snapshot_path, limit=_MAX_SNAPSHOT_BYTES)
    results: dict[str, ValuationEstimate] = {}
    if snapshot_path.suffix.lower() == ".json":
        payload = json.loads(text)
        rows = payload.get("valuations") if isinstance(payload, Mapping) else payload
        if not isinstance(rows, list):
            raise MalformedImportError(
                "JSON valuation snapshot must be a list or {'valuations': [...]}"
            )
        for idx, row in enumerate(rows):
            if not isinstance(row, Mapping):
                raise MalformedImportError(f"Snapshot row {idx} must be an object")
            acct = validate_beancount_account(str(row.get("account", "")).strip())
            results[acct] = ValuationEstimate(
                account=acct,
                as_of_date=_parse_iso_date(row.get("as_of_date"), f"valuations[{idx}].as_of_date"),
                estimated_value=_parse_positive_decimal(
                    row.get("estimated_value"), f"valuations[{idx}].estimated_value"
                ),
                currency=validate_currency(str(row.get("currency") or "USD").strip().upper()),
                provider="snapshot",
                source_note=_safe_note(row.get("source_note") or "user snapshot"),
            )
        return results

    reader = csv.DictReader(io.StringIO(text))
    required_cols = {"account", "as_of_date", "estimated_value"}
    if reader.fieldnames is None or not required_cols.issubset(set(reader.fieldnames)):
        raise MalformedImportError(
            "CSV valuation snapshot requires header columns: account, as_of_date, estimated_value"
        )
    for idx, row in enumerate(reader):
        acct = validate_beancount_account((row.get("account") or "").strip())
        results[acct] = ValuationEstimate(
            account=acct,
            as_of_date=_parse_iso_date(row.get("as_of_date"), f"csv[{idx}].as_of_date"),
            estimated_value=_parse_positive_decimal(
                row.get("estimated_value"), f"csv[{idx}].estimated_value"
            ),
            currency=validate_currency((row.get("currency") or "USD").strip().upper()),
            provider="snapshot",
            source_note=_safe_note(row.get("source_note") or "user CSV snapshot"),
        )
    return results


def _date_to_year_quarter(day: date) -> tuple[int, int]:
    return (day.year, ((day.month - 1) // 3) + 1)


def _quarter_end_date(year: int, quarter: int) -> date:
    if quarter == 1:
        return date(year, 3, 31)
    if quarter == 2:
        return date(year, 6, 30)
    if quarter == 3:
        return date(year, 9, 30)
    return date(year, 12, 31)


def parse_fhfa_hpi_csv(csv_text: str) -> dict[tuple[str, str], dict[tuple[int, int], Decimal]]:
    """Parse FHFA House Price Index CSV rows into ``{(geo_type, geo_code): {(yr, qtr): idx}}``."""
    reader = csv.DictReader(io.StringIO(csv_text))
    required = {"hpi_type", "place_id", "yr", "period", "index_nsa"}
    if reader.fieldnames is None:
        raise MalformedImportError("FHFA HPI CSV is missing a header row")
    cols = {c.strip().lower() for c in reader.fieldnames if c}
    if not required.issubset(cols):
        raise MalformedImportError(
            "FHFA HPI CSV requires columns: hpi_type, place_id, yr, period, index_nsa"
        )
    # Optional filter column 'level' identifies usa/state/msa.
    series: dict[tuple[str, str], dict[tuple[int, int], Decimal]] = {}
    for row in reader:
        norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        raw_index = norm.get("index_nsa") or ""
        if not raw_index:
            continue
        level = (norm.get("level") or norm.get("hpi_type") or "").lower()
        if "usa" in level or "national" in level:
            geo_type = "usa"
        elif "state" in level:
            geo_type = "state"
        elif "msa" in level or "metro" in level:
            geo_type = "msa"
        else:
            geo_type = level or "unknown"
        place_id = norm.get("place_id") or ""
        period_str = norm.get("period") or ""
        yr_str = norm.get("yr") or ""
        if not place_id or not yr_str.isdigit() or not _QUARTER_RE.fullmatch(period_str):
            continue
        try:
            idx_val = Decimal(raw_index)
        except InvalidOperation:
            continue
        if not idx_val.is_finite() or idx_val <= 0:
            continue
        key = (geo_type, place_id.upper())
        series.setdefault(key, {})[(int(yr_str), int(period_str))] = idx_val
    return series


def fetch_fhfa_hpi_csv(
    url: str,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
) -> str:
    """Fetch official FHFA HPI CSV strictly from ``fhfa.gov`` over validated HTTPS."""
    validate_endpoint_url(url)
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_FHFA_HOSTS:
        raise UnsafeEndpointError(f"Refusing non-FHFA HPI host: {host!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "LedgerComb-HPI/0.2"})  # noqa: S310
    active_opener = opener or build_safe_opener()
    with active_opener.open(req, timeout=timeout) as resp:  # noqa: S310
        body = read_bounded_response(resp, limit=_MAX_SNAPSHOT_BYTES)
    return body.decode("utf-8", errors="replace")


def estimate_from_fhfa_hpi(
    prop: PropertyValuationConfig,
    hpi_series: Mapping[tuple[str, str], Mapping[tuple[int, int], Decimal]],
) -> ValuationEstimate:
    """Compute an estimated property value from an anchor value and FHFA HPI series."""
    if (
        prop.anchor_date is None
        or prop.anchor_value is None
        or not prop.geography_type
        or not prop.geography_code
    ):
        raise ConfigurationError(f"Incomplete FHFA HPI configuration for {prop.account}")
    key = (prop.geography_type.lower(), prop.geography_code.upper())
    points = hpi_series.get(key)
    if not points:
        raise MalformedImportError(f"No FHFA HPI series found for geography {key!r}")
    anchor_yq = _date_to_year_quarter(prop.anchor_date)
    anchor_idx = points.get(anchor_yq)
    if anchor_idx is None:
        # Pick the closest earlier available quarter.
        earlier = sorted(yq for yq in points if yq <= anchor_yq)
        if not earlier:
            raise MalformedImportError(f"No FHFA HPI point on or before {anchor_yq} for {key!r}")
        anchor_yq = earlier[-1]
        anchor_idx = points[anchor_yq]
    latest_yq = max(points)
    latest_idx = points[latest_yq]
    estimated = (prop.anchor_value * (latest_idx / anchor_idx)).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_UP
    )
    as_of = _quarter_end_date(latest_yq[0], latest_yq[1])
    return ValuationEstimate(
        account=prop.account,
        as_of_date=as_of,
        estimated_value=estimated,
        currency=prop.currency,
        provider="fhfa_hpi",
        source_note=(
            f"FHFA HPI {key[0]}:{key[1]} "
            f"{anchor_yq[0]}Q{anchor_yq[1]}->{latest_yq[0]}Q{latest_yq[1]}"
        ),
    )


def fetch_rentcast_estimate(
    prop: PropertyValuationConfig,
    quota_guard: RollingQuotaGuard,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
    as_of_date: date | None = None,
) -> ValuationEstimate:
    """Fetch a BYOT licensed RentCast AVM estimate behind quota and SSRF guards."""
    if not prop.address or prop.api_key_file is None:
        raise ConfigurationError(
            f"rentcast provider requires address and api_key_file for {prop.account}"
        )
    try:
        key_st = os.lstat(prop.api_key_file)
    except OSError as exc:
        raise ConfigurationError(f"Cannot inspect RentCast API key file: {exc}") from exc
    if (
        stat.S_ISLNK(key_st.st_mode)
        or not stat.S_ISREG(key_st.st_mode)
        or (key_st.st_mode & 0o077) != 0
    ):
        raise ConfigurationError("RentCast API key file must be a regular mode-0600 file")
    api_key = read_bounded_text(prop.api_key_file, limit=_MAX_API_KEY_BYTES).strip()
    if not api_key:
        raise ConfigurationError("RentCast API key file is empty")
    validate_endpoint_url(_RENTCAST_AVM_URL)
    parsed = urllib.parse.urlsplit(_RENTCAST_AVM_URL)
    if (parsed.hostname or "").lower() != _RENTCAST_HOST:
        raise UnsafeEndpointError("Unexpected RentCast endpoint host")

    quota_guard.reserve_slot()
    query = urllib.parse.urlencode({"address": prop.address})
    req = urllib.request.Request(  # noqa: S310
        f"{_RENTCAST_AVM_URL}?{query}",
        headers={
            "Accept": "application/json",
            "X-Api-Key": api_key,
            "User-Agent": "LedgerComb-AVM/0.2",
        },
    )
    active_opener = opener or build_safe_opener()
    try:
        with active_opener.open(req, timeout=timeout) as resp:  # noqa: S310
            raw = read_bounded_response(resp, limit=262_144)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            quota_guard.trip_circuit_breaker("RENTCAST_HTTP_429")
        safe_addr = _redact_address(prop.address)
        raise MalformedImportError(
            f"RentCast AVM request failed for {safe_addr}: HTTP {exc.code}"
        ) from exc
    except urllib.error.URLError as exc:
        safe_addr = _redact_address(prop.address)
        raise MalformedImportError(
            f"RentCast AVM request failed for {safe_addr}: {redact_secrets(str(exc.reason))}"
        ) from exc

    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, Mapping) or payload.get("price") is None:
        raise MalformedImportError(
            f"RentCast AVM response missing price for {_redact_address(prop.address)}"
        )
    est_val = _parse_positive_decimal(payload["price"], "rentcast.price")
    fallback_date = as_of_date or date.today()
    as_of_raw = payload.get("asOfDate") or payload.get("valuationDate")
    if isinstance(as_of_raw, str) and len(as_of_raw) >= 10:
        try:
            as_of = date.fromisoformat(as_of_raw[:10])
        except ValueError:
            as_of = fallback_date
    else:
        as_of = fallback_date
    return ValuationEstimate(
        account=prop.account,
        as_of_date=as_of,
        estimated_value=est_val,
        currency=prop.currency,
        provider="rentcast",
        source_note="RentCast licensed AVM API",
    )


def _extract_latest_balances(text: str) -> dict[tuple[str, str], tuple[date, Decimal]]:
    latest: dict[tuple[str, str], tuple[date, Decimal]] = {}
    for m in _BALANCE_LINE_RE.finditer(text):
        bdate = date.fromisoformat(m.group(1))
        acct = m.group(2)
        amt = Decimal(m.group(3))
        currency = m.group(4)
        key = (acct, currency)
        prev = latest.get(key)
        if prev is None or bdate >= prev[0]:
            latest[key] = (bdate, amt)
    return latest


def _should_skip_update(
    prop: PropertyValuationConfig,
    est: ValuationEstimate,
    latest_balance: tuple[date, Decimal] | None,
) -> bool:
    if latest_balance is None:
        return False
    prev_date, prev_val = latest_balance
    if est.as_of_date < prev_date:
        return True
    diff = abs(est.estimated_value - prev_val)
    if diff == 0:
        return True
    if prop.min_change_amount > 0 and diff < prop.min_change_amount:
        return True
    if prop.min_change_pct > 0 and prev_val > 0:
        pct = (diff / prev_val) * Decimal("100")
        if pct < prop.min_change_pct:
            return True
    return False


def _render_valuation_block(
    prop: PropertyValuationConfig,
    est: ValuationEstimate,
    latest_balance: tuple[date, Decimal] | None,
) -> str:
    safe_acct = validate_beancount_account(prop.account)
    safe_gain = validate_beancount_account(prop.gain_account)
    safe_curr = validate_currency(est.currency)
    assert_date = validate_iso_date((est.as_of_date + timedelta(days=1)).isoformat())
    val_date = validate_iso_date(est.as_of_date.isoformat())
    note = _safe_note(f"{prop.label} valuation ({est.provider}: {est.source_note})")
    key = f"valuation:{safe_acct}:{val_date}"

    if prop.directive_style == "transaction" and latest_balance is not None:
        delta = (est.estimated_value - latest_balance[1]).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        return "\n".join(
            [
                f"; {note}",
                f'{val_date} * "Valuation Adjustment" {quote_beancount_string(note)}',
                f"  ledgercomb_key: {quote_beancount_string(key)}",
                f"  {safe_acct} {delta:.2f} {safe_curr}",
                f"  {safe_gain} {-delta:.2f} {safe_curr}",
                f"{assert_date} balance {safe_acct} {est.estimated_value:.2f} {safe_curr}",
            ]
        )

    return "\n".join(
        [
            f"; {note}",
            f"{val_date} pad {safe_acct} {safe_gain}",
            f"{assert_date} balance {safe_acct} {est.estimated_value:.2f} {safe_curr}",
        ]
    )


def apply_valuation_updates(
    ledger_dir: Path,
    configs: Sequence[PropertyValuationConfig],
    estimates: Mapping[str, ValuationEstimate],
    *,
    target_file: str = "manual_assets.bean",
    entry_file: str = "main.bean",
    dry_run: bool = True,
    validate_with_bean_check: bool = False,
    allow_beancount_plugins: bool = False,
) -> ValuationUpdateResult:
    """Append dated valuation updates non-destructively behind the rollback gate."""
    root = resolve_ledger_root(ledger_dir)
    if (
        "/" in target_file
        or "\\" in target_file
        or ".." in target_file
        or not target_file.endswith(".bean")
    ):
        raise ConfigurationError(f"Invalid target_file name: {target_file!r}")
    target_path = root / target_file
    existing_text = read_bounded_text(target_path) if target_path.is_file() else ""
    latest_balances = _extract_latest_balances(existing_text)

    blocks: list[str] = []
    updated: list[str] = []
    skipped: list[str] = []
    applied_estimates: list[ValuationEstimate] = []
    for prop in configs:
        est = estimates.get(prop.account)
        if est is None:
            skipped.append(prop.account)
            continue
        latest_bal = latest_balances.get((prop.account, est.currency))
        if _should_skip_update(prop, est, latest_bal):
            skipped.append(prop.account)
            continue
        blocks.append(_render_valuation_block(prop, est, latest_bal))
        updated.append(prop.account)
        applied_estimates.append(est)

    if not blocks:
        return ValuationUpdateResult(
            updated_accounts=(),
            skipped_accounts=tuple(skipped),
            estimates=(),
            changed=False,
            target_file=target_file,
        )

    sep = (
        ""
        if not existing_text
        else (
            "\n"
            if existing_text.endswith("\n\n")
            else ("\n\n" if not existing_text.endswith("\n") else "\n")
        )
    )
    new_text = f"{existing_text}{sep}" + "\n\n".join(blocks) + "\n"
    new_bytes = new_text.encode("utf-8")

    if not dry_run:
        if validate_with_bean_check:
            atomic_validated_commit(
                root,
                {target_file: new_bytes},
                entry_filename=entry_file,
                validate_with_bean_check=True,
                allow_beancount_plugins=allow_beancount_plugins,
            )
        else:
            with PinnedDir(root, create=True) as pdir:
                pdir.write_atomic_bytes(target_file, new_bytes, mode=0o600)

    return ValuationUpdateResult(
        updated_accounts=tuple(updated),
        skipped_accounts=tuple(skipped),
        estimates=tuple(applied_estimates),
        changed=True,
        target_file=target_file,
    )


def default_rentcast_quota_guard(state_path: Path) -> RollingQuotaGuard:
    """Create a 30-day rolling quota guard protecting RentCast free-tier limits."""
    return RollingQuotaGuard(
        state_path,
        cap=_DEFAULT_RENTCAST_MONTHLY_CAP,
        window_seconds=_DEFAULT_MONTHLY_WINDOW_SECONDS,
    )


__all__ = [
    "DirectiveStyle",
    "GainTreatment",
    "PropertyValuationConfig",
    "ValuationEstimate",
    "ValuationProvider",
    "ValuationUpdateResult",
    "apply_valuation_updates",
    "default_rentcast_quota_guard",
    "estimate_from_fhfa_hpi",
    "fetch_fhfa_hpi_csv",
    "fetch_rentcast_estimate",
    "load_snapshot_estimates",
    "load_valuation_config",
    "parse_fhfa_hpi_csv",
]
