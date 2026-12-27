"""Experimental Lunch Flow REST API connector for global multi-currency accounts."""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ledgercomb import __version__
from ledgercomb._safe_io import (
    PinnedDir,
    build_safe_opener,
    max_document_bytes,
    read_bounded_response,
    read_bounded_text,
    redact_url,
    validate_endpoint_url,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    MalformedImportError,
    RateLimitCircuitOpenError,
    UnsafeEndpointError,
)
from ledgercomb.models import (
    BalanceMode,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
    TxStatus,
    UnitType,
    VerifiedLotInput,
)
from ledgercomb.normalizer import (
    _INVESTMENT_ACCOUNT_TYPES,
    NormalizerConfig,
    compute_account_total,
    normalize_holding,
    parse_decimal_strict,
    should_quarantine_empty_holdings,
)
from ledgercomb.quota import RollingQuotaGuard
from ledgercomb.sanitizers import (
    clean_text,
    redact_secrets,
    terminal_safe_text,
    validate_currency,
)

DEFAULT_LUNCHFLOW_BASE_URL = "https://lunchflow.app/api/v1"
DEFAULT_USER_AGENT = f"LedgerComb/{__version__}"
_ALLOWED_LUNCHFLOW_HOSTS = frozenset({"lunchflow.app", "www.lunchflow.app"})
_CONSENT_EXPIRY_WARN_DAYS = 7
_REAUTH_STATUSES = frozenset(
    {"reauth_required", "expired", "consent_expired", "disconnected", "error"}
)
_HOLDINGS_OPTIONAL_HTTP_CODES = frozenset({400, 404, 501})
_MAX_API_KEY_BYTES = 4096
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


@dataclass
class _ConnectionMeta:
    conn_id: str
    institution: str
    status: str = "ok"
    error_codes: list[str] = field(default_factory=list)


def _slugify(value: str) -> str:
    slug = _SLUG_NON_ALNUM_RE.sub("-", value.lower()).strip("-")
    return slug or "lunchflow"


def _scrub(text: str, api_key: str) -> str:
    cleaned = redact_secrets(terminal_safe_text(text))
    if api_key:
        cleaned = cleaned.replace(api_key, "<REDACTED>")
    return cleaned


def _close_http_error(exc: urllib.error.HTTPError) -> None:
    if exc.fp is not None:
        with contextlib.suppress(OSError):
            exc.fp.close()
    with contextlib.suppress(OSError):
        exc.close()


def _read_api_key_file(path: Path) -> str:
    raw_path = str(path)
    if not raw_path or "\x00" in raw_path or ".." in path.parts or not path.name:
        raise ConfigurationError(f"Unsafe Lunch Flow API key file path: {path!r}")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ConfigurationError(f"Lunch Flow API key file is not accessible: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ConfigurationError(
            f"Lunch Flow API key file must be a regular non-symlink file: {path}"
        )
    if (st.st_mode & 0o077) != 0:
        raise ConfigurationError(
            f"Lunch Flow API key file permissions must not allow group/other access: {path}"
        )
    try:
        raw_text = read_bounded_text(path, limit=_MAX_API_KEY_BYTES)
    except InputLimitError as exc:
        raise ConfigurationError(
            f"Lunch Flow API key file exceeds {_MAX_API_KEY_BYTES} bytes: {path}"
        ) from exc
    if "\ufffd" in raw_text:
        raise ConfigurationError(f"Lunch Flow API key file is not valid UTF-8: {path}")
    api_key = raw_text.strip()
    if not api_key:
        raise ConfigurationError(f"Lunch Flow API key file must not be empty: {path}")
    if any(ch in api_key for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"Lunch Flow API key contains invalid control chars: {path}")
    return api_key


def _validate_lunchflow_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise UnsafeEndpointError("Lunch Flow base URL must be a non-empty HTTPS URL")
    candidate = url.strip()
    validate_endpoint_url(candidate)
    parsed = urllib.parse.urlsplit(candidate)
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if hostname not in _ALLOWED_LUNCHFLOW_HOSTS:
        raise UnsafeEndpointError(f"Refusing non-Lunch Flow endpoint host: {redact_url(candidate)}")
    if parsed.query or parsed.fragment:
        raise UnsafeEndpointError(
            f"Lunch Flow base URL must not contain query or fragment: {redact_url(candidate)}"
        )
    return candidate.rstrip("/")


def _decode_json_value(raw_bytes: bytes, *, context: str, api_key: str) -> Any:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedImportError(_scrub(f"{context} is not valid UTF-8", api_key)) from None
    try:
        return json.loads(text, parse_float=Decimal)
    except json.JSONDecodeError as exc:
        raise MalformedImportError(
            _scrub(f"{context} is not valid JSON: {exc.msg}", api_key)
        ) from None


def _get_json(
    url: str,
    *,
    api_key: str,
    quota_guard: RollingQuotaGuard,
    http_opener: urllib.request.OpenerDirector,
    timeout: float,
    context: str,
    allow_http_codes: frozenset[int] = frozenset(),
) -> Any | None:
    req = urllib.request.Request(  # noqa: S310 - validated HTTPS URL via build_safe_opener
        url,
        headers={
            "Accept": "application/json",
            "x-api-key": api_key,
            "User-Agent": DEFAULT_USER_AGENT,
        },
        method="GET",
    )
    quota_guard.reserve_slot()
    try:
        with http_opener.open(req, timeout=timeout) as resp:
            raw_bytes = read_bounded_response(resp)
    except urllib.error.HTTPError as exc:
        status = exc.code
        reason = str(exc.reason or "")
        _close_http_error(exc)
        if status == 429:
            quota_guard.trip_circuit_breaker("LUNCHFLOW_HTTP_429")
            raise RateLimitCircuitOpenError(
                _scrub(
                    f"Lunch Flow HTTP 429 rate limit at {redact_url(url)}: {reason}".rstrip(": "),
                    api_key,
                )
            ) from None
        if status in allow_http_codes:
            return None
        detail = _scrub(f"Lunch Flow HTTP {status} at {redact_url(url)}: {reason}", api_key)
        raise MalformedImportError(detail.rstrip(": ")) from None
    except (urllib.error.URLError, OSError) as exc:
        detail = _scrub(f"Lunch Flow request failed at {redact_url(url)}: {exc}", api_key)
        raise MalformedImportError(detail) from None
    return _decode_json_value(raw_bytes, context=context, api_key=api_key)


def _unwrap_list_response(data: Any, *, key: str, context: str, api_key: str) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, Mapping) and isinstance(data.get(key), list):
        return list(data[key])
    raise MalformedImportError(_scrub(f"{context} must be a list or '{key}' object", api_key))


def fetch_lunchflow(
    api_key_file: Path,
    quota_guard: RollingQuotaGuard,
    *,
    base_url: str = DEFAULT_LUNCHFLOW_BASE_URL,
    include_holdings: bool = True,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
) -> tuple[bytes, dict[str, Any]]:
    """Fetch Lunch Flow accounts, balances, transactions, and optional investment holdings."""
    api_key = _read_api_key_file(api_key_file)
    base = _validate_lunchflow_url(base_url)
    http_opener = opener if opener is not None else build_safe_opener()

    accounts_raw = _get_json(
        f"{base}/accounts",
        api_key=api_key,
        quota_guard=quota_guard,
        http_opener=http_opener,
        timeout=timeout,
        context="Lunch Flow accounts response",
    )
    accounts = _unwrap_list_response(
        accounts_raw,
        key="accounts",
        context="Lunch Flow accounts response",
        api_key=api_key,
    )

    balances: dict[str, Any] = {}
    transactions: dict[str, list[Any]] = {}
    holdings: dict[str, list[Any]] = {}

    for raw_acct in accounts:
        if not isinstance(raw_acct, Mapping):
            continue
        raw_id = raw_acct.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            continue
        acct_id = raw_id.strip()
        qid = urllib.parse.quote(acct_id, safe="")

        bal_data = _get_json(
            f"{base}/accounts/{qid}/balance",
            api_key=api_key,
            quota_guard=quota_guard,
            http_opener=http_opener,
            timeout=timeout,
            context=f"Lunch Flow balance response for {acct_id}",
        )
        if not isinstance(bal_data, Mapping):
            raise MalformedImportError(
                _scrub(f"Lunch Flow balance response for {acct_id} must be an object", api_key)
            )
        balances[acct_id] = dict(bal_data)

        tx_data = _get_json(
            f"{base}/accounts/{qid}/transactions?include_pending=true",
            api_key=api_key,
            quota_guard=quota_guard,
            http_opener=http_opener,
            timeout=timeout,
            context=f"Lunch Flow transactions response for {acct_id}",
        )
        transactions[acct_id] = _unwrap_list_response(
            tx_data,
            key="transactions",
            context=f"Lunch Flow transactions response for {acct_id}",
            api_key=api_key,
        )

        acct_type = clean_text(
            raw_acct.get("type") or raw_acct.get("account_type") or raw_acct.get("subtype")
        ).lower()
        if include_holdings and acct_type in _INVESTMENT_ACCOUNT_TYPES:
            hold_data = _get_json(
                f"{base}/accounts/{qid}/holdings",
                api_key=api_key,
                quota_guard=quota_guard,
                http_opener=http_opener,
                timeout=timeout,
                context=f"Lunch Flow holdings response for {acct_id}",
                allow_http_codes=_HOLDINGS_OPTIONAL_HTTP_CODES,
            )
            if hold_data is None:
                holdings[acct_id] = []
            else:
                holdings[acct_id] = _unwrap_list_response(
                    hold_data,
                    key="holdings",
                    context=f"Lunch Flow holdings response for {acct_id}",
                    api_key=api_key,
                )

    payload_dict: dict[str, Any] = {
        "source": "lunchflow",
        "schema_version": 1,
        "accounts": accounts,
        "balances": balances,
        "transactions": transactions,
        "holdings": holdings,
    }
    raw_bytes = json.dumps(payload_dict, sort_keys=True, default=str).encode("utf-8")
    limit = max_document_bytes()
    if len(raw_bytes) > limit:
        raise InputLimitError(
            f"Combined Lunch Flow snapshot ({len(raw_bytes)} bytes) exceeds {limit} bytes"
        )
    return raw_bytes, payload_dict


def _resolve_tz(tz_name: str | None) -> ZoneInfo:
    if tz_name is None:
        return ZoneInfo("UTC")
    if not isinstance(tz_name, str) or not tz_name.strip():
        raise ConfigurationError(f"Invalid timezone name: {tz_name!r}")
    try:
        return ZoneInfo(tz_name.strip())
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigurationError(f"Unknown timezone name: {tz_name!r}") from exc


def _validate_currency_field(raw: Any, *, field_name: str) -> str:
    cleaned = clean_text(raw)
    if not cleaned:
        raise MalformedImportError(f"Lunch Flow {field_name} is required")
    try:
        return validate_currency(cleaned)
    except ValueError as exc:
        raise MalformedImportError(
            f"Lunch Flow {field_name} is invalid: {redact_secrets(terminal_safe_text(cleaned))}"
        ) from exc


def _parse_iso_date_or_timestamp(raw: Any, *, tz: ZoneInfo, field_name: str) -> date | None:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.astimezone(tz).date() if raw.tzinfo is not None else raw.date()
    if isinstance(raw, date):
        return raw
    if not isinstance(raw, str):
        raise MalformedImportError(
            f"Lunch Flow {field_name} must be an ISO date/timestamp string, "
            f"got {type(raw).__name__}"
        )
    text = raw.strip()
    if not text:
        return None
    if "T" not in text and " " not in text and len(text) == 10:
        try:
            return date.fromisoformat(text)
        except ValueError as exc:
            raise MalformedImportError(f"Lunch Flow {field_name} is not a valid ISO date") from exc
    try:
        parsed_dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise MalformedImportError(f"Lunch Flow {field_name} is not a valid ISO timestamp") from exc
    if parsed_dt.tzinfo is not None:
        return parsed_dt.astimezone(tz).date()
    return parsed_dt.date()


def _parse_pending_flag(raw: Any) -> bool:
    if raw is None:
        return False
    if isinstance(raw, bool):
        return raw
    raise MalformedImportError(
        f"Lunch Flow transaction 'pending' must be boolean, got {type(raw).__name__}"
    )


def _first_present(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _derive_connection_identity(raw_acct: Mapping[str, Any]) -> tuple[str, str]:
    raw_inst = raw_acct.get("institution")
    if isinstance(raw_inst, Mapping):
        inst_name = clean_text(raw_inst.get("name") or raw_inst.get("id"))
        inst_id = clean_text(raw_inst.get("id"))
    else:
        inst_name = clean_text(
            raw_acct.get("institution_name") or raw_inst or raw_acct.get("bank_name")
        )
        inst_id = clean_text(raw_acct.get("institution_id"))
    conn_id = (
        clean_text(raw_acct.get("conn_id") or raw_acct.get("connection_id"))
        or inst_id
        or (_slugify(inst_name) if inst_name else "lunchflow")
    )
    institution = inst_name or conn_id
    return conn_id, institution


def _resolve_balance_mode(
    cfg: NormalizerConfig,
    conn_id: str,
    acct_id: str,
    account_type: str,
    has_raw_holdings: bool,
) -> BalanceMode:
    account_key = f"{conn_id}:{acct_id}"
    if account_key in cfg.balance_modes:
        return cfg.balance_modes[account_key]
    if acct_id in cfg.balance_modes:
        return cfg.balance_modes[acct_id]
    if has_raw_holdings or account_type in _INVESTMENT_ACCOUNT_TYPES:
        return "total_value"
    return "cash_only"


def _apply_consent_and_status(
    raw_acct: Mapping[str, Any],
    *,
    meta: _ConnectionMeta,
    account_key: str,
    ref_date: date,
    tz: ZoneInfo,
    warnings: list[NormalizationWarning],
    emitted_conn_warnings: set[tuple[str, str]],
) -> None:
    def _emit_once(code: str, detail: str, *, require_reauth: bool) -> None:
        if require_reauth:
            meta.status = "reauth_required"
        if code not in meta.error_codes:
            meta.error_codes.append(code)
        marker = (meta.conn_id, code)
        if marker not in emitted_conn_warnings:
            emitted_conn_warnings.add(marker)
            warnings.append(NormalizationWarning(code=code, account_key=account_key, detail=detail))

    status_str = clean_text(raw_acct.get("status")).lower()
    if status_str in _REAUTH_STATUSES:
        _emit_once(
            "PSD2_RECONSENT_REQUIRED",
            f"connection status '{status_str}' requires re-authentication",
            require_reauth=True,
        )

    consent_raw = (
        raw_acct["consentExpiresAt"]
        if "consentExpiresAt" in raw_acct
        else raw_acct.get("consent_expires_at")
    )
    expires_date = _parse_iso_date_or_timestamp(consent_raw, tz=tz, field_name="consentExpiresAt")
    if expires_date is None:
        return
    days_until = (expires_date - ref_date).days
    if days_until <= 0:
        _emit_once(
            "PSD2_RECONSENT_REQUIRED",
            f"PSD2 consent expired on {expires_date.isoformat()}",
            require_reauth=True,
        )
    elif days_until <= _CONSENT_EXPIRY_WARN_DAYS:
        _emit_once(
            "PSD2_CONSENT_EXPIRING",
            f"PSD2 consent expires in {days_until} day(s) on {expires_date.isoformat()}",
            require_reauth=False,
        )


def _extract_account_balance(
    raw_acct: Mapping[str, Any],
    balances_map: Mapping[str, Any],
    *,
    acct_id: str,
    tz: ZoneInfo,
) -> tuple[Decimal, Decimal | None, str, date | None]:
    raw_entry = balances_map.get(acct_id)
    if raw_entry is None:
        bal_map: Mapping[str, Any] = {}
    elif isinstance(raw_entry, Mapping):
        nested = raw_entry.get("balance")
        bal_map = {**raw_entry, **nested} if isinstance(nested, Mapping) else raw_entry
    else:
        raise MalformedImportError(f"Lunch Flow balance entry for '{acct_id}' must be an object")

    amount_raw = _first_present(bal_map, ("amount", "balance", "current", "current_balance"))
    if amount_raw is None:
        amount_raw = _first_present(raw_acct, ("balance", "amount", "current_balance"))
    balance_val = parse_decimal_strict(amount_raw, field="balance")
    if balance_val is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError(f"Lunch Flow account '{acct_id}' is missing balance")

    avail_raw = _first_present(bal_map, ("available", "available_balance", "available-balance"))
    if avail_raw is None:
        avail_raw = _first_present(
            raw_acct, ("available", "available_balance", "available-balance")
        )
    available_balance = parse_decimal_strict(
        avail_raw,
        field="available_balance",
        allow_none=True,
    )

    currency_raw = raw_acct.get("currency")
    if not clean_text(currency_raw):
        currency_raw = bal_map.get("currency")
    currency = _validate_currency_field(currency_raw, field_name="account currency")

    date_raw = _first_present(bal_map, ("date", "balance_date", "as_of", "asOf", "timestamp"))
    if date_raw is None:
        date_raw = _first_present(raw_acct, ("balance_date", "balance-date", "as_of"))
    balance_date = _parse_iso_date_or_timestamp(date_raw, tz=tz, field_name="balance_date")
    return balance_val, available_balance, currency, balance_date


def _parse_transaction(
    raw_tx: Any,
    *,
    conn_id: str,
    acct_id: str,
    account_currency: str,
    balance_date: date | None,
    ref_date: date,
    tz: ZoneInfo,
) -> CanonicalTransaction:
    if not isinstance(raw_tx, Mapping):
        raise MalformedImportError("Lunch Flow transaction entry must be an object")
    tx_id = clean_text(raw_tx.get("id"))
    if not tx_id:
        raise MalformedImportError("Lunch Flow transaction is missing 'id'")
    pending_raw = raw_tx["isPending"] if "isPending" in raw_tx else raw_tx.get("pending")
    is_pending = _parse_pending_flag(pending_raw)

    tx_date_raw = _first_present(raw_tx, ("date", "transacted_date"))
    posted_raw = _first_present(raw_tx, ("posted_date", "posted"))
    parsed_tx_date = _parse_iso_date_or_timestamp(tx_date_raw, tz=tz, field_name="transaction date")
    parsed_posted_date = _parse_iso_date_or_timestamp(
        posted_raw, tz=tz, field_name="transaction posted_date"
    )

    if is_pending:
        status: TxStatus = "pending"
        posted_date: date | None = None
        transacted_date = parsed_tx_date or parsed_posted_date or balance_date or ref_date
    else:
        status = "posted"
        posted_date = parsed_posted_date or parsed_tx_date
        if posted_date is None:
            raise MalformedImportError(f"Lunch Flow posted transaction '{tx_id}' is missing date")
        transacted_date = parsed_tx_date or posted_date

    amount = parse_decimal_strict(raw_tx.get("amount"), field="amount")
    if amount is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError("Lunch Flow transaction 'amount' is required")

    raw_tx_currency = raw_tx.get("currency")
    tx_currency = (
        _validate_currency_field(raw_tx_currency, field_name="transaction currency")
        if raw_tx_currency is not None and clean_text(raw_tx_currency)
        else account_currency
    )
    raw_description = clean_text(raw_tx.get("description") or raw_tx.get("merchant"))
    payee = clean_text(raw_tx.get("merchant") or raw_tx.get("payee")) or raw_description
    memo = clean_text(raw_tx.get("memo") or raw_tx.get("notes"))
    pending_ref = clean_text(raw_tx.get("pending_ref")) or None

    return CanonicalTransaction(
        source="lunchflow",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=acct_id,
        posted_date=posted_date,
        transacted_date=transacted_date,
        amount=amount,
        currency=tx_currency,
        status=status,
        payee=payee,
        memo=memo,
        raw_description=raw_description,
        pending_ref=pending_ref,
    )


def _translate_api_holding(raw_holding: Mapping[str, Any]) -> dict[str, Any]:
    """Translate Lunch Flow API v1 holding fields to the shared normalizer schema."""
    translated = dict(raw_holding)
    security = raw_holding.get("security")
    sec_map = security if isinstance(security, Mapping) else {}
    if translated.get("shares") is None and "quantity" in raw_holding:
        translated["shares"] = raw_holding["quantity"]
    if not clean_text(translated.get("symbol")):
        symbol = _first_present(sec_map, ("tickerSymbol", "symbol"))
        if symbol is not None:
            translated["symbol"] = symbol
    if not clean_text(translated.get("description")):
        desc = _first_present(sec_map, ("name", "description"))
        if desc is not None:
            translated["description"] = desc
    if translated.get("market_value") is None and "value" in raw_holding:
        translated["market_value"] = raw_holding["value"]
    if not clean_text(translated.get("currency")):
        sec_currency = sec_map.get("currency")
        if clean_text(sec_currency):
            translated["currency"] = sec_currency
    return translated


def _require_optional_mapping(payload: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = payload.get(key)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise MalformedImportError(f"Lunch Flow payload '{key}' must be an object")
    return value


def parse_lunchflow_payload(
    payload: Mapping[str, Any],
    *,
    config: NormalizerConfig | None = None,
    verified_lots: Sequence[VerifiedLotInput] = (),
    tz_name: str | None = None,
    reference_date: date | None = None,
) -> NormalizedDataset:
    """Parse a Lunch Flow payload dict into a Decimal-exact ``NormalizedDataset``."""
    tz = _resolve_tz(tz_name)
    ref_date = reference_date if reference_date is not None else date.today()
    if not isinstance(payload, Mapping):
        raise MalformedImportError("Lunch Flow payload must be a JSON object")
    raw_accounts = payload.get("accounts")
    if not isinstance(raw_accounts, list):
        raise MalformedImportError("Lunch Flow payload 'accounts' must be a list")

    balances_map = _require_optional_mapping(payload, "balances")
    transactions_map = _require_optional_mapping(payload, "transactions")
    holdings_map = _require_optional_mapping(payload, "holdings")
    cfg = config if config is not None else NormalizerConfig()

    connections_by_id: dict[str, _ConnectionMeta] = {}
    emitted_conn_warnings: set[tuple[str, str]] = set()
    accounts: list[CanonicalAccount] = []
    snapshots: list[BalanceSnapshot] = []
    transactions: list[CanonicalTransaction] = []
    holdings: list[HoldingLot] = []
    warnings: list[NormalizationWarning] = []
    consumed_lot_indices: set[int] = set()

    for raw_acct in raw_accounts:
        if not isinstance(raw_acct, Mapping):
            raise MalformedImportError("Lunch Flow account entry must be an object")
        acct_id = clean_text(raw_acct.get("id"))
        if not acct_id:
            raise MalformedImportError("Lunch Flow account is missing 'id'")
        conn_id, institution = _derive_connection_identity(raw_acct)
        meta = connections_by_id.setdefault(
            conn_id,
            _ConnectionMeta(conn_id=conn_id, institution=institution),
        )
        account_key = f"{conn_id}:{acct_id}"
        _apply_consent_and_status(
            raw_acct,
            meta=meta,
            account_key=account_key,
            ref_date=ref_date,
            tz=tz,
            warnings=warnings,
            emitted_conn_warnings=emitted_conn_warnings,
        )

        acct_name = clean_text(raw_acct.get("name")) or acct_id
        acct_type = clean_text(
            raw_acct.get("type") or raw_acct.get("account_type") or raw_acct.get("subtype")
        ).lower()
        raw_balance, available_balance, currency, balance_date = _extract_account_balance(
            raw_acct,
            balances_map,
            acct_id=acct_id,
            tz=tz,
        )
        as_of = balance_date or ref_date

        raw_holdings_obj = holdings_map.get(acct_id, raw_acct.get("holdings"))
        if raw_holdings_obj is None:
            raw_holdings: list[Any] = []
        elif isinstance(raw_holdings_obj, list):
            raw_holdings = raw_holdings_obj
        else:
            raise MalformedImportError(
                f"Lunch Flow holdings for account '{acct_id}' must be a list"
            )

        acct_holdings: list[HoldingLot] = []
        for raw_holding in raw_holdings:
            if not isinstance(raw_holding, Mapping):
                raise MalformedImportError("Lunch Flow holding entry must be an object")
            norm_lots, hold_warnings = normalize_holding(
                source="lunchflow",
                conn_id=conn_id,
                account_id=acct_id,
                raw_holding=_translate_api_holding(raw_holding),
                as_of_date=as_of,
                account_currency=currency,
                config=cfg,
                verified_lots=verified_lots,
                consumed_lot_indices=consumed_lot_indices,
            )
            acct_holdings.extend(norm_lots)
            warnings.extend(hold_warnings)

        quarantined = should_quarantine_empty_holdings(
            account_key,
            acct_type,
            len(raw_holdings),
            cfg.prior_investment_accounts,
        )
        if quarantined:
            warnings.append(
                NormalizationWarning(
                    code="EMPTY_HOLDINGS_QUARANTINED",
                    account_key=account_key,
                    detail="investment account returned empty holdings; snapshot quarantined",
                )
            )

        balance_mode = _resolve_balance_mode(
            cfg,
            conn_id,
            acct_id,
            acct_type,
            bool(raw_holdings),
        )
        cash_balance, total_value, total_warnings = compute_account_total(
            raw_balance,
            acct_holdings,
            balance_mode,
            cfg.cash_sweep_keys,
            cfg.discrepancy_epsilon,
            account_key=account_key,
            account_currency=currency,
        )
        warnings.extend(total_warnings)

        accounts.append(
            CanonicalAccount(
                source="lunchflow",
                conn_id=conn_id,
                id=acct_id,
                name=acct_name,
                institution=institution,
                account_type=acct_type or "checking",
                currency=currency,
                balance_mode=balance_mode,
                cash_balance=cash_balance,
                total_value=total_value,
                available_balance=available_balance,
                balance_date=balance_date,
                quarantined_empty_holdings=quarantined,
            )
        )
        holdings.extend(acct_holdings)

        if not quarantined:
            if balance_mode == "cash_only":
                snapshots.append(
                    BalanceSnapshot(
                        source="lunchflow",
                        conn_id=conn_id,
                        account_id=acct_id,
                        as_of_date=as_of,
                        balance=cash_balance,
                        currency=currency,
                        unit_type="cash",
                    )
                )
            elif balance_mode == "total_value":
                snap_balance = cash_balance if acct_holdings else total_value
                snap_unit: UnitType = "cash" if acct_holdings else "total"
                snapshots.append(
                    BalanceSnapshot(
                        source="lunchflow",
                        conn_id=conn_id,
                        account_id=acct_id,
                        as_of_date=as_of,
                        balance=snap_balance,
                        currency=currency,
                        unit_type=snap_unit,
                    )
                )

        raw_txs_obj = transactions_map.get(acct_id, raw_acct.get("transactions"))
        if raw_txs_obj is None:
            raw_txs: list[Any] = []
        elif isinstance(raw_txs_obj, list):
            raw_txs = raw_txs_obj
        else:
            raise MalformedImportError(
                f"Lunch Flow transactions for account '{acct_id}' must be a list"
            )
        for raw_tx in raw_txs:
            transactions.append(
                _parse_transaction(
                    raw_tx,
                    conn_id=conn_id,
                    acct_id=acct_id,
                    account_currency=currency,
                    balance_date=balance_date,
                    ref_date=ref_date,
                    tz=tz,
                )
            )

    connections = tuple(
        Connection(
            source="lunchflow",
            conn_id=meta.conn_id,
            institution=meta.institution,
            status=meta.status,
            error_codes=tuple(meta.error_codes),
        )
        for meta in connections_by_id.values()
    )
    return NormalizedDataset(
        connections=connections,
        accounts=tuple(accounts),
        snapshots=tuple(snapshots),
        transactions=tuple(transactions),
        holdings=tuple(holdings),
        warnings=tuple(warnings),
    )


def load_lunchflow_snapshot(
    path: Path,
    *,
    config: NormalizerConfig | None = None,
    verified_lots: Sequence[VerifiedLotInput] = (),
    tz_name: str | None = None,
    reference_date: date | None = None,
) -> NormalizedDataset:
    """Load and normalize an offline Lunch Flow JSON snapshot with zero network access."""
    text = read_bounded_text(path)
    try:
        parsed: Any = json.loads(text, parse_float=Decimal)
    except json.JSONDecodeError as exc:
        raise MalformedImportError(f"Lunch Flow snapshot is not valid JSON: {exc.msg}") from None
    if not isinstance(parsed, Mapping):
        raise MalformedImportError("Lunch Flow snapshot root must be a JSON object")
    return parse_lunchflow_payload(
        parsed,
        config=config,
        verified_lots=verified_lots,
        tz_name=tz_name,
        reference_date=reference_date,
    )


def _write_snapshot_0600(target: Path, data: bytes) -> None:
    raw = str(target)
    if not raw or "\x00" in raw or ".." in target.parts or not target.name:
        raise ConfigurationError(f"Unsafe snapshot output path: {target!r}")
    abs_path = Path(os.path.abspath(raw))
    if not abs_path.name:
        raise ConfigurationError(f"Unsafe snapshot output path: {target!r}")
    if os.path.islink(abs_path):
        raise ConfigurationError(f"Refusing symlink snapshot output path: {target}")
    with PinnedDir(abs_path.parent, create=True) as pdir:
        pdir.write_atomic_bytes(abs_path.name, data, mode=0o600)


class LunchFlowConnector:
    """``SourceConnector`` implementation for offline snapshots or live Lunch Flow fetches."""

    def __init__(
        self,
        *,
        snapshot_path: Path | None = None,
        api_key_file: Path | None = None,
        quota_guard: RollingQuotaGuard | None = None,
        base_url: str = DEFAULT_LUNCHFLOW_BASE_URL,
        include_holdings: bool = True,
        config: NormalizerConfig | None = None,
        verified_lots: Sequence[VerifiedLotInput] = (),
        tz_name: str | None = None,
        reference_date: date | None = None,
        opener: urllib.request.OpenerDirector | None = None,
        snapshot_out_path: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        has_snapshot = snapshot_path is not None
        has_live = api_key_file is not None or quota_guard is not None
        if has_snapshot and has_live:
            raise ConfigurationError(
                "LunchFlowConnector accepts either snapshot_path or "
                "api_key_file/quota_guard, not both"
            )
        if not has_snapshot and (api_key_file is None or quota_guard is None):
            raise ConfigurationError(
                "LunchFlowConnector requires either snapshot_path or both "
                "api_key_file and quota_guard"
            )
        self._snapshot_path = snapshot_path
        self._api_key_file = api_key_file
        self._quota_guard = quota_guard
        self._base_url = base_url
        self._include_holdings = include_holdings
        self._config = config
        self._verified_lots = tuple(verified_lots)
        self._tz_name = tz_name
        self._reference_date = reference_date
        self._opener = opener
        self._snapshot_out_path = snapshot_out_path
        self._timeout = timeout

    @property
    def name(self) -> str:
        """Return connector identifier."""
        return "lunchflow"

    def fetch(self) -> NormalizedDataset:
        """Load offline snapshot or perform a quota-guarded live fetch and normalize."""
        if self._snapshot_path is not None:
            return load_lunchflow_snapshot(
                self._snapshot_path,
                config=self._config,
                verified_lots=self._verified_lots,
                tz_name=self._tz_name,
                reference_date=self._reference_date,
            )
        assert self._api_key_file is not None and self._quota_guard is not None
        raw_bytes, payload = fetch_lunchflow(
            self._api_key_file,
            self._quota_guard,
            base_url=self._base_url,
            include_holdings=self._include_holdings,
            opener=self._opener,
            timeout=self._timeout,
        )
        if self._snapshot_out_path is not None:
            _write_snapshot_0600(self._snapshot_out_path, raw_bytes)
        return parse_lunchflow_payload(
            payload,
            config=self._config,
            verified_lots=self._verified_lots,
            tz_name=self._tz_name,
            reference_date=self._reference_date,
        )


__all__ = [
    "DEFAULT_LUNCHFLOW_BASE_URL",
    "DEFAULT_USER_AGENT",
    "LunchFlowConnector",
    "fetch_lunchflow",
    "load_lunchflow_snapshot",
    "parse_lunchflow_payload",
]
