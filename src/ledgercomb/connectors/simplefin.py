"""SimpleFIN Bridge 1.0 GA and 2.0 Experimental connector with strict SSRF and quota guards."""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import os
import re
import stat
import time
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
    atomic_write_0600,
    build_safe_opener,
    extract_basic_auth_from_url,
    preflight_writable_dir,
    read_bounded_bytes,
    read_bounded_response,
    read_bounded_text,
    redact_url,
    validate_endpoint_url,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    LedgerCombError,
    MalformedImportError,
    RateLimitCircuitOpenError,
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
    VerifiedLotInput,
)
from ledgercomb.normalizer import (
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

DEFAULT_USER_AGENT = f"LedgerComb/{__version__}"
DEFAULT_DAYS = 45
MAX_BACKFILL_CHUNKS = 3
_MAX_ACCESS_URL_BYTES = 16_384
_SECONDS_PER_DAY = 86_400
_MAX_EPOCH = 253_402_300_799
_MAX_ERROR_ENTRIES = 100
_MAX_WARNING_DETAIL_LEN = 512
_SAFE_ERROR_DICT_KEYS: tuple[str, ...] = (
    "code",
    "message",
    "msg",
    "error",
    "conn_id",
    "org_id",
)

_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
_RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b429\b", re.IGNORECASE),
    re.compile(r"\brate[\s_-]*limit(?:ed|ing)?\b", re.IGNORECASE),
    re.compile(r"\btoo many requests\b", re.IGNORECASE),
    re.compile(r"\bquota\s+(?:exceeded|limit|reached|exhausted)\b", re.IGNORECASE),
)
_RANGE_WARNING_PHRASES: tuple[str, ...] = (
    "date range",
    "start-date",
    "maximum",
    "days",
    "window",
)
_INVESTMENT_ACCOUNT_TYPES: frozenset[str] = frozenset(
    {
        "401k",
        "403b",
        "457b",
        "529",
        "brokerage",
        "ira",
        "roth",
        "roth_ira",
        "retirement",
        "investment",
        "trust",
        "hsa",
        "pension",
        "custodial",
        "stock",
        "equity",
        "taxable",
        "annuity",
        "sep_ira",
        "simple_ira",
    }
)


@dataclass
class _ConnectionMeta:
    conn_id: str
    institution: str
    status: str = "ok"
    error_codes: list[str] = field(default_factory=list)


def _slugify(value: str) -> str:
    slug = _SLUG_NON_ALNUM_RE.sub("-", value.lower()).strip("-")
    return slug or "simplefin"


def _sanitize_error_text(value: Any) -> str:
    cleaned = redact_secrets(terminal_safe_text(value))
    if len(cleaned) > _MAX_WARNING_DETAIL_LEN:
        return cleaned[:_MAX_WARNING_DETAIL_LEN]
    return cleaned


def _matches_rate_limit(text: str) -> bool:
    return any(pattern.search(text) for pattern in _RATE_LIMIT_PATTERNS)


def _matches_any_phrase(text: str, phrases: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(phrase in lowered for phrase in phrases)


def _validate_currency_field(raw: Any, *, field_name: str) -> str:
    cleaned = clean_text(raw)
    if not cleaned:
        raise MalformedImportError(f"SimpleFIN {field_name} is required")
    try:
        return validate_currency(cleaned)
    except ValueError as exc:
        raise MalformedImportError(
            f"SimpleFIN {field_name} is invalid: {_sanitize_error_text(cleaned)}"
        ) from exc


def _validate_access_url(url_str: str, *, context: str) -> urllib.parse.SplitResult:
    validate_endpoint_url(url_str, allow_credentials_in_url=True)
    parsed = urllib.parse.urlsplit(url_str)
    if not parsed.username or not parsed.password:
        raise LedgerCombError(f"{context} Access URL is missing Basic Auth credentials")
    if parsed.query or parsed.fragment:
        raise LedgerCombError(f"{context} Access URL must not contain query or fragment parameters")
    return parsed


def _preflight_access_url_dest(access_url_dest: Path) -> None:
    raw = str(access_url_dest)
    if (
        not raw
        or "\x00" in raw
        or ".." in access_url_dest.parts
        or access_url_dest.name in ("", ".", "..")
    ):
        raise ConfigurationError(f"Unsafe access URL destination path: {access_url_dest!r}")
    abs_path = Path(os.path.abspath(raw))
    if os.path.islink(abs_path):
        raise ConfigurationError(f"Access URL destination must not be a symlink: {access_url_dest}")
    preflight_writable_dir(abs_path.parent)
    with PinnedDir(abs_path.parent) as pdir:
        try:
            st = os.lstat(pdir._target(abs_path.name), **pdir._dir_kw())
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ConfigurationError(
                f"Access URL destination must be a regular file path: {access_url_dest}"
            )


def _decode_setup_token(setup_token: str) -> str:
    if not isinstance(setup_token, str):
        raise ConfigurationError("SimpleFIN setup token must be a string")
    token = setup_token.strip()
    if not token:
        raise ConfigurationError("SimpleFIN setup token must not be empty")
    remainder = len(token) % 4
    if remainder == 1:
        raise ConfigurationError("Invalid base64 encoding in SimpleFIN setup token")
    if remainder:
        token = f"{token}{'=' * (4 - remainder)}"
    try:
        raw_url = base64.b64decode(token.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ConfigurationError("Invalid base64 encoding in SimpleFIN setup token") from exc
    try:
        claim_url = raw_url.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ConfigurationError("Decoded SimpleFIN setup token is not valid UTF-8") from exc
    if not claim_url:
        raise ConfigurationError("Decoded SimpleFIN setup token URL is empty")
    return claim_url


def _close_http_error(exc: urllib.error.HTTPError) -> None:
    if exc.fp is not None:
        with contextlib.suppress(OSError):
            exc.fp.close()
    with contextlib.suppress(OSError):
        exc.close()


def claim_setup_token(
    setup_token: str,
    access_url_dest: Path,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
) -> Path:
    """Exchange a single-use SimpleFIN setup token for an Access URL stored with mode 0o600."""
    claim_url = _decode_setup_token(setup_token)
    validate_endpoint_url(claim_url)
    _preflight_access_url_dest(access_url_dest)

    http_opener = opener if opener is not None else build_safe_opener()
    req = urllib.request.Request(  # noqa: S310 - validated HTTPS URL via build_safe_opener
        claim_url,
        data=b"",
        headers={
            "Content-Length": "0",
            "User-Agent": DEFAULT_USER_AGENT,
        },
        method="POST",
    )
    try:
        with http_opener.open(req, timeout=timeout) as resp:
            raw_bytes = read_bounded_response(resp, limit=_MAX_ACCESS_URL_BYTES)
    except urllib.error.HTTPError as exc:
        status = exc.code
        _close_http_error(exc)
        raise LedgerCombError(
            f"SimpleFIN setup token claim failed with HTTP {status} at {redact_url(claim_url)}"
        ) from None
    except (urllib.error.URLError, OSError) as exc:
        detail = _sanitize_error_text(str(exc))
        raise LedgerCombError(
            f"SimpleFIN setup token claim failed at {redact_url(claim_url)}: {detail}"
        ) from None

    try:
        access_url = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise LedgerCombError("SimpleFIN claim response is not valid UTF-8") from exc

    _validate_access_url(access_url, context="SimpleFIN claim response")
    atomic_write_0600(access_url_dest, access_url.encode("utf-8") + b"\n")
    return access_url_dest


def _safe_scalar_text(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, (int, Decimal)) and not isinstance(val, bool):
        return str(val)
    return ""


def _extract_safe_dict_texts(item: Mapping[str, Any]) -> list[str]:
    texts: list[str] = []
    for key in _SAFE_ERROR_DICT_KEYS:
        text = _safe_scalar_text(item.get(key))
        if text:
            texts.append(text)
    return texts


def _extract_error_texts(payload: Mapping[str, Any]) -> list[str]:
    texts: list[str] = []
    raw_errors = payload.get("errors")
    if isinstance(raw_errors, list):
        for item in raw_errors[:_MAX_ERROR_ENTRIES]:
            if isinstance(item, Mapping):
                texts.extend(_extract_safe_dict_texts(item))
            else:
                text = _safe_scalar_text(item)
                if text:
                    texts.append(text)
    raw_errlist = payload.get("errlist")
    if isinstance(raw_errlist, list):
        for item in raw_errlist[:_MAX_ERROR_ENTRIES]:
            if isinstance(item, Mapping):
                texts.extend(_extract_safe_dict_texts(item))
            else:
                text = _safe_scalar_text(item)
                if text:
                    texts.append(text)
    return texts


def has_rate_limit_error(payload: Mapping[str, Any]) -> bool:
    """Return True when a SimpleFIN v1 ``errors`` or v2 ``errlist`` signals rate limiting."""
    return any(_matches_rate_limit(text) for text in _extract_error_texts(payload))


def _derive_v1_conn_id(org: Mapping[str, Any] | None) -> str:
    if org is None:
        return "simplefin"
    org_id = clean_text(org.get("id"))
    if org_id:
        return org_id
    domain = clean_text(org.get("domain"))
    if domain:
        return domain
    sfin_url = clean_text(org.get("sfin-url"))
    if sfin_url:
        try:
            hostname = urllib.parse.urlsplit(sfin_url).hostname
        except ValueError:
            hostname = None
        if hostname:
            return clean_text(hostname)
    org_name = clean_text(org.get("name"))
    if org_name:
        return _slugify(org_name)
    return "simplefin"


def _decimal_is_integral(value: Decimal) -> bool:
    _sign, digits, exp = value.as_tuple()
    if not isinstance(exp, int):
        return False
    if exp >= 0:
        return True
    if abs(exp) > len(digits):
        return False
    return all(digit == 0 for digit in digits[exp:])


def _epoch_to_date(raw: Any, tz: ZoneInfo, *, field_name: str) -> date | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise MalformedImportError(f"SimpleFIN {field_name} must be an epoch integer, not bool")
    if isinstance(raw, int):
        if raw < 0 or raw > _MAX_EPOCH:
            raise MalformedImportError(f"SimpleFIN {field_name} epoch timestamp out of range")
        ts_int = raw
    elif isinstance(raw, Decimal):
        if not raw.is_finite():
            raise MalformedImportError(f"SimpleFIN {field_name} must be a finite epoch timestamp")
        if raw < 0 or raw > _MAX_EPOCH:
            raise MalformedImportError(f"SimpleFIN {field_name} epoch timestamp out of range")
        if not _decimal_is_integral(raw):
            raise MalformedImportError(
                f"SimpleFIN {field_name} must be an integral epoch timestamp"
            )
        ts_int = int(raw)
    else:
        raise MalformedImportError(
            f"SimpleFIN {field_name} must be an epoch integer, got {type(raw).__name__}"
        )
    try:
        return datetime.fromtimestamp(ts_int, tz=tz).date()
    except (OverflowError, OSError, ValueError) as exc:
        raise MalformedImportError(f"SimpleFIN {field_name} epoch timestamp out of range") from exc


def _resolve_tz(tz_name: str) -> ZoneInfo:
    if not isinstance(tz_name, str) or not tz_name.strip():
        raise ConfigurationError(f"Invalid timezone name: {tz_name!r}")
    try:
        return ZoneInfo(tz_name.strip())
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigurationError(f"Unknown timezone name: {tz_name!r}") from exc


def _record_upstream_error(
    connections_by_id: dict[str, _ConnectionMeta],
    warnings: list[NormalizationWarning],
    *,
    conn_id: str,
    account_key: str,
    raw_detail: str,
    explicit_code: str = "",
) -> None:
    detail = _sanitize_error_text(raw_detail)
    code_hint = _sanitize_error_text(explicit_code)
    combined = f"{code_hint} {detail}".strip()
    if _matches_rate_limit(combined):
        warn_code = "SIMPLEFIN_RATE_LIMIT"
        degrade = True
    elif _matches_any_phrase(combined, _RANGE_WARNING_PHRASES):
        warn_code = "SIMPLEFIN_RANGE_WARNING"
        degrade = False
    else:
        warn_code = "SIMPLEFIN_UPSTREAM_ERROR"
        degrade = True

    warnings.append(
        NormalizationWarning(
            code=warn_code,
            account_key=account_key,
            detail=detail or code_hint or warn_code,
        )
    )
    if conn_id:
        meta = connections_by_id.setdefault(
            conn_id,
            _ConnectionMeta(conn_id=conn_id, institution=conn_id),
        )
        entry_code = code_hint or warn_code
        if entry_code not in meta.error_codes:
            meta.error_codes.append(entry_code)
        if degrade:
            meta.status = "degraded"


def _parse_v2_connections(
    payload: Mapping[str, Any],
) -> dict[str, _ConnectionMeta]:
    connections_by_id: dict[str, _ConnectionMeta] = {}
    raw_conns = payload.get("connections")
    if raw_conns is None:
        return connections_by_id
    if not isinstance(raw_conns, list):
        raise MalformedImportError("SimpleFIN 'connections' must be a list")
    for item in raw_conns:
        if not isinstance(item, Mapping):
            raise MalformedImportError("SimpleFIN connection entry must be an object")
        conn_id = clean_text(item.get("conn_id") or item.get("org_id"))
        if not conn_id:
            continue
        institution = clean_text(item.get("name") or item.get("org_id")) or conn_id
        connections_by_id[conn_id] = _ConnectionMeta(conn_id=conn_id, institution=institution)
    return connections_by_id


def _parse_error_item(
    item: Any,
    connections_by_id: dict[str, _ConnectionMeta],
    warnings: list[NormalizationWarning],
) -> None:
    if isinstance(item, Mapping):
        conn_id = clean_text(_safe_scalar_text(item.get("conn_id") or item.get("org_id")))
        acct_id = clean_text(_safe_scalar_text(item.get("account_id")))
        if conn_id and acct_id:
            account_key = f"{conn_id}:{acct_id}"
        else:
            account_key = conn_id or acct_id
        code_str = clean_text(_safe_scalar_text(item.get("code")))
        msg = (
            _safe_scalar_text(item.get("msg"))
            or _safe_scalar_text(item.get("message"))
            or _safe_scalar_text(item.get("error"))
            or code_str
        )
        _record_upstream_error(
            connections_by_id,
            warnings,
            conn_id=conn_id,
            account_key=account_key,
            raw_detail=msg,
            explicit_code=code_str,
        )
    else:
        _record_upstream_error(
            connections_by_id,
            warnings,
            conn_id="",
            account_key="",
            raw_detail=_safe_scalar_text(item),
        )


def _parse_upstream_errors(
    payload: Mapping[str, Any],
    connections_by_id: dict[str, _ConnectionMeta],
    warnings: list[NormalizationWarning],
) -> None:
    raw_errors = payload.get("errors")
    if raw_errors is not None:
        if not isinstance(raw_errors, list):
            raise MalformedImportError("SimpleFIN 'errors' must be a list")
        for item in raw_errors[:_MAX_ERROR_ENTRIES]:
            _parse_error_item(item, connections_by_id, warnings)

    raw_errlist = payload.get("errlist")
    if raw_errlist is not None:
        if not isinstance(raw_errlist, list):
            raise MalformedImportError("SimpleFIN 'errlist' must be a list")
        for item in raw_errlist[:_MAX_ERROR_ENTRIES]:
            _parse_error_item(item, connections_by_id, warnings)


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


def _parse_pending_flag(raw: Any) -> bool:
    if raw is None:
        return False
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int) and raw in (0, 1):
        return raw == 1
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in ("true", "1"):
            return True
        if norm in ("false", "0", ""):
            return False
    raise MalformedImportError(
        f"SimpleFIN transaction 'pending' must be boolean, got {type(raw).__name__}"
    )


def _parse_transaction(
    raw_tx: Any,
    *,
    conn_id: str,
    acct_id: str,
    account_currency: str,
    balance_date: date | None,
    as_of_fallback: date | None,
    tz: ZoneInfo,
) -> CanonicalTransaction:
    if not isinstance(raw_tx, Mapping):
        raise MalformedImportError("SimpleFIN transaction entry must be an object")
    tx_id = clean_text(raw_tx.get("id"))
    if not tx_id:
        raise MalformedImportError("SimpleFIN transaction is missing 'id'")

    raw_posted = raw_tx.get("posted")
    if isinstance(raw_posted, bool):
        raise MalformedImportError("SimpleFIN transaction 'posted' must be an epoch integer")
    is_pending = _parse_pending_flag(raw_tx.get("pending")) or (raw_posted in (None, 0))

    raw_transacted = raw_tx["transacted"] if "transacted" in raw_tx else raw_tx.get("transacted_at")
    transacted_dt = _epoch_to_date(raw_transacted, tz, field_name="transacted")

    if is_pending:
        status: TxStatus = "pending"
        posted_date: date | None = None
        transacted_date = (
            transacted_dt or balance_date or as_of_fallback or datetime.now(tz=tz).date()
        )
    else:
        status = "posted"
        posted_date = _epoch_to_date(raw_posted, tz, field_name="posted")
        if posted_date is None:  # pragma: no cover - guarded by is_pending check
            raise MalformedImportError("SimpleFIN posted transaction missing posted timestamp")
        transacted_date = transacted_dt or posted_date

    amount = parse_decimal_strict(raw_tx.get("amount"), field="amount")
    if amount is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError("SimpleFIN transaction 'amount' is required")

    tx_currency = (
        _validate_currency_field(raw_tx.get("currency"), field_name="transaction currency")
        if raw_tx.get("currency") is not None and clean_text(raw_tx.get("currency"))
        else account_currency
    )
    raw_description = clean_text(raw_tx.get("description"))
    payee = clean_text(raw_tx.get("payee")) or raw_description
    memo = clean_text(raw_tx.get("memo"))
    pending_ref = clean_text(raw_tx.get("pending_ref")) or None

    return CanonicalTransaction(
        source="simplefin",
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


def parse_simplefin_payload(
    payload: Mapping[str, Any],
    *,
    config: NormalizerConfig | None = None,
    verified_lots: Sequence[VerifiedLotInput] = (),
    tz_name: str = "UTC",
    warn_default_tz: bool = False,
    as_of_fallback: date | None = None,
) -> NormalizedDataset:
    """Parse a SimpleFIN 1.0 GA or 2.0 Experimental payload into a ``NormalizedDataset``."""
    tz = _resolve_tz(tz_name)
    if not isinstance(payload, Mapping):
        raise MalformedImportError("SimpleFIN payload must be a JSON object")
    raw_accounts = payload.get("accounts")
    if not isinstance(raw_accounts, list):
        raise MalformedImportError("SimpleFIN payload 'accounts' must be a list")

    cfg = config if config is not None else NormalizerConfig()
    warnings: list[NormalizationWarning] = []
    if warn_default_tz:
        warnings.append(
            NormalizationWarning(
                code="DEFAULT_UTC_TIMEZONE",
                account_key="",
                detail="Using default UTC timezone; pass --tz for local posting dates",
            )
        )

    connections_by_id = _parse_v2_connections(payload)
    _parse_upstream_errors(payload, connections_by_id, warnings)

    accounts: list[CanonicalAccount] = []
    snapshots: list[BalanceSnapshot] = []
    transactions: list[CanonicalTransaction] = []
    holdings: list[HoldingLot] = []
    consumed_lot_indices: set[int] = set()

    for raw_acct in raw_accounts:
        if not isinstance(raw_acct, Mapping):
            raise MalformedImportError("SimpleFIN account entry must be an object")

        raw_org = raw_acct.get("org")
        org_map: Mapping[str, Any] | None = raw_org if isinstance(raw_org, Mapping) else None
        v2_conn_id = clean_text(raw_acct.get("conn_id"))
        if v2_conn_id:
            conn_id = v2_conn_id
            existing = connections_by_id.get(conn_id)
            fallback_inst = (
                clean_text(org_map.get("name") or org_map.get("domain"))
                if org_map is not None
                else ""
            )
            institution = existing.institution if existing else (fallback_inst or conn_id)
        else:
            conn_id = _derive_v1_conn_id(org_map)
            institution = (
                clean_text(org_map.get("name") or org_map.get("domain"))
                if org_map is not None
                else ""
            ) or conn_id

        connections_by_id.setdefault(
            conn_id,
            _ConnectionMeta(conn_id=conn_id, institution=institution),
        )

        acct_id = clean_text(raw_acct.get("id"))
        if not acct_id:
            raise MalformedImportError("SimpleFIN account is missing 'id'")
        acct_name = clean_text(raw_acct.get("name")) or acct_id
        acct_type = clean_text(
            raw_acct.get("type") or raw_acct.get("account-type") or raw_acct.get("subtype")
        ).lower()
        currency = _validate_currency_field(raw_acct.get("currency"), field_name="account currency")

        raw_balance_date = raw_acct.get("balance-date")
        if isinstance(raw_balance_date, bool):
            raise MalformedImportError("SimpleFIN balance-date must be an epoch integer, not bool")
        balance_date = (
            None
            if raw_balance_date in (None, 0)
            else _epoch_to_date(raw_balance_date, tz, field_name="balance-date")
        )
        as_of = balance_date or as_of_fallback or datetime.now(tz=tz).date()

        raw_balance = parse_decimal_strict(raw_acct.get("balance"), field="balance")
        if raw_balance is None:  # pragma: no cover - allow_none defaults to False
            raise MalformedImportError("SimpleFIN account 'balance' is required")
        available_balance = parse_decimal_strict(
            raw_acct.get("available-balance"),
            field="available-balance",
            allow_none=True,
        )

        raw_holdings_obj = raw_acct.get("holdings")
        if raw_holdings_obj is None:
            raw_holdings: list[Any] = []
        elif isinstance(raw_holdings_obj, list):
            raw_holdings = raw_holdings_obj
        else:
            raise MalformedImportError("SimpleFIN account 'holdings' must be a list")

        acct_holdings: list[HoldingLot] = []
        for raw_holding in raw_holdings:
            if not isinstance(raw_holding, Mapping):
                raise MalformedImportError("SimpleFIN holding entry must be an object")
            norm_lots, hold_warnings = normalize_holding(
                source="simplefin",
                conn_id=conn_id,
                account_id=acct_id,
                raw_holding=raw_holding,
                as_of_date=as_of,
                account_currency=currency,
                config=cfg,
                verified_lots=verified_lots,
                consumed_lot_indices=consumed_lot_indices,
            )
            acct_holdings.extend(norm_lots)
            warnings.extend(hold_warnings)

        account_key = f"{conn_id}:{acct_id}"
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
                source="simplefin",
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
                        source="simplefin",
                        conn_id=conn_id,
                        account_id=acct_id,
                        as_of_date=as_of,
                        balance=cash_balance,
                        currency=currency,
                        unit_type="cash",
                    )
                )
            elif balance_mode == "total_value":
                if acct_holdings:
                    snapshots.append(
                        BalanceSnapshot(
                            source="simplefin",
                            conn_id=conn_id,
                            account_id=acct_id,
                            as_of_date=as_of,
                            balance=cash_balance,
                            currency=currency,
                            unit_type="cash",
                        )
                    )
                else:
                    snapshots.append(
                        BalanceSnapshot(
                            source="simplefin",
                            conn_id=conn_id,
                            account_id=acct_id,
                            as_of_date=as_of,
                            balance=total_value,
                            currency=currency,
                            unit_type="total",
                        )
                    )

        raw_txs_obj = raw_acct.get("transactions")
        if raw_txs_obj is None:
            raw_txs: list[Any] = []
        elif isinstance(raw_txs_obj, list):
            raw_txs = raw_txs_obj
        else:
            raise MalformedImportError("SimpleFIN account 'transactions' must be a list")

        for raw_tx in raw_txs:
            transactions.append(
                _parse_transaction(
                    raw_tx,
                    conn_id=conn_id,
                    acct_id=acct_id,
                    account_currency=currency,
                    balance_date=balance_date,
                    as_of_fallback=as_of_fallback,
                    tz=tz,
                )
            )

    connections = tuple(
        Connection(
            source="simplefin",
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


def _decode_json_object(raw_bytes: bytes, *, context: str) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedImportError(f"{context} is not valid UTF-8") from exc
    try:
        parsed: Any = json.loads(text, parse_float=Decimal)
    except json.JSONDecodeError as exc:
        raise MalformedImportError(f"{context} is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise MalformedImportError(f"{context} root must be a JSON object")
    return parsed


def load_simplefin_snapshot(
    snapshot_path: Path,
    *,
    config: NormalizerConfig | None = None,
    verified_lots: Sequence[VerifiedLotInput] = (),
    tz_name: str | None = None,
) -> NormalizedDataset:
    """Load and normalize an offline SimpleFIN JSON snapshot with zero network access."""
    raw_bytes = read_bounded_bytes(snapshot_path)
    payload = _decode_json_object(raw_bytes, context="SimpleFIN snapshot")
    return parse_simplefin_payload(
        payload,
        config=config,
        verified_lots=verified_lots,
        tz_name=tz_name or "UTC",
        warn_default_tz=(tz_name is None),
    )


def _load_access_url(access_url: str | Path) -> str:
    if isinstance(access_url, Path):
        url_str = read_bounded_text(access_url, limit=_MAX_ACCESS_URL_BYTES).strip()
        if "\ufffd" in url_str:
            raise ConfigurationError("SimpleFIN Access URL file is not valid UTF-8")
        return url_str
    return access_url.strip()


def _validate_non_negative_int(value: int, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigurationError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _build_accounts_request_url(
    clean_base: str,
    *,
    start_ts: int,
    end_ts: int,
    pending: bool,
) -> str:
    parsed = urllib.parse.urlsplit(clean_base)
    path = _MULTI_SLASH_RE.sub("/", parsed.path).rstrip("/")
    if not path.endswith("/accounts"):
        path = f"{path}/accounts"
    params: list[tuple[str, str]] = [
        ("start-date", str(start_ts)),
        ("end-date", str(end_ts)),
    ]
    if pending:
        params.append(("pending", "1"))
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, path, urllib.parse.urlencode(params), "")
    )


def fetch_simplefin(
    access_url: str | Path,
    quota_guard: RollingQuotaGuard,
    *,
    days: int = DEFAULT_DAYS,
    start_date: int | None = None,
    end_date: int | None = None,
    pending: bool = True,
    opener: urllib.request.OpenerDirector | None = None,
    snapshot_out_path: Path | None = None,
    timeout: float = 30.0,
) -> tuple[bytes, dict[str, Any]]:
    """Fetch SimpleFIN accounts under SSRF, Authorization-header, and rolling-quota guards."""
    url_str = _load_access_url(access_url)
    _validate_access_url(url_str, context="SimpleFIN")
    clean_base, auth_header = extract_basic_auth_from_url(url_str)
    if auth_header is None:  # pragma: no cover - guarded by _validate_access_url
        raise ConfigurationError("SimpleFIN Access URL is missing Basic Auth credentials")

    end_ts = (
        int(time.time())
        if end_date is None
        else _validate_non_negative_int(end_date, name="end_date")
    )
    if start_date is None:
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise ConfigurationError(f"days must be a positive integer, got {days!r}")
        span_days = max(0, days - 1)
        start_ts = max(0, end_ts - span_days * _SECONDS_PER_DAY)
    else:
        start_ts = _validate_non_negative_int(start_date, name="start_date")

    if start_ts > end_ts:
        raise ConfigurationError("start_date must not exceed end_date")

    request_url = _build_accounts_request_url(
        clean_base,
        start_ts=start_ts,
        end_ts=end_ts,
        pending=pending,
    )
    quota_guard.reserve_slot()

    http_opener = opener if opener is not None else build_safe_opener()
    req = urllib.request.Request(  # noqa: S310 - validated HTTPS URL via build_safe_opener
        request_url,
        headers={
            "Authorization": auth_header,
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with http_opener.open(req, timeout=timeout) as resp:
            raw_bytes = read_bounded_response(resp)
    except urllib.error.HTTPError as exc:
        status = exc.code
        _close_http_error(exc)
        if status == 429:
            quota_guard.trip_circuit_breaker("HTTP_429")
            raise RateLimitCircuitOpenError(
                f"SimpleFIN HTTP 429 rate limit at {redact_url(request_url)}; "
                "circuit breaker opened"
            ) from None
        if status in (402, 403):
            raise LedgerCombError(
                f"SimpleFIN HTTP {status} at {redact_url(request_url)} "
                "(access URL revoked or billing/plan issue)"
            ) from None
        raise LedgerCombError(f"SimpleFIN HTTP {status} at {redact_url(request_url)}") from None
    except (urllib.error.URLError, OSError) as exc:
        detail = _sanitize_error_text(str(exc))
        raise LedgerCombError(
            f"SimpleFIN request failed at {redact_url(request_url)}: {detail}"
        ) from None

    payload = _decode_json_object(raw_bytes, context="SimpleFIN response")
    if has_rate_limit_error(payload):
        quota_guard.trip_circuit_breaker("UPSTREAM_RATE_LIMIT")
    if snapshot_out_path is not None:
        atomic_write_0600(snapshot_out_path, raw_bytes)
    return raw_bytes, payload


def fetch_backfill_chunks(
    access_url: str | Path,
    quota_guard: RollingQuotaGuard,
    *,
    chunks: int = MAX_BACKFILL_CHUNKS,
    chunk_days: int = DEFAULT_DAYS,
    end_timestamp: int | None = None,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    """Fetch contiguous non-overlapping UTC backfill windows walking backward from end."""
    if (
        isinstance(chunks, bool)
        or not isinstance(chunks, int)
        or not (1 <= chunks <= MAX_BACKFILL_CHUNKS)
    ):
        raise ConfigurationError(
            f"chunks must be between 1 and {MAX_BACKFILL_CHUNKS}, got {chunks!r}"
        )
    if isinstance(chunk_days, bool) or not isinstance(chunk_days, int) or chunk_days < 1:
        raise ConfigurationError(f"chunk_days must be a positive integer, got {chunk_days!r}")
    cursor_end = (
        int(time.time())
        if end_timestamp is None
        else _validate_non_negative_int(end_timestamp, name="end_timestamp")
    )

    span_seconds = max(0, chunk_days - 1) * _SECONDS_PER_DAY
    payloads: list[dict[str, Any]] = []
    for _ in range(chunks):
        chunk_start = max(0, cursor_end - span_seconds)
        _raw, payload = fetch_simplefin(
            access_url,
            quota_guard,
            start_date=chunk_start,
            end_date=cursor_end,
            opener=opener,
            timeout=timeout,
        )
        payloads.append(payload)
        cursor_end = chunk_start - 1
        if cursor_end < 0:
            break
    return payloads


class SimpleFINConnector:
    """``SourceConnector`` implementation for offline snapshots or live SimpleFIN fetches."""

    def __init__(
        self,
        *,
        snapshot_path: Path | None = None,
        access_url: str | Path | None = None,
        quota_guard: RollingQuotaGuard | None = None,
        config: NormalizerConfig | None = None,
        verified_lots: Sequence[VerifiedLotInput] = (),
        tz_name: str | None = None,
        days: int = DEFAULT_DAYS,
        pending: bool = True,
        opener: urllib.request.OpenerDirector | None = None,
        snapshot_out_path: Path | None = None,
        timeout: float = 30.0,
    ) -> None:
        has_snapshot = snapshot_path is not None
        has_live = access_url is not None or quota_guard is not None
        if has_snapshot and has_live:
            raise ConfigurationError(
                "SimpleFINConnector accepts either snapshot_path or access_url/quota_guard, "
                "not both"
            )
        if not has_snapshot and (access_url is None or quota_guard is None):
            raise ConfigurationError(
                "SimpleFINConnector requires either snapshot_path or both "
                "access_url and quota_guard"
            )
        self._snapshot_path = snapshot_path
        self._access_url = access_url
        self._quota_guard = quota_guard
        self._config = config
        self._verified_lots = tuple(verified_lots)
        self._tz_name = tz_name
        self._days = days
        self._pending = pending
        self._opener = opener
        self._snapshot_out_path = snapshot_out_path
        self._timeout = timeout

    @property
    def name(self) -> str:
        """Return connector identifier."""
        return "simplefin"

    def fetch(self) -> NormalizedDataset:
        """Load offline snapshot or perform a quota-guarded live fetch and normalize."""
        if self._snapshot_path is not None:
            return load_simplefin_snapshot(
                self._snapshot_path,
                config=self._config,
                verified_lots=self._verified_lots,
                tz_name=self._tz_name,
            )
        assert self._access_url is not None and self._quota_guard is not None
        _raw, payload = fetch_simplefin(
            self._access_url,
            self._quota_guard,
            days=self._days,
            pending=self._pending,
            opener=self._opener,
            snapshot_out_path=self._snapshot_out_path,
            timeout=self._timeout,
        )
        return parse_simplefin_payload(
            payload,
            config=self._config,
            verified_lots=self._verified_lots,
            tz_name=self._tz_name or "UTC",
            warn_default_tz=(self._tz_name is None),
        )


__all__ = [
    "DEFAULT_DAYS",
    "DEFAULT_USER_AGENT",
    "MAX_BACKFILL_CHUNKS",
    "SimpleFINConnector",
    "claim_setup_token",
    "fetch_backfill_chunks",
    "fetch_simplefin",
    "has_rate_limit_error",
    "load_simplefin_snapshot",
    "parse_simplefin_payload",
]
