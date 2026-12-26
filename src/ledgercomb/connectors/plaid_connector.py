"""Experimental Plaid ``/transactions/sync`` connector with zero top-level SDK import."""

from __future__ import annotations

import contextlib
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from ledgercomb import __version__
from ledgercomb._safe_io import (
    build_safe_opener,
    read_bounded_response,
    redact_url,
    validate_endpoint_url,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerCombError,
    MalformedImportError,
)
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    NormalizationWarning,
    NormalizedDataset,
    TxStatus,
)
from ledgercomb.normalizer import parse_decimal_strict
from ledgercomb.sanitizers import (
    clean_text,
    redact_secrets,
    terminal_safe_text,
    validate_currency,
)

PlaidSyncTransport = Callable[[str, str | None], Mapping[str, Any]]

_PLAID_ENDPOINTS: dict[str, str] = {
    "production": "https://production.plaid.com/transactions/sync",
    "sandbox": "https://sandbox.plaid.com/transactions/sync",
}
_ZERO = Decimal("0.00")
_MAX_ERROR_BODY_BYTES = 65_536


@dataclass(frozen=True, slots=True)
class PlaidSyncResult:
    """Result bundle from a Plaid ``/transactions/sync`` cursor run."""

    dataset: NormalizedDataset
    next_cursor: str
    removed_settled_tx_ids: tuple[str, ...]
    removed_pending_tx_ids: tuple[str, ...]


def _scrub_secret(text: str, *secrets: str) -> str:
    cleaned = redact_secrets(terminal_safe_text(text))
    for item in secrets:
        if item:
            cleaned = cleaned.replace(item, "<REDACTED>")
    return cleaned


def _parse_json_mapping(raw: bytes, *, context: str) -> dict[str, Any]:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MalformedImportError(f"{context} is not valid UTF-8") from exc
    try:
        parsed: Any = json.loads(decoded, parse_float=Decimal)
    except json.JSONDecodeError as exc:
        raise MalformedImportError(f"{context} is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise MalformedImportError(f"{context} root must be a JSON object")
    return parsed


def make_plaid_https_transport(
    client_id: str,
    secret: str,
    *,
    environment: str = "production",
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = 30.0,
) -> PlaidSyncTransport:
    """Create an SSRF-safe HTTPS ``/transactions/sync`` transport with zero Plaid SDK import."""
    if not isinstance(client_id, str) or not client_id.strip():
        raise ConfigurationError("Plaid client_id must not be empty")
    if not isinstance(secret, str) or not secret.strip():
        raise ConfigurationError("Plaid secret must not be empty")
    if environment not in _PLAID_ENDPOINTS:
        raise ConfigurationError(
            f"Unsupported Plaid environment {environment!r}; expected 'production' or 'sandbox'"
        )
    endpoint = _PLAID_ENDPOINTS[environment]
    cid = client_id.strip()
    sec = secret.strip()

    def _transport(access_token: str, cursor: str | None) -> Mapping[str, Any]:
        validate_endpoint_url(endpoint)
        body: dict[str, str] = {
            "client_id": cid,
            "secret": sec,
            "access_token": access_token,
        }
        if cursor is not None:
            body["cursor"] = cursor
        payload_bytes = json.dumps(body).encode("utf-8")
        http_opener = opener if opener is not None else build_safe_opener()
        req = urllib.request.Request(  # noqa: S310 - validated HTTPS URL via build_safe_opener
            endpoint,
            data=payload_bytes,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"LedgerComb/{__version__}",
            },
            method="POST",
        )
        try:
            with http_opener.open(req, timeout=timeout) as resp:
                headers = getattr(resp, "headers", None)
                if headers is not None and hasattr(headers, "get"):
                    content_type = str(
                        headers.get("Content-Type") or headers.get("content-type") or ""
                    )
                    if content_type and "application/json" not in content_type.lower():
                        raise LedgerCombError(
                            f"Plaid returned unexpected Content-Type at {redact_url(endpoint)}"
                        )
                raw_bytes = read_bounded_response(resp)
        except urllib.error.HTTPError as exc:
            status = exc.code
            err_bytes = b""
            if exc.fp is not None:
                with contextlib.suppress(OSError, LedgerCombError):
                    err_bytes = read_bounded_response(exc.fp, limit=_MAX_ERROR_BODY_BYTES)
                with contextlib.suppress(OSError):
                    exc.fp.close()
            with contextlib.suppress(OSError):
                exc.close()
            if err_bytes:
                try:
                    err_payload = _parse_json_mapping(err_bytes, context="Plaid error response")
                except MalformedImportError:
                    err_payload = {}
                if err_payload.get("error_code"):
                    return {
                        "error_code": _scrub_secret(
                            str(err_payload["error_code"]),
                            cid,
                            sec,
                            access_token,
                        ),
                        "error_message": _scrub_secret(
                            str(err_payload.get("error_message") or ""),
                            cid,
                            sec,
                            access_token,
                        ),
                    }
            raise LedgerCombError(f"Plaid HTTP {status} at {redact_url(endpoint)}") from None
        except (urllib.error.URLError, OSError) as exc:
            detail = _scrub_secret(str(exc), cid, sec, access_token)
            raise LedgerCombError(
                f"Plaid request failed at {redact_url(endpoint)}: {detail}"
            ) from None

        return _parse_json_mapping(raw_bytes, context="Plaid sync response")

    return _transport


def _validate_plaid_currency(raw: Mapping[str, Any], *, context: str) -> str:
    raw_ccy = raw.get("iso_currency_code") or raw.get("unofficial_currency_code")
    cleaned = clean_text(raw_ccy)
    if not cleaned:
        raise MalformedImportError(f"Plaid {context} is missing currency code")
    try:
        return validate_currency(cleaned)
    except ValueError as exc:
        raise MalformedImportError(
            f"Plaid {context} has invalid currency code: {terminal_safe_text(cleaned)}"
        ) from exc


def _parse_plaid_tx(
    raw_tx: Any,
    *,
    conn_id: str,
) -> CanonicalTransaction:
    if not isinstance(raw_tx, Mapping):
        raise MalformedImportError("Plaid transaction entry must be an object")
    tx_id = clean_text(raw_tx.get("transaction_id"))
    if not tx_id:
        raise MalformedImportError("Plaid transaction is missing transaction_id")
    acct_id = clean_text(raw_tx.get("account_id"))
    if not acct_id:
        raise MalformedImportError("Plaid transaction is missing account_id")
    raw_amount = parse_decimal_strict(raw_tx.get("amount"), field="amount")
    if raw_amount is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError("Plaid transaction is missing amount")
    # Plaid positive = outflow; LedgerComb convention is negative = outflow.
    amount = _ZERO if raw_amount == 0 else -raw_amount
    currency = _validate_plaid_currency(raw_tx, context="transaction")

    pending = raw_tx.get("pending", False)
    if not isinstance(pending, bool):
        raise MalformedImportError("Plaid transaction 'pending' must be boolean")

    raw_date = clean_text(raw_tx.get("date"))
    try:
        tx_date = date.fromisoformat(raw_date)
    except ValueError as exc:
        raise MalformedImportError(f"Plaid transaction has invalid date: {raw_date!r}") from exc

    raw_auth_date = clean_text(raw_tx.get("authorized_date"))
    if raw_auth_date:
        try:
            transacted_date = date.fromisoformat(raw_auth_date)
        except ValueError as exc:
            raise MalformedImportError(
                f"Plaid transaction has invalid authorized_date: {raw_auth_date!r}"
            ) from exc
    else:
        transacted_date = tx_date

    status: TxStatus = "pending" if pending else "posted"
    posted_date: date | None = None if pending else tx_date
    raw_name = clean_text(raw_tx.get("name"))
    merchant = clean_text(raw_tx.get("merchant_name"))
    payee = merchant or raw_name
    memo = raw_name if (merchant and raw_name and raw_name != merchant) else ""
    pending_ref = clean_text(raw_tx.get("pending_transaction_id")) or None

    return CanonicalTransaction(
        source="plaid",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=acct_id,
        posted_date=posted_date,
        transacted_date=transacted_date,
        amount=amount,
        currency=currency,
        status=status,
        payee=payee,
        memo=memo,
        raw_description=raw_name,
        pending_ref=pending_ref,
    )


def _extract_removed_id(item: Any) -> str:
    if isinstance(item, Mapping):
        tx_id = clean_text(item.get("transaction_id"))
    elif isinstance(item, str):
        tx_id = clean_text(item)
    else:
        raise MalformedImportError("Plaid removed entry must be an object or string")
    if not tx_id:
        raise MalformedImportError("Plaid removed entry is missing transaction_id")
    return tx_id


def _parse_plaid_account(
    raw_acct: Mapping[str, Any],
    *,
    conn_id: str,
    institution: str,
    as_of: date,
) -> tuple[CanonicalAccount, BalanceSnapshot | None]:
    acct_id = clean_text(raw_acct.get("account_id"))
    if not acct_id:
        raise MalformedImportError("Plaid account is missing account_id")
    balances = raw_acct.get("balances")
    if not isinstance(balances, Mapping):
        raise MalformedImportError("Plaid account is missing balances object")
    currency = _validate_plaid_currency(balances, context="account balances")
    current = parse_decimal_strict(
        balances.get("current"),
        field="balances.current",
        allow_none=True,
    )
    available = parse_decimal_strict(
        balances.get("available"),
        field="balances.available",
        allow_none=True,
    )
    cash_bal = current if current is not None else _ZERO
    acct_type = clean_text(raw_acct.get("subtype") or raw_acct.get("type") or "checking").lower()
    acct_name = clean_text(raw_acct.get("name") or raw_acct.get("official_name")) or acct_id
    account = CanonicalAccount(
        source="plaid",
        conn_id=conn_id,
        id=acct_id,
        name=acct_name,
        institution=institution,
        account_type=acct_type,
        currency=currency,
        balance_mode="cash_only",
        cash_balance=cash_bal,
        total_value=cash_bal,
        available_balance=available,
        balance_date=as_of if current is not None else None,
    )
    snapshot = (
        BalanceSnapshot(
            source="plaid",
            conn_id=conn_id,
            account_id=acct_id,
            as_of_date=as_of,
            balance=current,
            currency=currency,
            unit_type="cash",
        )
        if current is not None
        else None
    )
    return account, snapshot


def sync_plaid_transactions(
    access_token: str,
    transport: PlaidSyncTransport,
    *,
    cursor: str | None = None,
    conn_id: str = "plaid",
    institution: str = "Plaid Institution",
    max_pages: int = 500,
    max_pagination_restarts: int = 3,
    as_of_fallback: date | None = None,
    prior_pending_tx_ids: Collection[str] = (),
) -> PlaidSyncResult:
    """Run a cursor-paginated Plaid ``/transactions/sync`` loop with restart and removal guards."""
    if not isinstance(access_token, str) or not access_token.strip():
        raise ConfigurationError("Plaid access_token must not be empty")
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
        raise ConfigurationError(f"max_pages must be a positive integer, got {max_pages!r}")
    if (
        isinstance(max_pagination_restarts, bool)
        or not isinstance(max_pagination_restarts, int)
        or max_pagination_restarts < 0
    ):
        raise ConfigurationError(
            f"max_pagination_restarts must be non-negative, got {max_pagination_restarts!r}"
        )

    restarts = 0
    buffered_accounts: dict[str, Mapping[str, Any]] = {}
    buffered_added: list[Any] = []
    buffered_modified: list[Any] = []
    buffered_removed: list[str] = []
    next_cursor = cursor or ""

    while True:
        page_cursor = cursor
        seen_cursors: set[str] = {cursor} if cursor is not None else set()
        buffered_accounts = {}
        buffered_added = []
        buffered_modified = []
        buffered_removed = []
        next_cursor = cursor or ""
        pages = 0
        restarted = False

        while True:
            pages += 1
            if pages > max_pages:
                raise InputLimitError(f"Plaid /transactions/sync exceeded max_pages={max_pages}")
            resp = transport(access_token, page_cursor)
            if not isinstance(resp, Mapping):
                raise MalformedImportError("Plaid sync page must be an object")

            error_code = resp.get("error_code")
            if error_code == "TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION":
                if restarts >= max_pagination_restarts:
                    raise LedgerCombError(
                        f"Plaid sync exceeded max pagination restarts ({max_pagination_restarts})"
                    )
                restarts += 1
                restarted = True
                break
            if error_code == "ITEM_LOGIN_REQUIRED":
                degraded_conn = Connection(
                    source="plaid",
                    conn_id=conn_id,
                    institution=institution,
                    status="degraded",
                    error_codes=("PLAID_LOGIN_REQUIRED",),
                )
                login_warn = NormalizationWarning(
                    code="PLAID_LOGIN_REQUIRED",
                    account_key=conn_id,
                    detail="Plaid item requires user re-authentication",
                )
                return PlaidSyncResult(
                    dataset=NormalizedDataset(
                        connections=(degraded_conn,),
                        accounts=(),
                        snapshots=(),
                        transactions=(),
                        holdings=(),
                        warnings=(login_warn,),
                    ),
                    next_cursor=cursor or "",
                    removed_settled_tx_ids=(),
                    removed_pending_tx_ids=(),
                )
            if error_code:
                safe_code = _scrub_secret(str(error_code), access_token)
                safe_msg = _scrub_secret(str(resp.get("error_message") or ""), access_token)
                detail = f"{safe_code}: {safe_msg}" if safe_msg else safe_code
                raise LedgerCombError(f"Plaid sync failed ({detail})")

            page_accounts = resp.get("accounts", [])
            page_added = resp.get("added", [])
            page_modified = resp.get("modified", [])
            page_removed = resp.get("removed", [])
            if not all(
                isinstance(seq, list)
                for seq in (page_accounts, page_added, page_modified, page_removed)
            ):
                raise MalformedImportError(
                    "Plaid accounts/added/modified/removed fields must be lists"
                )
            for raw_acct in page_accounts:
                if not isinstance(raw_acct, Mapping):
                    raise MalformedImportError("Plaid account entry must be an object")
                acct_id = clean_text(raw_acct.get("account_id"))
                if not acct_id:
                    raise MalformedImportError("Plaid account is missing account_id")
                buffered_accounts[acct_id] = raw_acct
            buffered_added.extend(page_added)
            buffered_modified.extend(page_modified)
            buffered_removed.extend(_extract_removed_id(item) for item in page_removed)

            page_next = resp.get("next_cursor")
            if not isinstance(page_next, str):
                raise MalformedImportError("Plaid response missing string next_cursor")
            next_cursor = page_next

            has_more = resp.get("has_more", False)
            if not isinstance(has_more, bool):
                raise MalformedImportError("Plaid response 'has_more' must be boolean")
            if not has_more:
                break
            if not page_next or page_next == page_cursor or page_next in seen_cursors:
                raise LedgerCombError(
                    "Plaid /transactions/sync returned empty or repeating next_cursor"
                )
            seen_cursors.add(page_next)
            page_cursor = page_next

        if not restarted:
            break

    tx_by_id: dict[str, CanonicalTransaction] = {}
    for raw_tx in buffered_added:
        tx = _parse_plaid_tx(raw_tx, conn_id=conn_id)
        tx_by_id[tx.tx_id] = tx
    for raw_tx in buffered_modified:
        tx = _parse_plaid_tx(raw_tx, conn_id=conn_id)
        tx_by_id[tx.tx_id] = tx

    prior_pending_set = frozenset(
        cleaned for raw_id in prior_pending_tx_ids if (cleaned := clean_text(raw_id))
    )
    removed_pending: list[str] = []
    removed_settled: list[str] = []
    warnings: list[NormalizationWarning] = []
    seen_removed: set[str] = set()
    for removed_id in buffered_removed:
        if removed_id in seen_removed:
            continue
        seen_removed.add(removed_id)
        existing = tx_by_id.get(removed_id)
        if existing is not None and existing.status == "pending":
            del tx_by_id[removed_id]
            removed_pending.append(removed_id)
        elif existing is None and removed_id in prior_pending_set:
            removed_pending.append(removed_id)
        else:
            removed_settled.append(removed_id)
            account_key = f"{conn_id}:{existing.account_id}" if existing is not None else conn_id
            warnings.append(
                NormalizationWarning(
                    code="PLAID_SETTLED_TX_REMOVED_REVIEW",
                    account_key=account_key,
                    detail=f"removed settled tx requires review: {terminal_safe_text(removed_id)}",
                )
            )

    as_of = as_of_fallback or datetime.now(UTC).date()
    accounts: list[CanonicalAccount] = []
    snapshots: list[BalanceSnapshot] = []
    for raw_acct in buffered_accounts.values():
        acct, snap = _parse_plaid_account(
            raw_acct,
            conn_id=conn_id,
            institution=institution,
            as_of=as_of,
        )
        accounts.append(acct)
        if snap is not None:
            snapshots.append(snap)

    connection = Connection(source="plaid", conn_id=conn_id, institution=institution)
    dataset = NormalizedDataset(
        connections=(connection,),
        accounts=tuple(accounts),
        snapshots=tuple(snapshots),
        transactions=tuple(tx_by_id.values()),
        holdings=(),
        warnings=tuple(warnings),
    )
    return PlaidSyncResult(
        dataset=dataset,
        next_cursor=next_cursor,
        removed_settled_tx_ids=tuple(removed_settled),
        removed_pending_tx_ids=tuple(removed_pending),
    )


class PlaidConnector:
    """``SourceConnector`` wrapper around ``sync_plaid_transactions``."""

    def __init__(
        self,
        access_token: str,
        transport: PlaidSyncTransport,
        *,
        cursor: str | None = None,
        conn_id: str = "plaid",
        institution: str = "Plaid Institution",
        max_pages: int = 500,
        max_pagination_restarts: int = 3,
        prior_pending_tx_ids: Collection[str] = (),
    ) -> None:
        self._access_token = access_token
        self._transport = transport
        self._cursor = cursor
        self._conn_id = conn_id
        self._institution = institution
        self._max_pages = max_pages
        self._max_pagination_restarts = max_pagination_restarts
        self._prior_pending_tx_ids: frozenset[str] = frozenset(
            cleaned for raw_id in prior_pending_tx_ids if (cleaned := clean_text(raw_id))
        )
        self.last_result: PlaidSyncResult | None = None

    @property
    def name(self) -> str:
        """Return connector identifier."""
        return "plaid"

    def fetch(self) -> NormalizedDataset:
        """Execute a cursor sync and return the normalized dataset."""
        result = sync_plaid_transactions(
            self._access_token,
            self._transport,
            cursor=self._cursor,
            conn_id=self._conn_id,
            institution=self._institution,
            max_pages=self._max_pages,
            max_pagination_restarts=self._max_pagination_restarts,
            prior_pending_tx_ids=self._prior_pending_tx_ids,
        )
        self.last_result = result
        self._cursor = result.next_cursor
        pending_in_run = {t.tx_id for t in result.dataset.transactions if t.status == "pending"}
        settled_in_run = {t.tx_id for t in result.dataset.transactions if t.status == "posted"}
        self._prior_pending_tx_ids = (
            self._prior_pending_tx_ids
            - set(result.removed_pending_tx_ids)
            - set(result.removed_settled_tx_ids)
            - settled_in_run
        ) | pending_in_run
        return result.dataset


__all__ = [
    "PlaidConnector",
    "PlaidSyncResult",
    "PlaidSyncTransport",
    "make_plaid_https_transport",
    "sync_plaid_transactions",
]
