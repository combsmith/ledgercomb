"""Settled-only Firefly III archive and hardened API push sink."""

from __future__ import annotations

import json
import math
import os
import stat
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from ledgercomb._safe_io import (
    PinnedDir,
    build_safe_opener,
    read_bounded_response,
    read_bounded_text,
    resolve_ledger_root,
    validate_endpoint_url,
)
from ledgercomb.exceptions import ConfigurationError, InputLimitError, LedgerCombError
from ledgercomb.models import CanonicalTransaction, NormalizedDataset
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text, validate_currency
from ledgercomb.transfers import encode_compound_key, pair_transfers

_ARCHIVE_FILENAME = "firefly_transactions.json"
_MAX_TOKEN_BYTES = 4096
_MAX_RESPONSE_BYTES = 1_048_576
_MAX_ERROR_BYTES = 65_536
_MAX_ERROR_DETAIL_CHARS = 500


@dataclass(frozen=True, slots=True)
class FireflyPushResult:
    """Summary of a Firefly III transaction push or dry-run."""

    submitted: int
    created: int
    skipped_duplicates: int


def _effective_date(tx: CanonicalTransaction) -> date:
    return tx.posted_date if tx.posted_date is not None else tx.transacted_date


def _tx_sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (_effective_date(tx), tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


def _format_decimal_abs(amount: Decimal) -> str:
    """Format ``abs(amount)`` preserving exact decimal scale without scientific notation."""
    return format(abs(amount), "f")


def _account_field(ref: str, *, side: str) -> dict[str, str]:
    cleaned = terminal_safe_text(ref)
    if cleaned.isascii() and cleaned.isdigit():
        return {f"{side}_id": cleaned}
    return {f"{side}_name": cleaned}


def _read_secret_token(token_file: Path) -> str:
    raw_path = str(token_file)
    if not raw_path or "\x00" in raw_path or ".." in token_file.parts:
        raise ConfigurationError(f"Unsafe Firefly token file path: {token_file!r}")
    try:
        st = os.lstat(token_file)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"Firefly token file not found: {token_file}") from exc
    except OSError as exc:
        raise ConfigurationError(f"Cannot inspect Firefly token file: {token_file}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ConfigurationError(f"Refusing symlink Firefly token file: {token_file}")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigurationError(f"Firefly token file must be a regular file: {token_file}")
    if (st.st_mode & 0o077) != 0:
        raise ConfigurationError(
            f"Firefly token file permissions must not allow group/other access: {token_file}"
        )
    if st.st_size <= 0 or st.st_size > _MAX_TOKEN_BYTES:
        raise ConfigurationError(
            f"Firefly token file must be between 1 and {_MAX_TOKEN_BYTES} bytes: {token_file}"
        )
    try:
        content = read_bounded_text(token_file, limit=_MAX_TOKEN_BYTES)
    except (InputLimitError, OSError) as exc:
        raise ConfigurationError(f"Failed to read Firefly token file: {token_file}") from exc
    if "\ufffd" in content:
        raise ConfigurationError(f"Firefly token file is not valid UTF-8: {token_file}")
    token = content.strip()
    if not token:
        raise ConfigurationError(f"Firefly token file is empty: {token_file}")
    if any(ch in token for ch in ("\r", "\n", "\x00")):
        raise ConfigurationError(f"Firefly token file contains invalid control chars: {token_file}")
    return token


def _scrub_error(text: str, token: str) -> str:
    masked = text.replace(token, "<REDACTED>") if token else text
    cleaned = redact_secrets(terminal_safe_text(masked))
    if len(cleaned) > _MAX_ERROR_DETAIL_CHARS:
        return cleaned[:_MAX_ERROR_DETAIL_CHARS]
    return cleaned


def _validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ConfigurationError(f"timeout must be a finite positive number, got {timeout!r}")
    return float(timeout)


def _read_error_body(exc: urllib.error.HTTPError) -> str:
    try:
        data = read_bounded_response(exc, limit=_MAX_ERROR_BYTES)
    except (InputLimitError, OSError, ValueError):
        return ""
    finally:
        if exc.fp is not None:
            try:
                exc.fp.close()
            except OSError:
                pass
    return data.decode("utf-8", errors="replace")


class FireflySink:
    """Settled-only Firefly III payload builder, JSON archive writer, and API push sink."""

    def __init__(
        self,
        output_dir: Path | None = None,
        ruleset: MappingRuleset | None = None,
        *,
        account_map: Mapping[str, str] | None = None,
    ) -> None:
        self.output_dir = output_dir
        self._ruleset = ruleset
        self._account_map = dict(account_map) if account_map is not None else {}

    @property
    def name(self) -> str:
        """Return sink identifier."""
        return "firefly"

    def _resolve_account_ref(self, tx: CanonicalTransaction) -> str:
        acct_key = f"{tx.conn_id}:{tx.account_id}"
        return (
            self._account_map.get(acct_key) or self._account_map.get(tx.account_id) or tx.account_id
        )

    def _build_transfer_payload(
        self,
        out_tx: CanonicalTransaction,
        in_tx: CanonicalTransaction,
    ) -> dict[str, Any]:
        out_payee = terminal_safe_text(out_tx.payee)
        out_memo = terminal_safe_text(out_tx.memo)
        in_memo = terminal_safe_text(in_tx.memo)
        description = out_payee or out_memo or in_memo or "Transaction"
        notes = out_memo if out_memo and out_memo != description else ""
        payload: dict[str, Any] = {
            "type": "transfer",
            "date": _effective_date(out_tx).isoformat(),
            "amount": _format_decimal_abs(out_tx.amount),
            "currency_code": validate_currency(out_tx.currency),
            "description": description,
            "external_id": encode_compound_key(out_tx.compound_key),
        }
        payload.update(_account_field(self._resolve_account_ref(out_tx), side="source"))
        payload.update(_account_field(self._resolve_account_ref(in_tx), side="destination"))
        if notes:
            payload["notes"] = notes
        return payload

    def _build_single_payload(self, tx: CanonicalTransaction) -> dict[str, Any]:
        category_name = ""
        raw_payee = tx.payee
        if self._ruleset is not None:
            matched_category, matched_payee, _tags = self._ruleset.match_transaction(tx)
            category_name = terminal_safe_text(matched_category)
            raw_payee = matched_payee
        safe_payee = terminal_safe_text(raw_payee)
        safe_memo = terminal_safe_text(tx.memo)
        description = safe_payee or safe_memo or "Transaction"
        notes = safe_memo if safe_memo and safe_memo != description else ""
        counterparty = safe_payee or description
        account_ref = self._resolve_account_ref(tx)

        payload: dict[str, Any] = {
            "date": _effective_date(tx).isoformat(),
            "amount": _format_decimal_abs(tx.amount),
            "currency_code": validate_currency(tx.currency),
            "description": description,
            "external_id": encode_compound_key(tx.compound_key),
        }
        if tx.amount < 0:
            payload["type"] = "withdrawal"
            payload.update(_account_field(account_ref, side="source"))
            payload["destination_name"] = counterparty
        else:
            payload["type"] = "deposit"
            payload["source_name"] = counterparty
            payload.update(_account_field(account_ref, side="destination"))
        if notes:
            payload["notes"] = notes
        if category_name:
            payload["category_name"] = category_name
        return payload

    def build_payloads(self, dataset: NormalizedDataset) -> list[dict[str, Any]]:
        """Build deterministic Firefly III transaction entries for settled records only."""
        settled = sorted(
            (tx for tx in dataset.transactions if tx.status == "posted" and tx.amount != 0),
            key=_tx_sort_key,
        )
        if not settled:
            return []
        pairing_decisions = (
            pair_transfers(settled, self._ruleset).decisions if self._ruleset is not None else {}
        )
        tx_by_key = {tx.compound_key: tx for tx in settled}

        payloads: list[dict[str, Any]] = []
        seen_links: set[str] = set()
        for tx in settled:
            decision = pairing_decisions.get(tx.compound_key)
            if decision is not None:
                if decision.link_id in seen_links:
                    continue
                partner = tx_by_key.get(decision.partner_key)
                if partner is not None:
                    out_tx, in_tx = (tx, partner) if tx.amount < 0 else (partner, tx)
                    payloads.append(self._build_transfer_payload(out_tx, in_tx))
                    seen_links.add(decision.link_id)
                    continue
            payloads.append(self._build_single_payload(tx))
        return payloads

    def write_archive(self, dataset: NormalizedDataset, *, dry_run: bool = True) -> list[str]:
        """Write deterministic ``firefly_transactions.json`` atomically (0o600)."""
        if self.output_dir is None:
            raise ConfigurationError("FireflySink output_dir must be set to write archive")
        root = resolve_ledger_root(self.output_dir)
        payloads = self.build_payloads(dataset)
        document = {"error_if_duplicate_hash": True, "transactions": payloads}
        data = (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode(
            "utf-8"
        )
        if dry_run:
            if not root.exists():
                return [_ARCHIVE_FILENAME]
            with PinnedDir(root, create=False) as pdir:
                try:
                    existing = pdir.open_bytes(_ARCHIVE_FILENAME)
                except FileNotFoundError:
                    return [_ARCHIVE_FILENAME]
            return [] if existing == data else [_ARCHIVE_FILENAME]

        with PinnedDir(root, create=True) as pdir:
            prior: bytes | None
            try:
                prior = pdir.open_bytes(_ARCHIVE_FILENAME)
            except FileNotFoundError:
                prior = None
            if prior == data:
                return []
            pdir.write_atomic_bytes(_ARCHIVE_FILENAME, data, mode=0o600)
        return [_ARCHIVE_FILENAME]

    def push_transactions(
        self,
        dataset: NormalizedDataset,
        *,
        base_url: str,
        token_file: Path,
        allowed_private_hosts: frozenset[str] = frozenset(),
        dry_run: bool = True,
        opener: urllib.request.OpenerDirector | None = None,
        timeout: float = 30.0,
    ) -> FireflyPushResult:
        """Validate endpoint/token and push settled transactions to Firefly III."""
        checked_timeout = _validate_timeout(timeout)
        token = _read_secret_token(token_file)
        validate_endpoint_url(base_url, allowed_private_hosts=allowed_private_hosts)
        payloads = self.build_payloads(dataset)
        if dry_run or not payloads:
            return FireflyPushResult(
                submitted=len(payloads),
                created=0,
                skipped_duplicates=0,
            )

        endpoint = f"{base_url.rstrip('/')}/api/v1/transactions"
        active_opener = (
            opener
            if opener is not None
            else build_safe_opener(allowed_private_hosts=allowed_private_hosts)
        )
        created = 0
        skipped_duplicates = 0
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        for entry in payloads:
            body = json.dumps(
                {"error_if_duplicate_hash": True, "transactions": [entry]},
                sort_keys=True,
                ensure_ascii=True,
            ).encode("utf-8")
            req = urllib.request.Request(  # noqa: S310 - validated endpoint + safe opener
                endpoint,
                data=body,
                headers=headers,
                method="POST",
            )
            try:
                with active_opener.open(req, timeout=checked_timeout) as resp:
                    read_bounded_response(resp, limit=_MAX_RESPONSE_BYTES)
                created += 1
            except urllib.error.HTTPError as exc:
                err_body = _read_error_body(exc)
                if exc.code == 422 and "duplicate" in err_body.lower():
                    skipped_duplicates += 1
                    continue
                detail = _scrub_error(err_body or str(exc.reason), token)
                raise LedgerCombError(f"Firefly III API error HTTP {exc.code}: {detail}") from None
            except urllib.error.URLError as exc:
                detail = _scrub_error(str(exc.reason), token)
                raise LedgerCombError(f"Firefly III request failed: {detail}") from None
            except (InputLimitError, OSError, TimeoutError) as exc:
                detail = _scrub_error(str(exc), token)
                raise LedgerCombError(f"Firefly III request failed: {detail}") from None

        return FireflyPushResult(
            submitted=len(payloads),
            created=created,
            skipped_duplicates=skipped_duplicates,
        )


__all__ = [
    "FireflyPushResult",
    "FireflySink",
]
