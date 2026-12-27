"""Settled-only Actual Budget CSV and integer-minor-unit JSON export sink."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import stat
from collections import defaultdict
from collections.abc import Mapping
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

from ledgercomb._safe_io import PinnedDir, resolve_ledger_root
from ledgercomb.models import CanonicalTransaction, NormalizedDataset, require_decimal
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import terminal_safe_text, validate_currency
from ledgercomb.sinks.archive_sink import _neutralize_csv_cell
from ledgercomb.transfers import encode_compound_key

_ZERO_DECIMAL_CURRENCIES: frozenset[str] = frozenset(
    {
        "BIF",
        "CLP",
        "DJF",
        "GNF",
        "ISK",
        "JPY",
        "KMF",
        "KRW",
        "PYG",
        "RWF",
        "UGX",
        "VND",
        "VUV",
        "XAF",
        "XOF",
        "XPF",
    }
)
_THREE_DECIMAL_CURRENCIES: frozenset[str] = frozenset(
    {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}
)
_CSV_HEADERS: tuple[str, ...] = ("Date", "Payee", "Notes", "Category", "Amount")
_JSON_FILENAME = "actual_import.json"
_SLUG_NON_SAFE_RE = re.compile(r"[^a-z0-9_-]+")
_ACTUAL_CSV_RE = re.compile(r"^actual_[a-z0-9][a-z0-9_-]*-[0-9a-f]{8}\.csv$")
_MAX_SLUG_LEN = 48
_DIGEST_LEN = 8


def _effective_date(tx: CanonicalTransaction) -> date:
    return tx.posted_date if tx.posted_date is not None else tx.transacted_date


def _tx_sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (_effective_date(tx), tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


def _account_slug(account_label: str) -> str:
    digest = hashlib.sha256(account_label.encode("utf-8")).hexdigest()[:_DIGEST_LEN]
    raw = _SLUG_NON_SAFE_RE.sub("-", account_label.lower()).strip("-_")
    max_prefix = _MAX_SLUG_LEN - _DIGEST_LEN - 1
    prefix = raw[:max_prefix].rstrip("-_") if raw else "account"
    if not prefix:
        prefix = "account"
    return f"{prefix}-{digest}"


def quantize_minor_units(amount: Decimal, currency: str) -> int:
    """Convert a finite ``Decimal`` amount to exact integer minor units for ``currency``."""
    checked = require_decimal(amount, "amount")
    if checked is None:
        raise ValueError("amount must be a finite Decimal, got None")
    if not isinstance(currency, str):
        raise ValueError(f"currency must be a str, got {type(currency).__name__}")
    code = validate_currency(currency)
    if code in _ZERO_DECIMAL_CURRENCIES:
        exponent = 0
    elif code in _THREE_DECIMAL_CURRENCIES:
        exponent = 3
    else:
        exponent = 2
    scaled = checked * (Decimal(10) ** exponent)
    quantized = scaled.quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(quantized)


class ActualSink:
    """Settled-only Actual Budget CSV and consolidated JSON export sink."""

    def __init__(
        self,
        output_dir: Path,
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
        return "actual"

    def _resolve_account_label(self, tx: CanonicalTransaction) -> str:
        acct_key = f"{tx.conn_id}:{tx.account_id}"
        raw = self._account_map.get(acct_key) or self._account_map.get(tx.account_id) or acct_key
        return terminal_safe_text(raw) or "account"

    def _resolve_fields(self, tx: CanonicalTransaction) -> tuple[str, str, str]:
        raw_payee = tx.payee
        category = ""
        if self._ruleset is not None:
            matched_category, matched_payee, _tags = self._ruleset.match_transaction(tx)
            category = terminal_safe_text(matched_category)
            raw_payee = matched_payee
        return (
            terminal_safe_text(raw_payee),
            terminal_safe_text(tx.memo),
            category,
        )

    def _render_account_csv(self, txs: list[CanonicalTransaction]) -> bytes:
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(_CSV_HEADERS)
        for tx in txs:
            safe_payee, safe_memo, safe_category = self._resolve_fields(tx)
            writer.writerow(
                [
                    _effective_date(tx).isoformat(),
                    _neutralize_csv_cell(safe_payee),
                    _neutralize_csv_cell(safe_memo),
                    _neutralize_csv_cell(safe_category),
                    format(tx.amount, "f"),
                ]
            )
        return buf.getvalue().encode("utf-8")

    def render(self, dataset: NormalizedDataset) -> dict[str, bytes]:
        """Render deterministic per-account CSVs and ``actual_import.json`` in memory."""
        settled = sorted(
            (tx for tx in dataset.transactions if tx.status == "posted"),
            key=_tx_sort_key,
        )
        grouped: dict[str, list[CanonicalTransaction]] = defaultdict(list)
        for tx in settled:
            grouped[self._resolve_account_label(tx)].append(tx)

        rendered: dict[str, bytes] = {}
        accounts_json: dict[str, list[dict[str, object]]] = {}
        for account_label in sorted(grouped):
            txs = grouped[account_label]
            csv_name = f"actual_{_account_slug(account_label)}.csv"
            rendered[csv_name] = self._render_account_csv(txs)
            entries: list[dict[str, object]] = []
            for tx in txs:
                safe_payee, safe_memo, safe_category = self._resolve_fields(tx)
                currency = validate_currency(tx.currency)
                entries.append(
                    {
                        "imported_id": encode_compound_key(tx.compound_key),
                        "date": _effective_date(tx).isoformat(),
                        "amount": quantize_minor_units(tx.amount, currency),
                        "currency": currency,
                        "payee_name": safe_payee,
                        "notes": safe_memo,
                        "category": safe_category,
                        "cleared": True,
                    }
                )
            accounts_json[account_label] = entries

        import_doc = {"schema_version": 1, "accounts": accounts_json}
        rendered[_JSON_FILENAME] = (
            json.dumps(import_doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        return rendered

    @staticmethod
    def _is_stale_actual_csv(
        pdir: PinnedDir,
        name: str,
        rendered: Mapping[str, bytes],
    ) -> bool:
        if name in rendered or _ACTUAL_CSV_RE.fullmatch(name) is None:
            return False
        try:
            st = os.lstat(pdir._target(name), **pdir._dir_kw())
        except OSError:
            return False
        return stat.S_ISREG(st.st_mode)

    def write(self, dataset: NormalizedDataset, *, dry_run: bool = True) -> list[str]:
        """Write changed Actual Budget export files atomically (0o600) and prune stale CSVs."""
        root = resolve_ledger_root(self.output_dir)
        rendered = self.render(dataset)
        ordered_names = sorted(rendered)
        if dry_run:
            if not root.exists():
                return ordered_names
            changed: list[str] = []
            with PinnedDir(root, create=False) as pdir:
                for rel_name in ordered_names:
                    try:
                        existing = pdir.open_bytes(rel_name)
                    except FileNotFoundError:
                        changed.append(rel_name)
                        continue
                    if existing != rendered[rel_name]:
                        changed.append(rel_name)
                for entry in pdir.list_entries():
                    if self._is_stale_actual_csv(pdir, entry, rendered):
                        changed.append(entry)
            return sorted(changed)

        updated: list[str] = []
        unlinked_any = False
        with PinnedDir(root, create=True) as pdir:
            for rel_name in ordered_names:
                payload = rendered[rel_name]
                prior: bytes | None
                try:
                    prior = pdir.open_bytes(rel_name)
                except FileNotFoundError:
                    prior = None
                if prior == payload:
                    continue
                pdir.write_atomic_bytes(rel_name, payload, mode=0o600)
                updated.append(rel_name)
            for entry in pdir.list_entries():
                if self._is_stale_actual_csv(pdir, entry, rendered):
                    pdir.unlink(entry, missing_ok=True)
                    updated.append(entry)
                    unlinked_any = True
            if unlinked_any:
                pdir._fsync()
        return sorted(updated)


__all__ = [
    "ActualSink",
    "quantize_minor_units",
]
