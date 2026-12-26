"""Canonical settled-only JSONL/CSV archive sink and secret-scrubbed SpendComb hook."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import shutil
import stat
import subprocess
import tempfile
from datetime import date
from decimal import Decimal
from pathlib import Path

from ledgercomb._safe_io import PinnedDir, resolve_ledger_root
from ledgercomb.exceptions import ConfigurationError, LedgerCombError
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalTransaction,
    HoldingLot,
    NormalizedDataset,
)
from ledgercomb.reconcile import ReconciliationResult, reconcile_transactions
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text

_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n")
_FORMULA_TRIGGERS: tuple[str, ...] = ("=", "+", "-", "@")
_LEADING_FORMULA_WS = (
    " \t\r\n\v\f\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u200b\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_CSV_HEADERS: tuple[str, ...] = (
    "tx_id",
    "source",
    "conn_id",
    "account_id",
    "date",
    "transacted_date",
    "amount",
    "currency",
    "status",
    "payee",
    "memo",
    "category_account",
)


def _neutralize_csv_cell(value: str) -> str:
    """Prefix spreadsheet-formula leading characters (even after whitespace/BOM) with a quote."""
    if value.startswith(_FORMULA_PREFIXES) or value.lstrip(_LEADING_FORMULA_WS).startswith(
        _FORMULA_TRIGGERS
    ):
        return f"'{value}"
    return value


def _effective_date(tx: CanonicalTransaction) -> date:
    return tx.posted_date if tx.posted_date is not None else tx.transacted_date


def _tx_sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (_effective_date(tx), tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


def _balance_sort_key(
    snap: BalanceSnapshot,
) -> tuple[date, str, str, str, str, Decimal, str]:
    return (
        snap.as_of_date,
        snap.conn_id,
        snap.account_id,
        snap.unit_type,
        snap.currency,
        snap.balance,
        snap.source,
    )


def _holding_sort_key(
    lot: HoldingLot,
) -> tuple[date, str, str, str, str, int, Decimal, str]:
    acq = lot.acquisition_date.isoformat() if lot.acquisition_date is not None else ""
    return (
        lot.as_of_date,
        lot.conn_id,
        lot.account_id,
        lot.commodity,
        lot.holding_id,
        lot.lot_tier,
        lot.shares,
        acq,
    )


def _opt_decimal_str(value: Decimal | None) -> str | None:
    return str(value) if value is not None else None


def _encode_jsonl(records: list[dict[str, object]]) -> bytes:
    if not records:
        return b""
    lines = [
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        for record in records
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


class ArchiveSink:
    """``LedgerSink`` emitting deterministic JSONL/CSV archives with settled/pending isolation."""

    def __init__(self, archive_dir: Path, ruleset: MappingRuleset | None = None) -> None:
        self._archive_dir = archive_dir
        self._ruleset = ruleset

    @property
    def name(self) -> str:
        """Return sink identifier."""
        return "archive"

    def _category_for(self, tx: CanonicalTransaction) -> str:
        if self._ruleset is None:
            return ""
        category, _payee, _tags = self._ruleset.match_transaction(tx)
        return category

    def _tx_record(self, tx: CanonicalTransaction) -> dict[str, object]:
        return {
            "tx_id": tx.tx_id,
            "source": tx.source,
            "conn_id": tx.conn_id,
            "account_id": tx.account_id,
            "date": _effective_date(tx).isoformat(),
            "transacted_date": tx.transacted_date.isoformat(),
            "amount": str(tx.amount),
            "currency": tx.currency,
            "status": tx.status,
            "payee": tx.payee,
            "memo": tx.memo,
            "category_account": self._category_for(tx),
        }

    def _render_csv(self, settled_records: list[dict[str, object]]) -> bytes:
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(_CSV_HEADERS)
        for rec in settled_records:
            writer.writerow(
                [
                    _neutralize_csv_cell(str(rec["tx_id"])),
                    _neutralize_csv_cell(str(rec["source"])),
                    _neutralize_csv_cell(str(rec["conn_id"])),
                    _neutralize_csv_cell(str(rec["account_id"])),
                    str(rec["date"]),
                    str(rec["transacted_date"]),
                    str(rec["amount"]),
                    _neutralize_csv_cell(str(rec["currency"])),
                    _neutralize_csv_cell(str(rec["status"])),
                    _neutralize_csv_cell(str(rec["payee"])),
                    _neutralize_csv_cell(str(rec["memo"])),
                    _neutralize_csv_cell(str(rec["category_account"])),
                ]
            )
        return buf.getvalue().encode("utf-8")

    def render(
        self,
        dataset: NormalizedDataset,
        *,
        reconciliation: ReconciliationResult | None = None,
    ) -> dict[str, bytes]:
        """Render deterministic archive files in memory without touching the filesystem."""
        rec = (
            reconciliation
            if reconciliation is not None
            else reconcile_transactions(dataset.transactions, ruleset=self._ruleset)
        )
        settled = sorted(rec.settled_transactions, key=_tx_sort_key)
        pending = sorted(rec.pending_transactions, key=_tx_sort_key)
        settled_records = [self._tx_record(tx) for tx in settled]
        pending_records = [self._tx_record(tx) for tx in pending]

        balance_records: list[dict[str, object]] = [
            {
                "source": snap.source,
                "conn_id": snap.conn_id,
                "account_id": snap.account_id,
                "as_of_date": snap.as_of_date.isoformat(),
                "balance": str(snap.balance),
                "currency": snap.currency,
                "unit_type": snap.unit_type,
            }
            for snap in sorted(dataset.snapshots, key=_balance_sort_key)
        ]

        holding_records: list[dict[str, object]] = [
            {
                "source": lot.source,
                "conn_id": lot.conn_id,
                "account_id": lot.account_id,
                "holding_id": lot.holding_id,
                "commodity": lot.commodity,
                "raw_symbol": lot.raw_symbol,
                "description": lot.description,
                "as_of_date": lot.as_of_date.isoformat(),
                "lot_tier": lot.lot_tier,
                "basis_source": lot.basis_source,
                "market_value_currency": lot.market_value_currency,
                "cost_currency": lot.cost_currency,
                "fx_rate": _opt_decimal_str(lot.fx_rate),
                "shares": str(lot.shares),
                "cost_basis": _opt_decimal_str(lot.cost_basis),
                "purchase_price": _opt_decimal_str(lot.purchase_price),
                "market_value": _opt_decimal_str(lot.market_value),
                "implied_price": _opt_decimal_str(lot.implied_price),
                "acquisition_date": (
                    lot.acquisition_date.isoformat() if lot.acquisition_date is not None else None
                ),
            }
            for lot in sorted(dataset.holdings, key=_holding_sort_key)
        ]

        return {
            "balances.jsonl": _encode_jsonl(balance_records),
            "holdings.jsonl": _encode_jsonl(holding_records),
            "pending.jsonl": _encode_jsonl(pending_records),
            "transactions.csv": self._render_csv(settled_records),
            "transactions.jsonl": _encode_jsonl(settled_records),
        }

    def write(
        self,
        dataset: NormalizedDataset,
        *,
        dry_run: bool = True,
        reconciliation: ReconciliationResult | None = None,
    ) -> list[str]:
        """Write changed archive files atomically (0o600), returning updated relative names."""
        rendered = self.render(dataset, reconciliation=reconciliation)
        ordered_names = sorted(rendered)
        if dry_run:
            if not self._archive_dir.exists():
                return ordered_names
            changed: list[str] = []
            with PinnedDir(self._archive_dir, create=False) as pdir:
                for rel_name in ordered_names:
                    try:
                        existing = pdir.open_bytes(rel_name)
                    except FileNotFoundError:
                        changed.append(rel_name)
                        continue
                    if existing != rendered[rel_name]:
                        changed.append(rel_name)
            return changed

        updated: list[str] = []
        with PinnedDir(self._archive_dir, create=True) as pdir:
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
        return updated


def run_spendcomb_hook(
    archive_dir: Path,
    *,
    spendcomb_executable: str | None = None,
    timeout_seconds: float = 60.0,
) -> int:
    """Invoke ``spendcomb`` on settled ``transactions.jsonl`` with a secret-scrubbed env."""
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int | float)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ConfigurationError(
            f"timeout_seconds must be a finite positive number, got {timeout_seconds!r}"
        )
    if spendcomb_executable is not None:
        if (
            type(spendcomb_executable) is not str
            or not spendcomb_executable.strip()
            or "\x00" in spendcomb_executable
        ):
            raise ConfigurationError("spendcomb_executable must be a valid absolute path")
        if not os.path.isabs(spendcomb_executable):
            raise ConfigurationError(
                f"spendcomb_executable must be an absolute path: {spendcomb_executable!r}"
            )
        try:
            exe_st = os.stat(spendcomb_executable)
        except OSError as exc:
            raise ConfigurationError(
                f"spendcomb executable not accessible: {spendcomb_executable}"
            ) from exc
        if not stat.S_ISREG(exe_st.st_mode) or not os.access(spendcomb_executable, os.X_OK):
            raise ConfigurationError(
                f"spendcomb_executable must be an executable regular file: {spendcomb_executable}"
            )
        exe = spendcomb_executable
    else:
        found = shutil.which("spendcomb")
        if not found:
            raise ConfigurationError("spendcomb executable not found on PATH")
        exe = found

    resolved_dir = resolve_ledger_root(archive_dir)
    if not resolved_dir.is_dir():
        raise ConfigurationError(f"Archive directory does not exist: {archive_dir}")
    tx_jsonl = resolved_dir / "transactions.jsonl"
    if os.path.islink(tx_jsonl):
        raise ConfigurationError(f"Refusing symlink archive file: {tx_jsonl}")
    try:
        tx_st = os.lstat(tx_jsonl)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"Archive file not found: {tx_jsonl}") from exc
    except OSError as exc:
        raise ConfigurationError(f"Cannot inspect archive file: {tx_jsonl}") from exc
    if not stat.S_ISREG(tx_st.st_mode):
        raise ConfigurationError(f"Archive file must be a regular file: {tx_jsonl}")

    with tempfile.TemporaryDirectory(prefix="ledgercomb-spendcomb-") as tmp_home:
        clean_env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": tmp_home,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        try:
            proc = subprocess.run(  # noqa: S603 - explicit argv list, shell=False, scrubbed env
                [exe, "--input", str(tx_jsonl)],
                env=clean_env,
                cwd=str(resolved_dir),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise LedgerCombError(f"spendcomb hook timed out after {timeout_seconds}s") from exc
        except OSError as exc:
            detail = redact_secrets(terminal_safe_text(str(exc)))
            raise LedgerCombError(f"Failed to execute spendcomb hook: {detail}") from exc
    return proc.returncode


__all__ = [
    "ArchiveSink",
    "_neutralize_csv_cell",
    "run_spendcomb_hook",
]
