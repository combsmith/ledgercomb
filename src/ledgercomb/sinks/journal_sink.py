"""Deterministic hledger and Ledger-CLI ``.journal`` sink with hand-edit preservation."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Literal

from ledgercomb._safe_io import PinnedDir, read_bounded_text, resolve_ledger_root
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerRollbackError,
)
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
)
from ledgercomb.reconcile import (
    ReconciliationResult,
    TombstoneSet,
    compute_tx_fingerprint,
    reconcile_transactions,
)
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import (
    terminal_safe_text,
    validate_beancount_account,
    validate_currency,
    validate_iso_date,
)
from ledgercomb.transfers import (
    ExistingLedgerEntryMeta,
    TransferDecision,
    TransferPairingResult,
    encode_compound_key,
    pair_transfers,
)

JournalDialect = Literal["hledger", "ledger"]

_ALLOWED_DIALECTS: frozenset[str] = frozenset({"hledger", "ledger"})
_DEFAULT_CLI_TIMEOUT_SECONDS = 60.0
_MAX_REPORTED_ERRORS = 10
_MAX_SCAN_FILES = 1_000
_SAFE_ACCOUNT_LINE_RE = re.compile(r"^account\s+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)(?:\s*;.*)?$")
_TX_HEADER_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+[*!]?\s*")
_COMMENT_META_RE = re.compile(r"^[ \t]+;\s*([a-z][a-z0-9_]*):\s*(.+?)\s*$")
_IGNORE_META_RE = re.compile(r"^[ \t]+;\s*ledgercomb_ignore:\s*(\S+)\s*$", re.MULTILINE)
_IGNORE_FP_RE = re.compile(r"^[ \t]+;\s*ledgercomb_ignore_fingerprint:\s*(\S+)\s*$", re.MULTILINE)
_PENDING_INCLUDE_RE = re.compile(r"^[ \t]*include\s+pending\.journal(?:\s*(?:;.*)?)?$")
_ANY_INCLUDE_RE = re.compile(r"^[ \t]*include\s+(.+?)\s*$")
_GLOB_CHARS_RE = re.compile(r"[*?\[\]]")
_DIRECTIVE_WHITESPACE_RE = re.compile(r"[\x00\r\n\t\v\f\u2028\u2029]+")
_SAFE_LINK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")
_MANAGED_FILES: tuple[str, ...] = (
    "main.journal",
    "accounts.journal",
    "prices.journal",
    "balances.journal",
    "transactions.journal",
    "pending.journal",
)


def _fmt_decimal(value: Decimal, *, min_decimals: int = 2) -> str:
    if value == 0:
        return "0" if min_decimals == 0 else f"0.{'0' * min_decimals}"
    raw = format(value, "f")
    if "." in raw:
        whole, frac = raw.split(".", 1)
        trimmed = frac.rstrip("0")
        if len(trimmed) < min_decimals:
            trimmed = trimmed.ljust(min_decimals, "0")
        return f"{whole}.{trimmed}" if trimmed else whole
    if min_decimals > 0:
        return f"{raw}.{'0' * min_decimals}"
    return raw


def _sanitize_journal_text(value: object) -> str:
    """Neutralize control chars, newlines, comments, and hledger payee separators."""
    cleaned = terminal_safe_text(value)
    cleaned = _DIRECTIVE_WHITESPACE_RE.sub(" ", cleaned)
    # Prevent inline comment injection or hledger payee|note splitting.
    cleaned = cleaned.replace(";", ",").replace("|", "/")
    return " ".join(cleaned.split()).strip()


def _sanitize_commodity(raw: str) -> str:
    return validate_currency(raw.strip().upper())


def _format_amount(amount: Decimal, commodity: str, *, min_decimals: int = 2) -> str:
    safe_comm = _sanitize_commodity(commodity)
    num_txt = _fmt_decimal(amount, min_decimals=min_decimals)
    if re.fullmatch(r"[A-Z][A-Z0-9._\-']{0,23}", safe_comm):
        return f"{num_txt} {safe_comm}"
    return f'{num_txt} "{safe_comm}"'


def _compute_journal_digest(lines: Sequence[str]) -> str:
    canonical = "\n".join(
        line for line in lines if not line.strip().startswith("; ledgercomb_digest:")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _extract_journal_tombstones(journal_text: str) -> TombstoneSet:
    ignored_keys = frozenset(m.group(1) for m in _IGNORE_META_RE.finditer(journal_text))
    ignored_fps = frozenset(m.group(1) for m in _IGNORE_FP_RE.finditer(journal_text))
    return TombstoneSet(ignored_tx_keys=ignored_keys, ignored_fingerprints=ignored_fps)


def _sync_pending_include_in_main(existing_main: str, *, include_pending: bool) -> str:
    lines = existing_main.splitlines(keepends=True)
    if include_pending:
        for line in lines:
            if not line.lstrip().startswith(";") and _PENDING_INCLUDE_RE.match(line.rstrip("\r\n")):
                return existing_main
        if not existing_main:
            return "include pending.journal\n"
        sep = "" if existing_main.endswith("\n") else "\n"
        return f"{existing_main}{sep}include pending.journal\n"

    kept: list[str] = []
    removed = False
    for line in lines:
        if not line.lstrip().startswith(";") and _PENDING_INCLUDE_RE.match(line.rstrip("\r\n")):
            removed = True
            continue
        kept.append(line)
    return "".join(kept) if removed else existing_main


def _validate_journal_include_target(raw_target: str) -> str:
    target = raw_target.split(";", 1)[0].strip()
    if len(target) >= 2 and target[0] == target[-1] and target[0] in ('"', "'"):
        target = target[1:-1]
    if not target:
        raise ConfigurationError("Empty include target in journal file")
    if "\x00" in target or "\\" in target or target.startswith("/") or ".." in target.split("/"):
        raise ConfigurationError(f"Unsafe journal include path: {target!r}")
    if _GLOB_CHARS_RE.search(target):
        raise ConfigurationError(f"Glob include targets are refused in journals: {target!r}")
    return target


def _scan_and_copy_journal_tree(
    root: Path,
    staged_dir: Path,
    overrides: dict[str, bytes],
) -> None:
    """Copy a validated journal directory into a private 0700 staging dir."""
    stack: list[Path] = [Path(".")]
    copied = 0
    while stack:
        rel_dir = stack.pop()
        src_dir = root if rel_dir == Path(".") else root / rel_dir
        try:
            entries = sorted(os.scandir(src_dir), key=lambda e: e.name)
        except OSError as exc:
            raise ConfigurationError(f"Cannot scan journal directory: {exc}") from exc
        for entry in entries:
            if entry.name.startswith("."):
                continue
            rel_path = entry.name if rel_dir == Path(".") else f"{rel_dir.as_posix()}/{entry.name}"
            st = entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise ConfigurationError(f"Symlink refused inside journal directory: {rel_path!r}")
            if stat.S_ISDIR(st.st_mode):
                (staged_dir / rel_path).mkdir(mode=0o700, parents=True, exist_ok=True)
                stack.append(Path(rel_path))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if not entry.name.endswith((".journal", ".ledger")):
                continue
            copied += 1
            if copied > _MAX_SCAN_FILES:
                raise InputLimitError(f"Journal directory exceeds {_MAX_SCAN_FILES} file limit")
            if rel_path in overrides:
                raw_bytes = overrides[rel_path]
            else:
                text = read_bounded_text(Path(entry.path))
                if text.startswith("\ufeff"):
                    raise ConfigurationError(f"UTF-8 BOM refused in journal file: {rel_path!r}")
                raw_bytes = text.encode("utf-8")
            decoded = raw_bytes.decode("utf-8")
            if decoded.startswith("\ufeff"):
                raise ConfigurationError(f"UTF-8 BOM refused in journal file: {rel_path!r}")
            for line in decoded.splitlines():
                inc_m = _ANY_INCLUDE_RE.match(line)
                if inc_m and not line.lstrip().startswith(";"):
                    _validate_journal_include_target(inc_m.group(1))
            dest = staged_dir / rel_path
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            dest.write_bytes(raw_bytes)
            os.chmod(dest, 0o600)

    _write_validated_overrides(staged_dir, overrides)


def _write_validated_overrides(staged_dir: Path, overrides: Mapping[str, bytes]) -> None:
    """Validate override paths, encoding, BOM, and include targets before staging."""
    for rel_path, content in sorted(overrides.items()):
        if "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
            raise ConfigurationError(f"Unsafe journal path override: {rel_path!r}")
        if ".." in rel_path.split("/"):
            raise ConfigurationError(f"Path traversal refused in journal override: {rel_path!r}")
        decoded = content.decode("utf-8")
        if decoded.startswith("\ufeff"):
            raise ConfigurationError(f"UTF-8 BOM refused in journal override: {rel_path!r}")
        for line in decoded.splitlines():
            inc_m = _ANY_INCLUDE_RE.match(line)
            if inc_m and not line.lstrip().startswith(";"):
                _validate_journal_include_target(inc_m.group(1))
        dest = staged_dir / rel_path
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest.write_bytes(content)
        os.chmod(dest, 0o600)


def _sanitized_cli_env() -> dict[str, str]:
    safe_keys = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")
    env = {key: os.environ[key] for key in safe_keys if key in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    return env


def stage_and_validate_journal(
    ledger_dir: Path,
    rendered_files: dict[str, bytes],
    *,
    dialect: JournalDialect = "hledger",
    entry_file: str = "main.journal",
    validate_with_cli: bool = False,
    dry_run: bool = True,
    cli_executable: str | None = None,
    timeout_seconds: float = _DEFAULT_CLI_TIMEOUT_SECONDS,
) -> list[str]:
    """Validate staged ``.journal`` files and promote atomically via ``PinnedDir``."""
    if dialect not in _ALLOWED_DIALECTS:
        raise ConfigurationError(f"Unsupported journal dialect: {dialect!r}")
    root = resolve_ledger_root(ledger_dir)
    if entry_file not in rendered_files and not (root / entry_file).is_file():
        raise ConfigurationError(f"Journal entry file does not exist: {entry_file!r}")

    changed: list[str] = []
    for rel_name, payload in sorted(rendered_files.items()):
        existing_bytes: bytes | None = None
        target = root / rel_name
        if target.is_file():
            existing_bytes = target.read_bytes()
        if existing_bytes != payload:
            changed.append(rel_name)

    if not changed and not validate_with_cli:
        return []

    with tempfile.TemporaryDirectory(prefix="ledgercomb-journal-") as tmp_raw:
        staged_dir = Path(tmp_raw)
        os.chmod(staged_dir, 0o700)
        if root.is_dir():
            _scan_and_copy_journal_tree(root, staged_dir, rendered_files)
        else:
            _write_validated_overrides(staged_dir, rendered_files)

        if validate_with_cli:
            exe = cli_executable or shutil.which(dialect)
            if not exe:
                raise ConfigurationError(f"{dialect} executable not found on PATH")
            cmd = (
                [exe, "-f", str(staged_dir / entry_file), "check"]
                if dialect == "hledger"
                else [exe, "-f", str(staged_dir / entry_file), "bal"]
            )
            try:
                proc = subprocess.run(  # noqa: S603 - explicit argv list, shell=False
                    cmd,
                    cwd=str(staged_dir),
                    env=_sanitized_cli_env(),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                safe_msg = _sanitize_journal_text(str(exc))
                raise LedgerRollbackError(f"{dialect} validation failed: {safe_msg}") from exc
            if proc.returncode != 0:
                raw_err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").splitlines()
                trimmed = "; ".join(
                    _sanitize_journal_text(line) for line in raw_err[:_MAX_REPORTED_ERRORS]
                )
                raise LedgerRollbackError(
                    f"{dialect} validation failed (exit {proc.returncode}): {trimmed}"
                )

    if dry_run or not changed:
        return changed

    root.mkdir(parents=True, exist_ok=True)
    with PinnedDir(root) as pdir:
        for rel_name in changed:
            pdir.write_atomic_bytes(rel_name, rendered_files[rel_name], mode=0o600)
    return changed


@dataclass(slots=True)
class _JournalTxBlock:
    raw_lines: list[str]
    is_ledgercomb: bool
    lc_key: str | None = None
    lc_auto: bool = False
    stored_digest: str | None = None
    computed_digest: str = ""
    existing_link: str | None = None


def _parse_journal_tx_blocks(text: str) -> tuple[list[_JournalTxBlock], set[str]]:
    blocks: list[_JournalTxBlock] = []
    seen_keys: set[str] = set()
    cur: list[str] = []

    def _flush() -> None:
        if not cur:
            return
        lines = list(cur)
        cur.clear()
        if not _TX_HEADER_RE.match(lines[0]):
            blocks.append(_JournalTxBlock(raw_lines=lines, is_ledgercomb=False))
            return
        lc_key: str | None = None
        lc_auto = False
        stored_digest: str | None = None
        existing_link: str | None = None
        for ln in lines[1:]:
            mm = _COMMENT_META_RE.match(ln)
            if not mm:
                continue
            k, v = mm.group(1), mm.group(2).strip()
            if k == "ledgercomb_key":
                lc_key = v
            elif k == "ledgercomb_auto":
                lc_auto = v.lower() == "true"
            elif k == "ledgercomb_digest":
                stored_digest = v
            elif k == "transfer_link" and _SAFE_LINK_RE.fullmatch(v):
                existing_link = v
        if lc_key is not None:
            seen_keys.add(lc_key)
        blocks.append(
            _JournalTxBlock(
                raw_lines=lines,
                is_ledgercomb=lc_key is not None,
                lc_key=lc_key,
                lc_auto=lc_auto,
                stored_digest=stored_digest,
                computed_digest=_compute_journal_digest(lines),
                existing_link=existing_link,
            )
        )

    for raw_line in text.splitlines():
        if raw_line.strip() == "":
            _flush()
            continue
        if _TX_HEADER_RE.match(raw_line) and cur:
            _flush()
        cur.append(raw_line)
    _flush()
    return blocks, seen_keys


def _is_block_hand_edited(blk: _JournalTxBlock) -> bool:
    return not blk.lc_auto or blk.stored_digest is None or blk.stored_digest != blk.computed_digest


def _render_journal_tx_block(
    tx: CanonicalTransaction,
    primary_account: str,
    counter_account: str,
    *,
    is_pending: bool = False,
    transfer_link: str | None = None,
) -> str:
    safe_primary = validate_beancount_account(primary_account)
    safe_counter = validate_beancount_account(counter_account)
    tx_date = validate_iso_date((tx.posted_date or tx.transacted_date).isoformat())
    flag = "!" if is_pending else "*"
    payee = _sanitize_journal_text(tx.payee or tx.raw_description or "Transaction")
    memo = _sanitize_journal_text(tx.memo)
    desc = f"{payee} - {memo}" if memo and memo != payee else payee
    key_str = encode_compound_key(tx.compound_key)
    fp_str = compute_tx_fingerprint(tx)
    amt_str = _format_amount(tx.amount, tx.currency)
    counter_str = _format_amount(-tx.amount, tx.currency)

    lines = [
        f"{tx_date} {flag} {desc}",
        f"    ; ledgercomb_key: {key_str}",
        f"    ; ledgercomb_fp: {fp_str}",
        "    ; ledgercomb_auto: true",
    ]
    if transfer_link and _SAFE_LINK_RE.fullmatch(transfer_link):
        lines.append(f"    ; transfer_link: {transfer_link}")
    lines.append(f"    {safe_primary:<48} {amt_str}")
    lines.append(f"    {safe_counter:<48} {counter_str}")
    digest = _compute_journal_digest(lines)
    lines.insert(4, f"    ; ledgercomb_digest: {digest}")
    return "\n".join(lines)


def _render_accounts_journal(
    existing_text: str,
    required_accounts: set[str],
) -> str:
    existing_accounts: set[str] = set()
    kept_lines: list[str] = []
    for line in existing_text.splitlines():
        m = _SAFE_ACCOUNT_LINE_RE.match(line.strip())
        if m:
            existing_accounts.add(m.group(1))
        kept_lines.append(line)

    new_accounts = sorted(acct for acct in required_accounts if acct not in existing_accounts)
    if not kept_lines:
        header = [
            "; Generated by LedgerComb (hledger / Ledger-CLI account declarations)",
            "",
        ]
        return "\n".join(header + [f"account {acct}" for acct in new_accounts]) + "\n"
    if not new_accounts:
        return existing_text if existing_text.endswith("\n") else existing_text + "\n"
    out = list(kept_lines)
    if out and out[-1].strip():
        out.append("")
    out.extend(f"account {acct}" for acct in new_accounts)
    return "\n".join(out) + "\n"


def _render_prices_journal(
    holdings: Sequence[HoldingLot],
    default_currency: str,
) -> str:
    entries: dict[tuple[str, str], tuple[Decimal, str]] = {}
    for lot in holdings:
        price = lot.implied_price
        if price is None or price <= 0:
            continue
        comm = lot.commodity.strip().upper()
        if not comm or comm == default_currency.upper():
            continue
        try:
            safe_comm = _sanitize_commodity(comm)
            safe_curr = _sanitize_commodity(lot.market_value_currency or default_currency)
            pdate = validate_iso_date(lot.as_of_date.isoformat())
        except ValueError:
            continue
        entries[(pdate, safe_comm)] = (price, safe_curr)

    lines = ["; Generated by LedgerComb (market price directives)", ""]
    for (pdate, comm), (price, curr) in sorted(entries.items()):
        lines.append(f"P {pdate} {comm} {_format_amount(price, curr, min_decimals=4)}")
    return "\n".join(lines) + "\n"


def _render_balances_journal(
    snapshots: Sequence[BalanceSnapshot],
    accounts_by_key: dict[tuple[str, str, str], CanonicalAccount],
    ruleset: MappingRuleset,
    holdings: Sequence[HoldingLot],
) -> str:
    lines = ["; Generated by LedgerComb (balance assertions)", ""]
    latest_cash: dict[tuple[str, str], BalanceSnapshot] = {}
    for snap in snapshots:
        if snap.unit_type not in ("cash", "total"):
            continue
        acct_obj = accounts_by_key.get((snap.source, snap.conn_id, snap.account_id))
        acct_type = acct_obj.account_type if acct_obj else "checking"
        acct_name = acct_obj.name if acct_obj else snap.account_id
        ledger_acct = ruleset.resolve_account(snap.conn_id, snap.account_id, acct_type, acct_name)
        if not ledger_acct:
            continue
        key = (ledger_acct, snap.currency.upper())
        prev = latest_cash.get(key)
        if prev is None or snap.as_of_date >= prev.as_of_date:
            latest_cash[key] = snap

    for (ledger_acct, currency), snap in sorted(latest_cash.items()):
        safe_acct = validate_beancount_account(ledger_acct)
        assert_date = validate_iso_date((snap.as_of_date + timedelta(days=1)).isoformat())
        zero_amt = _format_amount(Decimal("0.00"), currency)
        target_amt = _format_amount(snap.balance, currency)
        lines.extend(
            [
                f"{assert_date} * Balance assertion",
                f"    ; ledgercomb_balance: {safe_acct}",
                f"    {safe_acct:<48} {zero_amt} = {target_amt}",
                "",
            ]
        )

    latest_units: dict[tuple[str, str], HoldingLot] = {}
    for lot in holdings:
        if lot.lot_tier != 3:
            continue
        acct_obj = accounts_by_key.get((lot.source, lot.conn_id, lot.account_id))
        acct_type = acct_obj.account_type if acct_obj else "brokerage"
        acct_name = acct_obj.name if acct_obj else lot.account_id
        ledger_acct = ruleset.resolve_account(lot.conn_id, lot.account_id, acct_type, acct_name)
        if not ledger_acct:
            continue
        key = (ledger_acct, lot.commodity.upper())
        prev_lot = latest_units.get(key)
        if prev_lot is None or lot.as_of_date >= prev_lot.as_of_date:
            latest_units[key] = lot

    for (ledger_acct, comm), lot in sorted(latest_units.items()):
        safe_acct = validate_beancount_account(ledger_acct)
        assert_date = validate_iso_date((lot.as_of_date + timedelta(days=1)).isoformat())
        zero_units = _format_amount(Decimal("0"), comm, min_decimals=0)
        target_units = _format_amount(lot.shares, comm, min_decimals=0)
        lines.extend(
            [
                f"{assert_date} * Holding unit assertion",
                f"    ; ledgercomb_holding: {safe_acct}",
                f"    {safe_acct:<48} {zero_units} = {target_units}",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def _render_main_journal(existing_main: str, *, include_pending: bool) -> str:
    if not existing_main.strip():
        lines = [
            "; LedgerComb plain-text journal root (hledger / Ledger-CLI)",
            "",
            "include accounts.journal",
            "include prices.journal",
            "include balances.journal",
            "include transactions.journal",
        ]
        if include_pending:
            lines.append("include pending.journal")
        return "\n".join(lines) + "\n"
    return _sync_pending_include_in_main(existing_main, include_pending=include_pending)


@dataclass(frozen=True, slots=True)
class JournalRenderResult:
    """Rendered modular journal file map and reconciliation diagnostics."""

    files: dict[str, bytes]
    reconciliation: ReconciliationResult
    transfers: TransferPairingResult
    warnings: tuple[NormalizationWarning, ...]


class JournalSink:
    """Idempotent hledger / Ledger-CLI ``.journal`` sink implementing ``LedgerSink``."""

    def __init__(
        self,
        ledger_dir: Path,
        ruleset: MappingRuleset,
        *,
        dialect: JournalDialect = "hledger",
        primary_currency: str = "USD",
        emit_pending_journal: bool = False,
        include_pending_in_main: bool = False,
        validate_with_cli: bool = False,
        cli_executable: str | None = None,
    ) -> None:
        if dialect not in _ALLOWED_DIALECTS:
            raise ConfigurationError(f"Unsupported journal dialect: {dialect!r}")
        self._ledger_dir = Path(ledger_dir)
        self._ruleset = ruleset
        self._dialect = dialect
        self._primary_currency = _sanitize_commodity(primary_currency)
        self._emit_pending_journal = emit_pending_journal
        self._include_pending_in_main = include_pending_in_main
        self._validate_with_cli = validate_with_cli
        self._cli_executable = cli_executable
        self.last_reconciliation: ReconciliationResult | None = None
        self.last_transfers: TransferPairingResult | None = None
        self.last_warnings: tuple[NormalizationWarning, ...] = ()

    @property
    def name(self) -> str:
        """Return the sink dialect identifier."""
        return self._dialect

    def render(
        self,
        dataset: NormalizedDataset,
        *,
        reference_date: date | None = None,
    ) -> JournalRenderResult:
        """Render all modular ``.journal`` files in memory without mutating disk."""
        existing_texts: dict[str, str] = {}
        if self._ledger_dir.is_dir():
            for fname in _MANAGED_FILES:
                fpath = self._ledger_dir / fname
                if fpath.is_file():
                    existing_texts[fname] = read_bounded_text(fpath)

        tx_existing = existing_texts.get("transactions.journal", "")
        tombstones = _extract_journal_tombstones(tx_existing)
        reconciliation = reconcile_transactions(
            dataset.transactions,
            tombstones=tombstones,
            ruleset=self._ruleset,
        )

        existing_blocks, existing_keys = _parse_journal_tx_blocks(tx_existing)
        existing_meta: dict[str, ExistingLedgerEntryMeta] = {}
        for blk in existing_blocks:
            if blk.lc_key is None:
                continue
            existing_meta[blk.lc_key] = ExistingLedgerEntryMeta(
                compound_key_str=blk.lc_key,
                ledgercomb_auto=blk.lc_auto,
                stored_digest=blk.stored_digest,
                computed_digest=blk.computed_digest,
                existing_transfer_link=blk.existing_link,
            )

        transfers = pair_transfers(
            reconciliation.settled_transactions,
            self._ruleset,
            existing_entries=existing_meta,
            reference_date=reference_date,
        )
        decisions_by_key: dict[str, TransferDecision] = {
            encode_compound_key(ck): dec for ck, dec in transfers.decisions.items()
        }

        accounts_by_key = {(a.source, a.conn_id, a.id): a for a in dataset.accounts}
        required_accounts: set[str] = {
            self._ruleset.transfers_clearing_account,
            self._ruleset.default_unmapped_expense,
            self._ruleset.default_unmapped_income,
        }
        for acct in dataset.accounts:
            resolved = self._ruleset.resolve_account(
                acct.conn_id, acct.id, acct.account_type, acct.name
            )
            if resolved:
                required_accounts.add(resolved)

        new_tx_blocks: list[str] = []
        warnings: list[NormalizationWarning] = list(reconciliation.warnings) + list(
            transfers.warnings
        )
        for tx in sorted(
            reconciliation.settled_transactions,
            key=lambda item: (
                item.posted_date or item.transacted_date,
                item.account_id,
                item.tx_id,
            ),
        ):
            key_str = encode_compound_key(tx.compound_key)
            if key_str in existing_keys:
                # Preserve existing hand-edited entries unconditionally.
                prev_meta = existing_meta.get(key_str)
                if prev_meta and (
                    not prev_meta.ledgercomb_auto
                    or prev_meta.stored_digest != prev_meta.computed_digest
                ):
                    warnings.append(
                        NormalizationWarning(
                            code="HAND_EDITED_ENTRY_PRESERVED",
                            account_key=tx.account_id,
                            detail="existing journal entry preserved without modification",
                        )
                    )
                continue
            acct_obj = accounts_by_key.get((tx.source, tx.conn_id, tx.account_id))
            acct_type = acct_obj.account_type if acct_obj else "checking"
            acct_name = acct_obj.name if acct_obj else tx.account_id
            primary = self._ruleset.resolve_account(tx.conn_id, tx.account_id, acct_type, acct_name)
            if not primary:
                continue
            decision = decisions_by_key.get(key_str)
            if decision is not None:
                counter = decision.clearing_account
                transfer_link: str | None = decision.link_id
            else:
                counter, _payee, _tags = self._ruleset.match_transaction(tx)
                transfer_link = None
            required_accounts.add(primary)
            required_accounts.add(counter)
            new_tx_blocks.append(
                _render_journal_tx_block(
                    tx,
                    primary,
                    counter,
                    is_pending=False,
                    transfer_link=transfer_link,
                )
            )
            existing_keys.add(key_str)

        tx_parts: list[str] = []
        if tx_existing.strip():
            tx_parts.append(tx_existing.rstrip("\n"))
        else:
            tx_parts.append("; Generated by LedgerComb (settled transactions)")
        if new_tx_blocks:
            tx_parts.append("\n\n".join(new_tx_blocks))
        tx_out = "\n\n".join(tx_parts) + "\n"

        files: dict[str, bytes] = {
            "main.journal": _render_main_journal(
                existing_texts.get("main.journal", ""),
                include_pending=self._emit_pending_journal and self._include_pending_in_main,
            ).encode("utf-8"),
            "accounts.journal": _render_accounts_journal(
                existing_texts.get("accounts.journal", ""),
                required_accounts,
            ).encode("utf-8"),
            "prices.journal": _render_prices_journal(
                dataset.holdings,
                self._primary_currency,
            ).encode("utf-8"),
            "balances.journal": _render_balances_journal(
                dataset.snapshots,
                accounts_by_key,
                self._ruleset,
                dataset.holdings,
            ).encode("utf-8"),
            "transactions.journal": tx_out.encode("utf-8"),
        }

        if self._emit_pending_journal:
            pending_blocks: list[str] = ["; Generated by LedgerComb (isolated pending entries)"]
            for tx in sorted(
                reconciliation.pending_transactions,
                key=lambda item: (item.transacted_date, item.account_id, item.tx_id),
            ):
                acct_obj = accounts_by_key.get((tx.source, tx.conn_id, tx.account_id))
                acct_type = acct_obj.account_type if acct_obj else "checking"
                acct_name = acct_obj.name if acct_obj else tx.account_id
                primary = self._ruleset.resolve_account(
                    tx.conn_id, tx.account_id, acct_type, acct_name
                )
                if not primary:
                    continue
                counter = (
                    self._ruleset.default_unmapped_income
                    if tx.amount > 0
                    else self._ruleset.default_unmapped_expense
                )
                pending_blocks.append(
                    _render_journal_tx_block(tx, primary, counter, is_pending=True)
                )
            files["pending.journal"] = ("\n\n".join(pending_blocks) + "\n").encode("utf-8")

        return JournalRenderResult(
            files=files,
            reconciliation=reconciliation,
            transfers=transfers,
            warnings=tuple(warnings),
        )

    def write(self, dataset: NormalizedDataset, *, dry_run: bool = True) -> list[str]:
        """Render, optionally validate via ``hledger``/``ledger``, and atomically commit."""
        rendered = self.render(dataset)
        self.last_reconciliation = rendered.reconciliation
        self.last_transfers = rendered.transfers
        self.last_warnings = rendered.warnings
        return stage_and_validate_journal(
            self._ledger_dir,
            rendered.files,
            dialect=self._dialect,
            validate_with_cli=self._validate_with_cli,
            dry_run=dry_run,
            cli_executable=self._cli_executable,
        )


__all__ = [
    "JournalDialect",
    "JournalRenderResult",
    "JournalSink",
    "stage_and_validate_journal",
]
