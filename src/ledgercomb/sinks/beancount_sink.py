"""Deterministic, Decimal-exact Beancount 3.x ledger sink with hand-edit preservation."""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote as _url_quote

from ledgercomb._safe_io import read_bounded_bytes, read_bounded_text, resolve_ledger_root
from ledgercomb.exceptions import InputLimitError, PluginRefusedError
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
    compute_tx_fingerprint,
    extract_tombstones_from_text,
    reconcile_transactions,
)
from ledgercomb.rollback_gate import (
    atomic_validated_commit,
    recover_interrupted_staging,
    scan_for_beancount_plugins,
)
from ledgercomb.rules import MappingRuleset
from ledgercomb.sanitizers import (
    quote_beancount_string,
    validate_beancount_account,
    validate_beancount_tag_or_link,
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

_FALLBACK_OPEN_DATE = date(2000, 1, 1)
_MANUAL_FILES: tuple[str, ...] = ("manual_accounts.bean", "manual_assets.bean")

_OPEN_DIRECTIVE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+open\s+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)\b",
    re.MULTILINE,
)
_OPEN_WITH_DATE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})\s+open\s+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)\b",
    re.MULTILINE,
)
_COMMODITY_DIRECTIVE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+commodity\s+([A-Z][A-Z0-9'._-]{0,23})\b",
    re.MULTILINE,
)
_PAD_DIRECTIVE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+pad\s+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)\b",
    re.MULTILINE,
)
_TX_HEADER_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+[*!]\s+")
_META_LINE_RE = re.compile(r"^[ \t]+([a-z][a-z0-9_]*):(.+)")
_POSTING_LINE_RE = re.compile(
    r"^([ \t]+)([A-Za-z]+(?::[A-Za-z0-9\-]+)+)([ \t]+)(-?\d+(?:\.\d+)?)"
    r"([ \t]+)([A-Z][A-Z0-9'._-]{0,23})([ \t]*)$"
)
_ANY_POSTING_ACCOUNT_RE = re.compile(r"^[ \t]+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)(?:[ \t]|$)")
_QUOTED_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_LINK_TOKEN_RE = re.compile(r"\^([A-Za-z0-9\-_/.]+)")
_XFER_LINK_RE = re.compile(r"\^xfer-[0-9a-f]{12}\b")
_HOLDING_START_RE = re.compile(r"^; ledgercomb-holding-account:\s*(\S+)\s*$")
_HOLDING_END_LINE = "; end-ledgercomb-holding-account"
_HOLDING_COMMODITY_RE = re.compile(
    r"^[ \t]+[A-Za-z]+(?::[A-Za-z0-9\-]+)+[ \t]+-?\d+(?:\.\d+)?[ \t]+([A-Z][A-Z0-9'._-]{0,23})\b"
)
_HOLDING_COST_CURRENCY_RE = re.compile(
    r"\{\s*(?:#\s*)?-?\d+(?:\.\d+)?\s+([A-Z][A-Z0-9'._-]{0,23})\b"
)
_HOLDING_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\s+(?:[*!]|balance)\s+")
_HOLDING_UNCOSTED_TX_RE = re.compile(
    r"^[ \t]+([A-Za-z]+(?::[A-Za-z0-9\-]+)+)[ \t]+-?\d+(?:\.\d+)?[ \t]+[A-Z][A-Z0-9'._-]{0,23}"
    r"[ \t]*$"
)
_PENDING_INCLUDE_LINE_RE = re.compile(r'^[ \t]*include\s+"pending\.bean"(?:\s*(?:;.*)?)?$')


def _encode_key_part(part: str) -> str:
    return part.replace("%", "%25").replace(":", "%3A")


def _encoded_source_prefix(encoded_key: str) -> str:
    return encoded_key.split(":", 1)[0]


def _sync_pending_include_in_main(existing_main: str, *, include_pending: bool) -> str:
    lines = existing_main.splitlines(keepends=True)
    if include_pending:
        for line in lines:
            stripped = line.lstrip()
            if stripped.startswith(";"):
                continue
            if _PENDING_INCLUDE_LINE_RE.match(line.rstrip("\r\n")):
                return existing_main
        if not existing_main:
            return 'include "pending.bean"\n'
        sep = "" if existing_main.endswith("\n") else "\n"
        return f'{existing_main}{sep}include "pending.bean"\n'

    kept: list[str] = []
    removed = False
    for line in lines:
        stripped = line.lstrip()
        if not stripped.startswith(";") and _PENDING_INCLUDE_LINE_RE.match(line.rstrip("\r\n")):
            removed = True
            continue
        kept.append(line)
    if not removed:
        return existing_main
    return "".join(kept)


def _encode_account_key(source: str, conn_id: str, account_id: str) -> str:
    return ":".join(_url_quote(part, safe="._-") for part in (source, conn_id, account_id))


def _unescape_bean_literal(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        out: list[str] = []
        idx = 0
        length = len(inner)
        while idx < length:
            ch = inner[idx]
            if ch == "\\" and idx + 1 < length:
                out.append(inner[idx + 1])
                idx += 2
            else:
                out.append(ch)
                idx += 1
        return "".join(out)
    return val


def _fmt_decimal(value: Decimal, *, min_decimals: int) -> str:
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


def _fmt_currency_amount(value: Decimal) -> str:
    return _fmt_decimal(value, min_decimals=2)


def _fmt_shares(value: Decimal) -> str:
    return _fmt_decimal(value, min_decimals=0)


def _fmt_price(value: Decimal) -> str:
    return _fmt_decimal(value, min_decimals=2)


def _compute_block_digest(lines: Sequence[str]) -> str:
    canonical = "\n".join(
        line for line in lines if not line.strip().startswith("ledgercomb_digest:")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _extract_links_outside_quotes(header_line: str) -> list[str]:
    without_quotes = _QUOTED_LIT_RE.sub("", header_line)
    comment_pos = without_quotes.find(";")
    if comment_pos >= 0:
        without_quotes = without_quotes[:comment_pos]
    return _LINK_TOKEN_RE.findall(without_quotes)


def _strip_xfer_links(segment: str) -> str:
    """Remove each ``^xfer-...`` link together with the spaces and tabs before it."""
    *before_links, rest = _XFER_LINK_RE.split(segment)
    return "".join(part.rstrip(" \t") for part in before_links) + rest


def _add_or_replace_xfer_link(header_line: str, link_id: str) -> str:
    safe_link = validate_beancount_tag_or_link(link_id)
    eol = ""
    core = header_line
    if core.endswith("\n"):
        core = core[:-1]
        eol = "\n"

    # Separate trailing inline comment outside quotes so the link stays active syntax.
    in_quote = False
    escaped = False
    comment_idx = -1
    for idx, ch in enumerate(core):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if ch == ";" and not in_quote:
            comment_idx = idx
            break

    head = core[:comment_idx].rstrip() if comment_idx >= 0 else core.rstrip()
    tail = (" " + core[comment_idx:]) if comment_idx >= 0 else ""

    # Remove any prior auto-generated ^xfer-... link outside quotes.
    rebuilt: list[str] = []
    pos = 0
    for match in _QUOTED_LIT_RE.finditer(head):
        segment = head[pos : match.start()]
        rebuilt.append(_strip_xfer_links(segment))
        rebuilt.append(match.group(0))
        pos = match.end()
    rebuilt.append(_strip_xfer_links(head[pos:]))
    cleaned_head = "".join(rebuilt).rstrip()
    return f"{cleaned_head} ^{safe_link}{tail}{eol}"


@dataclass(slots=True)
class _TxSegment:
    raw_lines: list[str]
    is_ledgercomb: bool
    lc_key: str | None = None
    lc_fp: str | None = None
    lc_auto: bool = False
    stored_digest: str | None = None
    computed_digest: str = ""
    existing_link: str | None = None


def _is_seg_hand_edited(seg: _TxSegment) -> bool:
    return not seg.lc_auto or seg.stored_digest is None or seg.stored_digest != seg.computed_digest


def _parse_tx_block_meta(lines: list[str]) -> _TxSegment:
    content_lines = [line.rstrip("\r\n") for line in lines]
    lc_key: str | None = None
    lc_fp: str | None = None
    lc_auto = False
    stored_digest: str | None = None
    digest_count = 0

    for line in content_lines[1:]:
        meta_match = _META_LINE_RE.match(line)
        if not meta_match:
            continue
        mkey, mval = meta_match.group(1), meta_match.group(2).strip()
        if mkey == "ledgercomb_key":
            lc_key = _unescape_bean_literal(mval)
        elif mkey == "ledgercomb_fingerprint":
            lc_fp = _unescape_bean_literal(mval)
        elif mkey == "ledgercomb_auto":
            lc_auto = mval.upper() == "TRUE"
        elif mkey == "ledgercomb_digest":
            digest_count += 1
            stored_digest = _unescape_bean_literal(mval)

    is_lc = lc_key is not None or lc_fp is not None
    if not is_lc:
        return _TxSegment(raw_lines=lines, is_ledgercomb=False)
    if digest_count > 1:
        stored_digest = None

    links = _extract_links_outside_quotes(content_lines[0])
    xfer_link = next((lnk for lnk in links if lnk.startswith("xfer-")), None)
    return _TxSegment(
        raw_lines=lines,
        is_ledgercomb=True,
        lc_key=lc_key,
        lc_fp=lc_fp,
        lc_auto=lc_auto,
        stored_digest=stored_digest,
        computed_digest=_compute_block_digest(content_lines),
        existing_link=xfer_link,
    )


def _split_transactions_bean(existing_text: str) -> list[_TxSegment]:
    """Split ``transactions.bean`` into preserving raw spans and parsed transaction blocks."""
    if not existing_text:
        return []
    lines = existing_text.splitlines(keepends=True)
    segments: list[_TxSegment] = []
    idx = 0
    total = len(lines)
    while idx < total:
        line = lines[idx]
        if _TX_HEADER_RE.match(line):
            end = idx + 1
            while end < total and lines[end][:1] in (" ", "\t"):
                end += 1
            segments.append(_parse_tx_block_meta(lines[idx:end]))
            idx = end
        else:
            start = idx
            idx += 1
            while idx < total and not _TX_HEADER_RE.match(lines[idx]):
                idx += 1
            segments.append(_TxSegment(raw_lines=lines[start:idx], is_ledgercomb=False))
    return segments


def _rewrite_transfer_block(lines: list[str], decision: TransferDecision) -> list[str] | None:
    """Rewrite header link, counter-account posting, and digest on an unedited auto block."""
    if not lines:
        return None
    posting_indices: list[int] = []
    for idx in range(1, len(lines)):
        if _POSTING_LINE_RE.match(lines[idx].rstrip("\r\n")):
            posting_indices.append(idx)
    if len(posting_indices) != 2:
        return None

    updated = list(lines)
    updated[0] = _add_or_replace_xfer_link(updated[0], decision.link_id)

    counter_idx = posting_indices[1]
    counter_line = updated[counter_idx]
    eol = "\n" if counter_line.endswith("\n") else ""
    pmatch = _POSTING_LINE_RE.match(counter_line.rstrip("\r\n"))
    if pmatch is None:
        return None
    safe_clearing = validate_beancount_account(decision.clearing_account)
    updated[counter_idx] = (
        f"{pmatch.group(1)}{safe_clearing}{pmatch.group(3)}{pmatch.group(4)}"
        f"{pmatch.group(5)}{pmatch.group(6)}{pmatch.group(7)}{eol}"
    )

    content_lines = [line.rstrip("\r\n") for line in updated]
    new_digest = _compute_block_digest(content_lines)
    digest_updated = False
    for idx in range(1, len(updated)):
        stripped = updated[idx].lstrip()
        if stripped.startswith("ledgercomb_digest:"):
            indent = updated[idx][: len(updated[idx]) - len(stripped)]
            d_eol = "\n" if updated[idx].endswith("\n") else ""
            updated[idx] = f"{indent}ledgercomb_digest: {quote_beancount_string(new_digest)}{d_eol}"
            digest_updated = True
            break
    if not digest_updated:
        return None
    return updated


def _read_optional_ledger_file(resolved_root: Path, filename: str) -> str:
    target = resolved_root / filename
    if not os.path.lexists(target):
        return ""
    if os.path.islink(target):
        raise InputLimitError(f"Refusing symlink ledger file: {filename}")
    return read_bounded_text(target)


@dataclass(slots=True)
class _ManualFacts:
    opened_accounts: set[str]
    open_dates: dict[str, date]
    declared_commodities: set[str]
    padded_accounts: set[str]
    combined_text: str


def _scan_manual_files(resolved_root: Path) -> _ManualFacts:
    opened: set[str] = set()
    open_dates: dict[str, date] = {}
    commodities: set[str] = set()
    padded: set[str] = set()
    chunks: list[str] = []
    for fname in _MANUAL_FILES:
        text = _read_optional_ledger_file(resolved_root, fname)
        if not text:
            continue
        chunks.append(text)
        for match in _OPEN_WITH_DATE_RE.finditer(text):
            d_str, acct = match.group(1), match.group(2)
            opened.add(acct)
            parsed_d = date.fromisoformat(d_str)
            prev = open_dates.get(acct)
            if prev is None or parsed_d < prev:
                open_dates[acct] = parsed_d
        for match in _OPEN_DIRECTIVE_RE.finditer(text):
            opened.add(match.group(1))
        for match in _COMMODITY_DIRECTIVE_RE.finditer(text):
            commodities.add(match.group(1))
        for match in _PAD_DIRECTIVE_RE.finditer(text):
            padded.add(match.group(1))
    return _ManualFacts(
        opened_accounts=opened,
        open_dates=open_dates,
        declared_commodities=commodities,
        padded_accounts=padded,
        combined_text="\n".join(chunks),
    )


def _extract_existing_holding_blocks(holdings_text: str) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    if not holdings_text:
        return blocks
    lines = holdings_text.splitlines()
    idx = 0
    total = len(lines)
    while idx < total:
        match = _HOLDING_START_RE.match(lines[idx])
        if not match:
            idx += 1
            continue
        encoded_key = match.group(1)
        end = idx + 1
        while end < total and lines[end].strip() != _HOLDING_END_LINE:
            end += 1
        if end < total:
            blocks[encoded_key] = lines[idx : end + 1]
            idx = end + 1
        else:
            break
    return blocks


def _record_earliest(mapping: dict[str, date], key: str, d: date) -> None:
    prev = mapping.get(key)
    if prev is None or d < prev:
        mapping[key] = d


def _scan_tx_balances_and_manual_opening(
    tx_text: str,
    opening_account: str,
) -> tuple[list[tuple[date, str, str, Decimal]], set[str]]:
    """Return ``(date, account, currency, amount)`` postings and accounts with manual opening."""
    postings: list[tuple[date, str, str, Decimal]] = []
    manual_opened: set[str] = set()
    segments = _split_transactions_bean(tx_text)
    for seg in segments:
        if not seg.raw_lines:
            continue
        header_match = _TX_HEADER_RE.match(seg.raw_lines[0])
        if not header_match:
            continue
        tx_date = date.fromisoformat(header_match.group(1))
        block_accounts: list[str] = []
        has_opening = False
        for line in seg.raw_lines[1:]:
            stripped = line.rstrip("\r\n")
            pmatch = _POSTING_LINE_RE.match(stripped)
            if pmatch:
                acct = pmatch.group(2)
                amt = Decimal(pmatch.group(4))
                curr = pmatch.group(6)
                postings.append((tx_date, acct, curr, amt))
                block_accounts.append(acct)
                if acct == opening_account:
                    has_opening = True
                continue
            amatch = _ANY_POSTING_ACCOUNT_RE.match(stripped)
            if amatch:
                acct = amatch.group(1)
                block_accounts.append(acct)
                if acct == opening_account:
                    has_opening = True
        if has_opening and not seg.is_ledgercomb:
            manual_opened.update(block_accounts)
    return postings, manual_opened


def _format_new_tx_block(
    tx: CanonicalTransaction,
    *,
    primary_account: str,
    ruleset: MappingRuleset,
    decision: TransferDecision | None,
) -> list[str]:
    tx_date = tx.posted_date or tx.transacted_date
    date_str = validate_iso_date(tx_date.isoformat())
    safe_primary = validate_beancount_account(primary_account)
    safe_currency = validate_currency(tx.currency)

    matched_counter, matched_payee, matched_tags = ruleset.match_transaction(tx)
    if decision is not None and decision.mutate_allowed:
        safe_counter = validate_beancount_account(decision.clearing_account)
        links = [validate_beancount_tag_or_link(decision.link_id)]
    else:
        safe_counter = validate_beancount_account(matched_counter)
        links = []

    payee_str = quote_beancount_string(matched_payee)
    memo_str = quote_beancount_string(tx.memo or tx.raw_description)
    suffix_parts = [f"^{lnk}" for lnk in links]
    suffix_parts.extend(f"#{validate_beancount_tag_or_link(tag)}" for tag in matched_tags)
    suffix = (" " + " ".join(suffix_parts)) if suffix_parts else ""

    encoded_key = encode_compound_key(tx.compound_key)
    fingerprint = compute_tx_fingerprint(tx)
    amt_str = _fmt_currency_amount(tx.amount)
    counter_amt_str = _fmt_currency_amount(tx.amount.copy_negate())

    body = [
        f"{date_str} * {payee_str} {memo_str}{suffix}",
        f"  ledgercomb_key: {quote_beancount_string(encoded_key)}",
        f"  ledgercomb_fingerprint: {quote_beancount_string(fingerprint)}",
        "  ledgercomb_auto: TRUE",
        f"  {safe_primary}  {amt_str} {safe_currency}",
        f"  {safe_counter}  {counter_amt_str} {safe_currency}",
    ]
    digest = _compute_block_digest(body)
    body.insert(4, f"  ledgercomb_digest: {quote_beancount_string(digest)}")
    return body


def _format_holding_lot_lines(
    lot: HoldingLot,
    *,
    beancount_account: str,
    holdings_equity_account: str,
) -> tuple[list[str], date]:
    safe_acct = validate_beancount_account(beancount_account)
    safe_equity = validate_beancount_account(holdings_equity_account)
    safe_comm = validate_currency(lot.commodity)
    desc_str = quote_beancount_string(lot.description or lot.raw_symbol or safe_comm)
    shares_str = _fmt_shares(lot.shares)

    if lot.lot_tier == 1:
        if lot.acquisition_date is None or lot.cost_basis is None or not lot.cost_currency:
            raise ValueError("lot_tier=1 requires acquisition_date, cost_basis, and cost_currency")
        d_str = validate_iso_date(lot.acquisition_date.isoformat())
        safe_cost_curr = validate_currency(lot.cost_currency)
        if lot.purchase_price is not None:
            cost_spec = f"{{{_fmt_price(lot.purchase_price)} {safe_cost_curr}, {d_str}}}"
        else:
            cost_spec = f"{{{{{_fmt_currency_amount(lot.cost_basis)} {safe_cost_curr}, {d_str}}}}}"
        return (
            [
                f'{d_str} * "LedgerComb verified lot" {desc_str}',
                "  lot_tier: 1",
                f"  basis_source: {quote_beancount_string(lot.basis_source)}",
                f"  {safe_acct}  {shares_str} {safe_comm} {cost_spec}",
                f"  {safe_equity}",
            ],
            lot.acquisition_date,
        )

    d_str = validate_iso_date(lot.as_of_date.isoformat())
    neg_shares_str = _fmt_shares(lot.shares.copy_negate())
    if lot.lot_tier == 2:
        if lot.cost_basis is None or not lot.cost_currency:
            raise ValueError("lot_tier=2 requires cost_basis and cost_currency")
        safe_cost_curr = validate_currency(lot.cost_currency)
        est_basis = f"{_fmt_currency_amount(lot.cost_basis)} {safe_cost_curr}"
        return (
            [
                f'{d_str} * "LedgerComb estimated avg basis" {desc_str}',
                "  lot_tier: 2",
                '  basis_source: "estimated_avg_purchase_price"',
                f"  estimated_cost_basis: {quote_beancount_string(est_basis)}",
                f"  {safe_acct}  {shares_str} {safe_comm}",
                f"  {safe_equity}  {neg_shares_str} {safe_comm}",
            ],
            lot.as_of_date,
        )

    # Tier 3 (default): zero fabricated cost basis, zero pad on share commodities.
    if lot.shares == 0:
        return ([], lot.as_of_date)
    lines = [
        f'{d_str} * "LedgerComb holdings unit sync" {desc_str}',
        "  lot_tier: 3",
        f"  basis_source: {quote_beancount_string(lot.basis_source)}",
    ]
    if lot.cost_basis is not None and lot.cost_currency:
        safe_cost_curr = validate_currency(lot.cost_currency)
        agg_basis = f"{_fmt_currency_amount(lot.cost_basis)} {safe_cost_curr}"
        lines.append(f"  aggregate_cost_basis: {quote_beancount_string(agg_basis)}")
    lines.extend(
        [
            f"  {safe_acct}  {shares_str} {safe_comm}",
            f"  {safe_equity}  {neg_shares_str} {safe_comm}",
        ]
    )
    return (lines, lot.as_of_date)


class BeancountSink:
    """``LedgerSink`` rendering Beancount 3.x ledgers with atomic ``bean-check`` commits."""

    def __init__(
        self,
        ledger_dir: Path,
        ruleset: MappingRuleset,
        *,
        primary_currency: str = "USD",
        emit_pending_bean: bool = False,
        include_pending_in_main: bool = False,
        validate_with_bean_check: bool = True,
        allow_beancount_plugins: bool = False,
        bean_check_executable: str | None = None,
        reference_date: date | None = None,
    ) -> None:
        self._ledger_dir = Path(ledger_dir)
        self._ruleset = ruleset
        self._primary_currency = validate_currency(primary_currency)
        self._emit_pending_bean = emit_pending_bean
        self._include_pending_in_main = include_pending_in_main
        self._validate_with_bean_check = validate_with_bean_check
        self._allow_beancount_plugins = allow_beancount_plugins
        self._bean_check_executable = bean_check_executable
        self._reference_date = reference_date
        self._last_reconciliation: ReconciliationResult | None = None
        self._last_transfers: TransferPairingResult | None = None
        self._last_warnings: tuple[NormalizationWarning, ...] = ()

    @property
    def name(self) -> str:
        """Return sink identifier."""
        return "beancount"

    @property
    def last_reconciliation(self) -> ReconciliationResult | None:
        """Return the ``ReconciliationResult`` from the most recent ``render`` or ``write``."""
        return self._last_reconciliation

    @property
    def last_transfers(self) -> TransferPairingResult | None:
        """Return the ``TransferPairingResult`` from the most recent ``render`` or ``write``."""
        return self._last_transfers

    @property
    def last_warnings(self) -> tuple[NormalizationWarning, ...]:
        """Return combined warnings from the most recent ``render`` or ``write``."""
        return self._last_warnings

    def _resolve_acct(
        self,
        account_map: dict[tuple[str, str, str], CanonicalAccount],
        source: str,
        conn_id: str,
        account_id: str,
    ) -> str:
        acct = account_map.get((source, conn_id, account_id))
        if acct is not None:
            return self._ruleset.resolve_account(conn_id, account_id, acct.account_type, acct.name)
        return self._ruleset.resolve_account(conn_id, account_id)

    def _render_transactions(
        self,
        existing_tx_text: str,
        settled: Sequence[CanonicalTransaction],
        transfers: TransferPairingResult,
        account_map: dict[tuple[str, str, str], CanonicalAccount],
        account_dates: dict[str, date],
        commodity_dates: dict[str, date],
    ) -> tuple[str, set[str]]:
        segments = _split_transactions_bean(existing_tx_text)
        tx_by_key: dict[str, CanonicalTransaction] = {
            encode_compound_key(tx.compound_key): tx for tx in settled
        }
        emitted_keys: set[str] = set()
        seg_matches: list[CanonicalTransaction | None] = [None] * len(segments)
        rendered_chunks: list[str] = []
        mutated_existing = False
        used_accounts: set[str] = set()

        # Pass 1: exact encoded compound-key matches (never conflates same-source distinct tx_ids).
        for idx, seg in enumerate(segments):
            if not seg.is_ledgercomb or seg.lc_key is None:
                continue
            emitted_keys.add(seg.lc_key)
            matched_tx = tx_by_key.get(seg.lc_key)
            if matched_tx is not None:
                seg_matches[idx] = matched_tx

        # Pass 2: 1-to-1 fingerprint fallback ONLY for deleted key or cross-source entries.
        unmatched_by_fp: dict[str, list[CanonicalTransaction]] = defaultdict(list)
        for tx in settled:
            enc_key = encode_compound_key(tx.compound_key)
            if enc_key not in emitted_keys:
                unmatched_by_fp[compute_tx_fingerprint(tx)].append(tx)

        for idx, seg in enumerate(segments):
            if not seg.is_ledgercomb or seg_matches[idx] is not None or seg.lc_fp is None:
                continue
            candidates = unmatched_by_fp.get(seg.lc_fp)
            if not candidates:
                continue
            seg_src_prefix = _encoded_source_prefix(seg.lc_key) if seg.lc_key is not None else None
            for cand_idx, cand_tx in enumerate(candidates):
                if seg_src_prefix is not None and seg_src_prefix == _encode_key_part(
                    cand_tx.source
                ):
                    continue
                matched_tx = candidates.pop(cand_idx)
                seg_matches[idx] = matched_tx
                emitted_keys.add(encode_compound_key(matched_tx.compound_key))
                break

        for idx, seg in enumerate(segments):
            if not seg.is_ledgercomb:
                rendered_chunks.append("".join(seg.raw_lines))
                continue
            matched_tx = seg_matches[idx]
            unedited_auto = (
                seg.lc_auto
                and seg.stored_digest is not None
                and seg.stored_digest == seg.computed_digest
            )
            rewritten: list[str] | None = None
            if unedited_auto and matched_tx is not None:
                decision = transfers.decisions.get(matched_tx.compound_key)
                if (
                    decision is not None
                    and decision.mutate_allowed
                    and seg.existing_link != decision.link_id
                ):
                    rewritten = _rewrite_transfer_block(seg.raw_lines, decision)
            if rewritten is not None:
                rendered_chunks.append("".join(rewritten))
                mutated_existing = True
            else:
                rendered_chunks.append("".join(seg.raw_lines))

        new_txs = [tx for tx in settled if encode_compound_key(tx.compound_key) not in emitted_keys]
        new_txs.sort(
            key=lambda tx: (
                tx.posted_date or tx.transacted_date,
                self._resolve_acct(account_map, tx.source, tx.conn_id, tx.account_id),
                tx.amount,
                encode_compound_key(tx.compound_key),
            )
        )

        # Record dates and accounts for all settled transactions so accounts.bean stays complete.
        for tx in settled:
            tx_date = tx.posted_date or tx.transacted_date
            primary = self._resolve_acct(account_map, tx.source, tx.conn_id, tx.account_id)
            _record_earliest(account_dates, primary, tx_date)
            _record_earliest(commodity_dates, validate_currency(tx.currency), tx_date)
            used_accounts.add(primary)
            decision = transfers.decisions.get(tx.compound_key)
            if decision is not None and decision.mutate_allowed:
                _record_earliest(account_dates, decision.clearing_account, tx_date)
                used_accounts.add(decision.clearing_account)
            else:
                counter, _payee, _tags = self._ruleset.match_transaction(tx)
                _record_earliest(account_dates, counter, tx_date)
                used_accounts.add(counter)

        # Also capture accounts referenced by rewritten or existing blocks.
        base_text = "".join(rendered_chunks)
        for seg in segments:
            if not seg.is_ledgercomb:
                continue
            header_match = _TX_HEADER_RE.match(seg.raw_lines[0]) if seg.raw_lines else None
            if not header_match:
                continue
            d = date.fromisoformat(header_match.group(1))
            for line in seg.raw_lines[1:]:
                amatch = _ANY_POSTING_ACCOUNT_RE.match(line.rstrip("\r\n"))
                if amatch:
                    acct = amatch.group(1)
                    _record_earliest(account_dates, acct, d)
                    used_accounts.add(acct)
                pmatch = _POSTING_LINE_RE.match(line.rstrip("\r\n"))
                if pmatch:
                    _record_earliest(commodity_dates, pmatch.group(6), d)

        if not new_txs and not mutated_existing and existing_tx_text:
            return existing_tx_text, used_accounts

        if not base_text:
            base_text = "; LedgerComb managed transactions (hand-edits are preserved)\n"

        if not new_txs:
            return base_text, used_accounts

        new_blocks = [
            "\n".join(
                _format_new_tx_block(
                    tx,
                    primary_account=self._resolve_acct(
                        account_map, tx.source, tx.conn_id, tx.account_id
                    ),
                    ruleset=self._ruleset,
                    decision=transfers.decisions.get(tx.compound_key),
                )
            )
            for tx in new_txs
        ]
        prefix = base_text if base_text.endswith("\n") else base_text + "\n"
        if not prefix.endswith("\n\n"):
            prefix += "\n"
        return prefix + "\n\n".join(new_blocks) + "\n", used_accounts

    def _render_holdings(
        self,
        dataset: NormalizedDataset,
        existing_holdings_text: str,
        account_map: dict[tuple[str, str, str], CanonicalAccount],
        account_dates: dict[str, date],
        commodity_dates: dict[str, date],
        none_booking_accounts: set[str],
    ) -> str:
        existing_blocks = _extract_existing_holding_blocks(existing_holdings_text)
        grouped: dict[tuple[str, str, str], dict[str, list[HoldingLot]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for lot in dataset.holdings:
            acct_key = (lot.source, lot.conn_id, lot.account_id)
            acct = account_map.get(acct_key)
            if acct is not None and acct.quarantined_empty_holdings:
                continue
            grouped[acct_key][validate_currency(lot.commodity)].append(lot)

        all_acct_keys: set[tuple[str, str, str]] = set(grouped.keys())
        for acct in dataset.accounts:
            if acct.quarantined_empty_holdings:
                all_acct_keys.add(acct.compound_key)

        sections: list[str] = []
        equity_acct = self._ruleset.holdings_equity_account

        for acct_key in sorted(all_acct_keys):
            encoded_key = _encode_account_key(*acct_key)
            acct = account_map.get(acct_key)
            if acct is not None and acct.quarantined_empty_holdings:
                preserved = existing_blocks.get(encoded_key)
                if preserved:
                    sections.append("\n".join(preserved))
                    current_date: date | None = None
                    for line in preserved:
                        d_match = _HOLDING_DATE_RE.match(line)
                        if d_match:
                            current_date = date.fromisoformat(d_match.group(1))
                        c_match = _HOLDING_COMMODITY_RE.match(line)
                        if c_match and current_date is not None:
                            _record_earliest(commodity_dates, c_match.group(1), current_date)
                        if current_date is not None:
                            for cost_curr in _HOLDING_COST_CURRENCY_RE.findall(line):
                                _record_earliest(commodity_dates, cost_curr, current_date)
                        u_match = _HOLDING_UNCOSTED_TX_RE.match(line)
                        if u_match:
                            u_acct = u_match.group(1)
                            if current_date is not None:
                                _record_earliest(account_dates, u_acct, current_date)
                            if u_acct != equity_acct:
                                none_booking_accounts.add(u_acct)
                        else:
                            a_match = _ANY_POSTING_ACCOUNT_RE.match(line)
                            if a_match and current_date is not None:
                                _record_earliest(account_dates, a_match.group(1), current_date)
                continue

            by_commodity = grouped.get(acct_key)
            if not by_commodity:
                continue
            bean_acct = self._resolve_acct(account_map, *acct_key)
            block_lines: list[str] = [f"; ledgercomb-holding-account: {encoded_key}"]

            for commodity in sorted(by_commodity.keys()):
                lots = sorted(
                    by_commodity[commodity],
                    key=lambda h: (h.lot_tier, h.acquisition_date or h.as_of_date, h.holding_id),
                )
                has_non_tier1 = any(h.lot_tier in (2, 3) for h in lots)
                if has_non_tier1:
                    none_booking_accounts.add(bean_acct)
                total_shares = Decimal("0")
                max_date = lots[0].as_of_date

                for lot in lots:
                    total_shares += lot.shares
                    lot_date = lot.acquisition_date or lot.as_of_date
                    if lot.as_of_date > max_date:
                        max_date = lot.as_of_date
                    if lot_date > max_date:
                        max_date = lot_date
                    lot_lines, entry_date = _format_holding_lot_lines(
                        lot,
                        beancount_account=bean_acct,
                        holdings_equity_account=equity_acct,
                    )
                    if lot_lines:
                        block_lines.extend(lot_lines)
                        block_lines.append("")
                        _record_earliest(account_dates, equity_acct, entry_date)
                    _record_earliest(account_dates, bean_acct, entry_date)
                    _record_earliest(commodity_dates, commodity, entry_date)
                    if lot.cost_currency:
                        _record_earliest(
                            commodity_dates, validate_currency(lot.cost_currency), entry_date
                        )

                bal_date = max_date + timedelta(days=1)
                bal_str = validate_iso_date(bal_date.isoformat())
                block_lines.append(
                    f"{bal_str} balance {validate_beancount_account(bean_acct)} "
                    f"{_fmt_shares(total_shares)} {commodity}"
                )
                block_lines.append("")

            block_lines.append(_HOLDING_END_LINE)
            sections.append("\n".join(block_lines))

        header = "; AUTO-GENERATED BY LEDGERCOMB — holdings units & verified lots\n"
        if not sections:
            return header
        return header + "\n" + "\n\n".join(sections) + "\n"

    def _render_balances(
        self,
        dataset: NormalizedDataset,
        tx_text: str,
        manual: _ManualFacts,
        account_map: dict[tuple[str, str, str], CanonicalAccount],
        account_dates: dict[str, date],
        commodity_dates: dict[str, date],
    ) -> str:
        candidates: list[BalanceSnapshot] = []
        for snap in dataset.snapshots:
            acct = account_map.get((snap.source, snap.conn_id, snap.account_id))
            if acct is not None and acct.quarantined_empty_holdings:
                continue
            if snap.unit_type == "share":
                continue
            if (
                acct is not None
                and acct.balance_mode == "holdings_only"
                and snap.unit_type == "cash"
            ):
                continue
            candidates.append(snap)

        candidates.sort(
            key=lambda s: (s.as_of_date, s.conn_id, s.account_id, s.currency.upper(), s.unit_type)
        )

        # Deduplicate exact identical assertion lines while preserving deterministic order.
        assertions: list[tuple[date, str, Decimal, str]] = []
        seen_exact: set[tuple[date, str, Decimal, str]] = set()
        earliest_balance_by_acct_curr: dict[tuple[str, str], tuple[date, Decimal]] = {}
        earliest_balance_by_acct: dict[str, date] = {}

        for snap in candidates:
            bean_acct = validate_beancount_account(
                self._resolve_acct(account_map, snap.source, snap.conn_id, snap.account_id)
            )
            curr = validate_currency(snap.currency)
            bal_date = snap.as_of_date + timedelta(days=1)
            key = (bal_date, bean_acct, snap.balance, curr)
            if key in seen_exact:
                continue
            seen_exact.add(key)
            assertions.append(key)
            _record_earliest(account_dates, bean_acct, snap.as_of_date)
            _record_earliest(commodity_dates, curr, snap.as_of_date)

            ac_key = (bean_acct, curr)
            prev_ac = earliest_balance_by_acct_curr.get(ac_key)
            if prev_ac is None or bal_date < prev_ac[0]:
                earliest_balance_by_acct_curr[ac_key] = (bal_date, snap.balance)
            prev_a = earliest_balance_by_acct.get(bean_acct)
            if prev_a is None or bal_date < prev_a:
                earliest_balance_by_acct[bean_acct] = bal_date

        # Emit cash-only pad directives when a cash/total balance diverges from posted history.
        history_text = f"{manual.combined_text}\n{tx_text}" if manual.combined_text else tx_text
        tx_postings, manual_opening_accounts = _scan_tx_balances_and_manual_opening(
            history_text,
            self._ruleset.opening_balances_account,
        )
        accounts_needing_pad: set[str] = set()
        for (bean_acct, curr), (first_bal_date, target_bal) in sorted(
            earliest_balance_by_acct_curr.items()
        ):
            if bean_acct in manual.padded_accounts or bean_acct in manual_opening_accounts:
                continue
            accumulated = sum(
                (
                    amt
                    for p_date, p_acct, p_curr, amt in tx_postings
                    if p_acct == bean_acct and p_curr == curr and p_date < first_bal_date
                ),
                Decimal("0"),
            )
            if accumulated != target_bal:
                accounts_needing_pad.add(bean_acct)

        pad_lines: list[str] = []
        opening_acct = validate_beancount_account(self._ruleset.opening_balances_account)
        for bean_acct in sorted(accounts_needing_pad):
            first_bal_date = earliest_balance_by_acct[bean_acct]
            max_pad_date = first_bal_date - timedelta(days=1)
            acct_min_date = account_dates.get(bean_acct, max_pad_date)
            pad_date = min(acct_min_date, max_pad_date)
            manual_open = manual.open_dates.get(bean_acct)
            if manual_open is not None and manual_open > pad_date:
                pad_date = manual_open
            if pad_date >= first_bal_date:
                continue
            pad_str = validate_iso_date(pad_date.isoformat())
            pad_lines.append(f"{pad_str} pad {bean_acct} {opening_acct}")
            _record_earliest(account_dates, bean_acct, pad_date)
            _record_earliest(account_dates, opening_acct, pad_date)

        balance_lines = [
            f"{validate_iso_date(bal_date.isoformat())} balance {bean_acct} "
            f"{_fmt_currency_amount(bal)} {curr}"
            for bal_date, bean_acct, bal, curr in assertions
        ]

        header = "; AUTO-GENERATED BY LEDGERCOMB — next-morning balance assertions\n"
        parts: list[str] = []
        if pad_lines:
            parts.append("\n".join(pad_lines))
        if balance_lines:
            parts.append("\n".join(balance_lines))
        if not parts:
            return header
        return header + "\n" + "\n\n".join(parts) + "\n"

    def _render_prices(
        self,
        dataset: NormalizedDataset,
        commodity_dates: dict[str, date],
    ) -> str:
        seen: set[tuple[date, str, str, str]] = set()
        entries: list[tuple[date, str, str, str]] = []
        for lot in dataset.holdings:
            if lot.shares <= 0 or lot.implied_price is None:
                continue
            comm = validate_currency(lot.commodity)
            mv_curr = validate_currency(lot.market_value_currency)
            if comm == mv_curr:
                continue
            price_str = _fmt_price(lot.implied_price)
            key = (lot.as_of_date, comm, price_str, mv_curr)
            if key in seen:
                continue
            seen.add(key)
            entries.append(key)
            _record_earliest(commodity_dates, comm, lot.as_of_date)
            _record_earliest(commodity_dates, mv_curr, lot.as_of_date)

        entries.sort(key=lambda item: (item[0], item[1], item[3], item[2]))
        header = "; AUTO-GENERATED BY LEDGERCOMB — implied market prices\n"
        if not entries:
            return header
        lines = [
            f"{validate_iso_date(d.isoformat())} price {comm} {price_str} {mv_curr}"
            for d, comm, price_str, mv_curr in entries
        ]
        return header + "\n" + "\n".join(lines) + "\n"

    def _render_accounts(
        self,
        manual: _ManualFacts,
        account_dates: dict[str, date],
        commodity_dates: dict[str, date],
        none_booking_accounts: set[str],
        default_date: date,
    ) -> str:
        _record_earliest(commodity_dates, self._primary_currency, default_date)

        commodity_lines: list[str] = []
        for comm in sorted(commodity_dates.keys()):
            if comm in manual.declared_commodities:
                continue
            d_str = validate_iso_date(commodity_dates[comm].isoformat())
            commodity_lines.append(f"{d_str} commodity {validate_currency(comm)}")

        open_lines: list[str] = []
        for acct in sorted(account_dates.keys()):
            if acct in manual.opened_accounts:
                continue
            d_str = validate_iso_date(account_dates[acct].isoformat())
            safe_acct = validate_beancount_account(acct)
            if acct in none_booking_accounts:
                open_lines.append(f'{d_str} open {safe_acct} "NONE"')
            else:
                open_lines.append(f"{d_str} open {safe_acct}")

        header = "; AUTO-GENERATED BY LEDGERCOMB — commodities and account openings\n"
        sections: list[str] = []
        if commodity_lines:
            sections.append("\n".join(commodity_lines))
        if open_lines:
            sections.append("\n".join(open_lines))
        if not sections:
            return header
        return header + "\n" + "\n\n".join(sections) + "\n"

    def _render_pending(
        self,
        pending: Sequence[CanonicalTransaction],
        account_map: dict[tuple[str, str, str], CanonicalAccount],
    ) -> str:
        header = "; AUTO-GENERATED BY LEDGERCOMB — DO NOT HAND-EDIT\n"
        if not pending:
            return header
        blocks: list[str] = []
        for tx in pending:
            d_str = validate_iso_date(tx.transacted_date.isoformat())
            primary = validate_beancount_account(
                self._resolve_acct(account_map, tx.source, tx.conn_id, tx.account_id)
            )
            counter_raw, payee_raw, tags = self._ruleset.match_transaction(tx)
            counter = validate_beancount_account(counter_raw)
            curr = validate_currency(tx.currency)
            tag_suffix = " ".join(f"#{validate_beancount_tag_or_link(t)}" for t in tags)
            suffix = f" {tag_suffix}" if tag_suffix else ""
            encoded_key = encode_compound_key(tx.compound_key)
            blocks.append(
                "\n".join(
                    [
                        f"{d_str} ! {quote_beancount_string(payee_raw)} "
                        f"{quote_beancount_string(tx.memo or tx.raw_description)}{suffix}",
                        f"  ledgercomb_key: {quote_beancount_string(encoded_key)}",
                        "  ledgercomb_pending: TRUE",
                        f"  {primary}  {_fmt_currency_amount(tx.amount)} {curr}",
                        f"  {counter}  {_fmt_currency_amount(tx.amount.copy_negate())} {curr}",
                    ]
                )
            )
        return header + "\n" + "\n\n".join(blocks) + "\n"

    def _render_main(self, resolved_root: Path) -> str:
        lines = [
            "; LedgerComb root ledger entry point",
            'option "title" "LedgerComb"',
            f'option "operating_currency" {quote_beancount_string(self._primary_currency)}',
            "",
        ]
        for fname in _MANUAL_FILES:
            if os.path.lexists(resolved_root / fname):
                lines.append(f'include "{fname}"')
        lines.extend(
            [
                'include "accounts.bean"',
                'include "transactions.bean"',
                'include "balances.bean"',
                'include "holdings_units.bean"',
                'include "prices.bean"',
            ]
        )
        if self._include_pending_in_main:
            lines.append('include "pending.bean"')
        return "\n".join(lines) + "\n"

    def render(self, dataset: NormalizedDataset) -> dict[str, bytes]:
        """Render managed Beancount files deterministically without writing to disk."""
        resolved_root = resolve_ledger_root(self._ledger_dir)
        manual = _scan_manual_files(resolved_root)
        existing_tx_text = _read_optional_ledger_file(resolved_root, "transactions.bean")
        existing_holdings_text = _read_optional_ledger_file(resolved_root, "holdings_units.bean")
        tombstones = extract_tombstones_from_text(existing_tx_text)

        reconciliation = reconcile_transactions(
            dataset.transactions,
            tombstones=tombstones,
            ruleset=self._ruleset,
        )

        existing_meta: dict[str, ExistingLedgerEntryMeta] = {}
        edited_fps: set[str] = set()
        for seg in _split_transactions_bean(existing_tx_text):
            if not seg.is_ledgercomb:
                continue
            seg_edited = _is_seg_hand_edited(seg)
            if seg.lc_key is not None:
                prior = existing_meta.get(seg.lc_key)
                prior_edited = prior is not None and (
                    not prior.ledgercomb_auto
                    or prior.stored_digest is None
                    or prior.stored_digest != prior.computed_digest
                )
                if prior is None or (seg_edited and not prior_edited):
                    existing_meta[seg.lc_key] = ExistingLedgerEntryMeta(
                        compound_key_str=seg.lc_key,
                        ledgercomb_auto=seg.lc_auto,
                        stored_digest=seg.stored_digest,
                        computed_digest=seg.computed_digest,
                        existing_transfer_link=seg.existing_link,
                    )
            if seg_edited and seg.lc_fp is not None:
                edited_fps.add(seg.lc_fp)

        if edited_fps:
            for tx in reconciliation.settled_transactions:
                if compute_tx_fingerprint(tx) in edited_fps:
                    key_str = encode_compound_key(tx.compound_key)
                    existing_meta[key_str] = ExistingLedgerEntryMeta(
                        compound_key_str=key_str,
                        ledgercomb_auto=False,
                        stored_digest=None,
                        computed_digest="",
                        existing_transfer_link=None,
                    )

        transfers = pair_transfers(
            reconciliation.settled_transactions,
            self._ruleset,
            existing_entries=existing_meta,
            reference_date=self._reference_date,
        )
        self._last_reconciliation = reconciliation
        self._last_transfers = transfers
        self._last_warnings = dataset.warnings + reconciliation.warnings + transfers.warnings

        account_map = {acct.compound_key: acct for acct in dataset.accounts}
        account_dates: dict[str, date] = {}
        commodity_dates: dict[str, date] = {}
        none_booking_accounts: set[str] = set()

        all_dates: list[date] = []
        for acct in dataset.accounts:
            if acct.balance_date is not None:
                all_dates.append(acct.balance_date)
        for tx in reconciliation.settled_transactions:
            all_dates.append(tx.posted_date or tx.transacted_date)
        for snap in dataset.snapshots:
            all_dates.append(snap.as_of_date)
        for lot in dataset.holdings:
            all_dates.append(lot.acquisition_date or lot.as_of_date)
        default_date = (
            min(all_dates)
            if all_dates
            else (self._reference_date if self._reference_date is not None else _FALLBACK_OPEN_DATE)
        )

        for acct in dataset.accounts:
            bean_acct = self._ruleset.resolve_account(
                acct.conn_id, acct.id, acct.account_type, acct.name
            )
            _record_earliest(account_dates, bean_acct, acct.balance_date or default_date)
            _record_earliest(
                commodity_dates,
                validate_currency(acct.currency),
                acct.balance_date or default_date,
            )

        tx_text, _used_tx_accounts = self._render_transactions(
            existing_tx_text,
            reconciliation.settled_transactions,
            transfers,
            account_map,
            account_dates,
            commodity_dates,
        )
        holdings_text = self._render_holdings(
            dataset,
            existing_holdings_text,
            account_map,
            account_dates,
            commodity_dates,
            none_booking_accounts,
        )
        balances_text = self._render_balances(
            dataset,
            tx_text,
            manual,
            account_map,
            account_dates,
            commodity_dates,
        )
        prices_text = self._render_prices(dataset, commodity_dates)
        pending_bytes: bytes | None = None
        if self._emit_pending_bean:
            if self._include_pending_in_main:
                for ptx in reconciliation.pending_transactions:
                    p_primary = self._resolve_acct(
                        account_map, ptx.source, ptx.conn_id, ptx.account_id
                    )
                    p_counter, _p_payee, _p_tags = self._ruleset.match_transaction(ptx)
                    _record_earliest(account_dates, p_primary, ptx.transacted_date)
                    _record_earliest(account_dates, p_counter, ptx.transacted_date)
                    _record_earliest(
                        commodity_dates, validate_currency(ptx.currency), ptx.transacted_date
                    )
            pending_bytes = self._render_pending(
                reconciliation.pending_transactions, account_map
            ).encode("utf-8")

        accounts_text = self._render_accounts(
            manual,
            account_dates,
            commodity_dates,
            none_booking_accounts,
            default_date,
        )

        staged: dict[str, bytes] = {
            "accounts.bean": accounts_text.encode("utf-8"),
            "transactions.bean": tx_text.encode("utf-8"),
            "balances.bean": balances_text.encode("utf-8"),
            "holdings_units.bean": holdings_text.encode("utf-8"),
            "prices.bean": prices_text.encode("utf-8"),
        }
        if pending_bytes is not None:
            staged["pending.bean"] = pending_bytes

        main_path = resolved_root / "main.bean"
        if not os.path.lexists(main_path):
            staged["main.bean"] = self._render_main(resolved_root).encode("utf-8")
        elif os.path.islink(main_path):
            raise InputLimitError("Refusing symlink ledger file: main.bean")
        else:
            existing_main_text = read_bounded_bytes(main_path).decode("utf-8", errors="replace")
            updated_main_text = _sync_pending_include_in_main(
                existing_main_text,
                include_pending=self._include_pending_in_main,
            )
            if updated_main_text != existing_main_text:
                staged["main.bean"] = updated_main_text.encode("utf-8")

        return staged

    def write(
        self,
        dataset: NormalizedDataset,
        *,
        dry_run: bool = True,
        on_commit_cursors: Callable[[], None] | None = None,
    ) -> list[str]:
        """Render and optionally commit Beancount ledger files atomically."""
        if not dry_run:
            recover_interrupted_staging(self._ledger_dir)
        staged = self.render(dataset)
        if dry_run:
            resolved_root = resolve_ledger_root(self._ledger_dir)
            candidate_texts = {
                rel: data.decode("utf-8", errors="replace")
                for rel, data in staged.items()
                if rel.endswith(".bean")
            }
            plugins = scan_for_beancount_plugins(resolved_root, candidate_texts)
            if plugins and not self._allow_beancount_plugins:
                joined = "; ".join(plugins[:5])
                raise PluginRefusedError(
                    f"Refusing Beancount plugin directive(s) without explicit opt-in: {joined}"
                )
            changed: list[str] = []
            for rel, data in sorted(staged.items()):
                existing_bytes: bytes | None = None
                target = resolved_root / rel
                if os.path.lexists(target):
                    if os.path.islink(target):
                        raise InputLimitError(f"Refusing symlink ledger file: {rel}")
                    existing_bytes = read_bounded_bytes(target)
                if existing_bytes != data:
                    changed.append(rel)
            return changed

        return atomic_validated_commit(
            self._ledger_dir,
            staged,
            entry_filename="main.bean",
            validate_with_bean_check=self._validate_with_bean_check,
            allow_beancount_plugins=self._allow_beancount_plugins,
            bean_check_executable=self._bean_check_executable,
            on_commit_cursors=on_commit_cursors,
        )


__all__ = ["BeancountSink"]
