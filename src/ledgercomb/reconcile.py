"""Transaction reconciliation, tombstone suppression, deduplication, and pending correlation."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation, localcontext

from ledgercomb.models import CanonicalTransaction, NormalizationWarning, NormalizedDataset
from ledgercomb.rules import MappingRuleset

_NON_ALNUM_SPACE_RE = re.compile(r"[^a-z0-9\s]+")
_MULTI_WS_RE = re.compile(r"\s+")
_NOISE_PREFIXES: tuple[str, ...] = ("debit card ", "pos ", "ach ")

_IGNORE_TX_RE = re.compile(
    r"^[^\S\n]*;\s*ledgercomb-ignore-tx:\s*(\S.*)",
    re.IGNORECASE | re.MULTILINE,
)
_IGNORE_FP_RE = re.compile(
    r"^[^\S\n]*;\s*ledgercomb-ignore-fingerprint:\s*(\S.*)",
    re.IGNORECASE | re.MULTILINE,
)

_HIGH_PRIORITY_SOURCES: frozenset[str] = frozenset({"simplefin", "plaid"})
_CROSS_SOURCE_WINDOW_DAYS = 3
_CENT = Decimal("0.01")


def normalize_payee_key(text: str) -> str:
    """Normalize merchant text for deterministic deduplication and pending correlation."""
    cleaned = _NON_ALNUM_SPACE_RE.sub(" ", text.lower())
    cleaned = _MULTI_WS_RE.sub(" ", cleaned).strip()
    changed = True
    while changed:
        changed = False
        for prefix in _NOISE_PREFIXES:
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :].strip()
                changed = True
                break
    return cleaned


@dataclass(frozen=True, slots=True)
class TombstoneSet:
    """Ignored transaction keys and fingerprints extracted from Beancount comments."""

    ignored_tx_keys: frozenset[str] = frozenset()
    ignored_fingerprints: frozenset[str] = frozenset()


def extract_tombstones_from_text(bean_text: str) -> TombstoneSet:
    """Extract ``ledgercomb-ignore-tx`` and ``ledgercomb-ignore-fingerprint`` comment markers."""
    tx_keys = frozenset(
        m.group(1).strip() for m in _IGNORE_TX_RE.finditer(bean_text) if m.group(1).strip()
    )
    fps = frozenset(
        m.group(1).strip() for m in _IGNORE_FP_RE.finditer(bean_text) if m.group(1).strip()
    )
    return TombstoneSet(ignored_tx_keys=tx_keys, ignored_fingerprints=fps)


def compute_tx_fingerprint(tx: CanonicalTransaction) -> str:
    """Return a deterministic 16-hex SHA-256 fingerprint for a canonical transaction."""
    tx_date = tx.posted_date or tx.transacted_date
    with localcontext() as ctx:
        ctx.prec = 38
        if tx.amount == 0:
            amount_str = "0.00"
        else:
            try:
                quantized = tx.amount.quantize(_CENT, rounding=ROUND_HALF_UP)
                amount_str = "0.00" if quantized == 0 else str(quantized)
            except InvalidOperation:
                amount_str = format(tx.amount.normalize(), "E")
    payee_norm = normalize_payee_key(tx.payee or tx.raw_description)
    payload = "\x1f".join(
        (
            tx.conn_id,
            tx.account_id,
            tx_date.isoformat(),
            amount_str,
            tx.currency.upper(),
            payee_norm,
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _is_tombstoned(tx: CanonicalTransaction, tombstones: TombstoneSet) -> bool:
    if not tombstones.ignored_tx_keys and not tombstones.ignored_fingerprints:
        return False
    candidate_keys = (
        f"{tx.source}:{tx.conn_id}:{tx.account_id}:{tx.tx_id}",
        f"{tx.conn_id}:{tx.account_id}:{tx.tx_id}",
        tx.tx_id,
    )
    if any(key in tombstones.ignored_tx_keys for key in candidate_keys):
        return True
    return compute_tx_fingerprint(tx) in tombstones.ignored_fingerprints


def _effective_date(tx: CanonicalTransaction) -> date:
    return tx.posted_date or tx.transacted_date


def _account_scope_key(
    tx: CanonicalTransaction,
    ruleset: MappingRuleset | None,
) -> str | tuple[str, str]:
    if ruleset is not None:
        compound = f"{tx.conn_id}:{tx.account_id}"
        if compound in ruleset.accounts:
            return ruleset.accounts[compound]
        if tx.account_id in ruleset.accounts:
            return ruleset.accounts[tx.account_id]
    return (tx.conn_id, tx.account_id)


def _source_priority_key(tx: CanonicalTransaction) -> tuple[int, str, str, str, str]:
    rank = 0 if tx.source.lower() in _HIGH_PRIORITY_SOURCES else 1
    return (rank, tx.source, tx.conn_id, tx.account_id, tx.tx_id)


def _fuzzy_auto_correlate_enabled(
    tx: CanonicalTransaction,
    ruleset: MappingRuleset | None,
) -> bool:
    if ruleset is None:
        return False
    return (
        f"{tx.conn_id}:{tx.account_id}" in ruleset.auto_correlate_fuzzy_pending_accounts
        or tx.account_id in ruleset.auto_correlate_fuzzy_pending_accounts
    )


def _same_sign(lhs: Decimal, rhs: Decimal) -> bool:
    if lhs == 0 or rhs == 0:
        return lhs == rhs
    return (lhs < 0) == (rhs < 0)


def _payees_compatible(lhs: str, rhs: str) -> bool:
    if not lhs or not rhs:
        return False
    if lhs == rhs:
        return True
    shorter, longer = (lhs, rhs) if len(lhs) <= len(rhs) else (rhs, lhs)
    if len(shorter) >= 4 and longer.startswith(shorter):
        return True
    lhs_tokens = set(lhs.split())
    rhs_tokens = set(rhs.split())
    union_len = len(lhs_tokens | rhs_tokens)
    if union_len == 0:
        return False
    return 2 * len(lhs_tokens & rhs_tokens) >= union_len


def _deduplicate_cross_source(
    posted_transactions: list[CanonicalTransaction],
    ruleset: MappingRuleset | None,
) -> tuple[list[CanonicalTransaction], int]:
    ordered = sorted(posted_transactions, key=_source_priority_key)
    kept: list[CanonicalTransaction] = []
    buckets: dict[
        tuple[str | tuple[str, str], str, Decimal, str],
        list[tuple[CanonicalTransaction, set[str]]],
    ] = defaultdict(list)
    dropped = 0
    for tx in ordered:
        payee_key = normalize_payee_key(tx.payee or tx.raw_description)
        if not payee_key:
            kept.append(tx)
            continue
        bucket_key = (
            _account_scope_key(tx, ruleset),
            tx.currency.upper(),
            tx.amount,
            payee_key,
        )
        tx_date = _effective_date(tx)
        candidates = buckets[bucket_key]
        matched_dup = False
        for existing, claimed_sources in candidates:
            if (
                existing.source != tx.source
                and tx.source not in claimed_sources
                and abs((_effective_date(existing) - tx_date).days) <= _CROSS_SOURCE_WINDOW_DAYS
            ):
                claimed_sources.add(tx.source)
                matched_dup = True
                break
        if matched_dup:
            dropped += 1
            continue
        candidates.append((tx, set()))
        kept.append(tx)
    return kept, dropped


def _settled_sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (_effective_date(tx), tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


def _pending_sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (tx.transacted_date, tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


@dataclass(frozen=True, slots=True)
class ReconciliationResult:
    """Deterministic output of transaction reconciliation and pending correlation."""

    settled_transactions: tuple[CanonicalTransaction, ...]
    pending_transactions: tuple[CanonicalTransaction, ...]
    suppressed_tombstones: int
    deduplicated_count: int
    matched_pending_to_posted: dict[tuple[str, str, str, str], tuple[str, str, str, str]]
    ambiguous_review_keys: frozenset[tuple[str, str, str, str]]
    warnings: tuple[NormalizationWarning, ...]


def reconcile_transactions(
    transactions: Sequence[CanonicalTransaction],
    *,
    prior_pending: Sequence[CanonicalTransaction] = (),
    tombstones: TombstoneSet | None = None,
    ruleset: MappingRuleset | None = None,
) -> ReconciliationResult:
    """Suppress tombstones, deduplicate records, and correlate pending to settled entries."""
    active_tombstones = tombstones or TombstoneSet()
    suppressed = 0
    deduplicated = 0
    matched: dict[tuple[str, str, str, str], tuple[str, str, str, str]] = {}
    ambiguous: set[tuple[str, str, str, str]] = set()
    warnings: list[NormalizationWarning] = []

    live_posted: dict[tuple[str, str, str, str], CanonicalTransaction] = {}
    live_pending: dict[tuple[str, str, str, str], CanonicalTransaction] = {}

    for tx in transactions:
        if _is_tombstoned(tx, active_tombstones):
            suppressed += 1
            continue
        key = tx.compound_key
        if tx.status == "posted":
            if key in live_posted:
                deduplicated += 1
                continue
            if key in live_pending:
                del live_pending[key]
                deduplicated += 1
                matched[key] = key
            live_posted[key] = tx
        else:
            if key in live_posted:
                deduplicated += 1
                matched[key] = key
                continue
            if key in live_pending:
                deduplicated += 1
                continue
            live_pending[key] = tx

    for tx in prior_pending:
        if _is_tombstoned(tx, active_tombstones):
            suppressed += 1
            continue
        if tx.status != "pending":
            continue
        key = tx.compound_key
        if key in live_posted:
            matched[key] = key
            deduplicated += 1
            continue
        if key in live_pending:
            deduplicated += 1
            continue
        live_pending[key] = tx

    settled_list, cross_source_dropped = _deduplicate_cross_source(
        list(live_posted.values()), ruleset
    )
    deduplicated += cross_source_dropped

    settled_by_key = {tx.compound_key: tx for tx in settled_list}
    consumed_settled: set[tuple[str, str, str, str]] = set(matched.values())
    unmatched_pending = dict(live_pending)

    # Step 4b: explicit pending_ref correlation (strict 1-to-1 within source/conn/account).
    settled_by_ref: dict[tuple[str, str, str, str], list[tuple[str, str, str, str]]] = defaultdict(
        list
    )
    pending_by_tx_id: dict[tuple[str, str, str, str], list[tuple[str, str, str, str]]] = (
        defaultdict(list)
    )
    for sk, stx in settled_by_key.items():
        if sk in consumed_settled or not stx.pending_ref:
            continue
        settled_by_ref[(stx.source, stx.conn_id, stx.account_id, stx.pending_ref)].append(sk)
    for pk, ptx in unmatched_pending.items():
        pending_by_tx_id[(ptx.source, ptx.conn_id, ptx.account_id, ptx.tx_id)].append(pk)

    ref_blocked_pending: set[tuple[str, str, str, str]] = set()
    ref_blocked_settled: set[tuple[str, str, str, str]] = set()
    for ref_bucket, p_keys in sorted(pending_by_tx_id.items()):
        s_keys = settled_by_ref.get(ref_bucket, [])
        if not s_keys:
            continue
        if len(p_keys) == 1 and len(s_keys) == 1:
            pk = p_keys[0]
            sk = s_keys[0]
            matched[pk] = sk
            consumed_settled.add(sk)
            del unmatched_pending[pk]
        else:
            ambiguous.update(p_keys)
            ambiguous.update(s_keys)
            ref_blocked_pending.update(p_keys)
            ref_blocked_settled.update(s_keys)
            warnings.append(
                NormalizationWarning(
                    code="AMBIGUOUS_PENDING_CORRELATION_REVIEW",
                    account_key=f"{ref_bucket[1]}:{ref_bucket[2]}",
                    detail=(
                        f"ambiguous explicit pending_ref={ref_bucket[3]} "
                        f"({len(p_keys)} pending, {len(s_keys)} settled)"
                    ),
                )
            )

    # Step 4c: fuzzy 1-to-1 correlation.
    window_days = ruleset.pending_correlation_window_days if ruleset is not None else 14
    candidate_pending_keys = sorted(pk for pk in unmatched_pending if pk not in ref_blocked_pending)
    candidate_settled_keys = sorted(
        sk for sk in settled_by_key if sk not in consumed_settled and sk not in ref_blocked_settled
    )

    p_to_s: dict[tuple[str, str, str, str], set[tuple[str, str, str, str]]] = defaultdict(set)
    s_to_p: dict[tuple[str, str, str, str], set[tuple[str, str, str, str]]] = defaultdict(set)
    settled_meta = [
        (
            sk,
            settled_by_key[sk],
            _account_scope_key(settled_by_key[sk], ruleset),
            _effective_date(settled_by_key[sk]),
            normalize_payee_key(settled_by_key[sk].payee or settled_by_key[sk].raw_description),
        )
        for sk in candidate_settled_keys
    ]

    for pk in candidate_pending_keys:
        ptx = unmatched_pending[pk]
        p_scope = _account_scope_key(ptx, ruleset)
        p_tol = (
            ruleset.amount_tolerance_for(ptx.conn_id, ptx.account_id)
            if ruleset is not None
            else Decimal("0.00")
        )
        p_curr = ptx.currency.upper()
        p_payee = normalize_payee_key(ptx.payee or ptx.raw_description)
        for sk, stx, s_scope, s_date, s_payee in settled_meta:
            if s_scope != p_scope:
                continue
            if stx.currency.upper() != p_curr:
                continue
            if not _same_sign(stx.amount, ptx.amount):
                continue
            if abs(stx.amount - ptx.amount) > p_tol:
                continue
            if abs((s_date - ptx.transacted_date).days) > window_days:
                continue
            if not _payees_compatible(p_payee, s_payee):
                continue
            p_to_s[pk].add(sk)
            s_to_p[sk].add(pk)

    for pk in candidate_pending_keys:
        s_matches = p_to_s.get(pk)
        if not s_matches:
            continue
        if len(s_matches) == 1:
            sk = next(iter(s_matches))
            if len(s_to_p[sk]) == 1:
                ptx = unmatched_pending[pk]
                if _fuzzy_auto_correlate_enabled(ptx, ruleset):
                    matched[pk] = sk
                    del unmatched_pending[pk]
                else:
                    ambiguous.add(pk)
                    warnings.append(
                        NormalizationWarning(
                            code="FUZZY_PENDING_CORRELATION_REVIEW",
                            account_key=f"{ptx.conn_id}:{ptx.account_id}",
                            detail=(
                                f"review-only fuzzy pending match: pending tx_id={ptx.tx_id} "
                                f"and settled tx_id={settled_by_key[sk].tx_id}"
                            ),
                        )
                    )
                continue
        ambiguous.add(pk)
        for sk in s_matches:
            ambiguous.add(sk)
            ambiguous.update(s_to_p[sk])
        ptx = unmatched_pending[pk]
        warnings.append(
            NormalizationWarning(
                code="AMBIGUOUS_PENDING_CORRELATION_REVIEW",
                account_key=f"{ptx.conn_id}:{ptx.account_id}",
                detail=(
                    f"ambiguous pending correlation for tx_id={ptx.tx_id} "
                    f"({len(s_matches)} candidate settled transaction(s))"
                ),
            )
        )

    settled_sorted = tuple(sorted(settled_list, key=_settled_sort_key))
    pending_sorted = tuple(sorted(unmatched_pending.values(), key=_pending_sort_key))

    return ReconciliationResult(
        settled_transactions=settled_sorted,
        pending_transactions=pending_sorted,
        suppressed_tombstones=suppressed,
        deduplicated_count=deduplicated,
        matched_pending_to_posted=matched,
        ambiguous_review_keys=frozenset(ambiguous),
        warnings=tuple(warnings),
    )


class ReconciliationEnricher:
    """``Enricher`` implementation applying tombstone suppression and pending correlation."""

    def __init__(
        self,
        *,
        prior_pending: Sequence[CanonicalTransaction] = (),
        tombstones: TombstoneSet | None = None,
        ruleset: MappingRuleset | None = None,
    ) -> None:
        self._prior_pending = tuple(prior_pending)
        self._tombstones = tombstones
        self._ruleset = ruleset

    @property
    def name(self) -> str:
        """Return enricher identifier."""
        return "reconcile"

    def enrich(self, dataset: NormalizedDataset) -> NormalizedDataset:
        """Return a new ``NormalizedDataset`` with reconciled transactions and warnings."""
        result = reconcile_transactions(
            dataset.transactions,
            prior_pending=self._prior_pending,
            tombstones=self._tombstones,
            ruleset=self._ruleset,
        )
        return NormalizedDataset(
            connections=dataset.connections,
            accounts=dataset.accounts,
            snapshots=dataset.snapshots,
            transactions=result.settled_transactions + result.pending_transactions,
            holdings=dataset.holdings,
            warnings=dataset.warnings + result.warnings,
        )


__all__ = [
    "ReconciliationEnricher",
    "ReconciliationResult",
    "TombstoneSet",
    "compute_tx_fingerprint",
    "extract_tombstones_from_text",
    "normalize_payee_key",
    "reconcile_transactions",
]
