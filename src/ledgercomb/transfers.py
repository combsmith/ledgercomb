"""Unambiguous cross-account transfer pairing, hand-edit protection, and orphan detection."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from decimal import Decimal

from ledgercomb.models import CanonicalTransaction, NormalizationWarning
from ledgercomb.rules import MappingRuleset


@dataclass(frozen=True, slots=True)
class ExistingLedgerEntryMeta:
    """Digest and provenance metadata for an entry already present in ``transactions.bean``."""

    compound_key_str: str
    ledgercomb_auto: bool
    stored_digest: str | None
    computed_digest: str
    existing_transfer_link: str | None = None


@dataclass(frozen=True, slots=True)
class TransferDecision:
    """Pairing decision emitted for one leg of an unambiguous transfer pair."""

    compound_key: tuple[str, str, str, str]
    link_id: str
    clearing_account: str
    partner_key: tuple[str, str, str, str]
    mutate_allowed: bool


@dataclass(frozen=True, slots=True)
class TransferPairingResult:
    """Aggregate outcome of cross-account transfer pairing and orphan scanning."""

    decisions: dict[tuple[str, str, str, str], TransferDecision]
    review_proposals: tuple[NormalizationWarning, ...]
    ambiguous_keys: frozenset[tuple[str, str, str, str]]
    orphaned_keys: frozenset[tuple[str, str, str, str]]
    warnings: tuple[NormalizationWarning, ...]


def _effective_date(tx: CanonicalTransaction) -> date:
    return tx.posted_date or tx.transacted_date


def _sort_key(tx: CanonicalTransaction) -> tuple[date, str, str, Decimal, str]:
    return (_effective_date(tx), tx.conn_id, tx.account_id, tx.amount, tx.tx_id)


def _is_hand_edited(meta: ExistingLedgerEntryMeta) -> bool:
    return (
        not meta.ledgercomb_auto
        or meta.stored_digest is None
        or meta.stored_digest != meta.computed_digest
    )


def encode_compound_key(key: tuple[str, str, str, str]) -> str:
    """Encode a 4-tuple compound key using percent-escaping to prevent delimiter collisions."""
    return ":".join(part.replace("%", "%25").replace(":", "%3A") for part in key)


def _account_scope_key(
    tx: CanonicalTransaction,
    ruleset: MappingRuleset,
) -> str | tuple[str, str]:
    compound = f"{tx.conn_id}:{tx.account_id}"
    if compound in ruleset.accounts:
        return ruleset.accounts[compound]
    if tx.account_id in ruleset.accounts:
        return ruleset.accounts[tx.account_id]
    return (tx.conn_id, tx.account_id)


def _make_link_id(
    lhs_key: tuple[str, str, str, str],
    rhs_key: tuple[str, str, str, str],
) -> str:
    ordered = sorted((list(lhs_key), list(rhs_key)))
    payload = json.dumps(ordered, separators=(",", ":"), ensure_ascii=True)
    return f"xfer-{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:12]}"


def pair_transfers(
    settled_transactions: Sequence[CanonicalTransaction],
    ruleset: MappingRuleset,
    *,
    existing_entries: Mapping[str, ExistingLedgerEntryMeta] | None = None,
    reference_date: date | None = None,
) -> TransferPairingResult:
    """Pair unambiguous opposite-sign settled transfers across distinct Beancount accounts."""
    settled = [tx for tx in settled_transactions if tx.status == "posted"]
    if not settled:
        return TransferPairingResult(
            decisions={},
            review_proposals=(),
            ambiguous_keys=frozenset(),
            orphaned_keys=frozenset(),
            warnings=(),
        )

    existing = existing_entries or {}
    resolved_accounts = {tx.compound_key: _account_scope_key(tx, ruleset) for tx in settled}
    outflows = sorted((tx for tx in settled if tx.amount < 0), key=_sort_key)
    inflows = sorted((tx for tx in settled if tx.amount > 0), key=_sort_key)

    out_adj: dict[int, list[int]] = defaultdict(list)
    in_adj: dict[int, list[int]] = defaultdict(list)

    for oi, out_tx in enumerate(outflows):
        out_acct = resolved_accounts[out_tx.compound_key]
        out_date = _effective_date(out_tx)
        out_curr = out_tx.currency.upper()
        for ii, in_tx in enumerate(inflows):
            if out_tx.amount != in_tx.amount.copy_negate():
                continue
            if out_curr != in_tx.currency.upper():
                continue
            if out_acct == resolved_accounts[in_tx.compound_key]:
                continue
            if abs((_effective_date(in_tx) - out_date).days) > ruleset.transfer_window_days:
                continue
            out_adj[oi].append(ii)
            in_adj[ii].append(oi)

    decisions: dict[tuple[str, str, str, str], TransferDecision] = {}
    review_proposals: list[NormalizationWarning] = []
    warnings: list[NormalizationWarning] = []
    ambiguous_keys: set[tuple[str, str, str, str]] = set()
    visited_out: set[int] = set()
    visited_in: set[int] = set()

    for start_oi, out_tx in enumerate(outflows):
        if start_oi in visited_out or not out_adj.get(start_oi):
            continue
        comp_out: list[int] = []
        comp_in: list[int] = []
        queue: deque[tuple[str, int]] = deque([("o", start_oi)])
        visited_out.add(start_oi)
        while queue:
            side, idx = queue.popleft()
            if side == "o":
                comp_out.append(idx)
                for ii in out_adj[idx]:
                    if ii not in visited_in:
                        visited_in.add(ii)
                        queue.append(("i", ii))
            else:
                comp_in.append(idx)
                for oi in in_adj[idx]:
                    if oi not in visited_out:
                        visited_out.add(oi)
                        queue.append(("o", oi))

        if len(comp_out) == 1 and len(comp_in) == 1:
            o_tx = outflows[comp_out[0]]
            i_tx = inflows[comp_in[0]]
            o_key_str = encode_compound_key(o_tx.compound_key)
            i_key_str = encode_compound_key(i_tx.compound_key)
            link_id = _make_link_id(o_tx.compound_key, i_tx.compound_key)
            o_meta = existing.get(o_key_str)
            i_meta = existing.get(i_key_str)
            hand_edited = (o_meta is not None and _is_hand_edited(o_meta)) or (
                i_meta is not None and _is_hand_edited(i_meta)
            )
            mutate_allowed = not hand_edited
            decisions[o_tx.compound_key] = TransferDecision(
                compound_key=o_tx.compound_key,
                link_id=link_id,
                clearing_account=ruleset.transfers_clearing_account,
                partner_key=i_tx.compound_key,
                mutate_allowed=mutate_allowed,
            )
            decisions[i_tx.compound_key] = TransferDecision(
                compound_key=i_tx.compound_key,
                link_id=link_id,
                clearing_account=ruleset.transfers_clearing_account,
                partner_key=o_tx.compound_key,
                mutate_allowed=mutate_allowed,
            )
            if hand_edited:
                proposal = NormalizationWarning(
                    code="HAND_EDITED_TRANSFER_PROPOSAL",
                    account_key=f"{o_tx.conn_id}:{o_tx.account_id}",
                    detail=(
                        f"proposed transfer link={link_id} between "
                        f"{o_tx.conn_id}:{o_tx.account_id}:{o_tx.tx_id} and "
                        f"{i_tx.conn_id}:{i_tx.account_id}:{i_tx.tx_id} touches a hand-edited entry"
                    ),
                )
                review_proposals.append(proposal)
                warnings.append(proposal)
        else:
            for oi in comp_out:
                ambiguous_keys.add(outflows[oi].compound_key)
            for ii in comp_in:
                ambiguous_keys.add(inflows[ii].compound_key)
            warnings.append(
                NormalizationWarning(
                    code="AMBIGUOUS_TRANSFER_REVIEW",
                    account_key=f"{out_tx.conn_id}:{out_tx.account_id}",
                    detail=(
                        f"ambiguous transfer cluster ({len(comp_out)} outflow(s), "
                        f"{len(comp_in)} inflow(s)); left unpaired for review"
                    ),
                )
            )

    ref_date = (
        reference_date if reference_date is not None else max(_effective_date(tx) for tx in settled)
    )
    keywords = tuple(kw.lower() for kw in ruleset.transfer_keywords if kw)
    orphaned_keys: set[tuple[str, str, str, str]] = set()
    for out_tx in outflows:
        if out_tx.compound_key in decisions or out_tx.compound_key in ambiguous_keys:
            continue
        haystack = f"{out_tx.payee} {out_tx.memo} {out_tx.raw_description}".lower()
        age_days = (ref_date - _effective_date(out_tx)).days
        if age_days > ruleset.orphan_transfer_days and any(kw in haystack for kw in keywords):
            orphaned_keys.add(out_tx.compound_key)
            warnings.append(
                NormalizationWarning(
                    code="ORPHANED_TRANSFER_OUTFLOW_REVIEW",
                    account_key=f"{out_tx.conn_id}:{out_tx.account_id}",
                    detail=(
                        f"unpaired transfer-like outflow tx_id={out_tx.tx_id} "
                        f"aged {age_days} days without matching inflow"
                    ),
                )
            )

    return TransferPairingResult(
        decisions=decisions,
        review_proposals=tuple(review_proposals),
        ambiguous_keys=frozenset(ambiguous_keys),
        orphaned_keys=frozenset(orphaned_keys),
        warnings=tuple(warnings),
    )


__all__ = [
    "ExistingLedgerEntryMeta",
    "TransferDecision",
    "TransferPairingResult",
    "encode_compound_key",
    "pair_transfers",
]
