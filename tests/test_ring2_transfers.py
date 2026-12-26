"""Tests for Ring 2 transfer pairing, hand-edit protection, and orphan detection."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

from ledgercomb.models import CanonicalTransaction
from ledgercomb.rules import parse_mapping_ruleset
from ledgercomb.transfers import ExistingLedgerEntryMeta, encode_compound_key, pair_transfers


def _tx(
    *,
    conn_id: str = "northwind",
    account_id: str = "CHK-101",
    tx_id: str = "TX-001",
    posted_date: date = date(2026, 12, 10),
    amount: str = "-500.00",
    currency: str = "USD",
    status: str = "posted",
    payee: str = "Online Transfer",
    memo: str = "",
    raw_description: str = "ONLINE TRANSFER",
) -> CanonicalTransaction:
    return CanonicalTransaction(
        source="simplefin",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=account_id,
        posted_date=posted_date if status == "posted" else None,
        transacted_date=posted_date,
        amount=Decimal(amount),
        currency=currency,
        status=status,  # type: ignore[arg-type]
        payee=payee,
        memo=memo,
        raw_description=raw_description,
    )


def test_pair_transfers_empty_and_ignores_pending() -> None:
    rs = parse_mapping_ruleset({})
    assert pair_transfers([], rs).decisions == {}
    pend = _tx(tx_id="P-1", status="pending", amount="-100.00")
    assert pair_transfers([pend], rs).decisions == {}


def test_pair_transfers_unambiguous_and_filters() -> None:
    rs = parse_mapping_ruleset(
        {
            "accounts": {
                "northwind:CHK-101": "Assets:Bank:Checking",
                "northwind:CHK-101B": "Assets:Bank:Checking",
                "contoso:CRD-202": "Liabilities:Card:Contoso",
            },
            "transfers": {"clearing_account": "Equity:Transfers", "window_days": 5},
        }
    )
    out_leg = _tx(
        account_id="CHK-101",
        tx_id="OUT-1",
        amount="-250.00",
        posted_date=date(2026, 12, 1),
    )
    in_leg = _tx(
        conn_id="contoso",
        account_id="CRD-202",
        tx_id="IN-1",
        amount="250.00",
        posted_date=date(2026, 12, 4),
    )
    # Self-transfer to same resolved Beancount account must NOT pair.
    self_out = _tx(account_id="CHK-101", tx_id="SO-1", amount="-50.00")
    self_in = _tx(account_id="CHK-101B", tx_id="SI-1", amount="50.00")
    # Cross-currency must NOT pair.
    fx_out = _tx(account_id="CHK-101", tx_id="FXO-1", amount="-80.00", currency="USD")
    fx_in = _tx(
        conn_id="contoso",
        account_id="CRD-202",
        tx_id="FXI-1",
        amount="80.00",
        currency="EUR",
    )
    # Outside window must NOT pair.
    late_out = _tx(
        account_id="CHK-101",
        tx_id="LO-1",
        amount="-90.00",
        posted_date=date(2026, 12, 1),
    )
    late_in = _tx(
        conn_id="contoso",
        account_id="CRD-202",
        tx_id="LI-1",
        amount="90.00",
        posted_date=date(2026, 12, 10),
    )
    # Mismatched amount must NOT pair.
    mis_in = _tx(
        conn_id="contoso",
        account_id="CRD-202",
        tx_id="MI-1",
        amount="251.00",
        posted_date=date(2026, 12, 2),
    )

    res = pair_transfers(
        [out_leg, in_leg, self_out, self_in, fx_out, fx_in, late_out, late_in, mis_in],
        rs,
        reference_date=date(2026, 12, 5),
    )
    assert set(res.decisions.keys()) == {out_leg.compound_key, in_leg.compound_key}
    d_out = res.decisions[out_leg.compound_key]
    d_in = res.decisions[in_leg.compound_key]
    assert d_out.link_id.startswith("xfer-")
    assert len(d_out.link_id) == 17
    assert d_out.link_id == d_in.link_id
    assert d_out.clearing_account == "Equity:Transfers"
    assert d_out.partner_key == in_leg.compound_key
    assert d_in.partner_key == out_leg.compound_key
    assert d_out.mutate_allowed is True
    assert d_in.mutate_allowed is True
    assert res.orphaned_keys == frozenset()


def test_pair_transfers_hand_edit_blocks_both_legs() -> None:
    rs = parse_mapping_ruleset(
        {
            "accounts": {
                "northwind:CHK-101": "Assets:Bank:Checking",
                "contoso:CRD-202": "Liabilities:Card:Contoso",
            }
        }
    )
    out_leg = _tx(account_id="CHK-101", tx_id="OUT-1", amount="-300.00")
    in_leg = _tx(conn_id="contoso", account_id="CRD-202", tx_id="IN-1", amount="300.00")
    in_key_str = ":".join(in_leg.compound_key)
    existing = {
        in_key_str: ExistingLedgerEntryMeta(
            compound_key_str=in_key_str,
            ledgercomb_auto=True,
            stored_digest="digest-old",
            computed_digest="digest-new",
        )
    }
    res = pair_transfers([out_leg, in_leg], rs, existing_entries=existing)
    assert res.decisions[out_leg.compound_key].mutate_allowed is False
    assert res.decisions[in_leg.compound_key].mutate_allowed is False
    assert len(res.review_proposals) == 1
    assert res.review_proposals[0].code == "HAND_EDITED_TRANSFER_PROPOSAL"
    assert res.warnings == res.review_proposals

    # Unmodified auto entry allows mutation.
    clean_existing = {
        in_key_str: ExistingLedgerEntryMeta(
            compound_key_str=in_key_str,
            ledgercomb_auto=True,
            stored_digest="same",
            computed_digest="same",
        )
    }
    clean_res = pair_transfers([out_leg, in_leg], rs, existing_entries=clean_existing)
    assert clean_res.decisions[out_leg.compound_key].mutate_allowed is True
    assert clean_res.decisions[in_leg.compound_key].mutate_allowed is True

    # Non-auto outflow entry or missing stored digest blocks both legs.
    out_key_str = ":".join(out_leg.compound_key)
    for bad_meta in (
        ExistingLedgerEntryMeta(
            compound_key_str=out_key_str,
            ledgercomb_auto=False,
            stored_digest="same",
            computed_digest="same",
        ),
        ExistingLedgerEntryMeta(
            compound_key_str=out_key_str,
            ledgercomb_auto=True,
            stored_digest=None,
            computed_digest="same",
        ),
    ):
        blocked = pair_transfers([out_leg, in_leg], rs, existing_entries={out_key_str: bad_meta})
        assert blocked.decisions[out_leg.compound_key].mutate_allowed is False
        assert blocked.decisions[in_leg.compound_key].mutate_allowed is False


def test_pair_transfers_ambiguous_cluster_and_orphan_detection() -> None:
    rs = parse_mapping_ruleset(
        {
            "accounts": {
                "northwind:CHK-101": "Assets:Bank:Checking",
                "contoso:CRD-202": "Liabilities:Card:Contoso",
            },
            "orphan_transfer_days": 7,
        }
    )
    o1 = _tx(account_id="CHK-101", tx_id="O-1", amount="-100.00", posted_date=date(2026, 12, 1))
    o2 = _tx(account_id="CHK-101", tx_id="O-2", amount="-100.00", posted_date=date(2026, 12, 2))
    i1 = _tx(
        conn_id="contoso",
        account_id="CRD-202",
        tx_id="I-1",
        amount="100.00",
        posted_date=date(2026, 12, 2),
    )
    orphan = _tx(
        account_id="CHK-101",
        tx_id="ORPH-1",
        amount="-450.00",
        posted_date=date(2026, 12, 1),
        payee="Zelle Payment",
        raw_description="ZELLE TRANSFER TO SAVINGS",
    )
    not_orphan_keyword = _tx(
        account_id="CHK-101",
        tx_id="GROC-1",
        amount="-60.00",
        posted_date=date(2026, 12, 1),
        payee="Fabrikam Market",
        raw_description="GROCERIES",
    )
    recent_xfer = _tx(
        account_id="CHK-101",
        tx_id="REC-1",
        amount="-75.00",
        posted_date=date(2026, 12, 10),
        payee="ACH Transfer",
        raw_description="ACH",
    )

    res = pair_transfers([o1, o2, i1, orphan, not_orphan_keyword, recent_xfer], rs)
    assert res.decisions == {}
    assert res.ambiguous_keys == frozenset({o1.compound_key, o2.compound_key, i1.compound_key})
    assert res.orphaned_keys == frozenset({orphan.compound_key})
    codes = {w.code for w in res.warnings}
    assert codes == {"AMBIGUOUS_TRANSFER_REVIEW", "ORPHANED_TRANSFER_OUTFLOW_REVIEW"}


def test_pair_transfers_unmapped_distinct_connections_and_precision() -> None:
    rs = parse_mapping_ruleset({})
    out_a = _tx(conn_id="bank-a", account_id="CHK-1", tx_id="O-1", amount="-120.00")
    in_b = _tx(conn_id="bank-b", account_id="CHK-1", tx_id="I-1", amount="120.00")
    res = pair_transfers([out_a, in_b], rs)
    assert set(res.decisions.keys()) == {out_a.compound_key, in_b.compound_key}

    # Extreme Decimal magnitude must compare exact (not rounded via addition).
    huge_out = _tx(conn_id="bank-a", account_id="CHK-1", tx_id="HO-1", amount="-1e30")
    huge_in = _tx(
        conn_id="bank-b",
        account_id="CHK-1",
        tx_id="HI-1",
        amount="1" + "0" * 29 + "1",
    )
    huge_res = pair_transfers([huge_out, huge_in], rs)
    assert huge_res.decisions == {}


def test_encode_compound_key_and_colon_link_disambiguation() -> None:
    rs = parse_mapping_ruleset({})
    k1 = ("simplefin", "a:b", "c", "TX-1")
    k2 = ("simplefin", "a", "b:c", "TX-1")
    k3 = ("simplefin", "a%3Ab", "c", "TX-1")
    assert encode_compound_key(k1) != encode_compound_key(k2)
    assert encode_compound_key(k1) != encode_compound_key(k3)
    assert encode_compound_key(("simplefin", "nw", "CHK-1", "TX-1")) == "simplefin:nw:CHK-1:TX-1"

    o1 = _tx(conn_id="a:b", account_id="c", tx_id="TX-1", amount="-50.00")
    i1 = _tx(conn_id="d", account_id="e", tx_id="TX-2", amount="50.00")
    o2 = _tx(conn_id="a", account_id="b:c", tx_id="TX-1", amount="-50.00")
    i2 = _tx(conn_id="d", account_id="e", tx_id="TX-2", amount="50.00")
    enc_o1 = encode_compound_key(o1.compound_key)
    res1 = pair_transfers(
        [o1, i1],
        rs,
        existing_entries={
            enc_o1: ExistingLedgerEntryMeta(
                compound_key_str=enc_o1,
                ledgercomb_auto=False,
                stored_digest=None,
                computed_digest="abc",
            )
        },
    )
    res2 = pair_transfers([o2, i2], rs)
    assert res1.decisions[o1.compound_key].mutate_allowed is False
    assert res1.decisions[o1.compound_key].link_id != res2.decisions[o2.compound_key].link_id
