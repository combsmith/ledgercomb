"""Tests for Ring 2 transaction reconciliation, tombstones, dedup, and pending correlation."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

from ledgercomb.models import CanonicalTransaction, NormalizedDataset
from ledgercomb.protocols import Enricher
from ledgercomb.reconcile import (
    ReconciliationEnricher,
    TombstoneSet,
    compute_tx_fingerprint,
    extract_tombstones_from_text,
    normalize_payee_key,
    reconcile_transactions,
)
from ledgercomb.rules import parse_mapping_ruleset


def _tx(
    *,
    source: str = "simplefin",
    conn_id: str = "northwind",
    account_id: str = "CHK-101",
    tx_id: str = "TX-001",
    posted_date: date | None = date(2026, 12, 10),
    transacted_date: date = date(2026, 12, 10),
    amount: str = "-10.00",
    currency: str = "USD",
    status: str = "posted",
    payee: str = "Acme Coffee",
    memo: str = "",
    raw_description: str = "ACME COFFEE",
    pending_ref: str | None = None,
) -> CanonicalTransaction:
    return CanonicalTransaction(
        source=source,
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=account_id,
        posted_date=posted_date,
        transacted_date=transacted_date,
        amount=Decimal(amount),
        currency=currency,
        status=status,  # type: ignore[arg-type]
        payee=payee,
        memo=memo,
        raw_description=raw_description,
        pending_ref=pending_ref,
    )


def test_normalize_payee_key_and_tombstone_extraction() -> None:
    assert normalize_payee_key("POS - Debit Card  Acme Coffee #42!") == "acme coffee 42"
    assert normalize_payee_key("ACH  Northwind Utility") == "northwind utility"
    assert normalize_payee_key("POS") == "pos"

    bean = """
    ; ledgercomb-ignore-tx: northwind:CHK-101:TX-900
      ; LEDGERCOMB-IGNORE-FINGERPRINT: abcdef0123456789
    ; ledgercomb-ignore-tx:   
    """
    ts = extract_tombstones_from_text(bean)
    assert ts.ignored_tx_keys == frozenset({"northwind:CHK-101:TX-900"})
    assert ts.ignored_fingerprints == frozenset({"abcdef0123456789"})


def test_tombstone_suppression_by_key_and_fingerprint() -> None:
    tx_by_id = _tx(tx_id="TX-10")
    tx_by_scoped = _tx(tx_id="TX-20")
    tx_by_fp = _tx(tx_id="TX-30", payee="Fabrikam Market")
    tx_keep = _tx(tx_id="TX-40", payee="Tailspin Travel")
    prior_p = _tx(tx_id="PEND-1", status="pending", posted_date=None)

    fp = compute_tx_fingerprint(tx_by_fp)
    tombstones = TombstoneSet(
        ignored_tx_keys=frozenset(
            {
                "TX-10",
                "northwind:CHK-101:TX-20",
                "simplefin:northwind:CHK-101:PEND-1",
            }
        ),
        ignored_fingerprints=frozenset({fp}),
    )
    res = reconcile_transactions(
        [tx_by_id, tx_by_scoped, tx_by_fp, tx_keep],
        prior_pending=[prior_p],
        tombstones=tombstones,
    )
    assert res.suppressed_tombstones == 4
    assert res.settled_transactions == (tx_keep,)
    assert res.pending_transactions == ()


def test_exact_and_cross_source_deduplication() -> None:
    p_same = _tx(tx_id="TX-1", status="pending", posted_date=None)
    s_same = _tx(tx_id="TX-1", status="posted")
    s_dup = _tx(tx_id="TX-1", status="posted")
    p_dup = _tx(tx_id="TX-P2", status="pending", posted_date=None)
    p_dup_2 = _tx(tx_id="TX-P2", status="pending", posted_date=None)

    # Cross-source overlap: simplefin wins over csv within 3 days; 1-to-1 claim.
    sf_1 = _tx(source="simplefin", tx_id="SF-1", posted_date=date(2026, 12, 10), amount="-15.00")
    csv_1 = _tx(source="csv", tx_id="CSV-1", posted_date=date(2026, 12, 12), amount="-15.00")
    csv_2 = _tx(source="csv", tx_id="CSV-2", posted_date=date(2026, 12, 12), amount="-15.00")
    no_payee = _tx(source="csv", tx_id="CSV-3", payee="", raw_description="", amount="-9.00")

    res = reconcile_transactions(
        [p_same, s_same, s_dup, p_dup, p_dup_2, csv_1, csv_2, sf_1, no_payee],
        prior_pending=[s_same, p_dup, _tx(tx_id="IGN-1", status="posted")],
    )
    settled_ids = [tx.tx_id for tx in res.settled_transactions]
    assert "SF-1" in settled_ids
    assert "CSV-2" in settled_ids  # Only 1 CSV record dropped against 1 SimpleFIN match.
    assert "CSV-1" not in settled_ids
    assert "CSV-3" in settled_ids
    assert res.matched_pending_to_posted[s_same.compound_key] == s_same.compound_key
    assert [tx.tx_id for tx in res.pending_transactions] == ["TX-P2"]
    assert res.deduplicated_count == 5


def test_explicit_pending_ref_correlation_and_ambiguity() -> None:
    p_ok = _tx(tx_id="P-OK", status="pending", posted_date=None)
    s_ok = _tx(tx_id="S-OK", status="posted", pending_ref="P-OK")

    p_amb = _tx(tx_id="P-AMB", status="pending", posted_date=None, amount="-22.00")
    s_amb1 = _tx(tx_id="S-AMB1", status="posted", pending_ref="P-AMB", amount="-22.00")
    s_amb2 = _tx(tx_id="S-AMB2", status="posted", pending_ref="P-AMB", amount="-22.00")

    res = reconcile_transactions([p_ok, s_ok, p_amb, s_amb1, s_amb2])
    assert res.matched_pending_to_posted == {p_ok.compound_key: s_ok.compound_key}
    assert res.pending_transactions == (p_amb,)
    assert res.ambiguous_review_keys == frozenset(
        {p_amb.compound_key, s_amb1.compound_key, s_amb2.compound_key}
    )
    assert any(w.code == "AMBIGUOUS_PENDING_CORRELATION_REVIEW" for w in res.warnings)


def test_fuzzy_correlation_tolerance_sign_and_ambiguity() -> None:
    ruleset = parse_mapping_ruleset(
        {
            "accounts": {
                "northwind:CRD-1": "Liabilities:Card:Contoso",
                "northwind:CRD-1B": "Liabilities:Card:Contoso",
            },
            "amount_tolerances": {"northwind:CRD-1": "10.00"},
            "pending_correlation_window_days": 14,
            "auto_correlate_fuzzy_pending": ["northwind:CRD-1"],
        }
    )
    # Matches via tip tolerance, prefix, and shared mapped account.
    p_tip = _tx(
        account_id="CRD-1",
        tx_id="P-TIP",
        status="pending",
        posted_date=None,
        transacted_date=date(2026, 12, 1),
        amount="-40.00",
        payee="Acme Bistro",
    )
    s_tip = _tx(
        account_id="CRD-1B",
        tx_id="S-TIP",
        status="posted",
        posted_date=date(2026, 12, 5),
        amount="-48.00",
        payee="Acme Bistro Downtown",
    )
    # Opposite sign must NOT correlate.
    p_sign = _tx(
        account_id="CRD-1",
        tx_id="P-SIGN",
        status="pending",
        posted_date=None,
        amount="-30.00",
        payee="Refund Merchant",
    )
    s_sign = _tx(
        account_id="CRD-1",
        tx_id="S-SIGN",
        status="posted",
        amount="30.00",
        payee="Refund Merchant",
    )
    # Zero amount must only match zero amount.
    p_zero = _tx(
        account_id="CRD-1",
        tx_id="P-ZERO",
        status="pending",
        posted_date=None,
        amount="0.00",
        payee="Card Check",
    )
    s_zero_pos = _tx(
        account_id="CRD-1",
        tx_id="S-ZPOS",
        status="posted",
        amount="1.00",
        payee="Card Check",
    )
    # Ambiguous two identical coffees within window must remain pending.
    p_amb = _tx(
        account_id="CRD-1",
        tx_id="P-COF",
        status="pending",
        posted_date=None,
        amount="-5.00",
        payee="Bean Counter",
    )
    s_amb1 = _tx(
        account_id="CRD-1",
        tx_id="S-COF1",
        status="posted",
        amount="-5.00",
        payee="Bean Counter",
    )
    s_amb2 = _tx(
        account_id="CRD-1",
        tx_id="S-COF2",
        status="posted",
        amount="-5.00",
        payee="Bean Counter",
    )
    # Jaccard token overlap match.
    p_jac = _tx(
        account_id="CRD-1",
        tx_id="P-JAC",
        status="pending",
        posted_date=None,
        amount="-19.00",
        payee="Fabrikam Grocery Store",
    )
    s_jac = _tx(
        account_id="CRD-1",
        tx_id="S-JAC",
        status="posted",
        amount="-19.00",
        payee="Store Fabrikam Grocery",
    )
    # Outside window / different currency / empty payee / unrelated payee must NOT match.
    p_old = _tx(
        account_id="CRD-1",
        tx_id="P-OLD",
        status="pending",
        posted_date=None,
        transacted_date=date(2026, 11, 1),
        amount="-11.00",
        payee="Old Charge",
    )
    s_old = _tx(
        account_id="CRD-1",
        tx_id="S-OLD",
        status="posted",
        posted_date=date(2026, 12, 1),
        amount="-11.00",
        payee="Old Charge",
    )
    p_cur = _tx(
        account_id="CRD-1",
        tx_id="P-CUR",
        status="pending",
        posted_date=None,
        currency="EUR",
    )
    s_cur = _tx(account_id="CRD-1", tx_id="S-CUR", status="posted", currency="USD")
    p_emp = _tx(
        account_id="CRD-1",
        tx_id="P-EMP",
        status="pending",
        posted_date=None,
        amount="-7.00",
        payee="",
        raw_description="",
    )
    s_emp = _tx(
        account_id="CRD-1",
        tx_id="S-EMP",
        status="posted",
        amount="-7.00",
        payee="",
        raw_description="",
    )
    p_diff_acct = _tx(account_id="CHK-9", tx_id="P-DIFF", status="pending", posted_date=None)

    res = reconcile_transactions(
        [
            p_tip,
            s_tip,
            p_sign,
            s_sign,
            p_zero,
            s_zero_pos,
            p_amb,
            s_amb1,
            s_amb2,
            p_jac,
            s_jac,
            p_old,
            s_old,
            p_cur,
            s_cur,
            p_emp,
            s_emp,
            p_diff_acct,
        ],
        ruleset=ruleset,
    )
    assert res.matched_pending_to_posted[p_tip.compound_key] == s_tip.compound_key
    assert res.matched_pending_to_posted[p_jac.compound_key] == s_jac.compound_key
    pending_ids = {tx.tx_id for tx in res.pending_transactions}
    assert pending_ids == {"P-SIGN", "P-ZERO", "P-COF", "P-OLD", "P-CUR", "P-EMP", "P-DIFF"}
    assert p_amb.compound_key in res.ambiguous_review_keys
    assert all(tx.status == "posted" for tx in res.settled_transactions)
    assert all(tx.status == "pending" for tx in res.pending_transactions)


def test_reconciliation_enricher_protocol() -> None:
    p1 = _tx(tx_id="P-1", status="pending", posted_date=None)
    s1 = _tx(tx_id="S-1", status="posted", pending_ref="P-1")
    dataset = NormalizedDataset(
        connections=(),
        accounts=(),
        snapshots=(),
        transactions=(p1, s1),
        holdings=(),
        warnings=(),
    )
    enricher = ReconciliationEnricher()
    assert isinstance(enricher, Enricher)
    assert enricher.name == "reconcile"
    out = enricher.enrich(dataset)
    assert out.transactions == (s1,)

    # Ambiguous 2-pending to 1-settled fuzzy correlation.
    p_a = _tx(tx_id="PA-1", status="pending", posted_date=None, amount="-8.00", payee="Cafe Nova")
    p_b = _tx(tx_id="PB-1", status="pending", posted_date=None, amount="-8.00", payee="Cafe Nova")
    s_a = _tx(tx_id="SA-1", status="posted", amount="-8.00", payee="Cafe Nova")
    amb_res = reconcile_transactions([p_a, p_b, s_a])
    assert {tx.tx_id for tx in amb_res.pending_transactions} == {"PA-1", "PB-1"}
    assert amb_res.ambiguous_review_keys == frozenset(
        {p_a.compound_key, p_b.compound_key, s_a.compound_key}
    )


def test_unmapped_accounts_do_not_collide_across_connections() -> None:
    rs = parse_mapping_ruleset({})
    tx_a = _tx(source="simplefin", conn_id="bank-a", account_id="CHK-1", tx_id="A-1")
    tx_b = _tx(source="csv", conn_id="bank-b", account_id="CHK-1", tx_id="B-1")
    pend_a = _tx(
        source="simplefin",
        conn_id="bank-a",
        account_id="CHK-1",
        tx_id="PA-1",
        status="pending",
        posted_date=None,
    )
    # Default (no opt-in): fuzzy pending correlation is review-only and retains both rows.
    res = reconcile_transactions([tx_a, tx_b, pend_a], ruleset=rs)
    assert {tx.tx_id for tx in res.settled_transactions} == {"A-1", "B-1"}
    assert res.pending_transactions == (pend_a,)
    assert res.matched_pending_to_posted == {}
    assert pend_a.compound_key in res.ambiguous_review_keys
    assert any(w.code == "FUZZY_PENDING_CORRELATION_REVIEW" for w in res.warnings)
    assert res.deduplicated_count == 0

    # With per-account opt-in: exact 1-to-1 fuzzy correlation suppresses only bank-a's pending.
    opt_in_rs = parse_mapping_ruleset({"auto_correlate_fuzzy_pending": ["bank-a:CHK-1"]})
    opt_res = reconcile_transactions([tx_a, tx_b, pend_a], ruleset=opt_in_rs)
    assert {tx.tx_id for tx in opt_res.settled_transactions} == {"A-1", "B-1"}
    assert opt_res.pending_transactions == ()
    assert opt_res.matched_pending_to_posted == {pend_a.compound_key: tx_a.compound_key}
    assert opt_res.deduplicated_count == 0


def test_compute_tx_fingerprint_zero_and_extreme_exponents() -> None:
    tx_pos_zero = _tx(tx_id="Z-1", amount="0.00")
    tx_neg_zero = _tx(tx_id="Z-2", amount="-0.00")
    tx_tiny_neg = _tx(tx_id="Z-3", amount="-0.001")
    assert compute_tx_fingerprint(tx_pos_zero) == compute_tx_fingerprint(tx_neg_zero)
    assert compute_tx_fingerprint(tx_pos_zero) == compute_tx_fingerprint(tx_tiny_neg)

    tx_huge = _tx(tx_id="H-1", amount="1e40")
    tx_huge_2 = _tx(tx_id="H-2", amount="1e40")
    tx_huge_diff = _tx(tx_id="H-3", amount="2e40")
    assert compute_tx_fingerprint(tx_huge) == compute_tx_fingerprint(tx_huge_2)
    assert compute_tx_fingerprint(tx_huge) != compute_tx_fingerprint(tx_huge_diff)
    assert len(compute_tx_fingerprint(tx_huge)) == 16
