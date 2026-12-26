"""Tests for Ring 1 offline CSV, lot-overlay, and OFX/QFX (1.x SGML & 2.x XML) importers."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from ledgercomb.connectors import (
    CSV_PRESETS,
    CsvPreset,
    FileImportConnector,
    import_csv_transactions,
    import_ofx_statement,
    load_csv_lot_overlay,
)
from ledgercomb.exceptions import ConfigurationError, MalformedImportError
from ledgercomb.normalizer import NormalizerConfig
from ledgercomb.protocols import SourceConnector


def test_import_csv_generic_and_duplicate_purchases(tmp_path: Path) -> None:
    csv_path = tmp_path / "tx.csv"
    csv_path.write_text(
        "Date,Payee,Amount,Memo,Currency,ID,Status\n"
        "2026-11-01,Northwind Cafe,-5.50,Coffee,USD,,posted\n"
        "2026-11-01,Northwind Cafe,-5.50,Coffee,USD,,posted\n"
        "2026-11-02,Contoso Store,(12.25),Refund,CAD,EX-1,pending\n",
        encoding="utf-8-sig",
    )
    ds = import_csv_transactions(csv_path, preset="generic")
    assert len(ds.transactions) == 3
    tx0, tx1, tx2 = ds.transactions
    assert tx0.tx_id != tx1.tx_id
    assert tx0.amount == Decimal("-5.50")
    assert tx0.currency == "USD"
    assert tx2.tx_id == "EX-1"
    assert tx2.amount == Decimal("-12.25")
    assert tx2.currency == "CAD"
    assert tx2.status == "pending"
    assert tx2.posted_date is None


def test_import_csv_inverted_and_split_presets(tmp_path: Path) -> None:
    inv_path = tmp_path / "card.csv"
    inv_path.write_text(
        "Date,Description,Amount,Memo\n"
        "2026-11-03,Fabrikam Grocery,45.20,Weekly\n"
        "2026-11-04,Payment Thank You,-100.00,\n",
        encoding="utf-8",
    )
    inv_ds = import_csv_transactions(inv_path, preset="credit_card_inverted")
    assert inv_ds.accounts[0].account_type == "credit"
    assert inv_ds.transactions[0].amount == Decimal("-45.20")
    assert inv_ds.transactions[1].amount == Decimal("100.00")

    split_path = tmp_path / "split.csv"
    split_path.write_text(
        "Date,Description,Debit,Credit,Memo\n"
        "2026-11-05,Rent,1200.00,,Nov\n"
        "2026-11-06,Payroll,,2500.00,Biweekly\n"
        "2026-11-07,Adjustment,10.00,25.00,Net\n",
        encoding="utf-8",
    )
    split_ds = import_csv_transactions(split_path, preset="split_debit_credit")
    assert [t.amount for t in split_ds.transactions] == [
        Decimal("-1200.00"),
        Decimal("2500.00"),
        Decimal("15.00"),
    ]


def test_import_csv_thousands_sep_and_custom_preset(tmp_path: Path) -> None:
    csv_path = tmp_path / "commas.csv"
    csv_path.write_text(
        'D,P,A\n11/10/2026,Northwind Pay,"1,234.56"\n',
        encoding="utf-8",
    )
    preset = CsvPreset(
        date_col="D",
        payee_col="P",
        amount_col="A",
        date_format="%m/%d/%Y",
        allow_thousands_sep=True,
    )
    ds = import_csv_transactions(csv_path, preset=preset)
    assert ds.transactions[0].amount == Decimal("1234.56")
    assert ds.transactions[0].transacted_date == date(2026, 11, 10)

    bad_grouping = tmp_path / "bad_commas.csv"
    bad_grouping.write_text('D,P,A\n11/10/2026,X,"1,2"\n', encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_grouping, preset=preset)

    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(
            csv_path,
            preset=CsvPreset(
                date_col="D",
                payee_col="P",
                amount_col="A",
                date_format="%m/%d/%Y",
            ),
        )


def test_import_csv_validation_errors(tmp_path: Path) -> None:
    dummy = tmp_path / "d.csv"
    dummy.write_text("Date,Payee,Amount\n2026-11-01,X,1.00\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        import_csv_transactions(dummy, preset="no_such_preset")
    with pytest.raises(ConfigurationError):
        import_csv_transactions(dummy, preset=CsvPreset(date_col="Date", payee_col="Payee"))
    with pytest.raises(ConfigurationError):
        import_csv_transactions(
            dummy,
            preset=CsvPreset(date_col="Date", payee_col="Payee", debit_col="Debit"),
        )
    assert "generic" in CSV_PRESETS

    bad_utf8 = tmp_path / "bad_utf8.csv"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(MalformedImportError, match="UTF-8"):
        import_csv_transactions(bad_utf8)

    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="header"):
        import_csv_transactions(empty)

    missing_col = tmp_path / "missing.csv"
    missing_col.write_text("Date,Payee\n2026-11-01,X\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Amount"):
        import_csv_transactions(missing_col)

    extra_col = tmp_path / "extra.csv"
    extra_col.write_text("Date,Payee,Amount\n2026-11-01,X,1.00,EXTRA\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(extra_col)

    short_row = tmp_path / "short.csv"
    short_row.write_text("Date,Payee,Amount\n2026-11-01,X\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(short_row)

    empty_date = tmp_path / "empty_date.csv"
    empty_date.write_text("Date,Payee,Amount\n,X,1.00\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(empty_date)

    bad_date = tmp_path / "bad_date.csv"
    bad_date.write_text("Date,Payee,Amount\nnot-a-date,X,1.00\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_date)

    bad_amount = tmp_path / "bad_amt.csv"
    bad_amount.write_text("Date,Payee,Amount\n2026-11-01,X,abc\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_amount)

    bad_paren = tmp_path / "bad_paren.csv"
    bad_paren.write_text("Date,Payee,Amount\n2026-11-01,X,(-1.00)\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_paren)

    empty_amt = tmp_path / "empty_amt.csv"
    empty_amt.write_text("Date,Payee,Amount\n2026-11-01,X,\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(empty_amt)

    both_split_blank = tmp_path / "split_blank.csv"
    both_split_blank.write_text("Date,Description,Debit,Credit\n2026-11-01,X,,\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(both_split_blank, preset="split_debit_credit")

    bad_status = tmp_path / "bad_status.csv"
    bad_status.write_text(
        "Date,Payee,Amount,Status\n2026-11-01,X,1.00,mystery\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_status)

    bad_ccy = tmp_path / "bad_ccy.csv"
    bad_ccy.write_text(
        "Date,Payee,Amount,Currency\n2026-11-01,X,1.00,99!\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        import_csv_transactions(bad_ccy)


def test_load_csv_lot_overlay_and_errors(tmp_path: Path) -> None:
    lot_path = tmp_path / "lots.csv"
    lot_path.write_text(
        "account_id,symbol,acquisition_date,shares,per_unit_cost,cost_basis,cost_currency,conn_id\n"
        "INV-1,VTI,2024-03-15,10,200.50,,USD,fab\n"
        "INV-1,VXUS,2025-01-20,3,,100.00,CAD,\n",
        encoding="utf-8",
    )
    lots = load_csv_lot_overlay(lot_path, conn_id="default-conn")
    assert len(lots) == 2
    assert lots[0].conn_id == "fab"
    assert lots[0].per_unit_cost == Decimal("200.50")
    assert lots[1].conn_id == "default-conn"
    assert lots[1].per_unit_cost == Decimal("33.333333")
    assert lots[1].cost_currency == "CAD"

    empty = tmp_path / "empty_lots.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_csv_lot_overlay(empty)

    missing_req = tmp_path / "missing_req.csv"
    missing_req.write_text("account_id,symbol\nINV-1,VTI\n", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_csv_lot_overlay(missing_req)

    missing_sym = tmp_path / "missing_sym.csv"
    missing_sym.write_text(
        "account_id,acquisition_date,shares,per_unit_cost\nINV-1,2025-01-01,1,10\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="symbol"):
        load_csv_lot_overlay(missing_sym)

    missing_cost = tmp_path / "missing_cost.csv"
    missing_cost.write_text(
        "account_id,symbol,acquisition_date,shares\nINV-1,VTI,2025-01-01,1\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="per_unit_cost"):
        load_csv_lot_overlay(missing_cost)

    bad_row = tmp_path / "bad_lot_row.csv"
    bad_row.write_text(
        "account_id,symbol,acquisition_date,shares,per_unit_cost\nINV-1,VTI,2025-01-01,0,10\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        load_csv_lot_overlay(bad_row)

    no_cost_val = tmp_path / "no_cost_val.csv"
    no_cost_val.write_text(
        "account_id,symbol,acquisition_date,shares,per_unit_cost,cost_basis\n"
        "INV-1,VTI,2025-01-01,2,,\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        load_csv_lot_overlay(no_cost_val)

    extra = tmp_path / "extra_lot.csv"
    extra.write_text(
        "account_id,symbol,acquisition_date,shares,per_unit_cost\nINV-1,VTI,2025-01-01,2,10,X\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        load_csv_lot_overlay(extra)


def test_import_ofx_sgml_bank_and_cc(tmp_path: Path) -> None:
    ofx_path = tmp_path / "bank.qfx"
    ofx_text = (
        "OFXHEADER:100\n"
        "DATA:OFXSGML\n"
        "VERSION:102\n"
        "ENCODING:USASCII\n"
        "CHARSET:1252\n\n"
        "<OFX>\n"
        "<SIGNONMSGSRSV1><SONRS><FI><ORG>Northwind Bank<FID>NW-1</FI></SONRS></SIGNONMSGSRSV1>\n"
        "<BANKMSGSRSV1><STMTTRNRS><STMTRS>\n"
        "<CURDEF>USD\n"
        "<BANKACCTFROM><BANKID>BANK-01<ACCTID>CHK-101<ACCTTYPE>CHECKING</BANKACCTFROM>\n"
        "<BANKTRANLIST>\n"
        "<STMTTRN><FITID>FIT-001<DTPOSTED>20261101T120000Z<DTUSER>20261031"
        "<TRNAMT>-25.40<NAME>Contoso &amp; Co<MEMO>Lunch</STMTTRN>\n"
        "</BANKTRANLIST>\n"
        "<LEDGERBAL><BALAMT>500.00<DTASOF>20261102</LEDGERBAL>\n"
        "<AVAILBAL><BALAMT>480.00</AVAILBAL>\n"
        "</STMTRS></STMTTRNRS></BANKMSGSRSV1>\n"
        "<CREDITCARDMSGSRSV1><CCSTMTTRNRS><CCSTMTRS>\n"
        "<CURDEF>USD\n"
        "<CCACCTFROM><ACCTID>CC-202</CCACCTFROM>\n"
        "<BANKTRANLIST>\n"
        "<STMTTRN><FITID>FIT-CC-1<DTPOSTED>20261103<TRNAMT>-19.99<NAME>Fabrikam</STMTTRN>\n"
        "</BANKTRANLIST>\n"
        "<LEDGERBAL><BALAMT>-19.99<DTASOF>20261103</LEDGERBAL>\n"
        "</CCSTMTRS></CCSTMTTRNRS></CREDITCARDMSGSRSV1>\n"
        "</OFX>\n"
    )
    ofx_path.write_bytes(ofx_text.encode("cp1252"))
    ds = import_ofx_statement(ofx_path)
    acct_map = {a.id: a for a in ds.accounts}
    assert acct_map["CHK-101"].institution == "Northwind Bank"
    assert acct_map["CHK-101"].cash_balance == Decimal("500.00")
    assert acct_map["CHK-101"].available_balance == Decimal("480.00")
    assert acct_map["CC-202"].account_type == "credit"
    assert ds.transactions[0].payee == "Contoso & Co"
    assert ds.transactions[0].transacted_date == date(2026, 10, 31)
    assert ds.transactions[0].posted_date == date(2026, 11, 1)
    assert len(ds.snapshots) == 2


def test_import_ofx_xml_v2_investment_and_lot_overlay(tmp_path: Path) -> None:
    ofx_path = tmp_path / "broker.ofx"
    ofx_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<?OFX OFXHEADER="200" VERSION="220"?>'
        "<OFX>"
        "<SIGNONMSGSRSV1><SONRS><FI><ORG>Fabrikam Custody</ORG><FID>FC-1</FID></FI></SONRS>"
        "</SIGNONMSGSRSV1>"
        "<INVSTMTMSGSRSV1><INVSTMTTRNRS><INVSTMTRS>"
        "<DTASOF>20261110</DTASOF>"
        "<CURDEF>USD</CURDEF>"
        "<INVACCTFROM><BROKERID>BRK-1</BROKERID><ACCTID>INV-9</ACCTID></INVACCTFROM>"
        "<INVTRANLIST>"
        "<BUYSTOCK><INVBUY>"
        "<INVTRAN><FITID>INV-TX-1</FITID><DTTRADE>20261108</DTTRADE>"
        "<DTSETTLE>20261110</DTSETTLE><MEMO>Buy shares</MEMO></INVTRAN>"
        "<SECID><UNIQUEID>SEC-VTI</UNIQUEID></SECID>"
        "<TOTAL>-2000.00</TOTAL>"
        "</INVBUY></BUYSTOCK>"
        "<INVBANKTRAN><STMTTRN><FITID>INV-CASH-1</FITID><DTPOSTED>20261109</DTPOSTED>"
        "<TRNAMT>100.00</TRNAMT><NAME>Sweep Deposit</NAME></STMTTRN></INVBANKTRAN>"
        "</INVTRANLIST>"
        "<INVPOSLIST>"
        "<POSSTOCK><INVPOS>"
        "<SECID><UNIQUEID>SEC-VTI</UNIQUEID></SECID>"
        "<UNITS>10</UNITS><UNITPRICE>210.00</UNITPRICE>"
        "<DTPRICEASOF>20261110</DTPRICEASOF>"
        "</INVPOS></POSSTOCK>"
        "<POSMF><INVPOS>"
        "<SECID><UNIQUEID>SEC-BND</UNIQUEID></SECID>"
        "<UNITS>5</UNITS><MKTVAL>400.00</MKTVAL>"
        "</INVPOS></POSMF>"
        "</INVPOSLIST>"
        "<INVBAL><AVAILCASH>250.00</AVAILCASH></INVBAL>"
        "</INVSTMTRS></INVSTMTTRNRS></INVSTMTMSGSRSV1>"
        "<SECLISTMSGSRSV1><SECLIST>"
        "<STOCKINFO><SECINFO><SECID><UNIQUEID>SEC-VTI</UNIQUEID></SECID>"
        "<SECNAME>Total Market ETF</SECNAME><TICKER>VTI</TICKER></SECINFO></STOCKINFO>"
        "<MFINFO><SECINFO><SECID><UNIQUEID>SEC-BND</UNIQUEID></SECID>"
        "<SECNAME>Bond Index Fund</SECNAME><TICKER>BND</TICKER></SECINFO></MFINFO>"
        "</SECLIST></SECLISTMSGSRSV1>"
        "</OFX>"
    )
    ofx_path.write_text(ofx_xml, encoding="utf-8")
    lot_path = tmp_path / "lots.csv"
    lot_path.write_text(
        "account_id,symbol,acquisition_date,shares,per_unit_cost,cost_currency\n"
        "INV-9,VTI,2025-05-01,10,190.00,USD\n",
        encoding="utf-8",
    )
    connector = FileImportConnector(
        ofx_path=ofx_path,
        lot_overlay_path=lot_path,
        config=NormalizerConfig(),
    )
    assert isinstance(connector, SourceConnector)
    assert connector.name == "files"
    ds = connector.fetch()

    assert len(ds.holdings) == 2
    by_sym = {h.commodity: h for h in ds.holdings}
    assert by_sym["VTI"].lot_tier == 1
    assert by_sym["VTI"].market_value == Decimal("2100.00")
    assert by_sym["BND"].lot_tier == 3
    assert by_sym["BND"].basis_source == "none"
    assert ds.accounts[0].cash_balance == Decimal("250.00")
    assert ds.accounts[0].total_value == Decimal("2750.00")
    assert {t.tx_id for t in ds.transactions} == {"INV-TX-1", "INV-CASH-1"}


def test_import_ofx_rejects_xxe_dtd_and_malformed_structures(tmp_path: Path) -> None:
    for label, content in [
        ("doctype", '<!DOCTYPE ofx SYSTEM "http://example.invalid/x.dtd"><OFX/>'),
        ("entity", '<!ENTITY bomb "aaaa"><OFX/>'),
        ("attlist", "<!ATTLIST OFX a CDATA #IMPLIED><OFX/>"),
        ("element", "<!ELEMENT OFX ANY><OFX/>"),
        ("bad_root", "<NOTOFX></NOTOFX>"),
        ("bad_xml", "<?xml version='1.0'?><OFX><OPEN></OFX>"),
        ("sgml_no_root", "OFXHEADER:100\nDATA:OFXSGML\n<FOO>1</FOO>"),
        ("sgml_unclosed_tag", "OFXHEADER:100\n<OFX><FOO"),
        ("sgml_mismatch", "OFXHEADER:100\n<OFX><BANKMSGSRSV1><A>1</A></BAD></OFX>"),
        ("sgml_unclosed_container", "OFXHEADER:100\n<OFX><BANKMSGSRSV1>"),
        ("sgml_directive", "OFXHEADER:100\n<OFX><!COMMENT></OFX>"),
    ]:
        p = tmp_path / f"{label}.ofx"
        p.write_text(content, encoding="utf-8")
        with pytest.raises(MalformedImportError):
            import_ofx_statement(p)

    deep_xml = "<OFX>" + "<A>" * 40 + "1" + "</A>" * 40 + "</OFX>"
    deep_path = tmp_path / "deep.ofx"
    deep_path.write_text(deep_xml, encoding="utf-8")
    with pytest.raises(MalformedImportError, match="depth"):
        import_ofx_statement(deep_path)

    deep_sgml = "OFXHEADER:100\n<OFX>" + "<A>" * 40 + "</A>" * 40 + "</OFX>"
    deep_sgml_path = tmp_path / "deep_sgml.ofx"
    deep_sgml_path.write_text(deep_sgml, encoding="utf-8")
    with pytest.raises(MalformedImportError, match="depth"):
        import_ofx_statement(deep_sgml_path)

    bad_utf8 = tmp_path / "bad_utf8.ofx"
    bad_utf8.write_bytes(b"\xff\xfe<OFX/>")
    with pytest.raises(MalformedImportError, match="UTF-8"):
        import_ofx_statement(bad_utf8)


def test_file_import_connector_csv_and_ofx_combined(tmp_path: Path) -> None:
    csv_path = tmp_path / "tx.csv"
    csv_path.write_text("Date,Payee,Amount\n2026-11-01,Cafe,-4.50\n", encoding="utf-8")
    ofx_path = tmp_path / "cc.ofx"
    ofx_path.write_text(
        "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD</CURDEF>"
        "<BANKACCTFROM><ACCTID>C1</ACCTID></BANKACCTFROM>"
        "<BANKTRANLIST><STMTTRN><FITID>F1</FITID><DTPOSTED>20261102</DTPOSTED>"
        "<TRNAMT>10.00</TRNAMT><NAME>Pay</NAME></STMTTRN></BANKTRANLIST>"
        "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        encoding="utf-8",
    )
    conn = FileImportConnector(csv_path=csv_path, ofx_path=ofx_path)
    ds = conn.fetch()
    assert len(ds.accounts) == 2
    assert len(ds.transactions) == 2

    with pytest.raises(ConfigurationError):
        FileImportConnector()


def test_csv_duplicate_headers_rejected(tmp_path: Path) -> None:
    dup_tx = tmp_path / "dup.csv"
    dup_tx.write_text("Date,Payee,Amount,Amount\n2026-11-01,Cafe,-1.00,-2.00\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="duplicate"):
        import_csv_transactions(dup_tx)

    dup_lots = tmp_path / "dup_lots.csv"
    dup_lots.write_text(
        "account_id,symbol,acquisition_date,shares,shares,per_unit_cost\n"
        "INV-1,VTI,2025-01-01,1,2,10.00\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="duplicate"):
        load_csv_lot_overlay(dup_lots)


def test_ofx_sgml_empty_leaf_and_expat_dtd_and_node_cap(tmp_path: Path) -> None:
    from ledgercomb.connectors.files import _parse_ofx_xml

    ofx_path = tmp_path / "empty_leaf.qfx"
    ofx_path.write_text(
        "OFXHEADER:100\nDATA:OFXSGML\nVERSION:102\n\n"
        "<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD"
        "<BANKACCTFROM><ACCTID>CHK-2</BANKACCTFROM>"
        "<BANKTRANLIST>"
        "<STMTTRN><FITID>F-EMPTY<DTPOSTED>20261105<TRNAMT>-7.00<MEMO><NAME>Cafe</STMTTRN>"
        "</BANKTRANLIST>"
        "</STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>",
        encoding="utf-8",
    )
    ds = import_ofx_statement(ofx_path)
    assert len(ds.transactions) == 1
    assert ds.transactions[0].payee == "Cafe"
    assert ds.transactions[0].memo == ""

    with pytest.raises(MalformedImportError, match="DTD/entity"):
        _parse_ofx_xml('<!DOCTYPE ofx [<!ENTITY e "x">]><OFX/>')

    too_many = "<OFX>" + "<X/>" * 50_005 + "</OFX>"
    with pytest.raises(MalformedImportError, match="node count"):
        _parse_ofx_xml(too_many)


def test_csv_lot_overlay_exact_cost_basis_precision_and_failure(tmp_path: Path) -> None:
    from ledgercomb.normalizer import normalize_holding

    lot_path = tmp_path / "lots_large.csv"
    lot_path.write_text(
        "account_id,symbol,acquisition_date,shares,cost_basis,cost_currency,conn_id\n"
        "INV-1,VTI,2025-01-15,30000,10000.00,USD,fab\n",
        encoding="utf-8",
    )
    lots = load_csv_lot_overlay(lot_path)
    assert len(lots) == 1
    assert lots[0].per_unit_cost == Decimal("0.33333333")
    norm_lots, norm_warnings = normalize_holding(
        source="ofx",
        conn_id="fab",
        account_id="INV-1",
        raw_holding={
            "id": "SEC-1",
            "symbol": "VTI",
            "description": "Total Market ETF",
            "shares": "30000",
            "market_value": "12000.00",
            "currency": "USD",
        },
        as_of_date=date(2026, 12, 1),
        account_currency="USD",
        config=NormalizerConfig(),
        verified_lots=lots,
    )
    assert norm_warnings == []
    assert norm_lots[0].lot_tier == 1
    assert norm_lots[0].cost_basis == Decimal("10000.00")

    non_positive = tmp_path / "lots_zero_cb.csv"
    non_positive.write_text(
        "account_id,symbol,acquisition_date,shares,cost_basis\nINV-1,VTI,2025-01-15,10,0.00\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        load_csv_lot_overlay(non_positive)

    unrepresentable = tmp_path / "lots_unrep.csv"
    unrepresentable.write_text(
        "account_id,symbol,acquisition_date,shares,cost_basis\n"
        "INV-1,VTI,2025-01-15,30000000000000000000000000,10000.00\n",
        encoding="utf-8",
    )
    with pytest.raises(MalformedImportError, match="Line 2"):
        load_csv_lot_overlay(unrepresentable)


def test_ofx_inv_empty_holdings_quarantined(tmp_path: Path) -> None:
    ofx_path = tmp_path / "empty_inv.ofx"
    ofx_path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<OFX><INVSTMTMSGSRSV1><INVSTMTTRNRS><INVSTMTRS>"
        "<DTASOF>20261110</DTASOF><CURDEF>USD</CURDEF>"
        "<INVACCTFROM><BROKERID>BRK-1</BROKERID><ACCTID>INV-EMPTY</ACCTID></INVACCTFROM>"
        "<INVBAL><AVAILCASH>0.00</AVAILCASH></INVBAL>"
        "</INVSTMTRS></INVSTMTTRNRS></INVSTMTMSGSRSV1></OFX>",
        encoding="utf-8",
    )
    cfg = NormalizerConfig(prior_investment_accounts=frozenset({"BRK-1:INV-EMPTY"}))
    ds = import_ofx_statement(ofx_path, config=cfg)
    assert len(ds.accounts) == 1
    assert ds.accounts[0].quarantined_empty_holdings is True
    assert ds.snapshots == ()
    assert any(w.code == "EMPTY_HOLDINGS_QUARANTINED" for w in ds.warnings)


def test_csv_canonical_amount_deduplicates_across_scales(tmp_path: Path) -> None:
    from ledgercomb.reconcile import reconcile_transactions

    csv_a = tmp_path / "a.csv"
    csv_a.write_text("Date,Payee,Amount\n2026-11-01,Northwind Cafe,-5.5\n", encoding="utf-8")
    csv_b = tmp_path / "b.csv"
    csv_b.write_text("Date,Payee,Amount\n2026-11-01,Northwind Cafe,-5.50\n", encoding="utf-8")

    ds_a = import_csv_transactions(csv_a)
    ds_b = import_csv_transactions(csv_b)
    assert ds_a.transactions[0].tx_id == ds_b.transactions[0].tx_id

    result = reconcile_transactions([*ds_a.transactions, *ds_b.transactions])
    assert len(result.settled_transactions) == 1
    assert result.deduplicated_count == 1

    # Negative zero and zero canonicalize to the same base key across files
    # and increment occurrence index when both appear in the same CSV.
    csv_z = tmp_path / "z.csv"
    csv_z.write_text(
        "Date,Payee,Amount\n2026-11-01,Zero Test,-0.00\n2026-11-01,Zero Test,0\n",
        encoding="utf-8",
    )
    ds_z = import_csv_transactions(csv_z)
    assert ds_z.transactions[0].tx_id != ds_z.transactions[1].tx_id
    csv_z1 = tmp_path / "z1.csv"
    csv_z1.write_text("Date,Payee,Amount\n2026-11-01,Zero Test,-0.00\n", encoding="utf-8")
    csv_z2 = tmp_path / "z2.csv"
    csv_z2.write_text("Date,Payee,Amount\n2026-11-01,Zero Test,0\n", encoding="utf-8")
    assert (
        import_csv_transactions(csv_z1).transactions[0].tx_id
        == import_csv_transactions(csv_z2).transactions[0].tx_id
    )
