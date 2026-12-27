"""Tests for Firefly III and Actual Budget settled-only sinks."""

from __future__ import annotations

import csv
import io
import json
import socket
import stat
import urllib.error
import urllib.request
from datetime import date
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ledgercomb._safe_io import PinnedDir
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerCombError,
    UnsafeEndpointError,
)
from ledgercomb.models import (
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    NormalizedDataset,
)
from ledgercomb.rules import MappingRuleset, parse_mapping_ruleset
from ledgercomb.sinks.actual_sink import ActualSink, quantize_minor_units
from ledgercomb.sinks.firefly_sink import FireflyPushResult, FireflySink


def _make_dataset(transactions: tuple[CanonicalTransaction, ...]) -> NormalizedDataset:
    conn = Connection(
        source="simplefin",
        conn_id="eurobank",
        institution="EuroBank Berlin",
        status="ok",
    )
    chk = CanonicalAccount(
        source="simplefin",
        conn_id="eurobank",
        id="chk-1",
        name="Demo Checking",
        institution="EuroBank Berlin",
        account_type="checking",
        currency="EUR",
        balance_mode="cash_only",
        cash_balance=Decimal("1000.00"),
        total_value=Decimal("1000.00"),
    )
    sav = CanonicalAccount(
        source="simplefin",
        conn_id="eurobank",
        id="sav-2",
        name="Demo Savings",
        institution="EuroBank Berlin",
        account_type="savings",
        currency="EUR",
        balance_mode="cash_only",
        cash_balance=Decimal("2500.00"),
        total_value=Decimal("2500.00"),
    )
    return NormalizedDataset(
        connections=(conn,),
        accounts=(chk, sav),
        snapshots=(),
        transactions=transactions,
        holdings=(),
        warnings=(),
    )


def _sample_ruleset() -> MappingRuleset:
    return parse_mapping_ruleset(
        {
            "accounts": {
                "eurobank:chk-1": "Assets:Demo:Checking",
                "eurobank:sav-2": "Assets:Demo:Savings",
            },
            "rules": [
                {
                    "pattern": "coffee shop",
                    "account": "Expenses:Dining:Coffee",
                    "payee": "Coffee Shop",
                }
            ],
        }
    )


_PUBLIC_TEST_URL = "https://firefly.example"
_PUBLIC_ADDRINFO = [
    (
        socket.AF_INET6,
        socket.SOCK_STREAM,
        6,
        "",
        ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0),  # NOSONAR(S1313) RFC 2606 test IPv6
    )
]


def _write_token(
    tmp_path: Path, text: str = "demo-token-value\n", name: str = "firefly.token"
) -> Path:
    with PinnedDir(tmp_path, create=True) as pdir:
        return pdir.write_atomic_bytes(name, text.encode("utf-8"), mode=0o600)


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._stream = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        self._stream.close()


def _sample_transactions() -> tuple[CanonicalTransaction, ...]:
    return (
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-pending",
            account_id="chk-1",
            posted_date=None,
            transacted_date=date(2026, 12, 10),
            amount=Decimal("-12.34"),
            currency="EUR",
            status="pending",
            payee="Coffee Shop Pending",
            memo="pending hold",
            raw_description="COFFEE PENDING",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-zero",
            account_id="chk-1",
            posted_date=date(2026, 12, 11),
            transacted_date=date(2026, 12, 11),
            amount=Decimal("0.00"),
            currency="EUR",
            status="posted",
            payee="Zero Notice",
            memo="zero amount",
            raw_description="ZERO",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-coffee",
            account_id="chk-1",
            posted_date=date(2026, 12, 12),
            transacted_date=date(2026, 12, 11),
            amount=Decimal("-4.50"),
            currency="EUR",
            status="posted",
            payee="COFFEE SHOP #1",
            memo="morning espresso",
            raw_description="COFFEE SHOP #1",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-deposit",
            account_id="chk-1",
            posted_date=date(2026, 12, 13),
            transacted_date=date(2026, 12, 13),
            amount=Decimal("500.125"),
            currency="EUR",
            status="posted",
            payee="Demo Employer",
            memo="Demo Employer",
            raw_description="PAYROLL",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-xfer-out",
            account_id="chk-1",
            posted_date=date(2026, 12, 14),
            transacted_date=date(2026, 12, 14),
            amount=Decimal("-250.00"),
            currency="EUR",
            status="posted",
            payee="Transfer to Demo Savings",
            memo="monthly reserve",
            raw_description="XFER OUT",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-xfer-in",
            account_id="sav-2",
            posted_date=date(2026, 12, 15),
            transacted_date=date(2026, 12, 15),
            amount=Decimal("250.00"),
            currency="EUR",
            status="posted",
            payee="Transfer from Demo Checking",
            memo="arrived",
            raw_description="XFER IN",
        ),
    )


def test_firefly_build_payloads_excludes_pending_and_collapses_transfer() -> None:
    ds = _make_dataset(_sample_transactions())
    sink = FireflySink(
        ruleset=_sample_ruleset(),
        account_map={"eurobank:chk-1": "42", "sav-2": "Demo Savings"},
    )
    assert sink.name == "firefly"
    payloads = sink.build_payloads(ds)

    assert len(payloads) == 3
    by_ext = {p["external_id"]: p for p in payloads}
    assert "simplefin:eurobank:chk-1:tx-pending" not in by_ext
    assert "simplefin:eurobank:chk-1:tx-zero" not in by_ext

    coffee = by_ext["simplefin:eurobank:chk-1:tx-coffee"]
    assert coffee["type"] == "withdrawal"
    assert coffee["source_id"] == "42"
    assert "source_name" not in coffee
    assert coffee["destination_name"] == "Coffee Shop"
    assert coffee["amount"] == "4.50"
    assert coffee["currency_code"] == "EUR"
    assert coffee["category_name"] == "Expenses:Dining:Coffee"
    assert coffee["notes"] == "morning espresso"
    assert coffee["date"] == "2026-12-12"

    deposit = by_ext["simplefin:eurobank:chk-1:tx-deposit"]
    assert deposit["type"] == "deposit"
    assert deposit["destination_id"] == "42"
    assert deposit["source_name"] == "Demo Employer"
    assert deposit["amount"] == "500.125"
    assert "notes" not in deposit

    xfer = by_ext["simplefin:eurobank:chk-1:tx-xfer-out"]
    assert xfer["type"] == "transfer"
    assert xfer["source_id"] == "42"
    assert xfer["destination_name"] == "Demo Savings"
    assert xfer["amount"] == "250.00"
    assert xfer["notes"] == "monthly reserve"
    assert "simplefin:eurobank:sav-2:tx-xfer-in" not in by_ext


def test_firefly_build_payloads_fallbacks_and_empty_dataset() -> None:
    empty = _make_dataset(())
    sink = FireflySink()
    assert sink.build_payloads(empty) == []

    tx_blank = CanonicalTransaction(
        source="simplefin",
        conn_id="eurobank",
        tx_id="tx-blank",
        account_id="chk-1",
        posted_date=date(2026, 12, 16),
        transacted_date=date(2026, 12, 16),
        amount=Decimal("0.00001"),
        currency="usd",
        status="posted",
        payee="",
        memo="",
        raw_description="",
    )
    payloads = sink.build_payloads(_make_dataset((tx_blank,)))
    assert len(payloads) == 1
    assert payloads[0]["description"] == "Transaction"
    assert payloads[0]["source_name"] == "Transaction"
    assert payloads[0]["destination_name"] == "chk-1"
    assert payloads[0]["amount"] == "0.00001"
    assert payloads[0]["currency_code"] == "USD"
    assert "category_name" not in payloads[0]


def test_firefly_build_payloads_starts_with_inflow_leg_and_unpaired_without_ruleset() -> None:
    in_tx = CanonicalTransaction(
        source="simplefin",
        conn_id="eurobank",
        tx_id="tx-in",
        account_id="sav-2",
        posted_date=date(2026, 12, 10),
        transacted_date=date(2026, 12, 10),
        amount=Decimal("75.00"),
        currency="EUR",
        status="posted",
        payee="Transfer in",
        memo="memo in",
        raw_description="XFER IN",
    )
    out_tx = CanonicalTransaction(
        source="simplefin",
        conn_id="eurobank",
        tx_id="tx-out",
        account_id="chk-1",
        posted_date=date(2026, 12, 11),
        transacted_date=date(2026, 12, 11),
        amount=Decimal("-75.00"),
        currency="EUR",
        status="posted",
        payee="Transfer out",
        memo="Transfer out",
        raw_description="XFER OUT",
    )
    # Without a ruleset, pair_transfers is not invoked and legs stay unpaired.
    unpaired = FireflySink().build_payloads(_make_dataset((in_tx, out_tx)))
    assert len(unpaired) == 2
    assert {p["type"] for p in unpaired} == {"deposit", "withdrawal"}

    # With a ruleset, inflow-first bilateral pair collapses to one transfer.
    payloads = FireflySink(ruleset=_sample_ruleset()).build_payloads(_make_dataset((in_tx, out_tx)))
    assert len(payloads) == 1
    assert payloads[0]["type"] == "transfer"
    assert payloads[0]["source_name"] == "chk-1"
    assert payloads[0]["destination_name"] == "sav-2"
    assert payloads[0]["external_id"] == "simplefin:eurobank:chk-1:tx-out"
    assert "notes" not in payloads[0]


def test_firefly_write_archive_requires_output_dir_and_is_idempotent(tmp_path: Path) -> None:
    ds = _make_dataset(_sample_transactions())
    with pytest.raises(ConfigurationError, match="output_dir"):
        FireflySink().write_archive(ds, dry_run=True)

    out_dir = tmp_path / "firefly-out"
    sink = FireflySink(output_dir=out_dir, ruleset=_sample_ruleset())

    assert sink.write_archive(ds, dry_run=True) == ["firefly_transactions.json"]
    assert not out_dir.exists()

    out_dir.mkdir(mode=0o700)
    assert sink.write_archive(ds, dry_run=True) == ["firefly_transactions.json"]

    assert sink.write_archive(ds, dry_run=False) == ["firefly_transactions.json"]
    archive_file = out_dir / "firefly_transactions.json"
    assert stat.S_IMODE(archive_file.stat().st_mode) == 0o600
    first_bytes = archive_file.read_bytes()
    doc = json.loads(first_bytes.decode("utf-8"))
    assert doc["error_if_duplicate_hash"] is True
    assert len(doc["transactions"]) == 3

    assert sink.write_archive(ds, dry_run=True) == []
    assert sink.write_archive(ds, dry_run=False) == []
    assert archive_file.read_bytes() == first_bytes

    empty_ds = _make_dataset(())
    assert sink.write_archive(empty_ds, dry_run=True) == ["firefly_transactions.json"]


def test_firefly_push_dry_run_and_empty_make_zero_network_calls(tmp_path: Path) -> None:
    token_file = _write_token(tmp_path)
    opener = MagicMock(spec=urllib.request.OpenerDirector)
    sink = FireflySink(ruleset=_sample_ruleset())

    with patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        res = sink.push_transactions(
            _make_dataset(_sample_transactions()),
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=True,
            opener=opener,
        )
        assert res == FireflyPushResult(submitted=3, created=0, skipped_duplicates=0)
        opener.open.assert_not_called()

        res_empty = sink.push_transactions(
            _make_dataset(()),
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=False,
            opener=opener,
        )
        assert res_empty == FireflyPushResult(submitted=0, created=0, skipped_duplicates=0)
        opener.open.assert_not_called()


def test_firefly_push_live_created_and_duplicate_422(tmp_path: Path) -> None:
    sentinel = "-".join(("demo", "fixture", "bearer"))
    token_file = _write_token(tmp_path, f"{sentinel}\n")
    captured: list[urllib.request.Request] = []

    def fake_open(req: urllib.request.Request, timeout: float) -> _FakeResponse:
        assert timeout == 15.0
        captured.append(req)
        if len(captured) == 2:
            raise urllib.error.HTTPError(
                req.full_url,
                422,
                "Unprocessable Entity",
                {},  # type: ignore[arg-type]
                io.BytesIO(b'{"message":"Duplicate of transaction #9"}'),
            )
        return _FakeResponse(b'{"data":{"id":"1"}}')

    opener = MagicMock(spec=urllib.request.OpenerDirector)
    opener.open.side_effect = fake_open
    sink = FireflySink(ruleset=_sample_ruleset())
    with patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO):
        res = sink.push_transactions(
            _make_dataset(_sample_transactions()),
            base_url=f"{_PUBLIC_TEST_URL}/",
            token_file=token_file,
            dry_run=False,
            opener=opener,
            timeout=15.0,
        )
    assert res == FireflyPushResult(submitted=3, created=2, skipped_duplicates=1)
    assert len(captured) == 3
    assert captured[0].full_url == f"{_PUBLIC_TEST_URL}/api/v1/transactions"
    assert captured[0].get_header("Authorization") == f"Bearer {sentinel}"
    assert captured[0].get_header("Content-type") == "application/json"
    assert captured[0].get_header("Accept") == "application/json"
    assert isinstance(captured[0].data, bytes)
    body = json.loads(captured[0].data.decode("utf-8"))
    assert body["error_if_duplicate_hash"] is True
    assert len(body["transactions"]) == 1


def test_firefly_push_error_paths_scrub_token(tmp_path: Path) -> None:
    sentinel = "-".join(("demo", "fixture", "redacted"))
    token_file = _write_token(tmp_path, sentinel)
    sink = FireflySink()
    ds = _make_dataset(_sample_transactions()[:3])

    opener_500 = MagicMock(spec=urllib.request.OpenerDirector)
    opener_500.open.side_effect = urllib.error.HTTPError(
        f"{_PUBLIC_TEST_URL}/api/v1/transactions",
        500,
        "Server Error",
        {},  # type: ignore[arg-type]
        io.BytesIO(f"boom {sentinel} {'x' * 600}".encode()),
    )
    with (
        patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO),
        pytest.raises(LedgerCombError) as exc_500,
    ):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=False,
            opener=opener_500,
        )
    assert "HTTP 500" in str(exc_500.value)
    assert sentinel not in str(exc_500.value)
    assert "<REDACTED>" in str(exc_500.value)
    assert exc_500.value.__cause__ is None

    opener_url = MagicMock(spec=urllib.request.OpenerDirector)
    opener_url.open.side_effect = urllib.error.URLError(f"refused {sentinel}")
    with (
        patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO),
        pytest.raises(LedgerCombError) as exc_url,
    ):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=False,
            opener=opener_url,
        )
    assert sentinel not in str(exc_url.value)
    assert "<REDACTED>" in str(exc_url.value)

    opener_limit = MagicMock(spec=urllib.request.OpenerDirector)
    opener_limit.open.side_effect = InputLimitError(f"too big {sentinel}")
    with (
        patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO),
        pytest.raises(LedgerCombError) as exc_limit,
    ):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=False,
            opener=opener_limit,
        )
    assert sentinel not in str(exc_limit.value)

    opener_422 = MagicMock(spec=urllib.request.OpenerDirector)
    opener_422.open.side_effect = urllib.error.HTTPError(
        f"{_PUBLIC_TEST_URL}/api/v1/transactions",
        422,
        "Unprocessable",
        {},  # type: ignore[arg-type]
        io.BytesIO(b'{"message":"invalid currency"}'),
    )
    with (
        patch("ledgercomb._safe_io.socket.getaddrinfo", return_value=_PUBLIC_ADDRINFO),
        pytest.raises(LedgerCombError, match="HTTP 422"),
    ):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=token_file,
            dry_run=False,
            opener=opener_422,
        )


def test_firefly_token_guards_and_timeout_validation(tmp_path: Path) -> None:
    ds = _make_dataset(())
    sink = FireflySink()
    missing = tmp_path / "missing.token"
    with pytest.raises(ConfigurationError, match="not found"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=missing,
        )

    valid_token = _write_token(tmp_path)
    with pytest.raises(ConfigurationError, match="timeout"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=valid_token,
            timeout=0,
        )
    with pytest.raises(ConfigurationError, match="timeout"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=valid_token,
            timeout=True,
        )

    with pytest.raises(ConfigurationError, match="Unsafe Firefly token"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=tmp_path / ".." / "escape.token",
        )

    with patch("ledgercomb.sinks.firefly_sink.os.lstat", side_effect=OSError("perm denied")):
        with pytest.raises(ConfigurationError, match="Cannot inspect"):
            sink.push_transactions(
                ds,
                base_url=_PUBLIC_TEST_URL,
                token_file=valid_token,
            )

    with patch(
        "ledgercomb.sinks.firefly_sink.os.lstat",
        return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644),
    ):
        with pytest.raises(ConfigurationError, match="group/other"):
            sink.push_transactions(
                ds,
                base_url=_PUBLIC_TEST_URL,
                token_file=valid_token,
            )

    with patch(
        "ledgercomb.sinks.firefly_sink.os.lstat",
        return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o600),
    ):
        with pytest.raises(ConfigurationError, match="symlink"):
            sink.push_transactions(
                ds,
                base_url=_PUBLIC_TEST_URL,
                token_file=valid_token,
            )

    with patch(
        "ledgercomb.sinks.firefly_sink.os.lstat",
        return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
    ):
        with pytest.raises(ConfigurationError, match="regular file"):
            sink.push_transactions(
                ds,
                base_url=_PUBLIC_TEST_URL,
                token_file=valid_token,
            )

    oversize = _write_token(tmp_path, "a" * 5000, name="big.token")
    with pytest.raises(ConfigurationError, match="4096"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=oversize,
        )

    whitespace = _write_token(tmp_path, "   \n", name="ws.token")
    with pytest.raises(ConfigurationError, match="empty"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=whitespace,
        )

    multiline = _write_token(tmp_path, "line1\nline2\n", name="multi.token")
    with pytest.raises(ConfigurationError, match="control chars"):
        sink.push_transactions(
            ds,
            base_url=_PUBLIC_TEST_URL,
            token_file=multiline,
        )


def test_firefly_ssrf_blocks_private_and_allows_allowlisted(tmp_path: Path) -> None:
    token_file = _write_token(tmp_path)
    sink = FireflySink()
    ds = _make_dataset(())

    with pytest.raises(UnsafeEndpointError):
        sink.push_transactions(
            ds,
            base_url="http://10.20.30.40:8080",  # NOSONAR(S1313) RFC 1918 SSRF test IP
            token_file=token_file,
            dry_run=True,
        )
    with pytest.raises(UnsafeEndpointError):
        sink.push_transactions(
            ds,
            base_url="https://10.20.30.40",  # NOSONAR(S1313) RFC 1918 SSRF test IP
            token_file=token_file,
            dry_run=True,
        )
    with pytest.raises(UnsafeEndpointError):
        sink.push_transactions(
            ds,
            base_url="file:///etc/passwd",
            token_file=token_file,
            dry_run=True,
        )

    res = sink.push_transactions(
        ds,
        base_url="http://10.20.30.40:8080",  # NOSONAR(S1313) RFC 1918 SSRF allowlist test IP
        token_file=token_file,
        allowed_private_hosts=frozenset({"10.20.30.40"}),  # NOSONAR(S1313) RFC 1918 SSRF test IP
        dry_run=True,
    )
    assert res == FireflyPushResult(submitted=0, created=0, skipped_duplicates=0)


def test_quantize_minor_units_and_validation() -> None:
    assert quantize_minor_units(Decimal("12.34"), "USD") == 1234
    assert quantize_minor_units(Decimal("-4.505"), "EUR") == -451
    assert quantize_minor_units(Decimal("1500"), "JPY") == 1500
    assert quantize_minor_units(Decimal("1500.6"), "JPY") == 1501
    assert quantize_minor_units(Decimal("3.456"), "KWD") == 3456
    assert quantize_minor_units(Decimal("3.4565"), "KWD") == 3457
    assert quantize_minor_units(Decimal("1.00"), "usd") == 100

    with pytest.raises(ValueError, match="Decimal"):
        quantize_minor_units(None, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Decimal"):
        quantize_minor_units(12.34, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="finite"):
        quantize_minor_units(Decimal("NaN"), "USD")
    with pytest.raises(ValueError, match="currency"):
        quantize_minor_units(Decimal("1.00"), 123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Invalid currency"):
        quantize_minor_units(Decimal("1.00"), "!!!")


def test_actual_sink_formula_neutralization_and_idempotency(tmp_path: Path) -> None:
    txs = (
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-pend",
            account_id="chk-1",
            posted_date=None,
            transacted_date=date(2026, 12, 10),
            amount=Decimal("-9.99"),
            currency="USD",
            status="pending",
            payee="Pending Item",
            memo="pending",
            raw_description="PENDING",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-f1",
            account_id="chk-1",
            posted_date=date(2026, 12, 12),
            transacted_date=date(2026, 12, 12),
            amount=Decimal("-4.50"),
            currency="USD",
            status="posted",
            payee="=CMD()",
            memo="+1",
            raw_description="formula",
        ),
        CanonicalTransaction(
            source="simplefin",
            conn_id="eurobank",
            tx_id="tx-f2",
            account_id="sav-2",
            posted_date=date(2026, 12, 13),
            transacted_date=date(2026, 12, 13),
            amount=Decimal("1500"),
            currency="JPY",
            status="posted",
            payee="\ufeff=SUM(A1:A2)",
            memo="Savings note",
            raw_description="jp deposit",
        ),
    )
    ruleset = parse_mapping_ruleset(
        {
            "rules": [
                {
                    "pattern": "formula",
                    "account": "Expenses:Test",
                }
            ]
        }
    )
    out_dir = tmp_path / "actual-out"
    sink = ActualSink(
        out_dir,
        ruleset=ruleset,
        account_map={"eurobank:chk-1": "../../Demo Checking!", "sav-2": "Demo Savings"},
    )
    assert sink.name == "actual"
    ds = _make_dataset(txs)

    planned = sink.write(ds, dry_run=True)
    assert "actual_import.json" in planned
    assert len(planned) == 3
    assert not out_dir.exists()

    written = sink.write(ds, dry_run=False)
    assert written == planned
    for fname in written:
        assert "/" not in fname
        assert ".." not in fname
        assert stat.S_IMODE((out_dir / fname).stat().st_mode) == 0o600

    csv_names = [f for f in written if f.endswith(".csv")]
    assert len(csv_names) == 2
    chk_csv = next(f for f in csv_names if "demo-checking" in f)
    sav_csv = next(f for f in csv_names if "demo-savings" in f)

    chk_rows = list(csv.reader(io.StringIO((out_dir / chk_csv).read_text(encoding="utf-8"))))
    assert chk_rows[0] == ["Date", "Payee", "Notes", "Category", "Amount"]
    assert len(chk_rows) == 2
    assert chk_rows[1] == ["2026-12-12", "'=CMD()", "'+1", "Expenses:Test", "-4.50"]

    sav_rows = list(csv.reader(io.StringIO((out_dir / sav_csv).read_text(encoding="utf-8"))))
    assert sav_rows[1] == [
        "2026-12-13",
        "'\ufeff=SUM(A1:A2)",
        "Savings note",
        "Income:Uncategorized",
        "1500",
    ]

    import_doc = json.loads((out_dir / "actual_import.json").read_text(encoding="utf-8"))
    assert import_doc["schema_version"] == 1
    assert set(import_doc["accounts"]) == {"../../Demo Checking!", "Demo Savings"}
    chk_entries = import_doc["accounts"]["../../Demo Checking!"]
    assert chk_entries == [
        {
            "imported_id": "simplefin:eurobank:chk-1:tx-f1",
            "date": "2026-12-12",
            "amount": -450,
            "currency": "USD",
            "payee_name": "=CMD()",
            "notes": "+1",
            "category": "Expenses:Test",
            "cleared": True,
        }
    ]
    sav_entries = import_doc["accounts"]["Demo Savings"]
    assert sav_entries[0]["amount"] == 1500
    assert sav_entries[0]["currency"] == "JPY"
    assert sav_entries[0]["cleared"] is True

    assert sink.write(ds, dry_run=True) == []
    assert sink.write(ds, dry_run=False) == []

    # Mutate dataset and add a missing CSV account on dry_run against an existing dir.
    ds2 = _make_dataset(txs[:2])
    changed = sink.write(ds2, dry_run=True)
    assert "actual_import.json" in changed

    plain_dir = tmp_path / "actual-plain"
    plain_dir.mkdir(mode=0o700)
    plain_sink = ActualSink(plain_dir, account_map={"eurobank:chk-1": "!!!"})
    assert len(plain_sink.write(ds2, dry_run=True)) == 2


def test_cli_sync_actual_and_firefly_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ledgercomb import cli

    fixture_dir = Path(__file__).parent / "fixtures" / "synthetic"
    actual_dir = tmp_path / "actual"
    firefly_dir = tmp_path / "firefly"

    rc = cli.main(
        [
            "sync",
            "--snapshot",
            str(fixture_dir / "simplefin_snapshot.json"),
            "--rules",
            str(fixture_dir / "beancount_map.yaml"),
            "--actual-dir",
            str(actual_dir),
            "--firefly-dir",
            str(firefly_dir),
            "--write",
            "--json",
        ]
    )
    assert rc in (0, 2)
    assert (actual_dir / "actual_import.json").is_file()
    assert (firefly_dir / "firefly_transactions.json").is_file()
    capsys.readouterr()

    # --firefly-url without token file fails closed with rc == 1.
    rc_err = cli.main(
        [
            "sync",
            "--snapshot",
            str(fixture_dir / "simplefin_snapshot.json"),
            "--firefly-url",
            _PUBLIC_TEST_URL,
            "--dry-run",
        ]
    )
    assert rc_err == 1
    assert "firefly-token-file" in capsys.readouterr().err

    # --firefly-token-file without --firefly-url also fails closed.
    token_file = _write_token(tmp_path)
    rc_err2 = cli.main(
        [
            "sync",
            "--snapshot",
            str(fixture_dir / "simplefin_snapshot.json"),
            "--firefly-token-file",
            str(token_file),
            "--dry-run",
        ]
    )
    assert rc_err2 == 1
    capsys.readouterr()


def test_actual_sink_disambiguates_conn_ids_and_prunes_stale_csvs(tmp_path: Path) -> None:
    tx_a = CanonicalTransaction(
        source="simplefin",
        conn_id="conn-a",
        tx_id="tx-a1",
        account_id="chk-1",
        posted_date=date(2026, 12, 12),
        transacted_date=date(2026, 12, 12),
        amount=Decimal("-10.00"),
        currency="USD",
        status="posted",
        payee="Shop A",
        memo="",
        raw_description="SHOP A",
    )
    tx_b = CanonicalTransaction(
        source="simplefin",
        conn_id="conn-b",
        tx_id="tx-b1",
        account_id="chk-1",
        posted_date=date(2026, 12, 13),
        transacted_date=date(2026, 12, 13),
        amount=Decimal("-20.00"),
        currency="USD",
        status="posted",
        payee="Shop B",
        memo="",
        raw_description="SHOP B",
    )
    out_dir = tmp_path / "actual-prune"
    sink = ActualSink(out_dir)

    written = sink.write(_make_dataset((tx_a, tx_b)), dry_run=False)
    csvs = [f for f in written if f.endswith(".csv")]
    assert len(csvs) == 2
    doc = json.loads((out_dir / "actual_import.json").read_text(encoding="utf-8"))
    assert set(doc["accounts"]) == {"conn-a:chk-1", "conn-b:chk-1"}

    # Unrelated files (including actual_*.csv without slug digest) and dirs stay untouched.
    keep_file = out_dir / "notes.txt"
    keep_file.write_text("keep", encoding="utf-8")
    user_csv = out_dir / "actual_backup.csv"
    user_csv.write_text("user", encoding="utf-8")
    dir_csv = out_dir / "actual_old-deadbeef.csv"
    dir_csv.mkdir()
    stale_csv = next(f for f in csvs if "conn-b" in f)

    planned_prune = sink.write(_make_dataset((tx_a,)), dry_run=True)
    assert stale_csv in planned_prune
    assert "actual_backup.csv" not in planned_prune
    assert "actual_old-deadbeef.csv" not in planned_prune
    assert (out_dir / stale_csv).exists()

    pruned = sink.write(_make_dataset((tx_a,)), dry_run=False)
    assert stale_csv in pruned
    assert not (out_dir / stale_csv).exists()
    assert keep_file.read_text(encoding="utf-8") == "keep"
    assert user_csv.read_text(encoding="utf-8") == "user"
    assert dir_csv.is_dir()
