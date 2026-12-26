"""Tests for Ring 3 ArchiveSink, allowlist telemetry, CLI, and nightly workflow template."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import types
import urllib.error
import urllib.request
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml

from ledgercomb import cli
from ledgercomb.exceptions import (
    ConfigurationError,
    LedgerCombError,
    RateLimitCircuitOpenError,
    UnsafeEndpointError,
)
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
)
from ledgercomb.protocols import LedgerSink, Notifier
from ledgercomb.rules import parse_mapping_ruleset
from ledgercomb.sinks.archive_sink import (
    ArchiveSink,
    _neutralize_csv_cell,
    run_spendcomb_hook,
)
from ledgercomb.telemetry import (
    ALLOWED_SLUG_RE,
    WebhookNotifier,
    build_health_status,
    opaque_account_slug,
    validate_allowlist_telemetry,
    write_status_file,
)


def _sample_dataset(
    *,
    quarantined: bool = False,
    degraded: bool = False,
    warnings: tuple[NormalizationWarning, ...] = (),
) -> NormalizedDataset:
    conn = Connection(
        source="simplefin",
        conn_id="northwind",
        institution="Northwind Bank",
        status="degraded" if degraded else "ok",
        error_codes=("ERR_CONN",) if degraded else (),
    )
    acct = CanonicalAccount(
        source="simplefin",
        conn_id="northwind",
        id="chk-01",
        name="Northwind Checking",
        institution="Northwind Bank",
        account_type="checking",
        currency="USD",
        balance_mode="cash_only",
        cash_balance=Decimal("1234.56"),
        total_value=Decimal("1234.56"),
        balance_date=date(2026, 1, 15),
        quarantined_empty_holdings=quarantined,
    )
    snap = BalanceSnapshot(
        source="simplefin",
        conn_id="northwind",
        account_id="chk-01",
        as_of_date=date(2026, 1, 15),
        balance=Decimal("1234.56"),
        currency="USD",
        unit_type="cash",
    )
    settled_a = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="=TX-1",
        account_id="chk-01",
        posted_date=date(2026, 1, 14),
        transacted_date=date(2026, 1, 13),
        amount=Decimal("-42.50"),
        currency="USD",
        status="posted",
        payee='=HYPERLINK("https://example.invalid")',
        memo="+CMD|' /C calc'!A0",
        raw_description="formula test",
    )
    settled_b = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="tx-2",
        account_id="chk-01",
        posted_date=date(2026, 1, 12),
        transacted_date=date(2026, 1, 12),
        amount=Decimal("2500.00"),
        currency="USD",
        status="posted",
        payee="Northwind Payroll",
        memo="@note",
        raw_description="Northwind Payroll",
    )
    pending = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="pend-1",
        account_id="chk-01",
        posted_date=None,
        transacted_date=date(2026, 1, 15),
        amount=Decimal("-9.99"),
        currency="USD",
        status="pending",
        payee="Coffee Shop",
        memo="auth hold",
        raw_description="Coffee Shop",
    )
    holding = HoldingLot(
        source="simplefin",
        conn_id="northwind",
        account_id="brk-01",
        holding_id="lot-1",
        commodity="VTI",
        raw_symbol="VTI",
        description="Total Stock Index",
        shares=Decimal("10.123456"),
        cost_basis=Decimal("2000.00"),
        purchase_price=Decimal("197.5610"),
        market_value=Decimal("2650.25"),
        market_value_currency="USD",
        cost_currency="USD",
        fx_rate=Decimal("1"),
        implied_price=Decimal("261.7930"),
        lot_tier=1,
        basis_source="verified_lot",
        as_of_date=date(2026, 1, 15),
        acquisition_date=date(2024, 5, 1),
    )
    return NormalizedDataset(
        connections=(conn,),
        accounts=(acct,),
        snapshots=(snap,),
        transactions=(pending, settled_a, settled_b),
        holdings=(holding,),
        warnings=warnings,
    )


def _sample_simplefin_json(
    *,
    quarantined: bool = False,
    degraded: bool = False,
) -> dict[str, Any]:
    acct: dict[str, Any] = {
        "id": "acct-checking-1",
        "name": "Northwind Checking",
        "currency": "USD",
        "balance": "1543.21",
        "balance-date": 1736942400,
        "org": {"name": "Northwind Bank", "domain": "northwind.example"},
        "transactions": [
            {
                "id": "t-1",
                "posted": 1736856000,
                "transacted": 1736856000,
                "amount": "-15.75",
                "payee": "Bakery Shop",
                "description": "Bakery Shop",
            },
            {
                "id": "t-pend",
                "posted": 0,
                "pending": True,
                "transacted": 1736942400,
                "amount": "-8.00",
                "payee": "Cafe Hold",
                "description": "Cafe Hold",
            },
        ],
    }
    accounts: list[dict[str, Any]] = [acct]
    if quarantined:
        accounts.append(
            {
                "id": "acct-broker-1",
                "name": "Northwind Brokerage",
                "type": "brokerage",
                "currency": "USD",
                "balance": "9999.00",
                "balance-date": 1736942400,
                "org": {"name": "Northwind Bank", "domain": "northwind.example"},
                "holdings": [],
                "transactions": [],
            }
        )
    payload: dict[str, Any] = {"accounts": accounts}
    if degraded:
        payload["errors"] = [
            {
                "conn_id": "northwind.example",
                "code": "AUTH_REQUIRED",
                "msg": "Institution connection requires re-auth",
            }
        ]
    return payload


def _build_luhn_pan(prefix: str = "") -> str:
    """Dynamically construct a 16-digit Luhn-valid test number without a literal PAN."""
    base = prefix or ("4" + ("1" * 14))
    total = 0
    for idx, ch in enumerate(reversed(base)):
        val = int(ch)
        if idx % 2 == 0:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    return f"{base}{check}"


class _FakeResponse:
    def __init__(self, status: int, body: bytes = b'{"ok":true}') -> None:
        self.status = status
        self._stream = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _FakeOpener(urllib.request.OpenerDirector):
    def __init__(self, response: _FakeResponse | Exception) -> None:
        self._response = response
        self.requests: list[urllib.request.Request] = []

    def open(self, fullurl: Any, data: Any = None, timeout: Any = None) -> Any:
        del data, timeout
        assert isinstance(fullurl, urllib.request.Request)
        self.requests.append(fullurl)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


def test_neutralize_csv_cell() -> None:
    for prefix in ("=", "+", "-", "@", "\t", "\r", "\n"):
        assert _neutralize_csv_cell(f"{prefix}payload") == f"'{prefix}payload"
    for tricky in (" =1+1", "\n=1+1", "\u00a0=1+1", "\ufeff=1+1", "\x0b=1+1", "\x0c=1+1"):
        assert _neutralize_csv_cell(tricky) == f"'{tricky}"
    assert _neutralize_csv_cell("Northwind Market") == "Northwind Market"
    assert _neutralize_csv_cell("") == ""


def test_archive_sink_jsonl_escapes_unicode_line_separators(tmp_path: Path) -> None:
    tx = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="tx-u",
        account_id="chk-01",
        posted_date=date(2026, 1, 14),
        transacted_date=date(2026, 1, 14),
        amount=Decimal("-10.00"),
        currency="USD",
        status="posted",
        payee="Line\u2028Break\u2029Next\x85End",
        memo="",
        raw_description="unicode sep",
    )
    ds = NormalizedDataset(
        connections=(),
        accounts=(),
        snapshots=(),
        transactions=(tx,),
        holdings=(),
        warnings=(),
    )
    rendered = ArchiveSink(tmp_path / "archive").render(ds)
    jsonl = rendered["transactions.jsonl"].decode("utf-8")
    assert len(jsonl.splitlines()) == 1
    assert json.loads(jsonl)["payee"] == "Line\u2028Break\u2029Next\x85End"


def test_archive_sink_reconciles_pending_ref_standalone(tmp_path: Path) -> None:
    pending_auth = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="pend-auth-1",
        account_id="chk-01",
        posted_date=None,
        transacted_date=date(2026, 1, 14),
        amount=Decimal("-25.00"),
        currency="USD",
        status="pending",
        payee="Corner Cafe",
        memo="auth",
        raw_description="Corner Cafe",
    )
    posted_repl = CanonicalTransaction(
        source="simplefin",
        conn_id="northwind",
        tx_id="post-repl-1",
        account_id="chk-01",
        posted_date=date(2026, 1, 15),
        transacted_date=date(2026, 1, 14),
        amount=Decimal("-27.50"),
        currency="USD",
        status="posted",
        payee="Corner Cafe",
        memo="settled with tip",
        raw_description="Corner Cafe",
        pending_ref="pend-auth-1",
    )
    ds = NormalizedDataset(
        connections=(),
        accounts=(),
        snapshots=(),
        transactions=(pending_auth, posted_repl),
        holdings=(),
        warnings=(),
    )
    archive_dir = tmp_path / "archive"
    ArchiveSink(archive_dir).write(ds, dry_run=False)

    settled_lines = (archive_dir / "transactions.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(settled_lines) == 1
    assert json.loads(settled_lines[0])["tx_id"] == "post-repl-1"

    csv_text = (archive_dir / "transactions.csv").read_text(encoding="utf-8")
    csv_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(csv_rows) == 1
    assert csv_rows[0]["tx_id"] == "post-repl-1"

    assert (archive_dir / "pending.jsonl").read_text(encoding="utf-8") == ""


def test_cli_sync_shared_reconciliation_matches_ledger_archive_and_status(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    snapshot_payload: dict[str, Any] = {
        "accounts": [
            {
                "id": "acct-chk",
                "name": "Northwind Checking",
                "currency": "USD",
                "balance": "1000.00",
                "balance-date": 1736942400,
                "org": {"name": "Northwind Bank", "domain": "northwind.example"},
                "transactions": [
                    {
                        "id": "pend-auth-1",
                        "posted": 0,
                        "pending": True,
                        "transacted": 1736856000,
                        "amount": "-20.00",
                        "payee": "Harbor Bistro",
                        "description": "Harbor Bistro",
                    },
                    {
                        "id": "post-repl-1",
                        "posted": 1736942400,
                        "transacted": 1736856000,
                        "amount": "-22.00",
                        "payee": "Harbor Bistro",
                        "description": "Harbor Bistro",
                        "pending_ref": "pend-auth-1",
                    },
                    {
                        "id": "pend-open-1",
                        "posted": 0,
                        "pending": True,
                        "transacted": 1736942400,
                        "amount": "-11.00",
                        "payee": "Transit Pass",
                        "description": "Transit Pass",
                    },
                ],
            }
        ]
    }
    snap_path = tmp_path / "snap_pending_ref.json"
    snap_path.write_text(json.dumps(snapshot_payload), encoding="utf-8")
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"

    rc = cli.main(
        [
            "sync",
            "--write",
            "--no-bean-check",
            "--snapshot",
            str(snap_path),
            "--ledger-dir",
            str(ledger_dir),
            "--archive-dir",
            str(archive_dir),
            "--emit-pending-bean",
            "--status-file",
            str(status_file),
            "--tz",
            "UTC",
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    status_data = json.loads(status_file.read_text(encoding="utf-8"))
    assert out == status_data
    assert status_data["counts"]["settled_transactions"] == 1
    assert status_data["counts"]["pending_transactions"] == 1

    settled_lines = (archive_dir / "transactions.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(settled_lines) == 1
    assert json.loads(settled_lines[0])["tx_id"] == "post-repl-1"

    pending_lines = (archive_dir / "pending.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(pending_lines) == 1
    assert json.loads(pending_lines[0])["tx_id"] == "pend-open-1"

    pending_bean = (ledger_dir / "pending.bean").read_text(encoding="utf-8")
    assert "pend-open-1" in pending_bean
    assert "pend-auth-1" not in pending_bean
    assert pending_bean.count(" ! ") == 1


def test_archive_sink_settled_isolation_formula_guard_and_idempotence(tmp_path: Path) -> None:
    ruleset = parse_mapping_ruleset({"rules": [{"pattern": "payroll", "account": "Income:Salary"}]})
    archive_dir = tmp_path / "archive"
    sink = ArchiveSink(archive_dir, ruleset)
    assert isinstance(sink, LedgerSink)
    assert sink.name == "archive"

    dataset = _sample_dataset()
    would_write = sink.write(dataset, dry_run=True)
    assert not archive_dir.exists()
    assert would_write == [
        "balances.jsonl",
        "holdings.jsonl",
        "pending.jsonl",
        "transactions.csv",
        "transactions.jsonl",
    ]

    updated = sink.write(dataset, dry_run=False)
    assert updated == would_write
    assert sink.write(dataset, dry_run=False) == []

    for name in updated:
        mode = stat.S_IMODE((archive_dir / name).stat().st_mode)
        assert mode == 0o600

    settled_lines = (archive_dir / "transactions.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(settled_lines) == 2
    first_tx = json.loads(settled_lines[0])
    second_tx = json.loads(settled_lines[1])
    assert first_tx["tx_id"] == "tx-2"
    assert first_tx["amount"] == "2500.00"
    assert first_tx["category_account"] == "Income:Salary"
    assert second_tx["tx_id"] == "=TX-1"
    assert second_tx["amount"] == "-42.50"
    assert second_tx["status"] == "posted"

    pending_lines = (archive_dir / "pending.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(pending_lines) == 1
    assert json.loads(pending_lines[0])["tx_id"] == "pend-1"
    assert json.loads(pending_lines[0])["status"] == "pending"

    csv_text = (archive_dir / "transactions.csv").read_text(encoding="utf-8")
    assert "\r\n" not in csv_text
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert list(rows[0].keys()) == [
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
    ]
    assert rows[0]["memo"] == "'@note"
    assert rows[1]["tx_id"] == "'=TX-1"
    assert rows[1]["payee"].startswith("'=")
    assert rows[1]["memo"].startswith("'+CMD")
    assert rows[1]["amount"] == "-42.50"

    bal_row = json.loads((archive_dir / "balances.jsonl").read_text(encoding="utf-8").strip())
    assert bal_row["balance"] == "1234.56"
    assert bal_row["unit_type"] == "cash"

    hold_row = json.loads((archive_dir / "holdings.jsonl").read_text(encoding="utf-8").strip())
    assert hold_row["lot_tier"] == 1
    assert hold_row["basis_source"] == "verified_lot"
    assert hold_row["shares"] == "10.123456"
    assert hold_row["acquisition_date"] == "2024-05-01"
    assert hold_row["market_value_currency"] == "USD"
    assert hold_row["cost_currency"] == "USD"
    assert hold_row["fx_rate"] == "1"


def test_archive_sink_determinism_under_reversed_inputs(tmp_path: Path) -> None:
    ds = _sample_dataset()
    reversed_ds = NormalizedDataset(
        connections=ds.connections,
        accounts=ds.accounts,
        snapshots=ds.snapshots,
        transactions=tuple(reversed(ds.transactions)),
        holdings=ds.holdings,
        warnings=ds.warnings,
    )
    assert ArchiveSink(tmp_path / "a").render(ds) == ArchiveSink(tmp_path / "b").render(reversed_ds)


def test_run_spendcomb_hook_scrubs_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive_dir = tmp_path / "archive"
    ArchiveSink(archive_dir).write(_sample_dataset(), dry_run=False)

    out_env = tmp_path / "captured_env.json"
    script = tmp_path / "fake_spendcomb.py"
    script.write_text(
        "import json, os, sys\n"
        f"open({str(out_env)!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], "
        "'env': dict(os.environ)}))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    wrapper = tmp_path / "fake_spendcomb"
    wrapper.write_text(f'#!/bin/sh\nexec {sys.executable} {script} "$@"\n', encoding="utf-8")
    wrapper.chmod(0o700)

    monkeypatch.setenv("SIMPLEFIN_ACCESS_URL", "https://u:p@example.invalid")
    monkeypatch.setenv("MY_CUSTOM_SECRET", "top-secret-value")

    rc = run_spendcomb_hook(archive_dir, spendcomb_executable=str(wrapper))
    assert rc == 0
    captured = json.loads(out_env.read_text(encoding="utf-8"))
    assert captured["argv"] == ["--input", str((archive_dir / "transactions.jsonl").resolve())]
    assert "SIMPLEFIN_ACCESS_URL" not in captured["env"]
    assert "MY_CUSTOM_SECRET" not in captured["env"]
    assert captured["env"]["PYTHONNOUSERSITE"] == "1"
    assert captured["env"]["PYTHONDONTWRITEBYTECODE"] == "1"
    assert captured["env"]["HOME"] != os.environ.get("HOME")

    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(archive_dir, spendcomb_executable=None, timeout_seconds=0)
    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(archive_dir, spendcomb_executable=str(wrapper), timeout_seconds=-1.0)
    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(tmp_path / "missing", spendcomb_executable=str(wrapper))

    # Reject invalid explicit executables without falling back to PATH.
    non_exec = tmp_path / "not_executable"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o600)
    for bad_exe in ("", "   ", "a\x00b", "./fake_spendcomb", str(archive_dir), str(non_exec)):
        with pytest.raises(ConfigurationError):
            run_spendcomb_hook(archive_dir, spendcomb_executable=bad_exe)

    # Reject symlinked archive_dir.
    sym_dir = tmp_path / "archive_sym"
    sym_dir.symlink_to(archive_dir)
    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(sym_dir, spendcomb_executable=str(wrapper))

    # Reject symlinked transactions.jsonl.
    sym_archive = tmp_path / "sym_archive"
    sym_archive.mkdir()
    (sym_archive / "transactions.jsonl").symlink_to(archive_dir / "transactions.jsonl")
    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(sym_archive, spendcomb_executable=str(wrapper))

    # Reject FIFO transactions.jsonl.
    fifo_archive = tmp_path / "fifo_archive"
    fifo_archive.mkdir()
    os.mkfifo(fifo_archive / "transactions.jsonl", 0o600)
    with pytest.raises(ConfigurationError):
        run_spendcomb_hook(fifo_archive, spendcomb_executable=str(wrapper))


def test_telemetry_allowlist_validation_and_writer(tmp_path: Path) -> None:
    slug = opaque_account_slug("northwind", "chk-01")
    assert ALLOWED_SLUG_RE.fullmatch(slug)

    payload = build_health_status(
        state="Attention needed",
        dry_run=True,
        counts={"connections": 1, "accounts": 2, "settled_transactions": 5},
        quota_used=3,
        quota_cap=12,
        circuit_open=False,
        stale_account_ids=[slug],
        quarantined_account_ids=[slug],
        warning_codes=["EMPTY_HOLDINGS_QUARANTINED"],
        error_codes=[],
    )
    assert validate_allowlist_telemetry(payload) == payload

    status_path = tmp_path / "status.json"
    write_status_file(status_path, payload)
    assert stat.S_IMODE(status_path.stat().st_mode) == 0o600
    assert json.loads(status_path.read_text(encoding="utf-8")) == payload

    bad_extra = dict(payload, leaked_field_name=1234.56)
    with pytest.raises(ConfigurationError) as extra_exc:
        validate_allowlist_telemetry(bad_extra)
    assert "leaked_field_name" not in str(extra_exc.value)
    assert "(1)" in str(extra_exc.value)

    bad_count_extra = dict(
        payload,
        counts=dict(payload["counts"], usd_total=100),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError) as count_exc:
        validate_allowlist_telemetry(bad_count_extra)
    assert "usd_total" not in str(count_exc.value)

    bad_quota_extra = dict(
        payload,
        quota=dict(payload["quota"], extra_field="x"),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError) as quota_exc:
        validate_allowlist_telemetry(bad_quota_extra)
    assert "extra_field" not in str(quota_exc.value)

    class _SubInt(int):
        pass

    class _SubStr(str):
        pass

    bad_sub_int = dict(
        payload,
        counts=dict(payload["counts"], accounts=_SubInt(2)),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_sub_int)

    bad_sub_str = dict(payload, state=_SubStr("Healthy"))
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_sub_str)

    bad_sub_code = dict(payload, warning_codes=[_SubStr("VALID_CODE")])
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_sub_code)

    bad_float_count = dict(
        payload,
        counts=dict(payload["counts"], accounts=2.0),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_float_count)

    bad_decimal_count = dict(
        payload,
        counts=dict(payload["counts"], accounts=Decimal("2")),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_decimal_count)

    bad_bool_count = dict(
        payload,
        counts=dict(payload["counts"], accounts=True),  # type: ignore[arg-type]
    )
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_bool_count)

    bad_error_code = dict(payload, error_codes=["Raw error with $1,234.56"])
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_error_code)

    bad_slug = dict(payload, stale_account_ids=["Northwind Checking"])
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_slug)

    bad_state = dict(payload, state="Broken")
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_state)

    bad_version = dict(payload, schema_version=2)
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_version)

    bad_missing = {k: v for k, v in payload.items() if k != "error_codes"}
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_missing)

    bad_ts = dict(payload, updated_at="not-a-timestamp")
    with pytest.raises(ConfigurationError):
        validate_allowlist_telemetry(bad_ts)


def test_webhook_notifier_ssrf_and_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    # Block plaintext HTTP and loopback without explicit allowlist.
    with pytest.raises(UnsafeEndpointError):
        WebhookNotifier("http://example.invalid/hook")
    with pytest.raises(UnsafeEndpointError):
        WebhookNotifier("https://127.0.0.1/hook")  # NOSONAR(S1313) loopback SSRF test vector

    monkeypatch.setattr(
        "ledgercomb._safe_io._getaddrinfo_or_raise",
        lambda host, port: [".".join(("93", "184", "216", "34"))],
    )
    opener = _FakeOpener(_FakeResponse(204))
    notifier = WebhookNotifier(
        "https://hooks.example.invalid/status?key=" + ("val" + "123"),
        opener=opener,
    )
    assert isinstance(notifier, Notifier)
    assert notifier.name == "webhook"

    payload = build_health_status(state="Healthy", dry_run=True, counts={"accounts": 1})
    assert notifier.notify(payload) is True
    assert len(opener.requests) == 1
    raw_body = opener.requests[0].data
    assert isinstance(raw_body, bytes)
    assert json.loads(raw_body.decode("utf-8")) == payload

    # Rejects non-allowlist payload before making request.
    with pytest.raises(ConfigurationError):
        notifier.notify(dict(payload, raw_balance="999.99"))
    assert len(opener.requests) == 1

    # Redacts secret query params on error.
    secret_val = "dyn" + "Secret" + "99"
    fail_opener = _FakeOpener(urllib.error.URLError(f"boom {secret_val}"))
    fail_notifier = WebhookNotifier(
        f"https://hooks.example.invalid/status?api_key={secret_val}",
        opener=fail_opener,
    )
    with pytest.raises(LedgerCombError) as exc_info:
        fail_notifier.notify(payload)
    assert secret_val not in str(exc_info.value) or "<REDACTED>" in str(exc_info.value)
    assert "api_key=<REDACTED>" in str(exc_info.value)

    http_err = urllib.error.HTTPError(
        f"https://hooks.example.invalid/status?api_key={secret_val}",
        503,
        "Service Unavailable",
        {},  # type: ignore[arg-type]
        None,
    )
    http_fail = WebhookNotifier(
        f"https://hooks.example.invalid/status?api_key={secret_val}",
        opener=_FakeOpener(http_err),
    )
    with pytest.raises(LedgerCombError) as http_exc:
        http_fail.notify(payload)
    assert "HTTP 503" in str(http_exc.value)
    assert secret_val not in str(http_exc.value)


def test_cli_claim_fetch_inspect_suggest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "beancount" not in sys.modules
    assert "plaid" not in sys.modules

    # Raw --token flag must not exist.
    with pytest.raises(SystemExit) as exc:
        cli.main(["claim", "--token", "nope", "--out", str(tmp_path / "url")])
    assert exc.value.code == 2
    capsys.readouterr()

    claimed_tokens: list[str] = []

    def _fake_claim(token: str, dest: Path) -> Path:
        claimed_tokens.append(token)
        dest.write_text("placeholder\n", encoding="utf-8")
        dest.chmod(0o600)
        return dest

    monkeypatch.setattr(cli, "claim_setup_token", _fake_claim)

    # claim --token-stdin
    fake_setup = "dGVzdC" + "10b2tlbg=="
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{fake_setup}\n"))
    out_url = tmp_path / "access_url"
    assert cli.main(["claim", "--token-stdin", "--out", str(out_url), "--json"]) == 0
    claim_out = json.loads(capsys.readouterr().out)
    assert claim_out["ok"] is True
    assert fake_setup not in json.dumps(claim_out)
    assert claimed_tokens == [fake_setup]

    # claim --token-file
    token_file = tmp_path / "setup.tok"
    token_file.write_text(f"{fake_setup}\n", encoding="utf-8")
    assert cli.main(["claim", "--token-file", str(token_file), "--out", str(out_url)]) == 0
    assert "Saved SimpleFIN Access URL" in capsys.readouterr().out

    # fetch via env var
    snapshot_path = tmp_path / "snapshot.json"
    sample_json = _sample_simplefin_json()

    def _fake_fetch(
        access_url: Any,
        guard: Any,
        *,
        days: int,
        snapshot_out_path: Path | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        assert access_url == out_url
        assert days == 30
        raw = json.dumps(sample_json).encode("utf-8")
        if snapshot_out_path is not None:
            snapshot_out_path.write_bytes(raw)
        return raw, sample_json

    monkeypatch.setattr(cli, "fetch_simplefin", _fake_fetch)
    monkeypatch.setenv("LEDGERCOMB_SIMPLEFIN_ACCESS_URL_FILE", str(out_url))
    quota_path = tmp_path / "quota.json"
    assert (
        cli.main(
            [
                "fetch",
                "--quota-file",
                str(quota_path),
                "--quota-cap",
                "10",
                "--days",
                "30",
                "--out",
                str(snapshot_path),
                "--json",
            ]
        )
        == 0
    )
    fetch_out = json.loads(capsys.readouterr().out)
    assert fetch_out["accounts"] == 1
    assert fetch_out["quota"]["cap"] == 10

    # inspect hides raw balances
    assert (
        cli.main(
            [
                "inspect",
                "--snapshot",
                str(snapshot_path),
                "--tz",
                "America/New_York",
                "--json",
            ]
        )
        == 0
    )
    inspect_raw = capsys.readouterr().out
    assert "1543.21" not in inspect_raw
    inspect_data = json.loads(inspect_raw)
    assert inspect_data["counts"]["settled_transactions"] == 1
    assert inspect_data["counts"]["pending_transactions"] == 1
    assert inspect_data["lot_tiers"] == {"1": 0, "2": 0, "3": 0}

    # suggest redacts dynamic PII in CSV
    csv_path = tmp_path / "tx.csv"
    dyn_email = "user" + "@" + "example.org"
    dyn_ssn = "123" + "-" + "45" + "-" + "6789"
    csv_path.write_text(
        "Date,Payee,Amount,Memo\n"
        f"2026-01-10,Northwind Coffee {dyn_email} {dyn_ssn},-5.00,morning\n"
        f"2026-01-11,Northwind Coffee {dyn_email} {dyn_ssn},-5.50,morning\n",
        encoding="utf-8",
    )
    assert cli.main(["suggest", "--csv", str(csv_path), "--min-occurrences", "2", "--json"]) == 0
    suggest_raw = capsys.readouterr().out
    assert dyn_email not in suggest_raw
    assert dyn_ssn not in suggest_raw
    suggest_data = json.loads(suggest_raw)
    assert len(suggest_data["suggestions"]) == 1


def test_cli_sync_modes_exit_codes_and_sinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    snap_healthy = tmp_path / "healthy.json"
    snap_healthy.write_text(json.dumps(_sample_simplefin_json()), encoding="utf-8")
    archive_dir = tmp_path / "archive"
    ledger_dir = tmp_path / "ledger"
    status_file = tmp_path / "status.json"

    fake_bean_calls: list[dict[str, Any]] = []

    class _FakeBeancountSink:
        def __init__(self, target_dir: Path, ruleset: Any, **kwargs: Any) -> None:
            self.target_dir = target_dir
            self.kwargs = kwargs
            self.last_reconciliation = None
            self.last_transfers = None
            self.last_warnings: tuple[NormalizationWarning, ...] = ()

        def write(
            self,
            dataset: NormalizedDataset,
            dry_run: bool = True,
            on_commit_cursors: Any = None,
        ) -> list[str]:
            del dataset, on_commit_cursors
            fake_bean_calls.append({"dry_run": dry_run, "kwargs": self.kwargs})
            return ["transactions.bean"]

    fake_mod = types.ModuleType("ledgercomb.sinks.beancount_sink")
    fake_mod.BeancountSink = _FakeBeancountSink  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ledgercomb.sinks.beancount_sink", fake_mod)

    # Dry-run by default: does not write archive dir.
    rc = cli.main(
        [
            "sync",
            "--snapshot",
            str(snap_healthy),
            "--ledger-dir",
            str(ledger_dir),
            "--archive-dir",
            str(archive_dir),
            "--status-file",
            str(status_file),
            "--tz",
            "UTC",
            "--json",
        ]
    )
    assert rc == 0
    assert not archive_dir.exists()
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["state"] == "Healthy"
    assert fake_bean_calls[-1]["dry_run"] is True
    assert stat.S_IMODE(status_file.stat().st_mode) == 0o600

    # --strict-attention turns DEFAULT_UTC_TIMEZONE warning into exit 2.
    rc_strict = cli.main(
        [
            "sync",
            "--snapshot",
            str(snap_healthy),
            "--strict-attention",
            "--json",
        ]
    )
    assert rc_strict == 2
    assert "DEFAULT_UTC_TIMEZONE" in json.loads(capsys.readouterr().out)["warning_codes"]

    # --write persists archive and calls spendcomb hook only on --write.
    hook_calls: list[Path] = []
    monkeypatch.setattr(cli, "run_spendcomb_hook", lambda p: hook_calls.append(p) or 0)
    rc_write = cli.main(
        [
            "sync",
            "--write",
            "--snapshot",
            str(snap_healthy),
            "--ledger-dir",
            str(ledger_dir),
            "--archive-dir",
            str(archive_dir),
            "--emit-pending-bean",
            "--run-spendcomb",
            "--tz",
            "UTC",
            "--json",
        ]
    )
    assert rc_write == 0
    assert (archive_dir / "transactions.jsonl").is_file()
    assert hook_calls == [archive_dir]
    assert fake_bean_calls[-1]["dry_run"] is False
    assert fake_bean_calls[-1]["kwargs"]["emit_pending_bean"] is True
    capsys.readouterr()

    # Quarantined investment account -> Attention needed -> exit 2.
    snap_quar = tmp_path / "quar.json"
    snap_quar.write_text(json.dumps(_sample_simplefin_json(quarantined=True)), encoding="utf-8")
    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(
        "prior_investment_accounts:\n  - northwind.example:acct-broker-1\n",
        encoding="utf-8",
    )
    rc_quar = cli.main(
        [
            "sync",
            "--snapshot",
            str(snap_quar),
            "--rules",
            str(rules_path),
            "--tz",
            "UTC",
            "--json",
        ]
    )
    assert rc_quar == 2
    quar_out = json.loads(capsys.readouterr().out)
    assert quar_out["state"] == "Attention needed"
    assert len(quar_out["quarantined_account_ids"]) == 1

    # Degraded connection -> Degraded -> exit 2.
    snap_deg = tmp_path / "deg.json"
    snap_deg.write_text(json.dumps(_sample_simplefin_json(degraded=True)), encoding="utf-8")
    rc_deg = cli.main(["sync", "--snapshot", str(snap_deg), "--tz", "UTC", "--json"])
    assert rc_deg == 2
    assert json.loads(capsys.readouterr().out)["state"] == "Degraded"

    # RateLimitCircuitOpenError during live fetch emits Degraded telemetry and exits 1.
    access_file = tmp_path / "access_url"
    access_file.write_text("placeholder\n", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "fetch_simplefin",
        lambda *a, **k: (_ for _ in ()).throw(RateLimitCircuitOpenError("circuit open")),
    )
    rc_rl = cli.main(
        [
            "sync",
            "--access-url-file",
            str(access_file),
            "--quota-file",
            str(tmp_path / "q.json"),
            "--status-file",
            str(tmp_path / "rl_status.json"),
            "--json",
        ]
    )
    assert rc_rl == 1
    rl_out = json.loads(capsys.readouterr().out)
    assert rl_out["state"] == "Degraded"
    assert rl_out["quota"]["circuit_open"] is True
    assert rl_out["error_codes"] == ["RATE_LIMIT_CIRCUIT_OPEN"]

    # Arbitrary free text warning code is dropped by _sanitize_code instead of uppercased.
    assert cli._sanitize_code("Account balance $1,234.56 failed") is None
    assert cli._sanitize_code("EMPTY_HOLDINGS_QUARANTINED") == "EMPTY_HOLDINGS_QUARANTINED"

    # --webhook-url-file delivers telemetry without putting query token on argv.
    hook_urls: list[str] = []

    class _FakeWebhook:
        def __init__(
            self,
            url: str,
            *,
            allowed_private_hosts: frozenset[str] = frozenset(),
        ) -> None:
            del allowed_private_hosts
            hook_urls.append(url)

        def notify(self, payload: dict[str, object]) -> bool:
            assert payload["state"] == "Healthy"
            return True

    monkeypatch.setattr(cli, "WebhookNotifier", _FakeWebhook)
    hook_url_file = tmp_path / "webhook_url"
    dyn_hook = "https://hooks.example.invalid/notify?k=" + ("tok" + "789")
    hook_url_file.write_text(f"{dyn_hook}\n", encoding="utf-8")
    rc_hook = cli.main(
        [
            "sync",
            "--snapshot",
            str(snap_healthy),
            "--webhook-url-file",
            str(hook_url_file),
            "--tz",
            "UTC",
            "--json",
        ]
    )
    assert rc_hook == 0
    assert hook_urls == [dyn_hook]
    capsys.readouterr()

    # Conflicting flags exit 1 with sanitized error.
    rc_err = cli.main(
        [
            "sync",
            "--snapshot",
            str(snap_healthy),
            "--no-bean-check",
            "--require-bean-check",
            "--json",
        ]
    )
    assert rc_err == 1
    err_json = json.loads(capsys.readouterr().err)
    assert err_json["ok"] is False


def test_validate_publish_ready(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    git_exe = shutil.which("git")
    assert git_exe is not None
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(repo), "init", "-q"],
        check=True,
    )
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(repo), "config", "user.email", "t@example.invalid"],
        check=True,
    )
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(repo), "config", "user.name", "Test"],
        check=True,
    )
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(repo), "add", "README.md"],
        check=True,
    )
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(repo), "commit", "-q", "-m", "init"],
        check=True,
    )

    # Clean repo passes.
    assert (
        cli.main(["validate-publish-ready", "--repo", str(repo), "--allow-prefix", "ledger/auto/"])
        == 0
    )
    capsys.readouterr()

    # Valid file inside allow-prefix passes.
    auto_dir = repo / "ledger" / "auto"
    auto_dir.mkdir(parents=True)
    safe_file = auto_dir / "transactions.bean"
    safe_file.write_text('2026-01-12 * "Northwind"\n', encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Invalid prefix rejected.
    assert (
        cli.main(["validate-publish-ready", "--repo", str(repo), "--allow-prefix", "../evil"]) == 1
    )
    capsys.readouterr()

    # Out-of-prefix file rejected.
    outside = repo / "outside.txt"
    outside.write_text("hi\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    assert "outside --allow-prefix" in capsys.readouterr().out
    outside.unlink()

    # Secret filename rejected.
    env_file = auto_dir / ".env"
    env_file.write_text("FOO=bar\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    assert "forbidden secret filename" in capsys.readouterr().out
    env_file.unlink()

    # Symlink rejected.
    link = auto_dir / "bad_link.bean"
    link.symlink_to(safe_file)
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    assert "symlink" in capsys.readouterr().out
    link.unlink()

    # Dynamically built PAN, SSN, and private path marker rejected without echoing secrets.
    pan = _build_luhn_pan()
    ssn = "123" + "-" + "45" + "-" + "6789"
    priv = "/" + "ho" + "me/alice/notes"
    safe_file.write_text(f"{pan}\n{ssn}\n{priv}\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    out_raw = capsys.readouterr().out
    assert pan not in out_raw
    assert ssn not in out_raw
    data = json.loads(out_raw)
    assert data["ok"] is False
    joined = "\n".join(data["violations"])
    assert "Luhn-valid" in joined
    assert "SSN" in joined
    assert "private local path" in joined

    # Backslash path traversal/spoofing rejected unconditionally.
    safe_file.write_text('2026-01-12 * "Northwind"\n', encoding="utf-8")
    backslash_file = repo / "ledger" / "auto\\leak.txt"
    backslash_file.write_text("oops\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    assert "unsafe path" in capsys.readouterr().out
    backslash_file.unlink()

    # Nested git repo containing .env + SSN inside allowed prefix rejected.
    subrepo = auto_dir / "subrepo"
    subrepo.mkdir()
    subprocess.run(  # noqa: S603 - resolved git binary in test
        [git_exe, "-C", str(subrepo), "init", "-q"],
        check=True,
    )
    (subrepo / ".env").write_text(f"SSN={ssn}\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "validate-publish-ready",
                "--repo",
                str(repo),
                "--allow-prefix",
                "ledger/auto/",
                "--json",
            ]
        )
        == 1
    )
    sub_out = capsys.readouterr().out
    assert ssn not in sub_out
    assert "subrepo" in sub_out
    assert "unsafe path" in sub_out or "non-regular" in sub_out


def test_nightly_workflow_template_security_invariants() -> None:
    wf_path = (
        Path(__file__).resolve().parent.parent
        / "examples"
        / "github-actions"
        / "ledgercomb-nightly.yml"
    )
    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    # PyYAML parses `on` as boolean True under YAML 1.1.
    triggers = wf.get("on", wf.get(True))
    assert isinstance(triggers, dict)
    assert triggers["schedule"] == [{"cron": "0 7 * * *"}]
    assert "workflow_dispatch" in triggers
    assert wf["permissions"] == {"contents": "write", "pull-requests": "write"}
    job_env = wf["jobs"]["sync"].get("env", {})
    assert "SIMPLEFIN_ACCESS_URL" not in job_env
    assert "GH_TOKEN" not in job_env

    sha_re = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+@[0-9a-f]{40}$")
    steps = wf["jobs"]["sync"]["steps"]
    saw_cleanup = False
    saw_pinned_install = False
    saw_git_env_auth = False
    saw_fetch_before_push = False
    for step in steps:
        if "uses" in step:
            assert sha_re.fullmatch(step["uses"]), f"Unpinned action: {step['uses']}"
            if step["uses"].startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
        if "run" in step:
            run_script = step["run"]
            assert "${{" not in run_script, f"Expression inside run block: {step['name']}"
            if "ledgercomb[beancount]==" in run_script:
                saw_pinned_install = True
            if "GIT_CONFIG_COUNT=1" in run_script and "git -c " not in run_script:
                saw_git_env_auth = True
            if "git fetch" in run_script and "git push --force-with-lease" in run_script:
                assert run_script.index("git fetch") < run_script.index(
                    "git push --force-with-lease"
                )
                saw_fetch_before_push = True
        if step.get("if") == "always()" and "simplefin_access_url" in step.get("run", ""):
            saw_cleanup = True
    assert saw_cleanup is True
    assert saw_pinned_install is True
    assert saw_git_env_auth is True
    assert saw_fetch_before_push is True
