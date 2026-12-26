"""End-to-end synthetic fixture suite validated by real bean-check subprocess."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from ledgercomb import cli
from ledgercomb.exceptions import LedgerRollbackError, PluginRefusedError
from ledgercomb.rollback_gate import atomic_validated_commit
from ledgercomb.telemetry import validate_allowlist_telemetry

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "synthetic"
SNAPSHOT_PATH = FIXTURES_DIR / "simplefin_snapshot.json"
OUTAGE_SNAPSHOT_PATH = FIXTURES_DIR / "simplefin_outage_snapshot.json"
RULES_PATH = FIXTURES_DIR / "beancount_map.yaml"
LOTS_OVERLAY_PATH = FIXTURES_DIR / "lots_overlay.csv"
MANUAL_ACCOUNTS_PATH = FIXTURES_DIR / "manual_accounts.bean"
MANUAL_ASSETS_PATH = FIXTURES_DIR / "manual_assets.bean"

_RAW_ACCOUNT_NAMES = (
    "Northwind Checking",
    "Contoso Rewards Card",
    "Fabrikam Taxable Brokerage",
    "Alpine Employer 401k",
    "Emerald Education Savings 529",
    "Harbor Health Savings",
    "EuroBank Global Custody",
)
_DOLLAR_AMOUNTS = (
    "4580.00",
    "4555.00",
    "3200.00",
    "-180.00",
    "18500.00",
    "8200.00",
    "3000.00",
    "2500.00",
    "1250.00",
    "112.40",
)


def _require_bean_check() -> str:
    exe = shutil.which("bean-check")
    if exe is None:
        pytest.skip("bean-check executable not available in PATH")
    return exe


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _copy_manual_files(ledger_dir: Path) -> dict[str, str]:
    ledger_dir.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}
    for src in (MANUAL_ACCOUNTS_PATH, MANUAL_ASSETS_PATH):
        dest = ledger_dir / src.name
        shutil.copyfile(src, dest)
        hashes[src.name] = _sha256(dest)
    return hashes


def _snapshot_bean_files(ledger_dir: Path) -> dict[str, bytes]:
    return {
        path.relative_to(ledger_dir).as_posix(): path.read_bytes()
        for path in sorted(ledger_dir.rglob("*.bean"))
    }


def _run_bean_check(bean_check: str, main_bean: Path) -> subprocess.CompletedProcess[str]:
    clean_env = {"PATH": os.environ.get("PATH", "")}
    proc = subprocess.run(  # noqa: S603
        [bean_check, str(main_bean)],
        capture_output=True,
        text=True,
        env=clean_env,
        check=False,
    )
    assert proc.returncode == 0, f"bean-check failed:\n{proc.stdout}\n{proc.stderr}"
    return proc


def _sync_args(
    *,
    snapshot: Path,
    ledger_dir: Path,
    archive_dir: Path,
    status_file: Path,
    lots_csv: Path | None = None,
) -> list[str]:
    args = [
        "sync",
        "--snapshot",
        str(snapshot),
        "--rules",
        str(RULES_PATH),
        "--ledger-dir",
        str(ledger_dir),
        "--archive-dir",
        str(archive_dir),
        "--status-file",
        str(status_file),
        "--emit-pending-bean",
        "--write",
        "--require-bean-check",
        "--tz",
        "UTC",
        "--json",
    ]
    if lots_csv is not None:
        args.extend(["--lots-csv", str(lots_csv)])
    return args


def _parse_json_stdout(stdout: str) -> dict[str, Any]:
    parsed: Any = json.loads(stdout)
    assert isinstance(parsed, dict)
    return parsed


def _sum_commodity_shares(bean_text: str, account_substr: str, commodity: str) -> Decimal:
    """Sum numeric share quantities for posting lines matching account and commodity."""
    pattern = re.compile(
        rf"^\s+{re.escape(account_substr)}(?::[A-Za-z0-9\-]+)*\s+"
        rf"(-?\d+(?:\.\d+)?)\s+{re.escape(commodity)}\b",
        re.MULTILINE,
    )
    total = Decimal("0")
    for match in pattern.finditer(bean_text):
        total += Decimal(match.group(1))
    return total


def test_synthetic_full_sync_and_idempotence_real_bean_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean_check = _require_bean_check()
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"
    manual_hashes = _copy_manual_files(ledger_dir)

    args = _sync_args(
        snapshot=SNAPSHOT_PATH,
        ledger_dir=ledger_dir,
        archive_dir=archive_dir,
        status_file=status_file,
    )
    rc_first = cli.main(args)
    out_first = capsys.readouterr().out
    assert rc_first in (0, 2)
    payload_first = _parse_json_stdout(out_first)
    assert payload_first.get("state") in ("Healthy", "Attention needed")

    _run_bean_check(bean_check, ledger_dir / "main.bean")

    for filename, expected_hash in manual_hashes.items():
        assert _sha256(ledger_dir / filename) == expected_hash

    tx_bean = (ledger_dir / "transactions.bean").read_text(encoding="utf-8")
    pending_bean = (ledger_dir / "pending.bean").read_text(encoding="utf-8")
    for pending_marker in ("TX-NW-P01", "TX-CC-P01", "Bluebird Bakery"):
        assert pending_marker not in tx_bean
    assert "Bluebird Bakery" in pending_bean or "TX-NW-P01" in pending_bean

    tx_jsonl_lines = [
        json.loads(line)
        for line in (archive_dir / "transactions.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert tx_jsonl_lines
    assert all(row.get("status") == "posted" for row in tx_jsonl_lines)
    jsonl_ids = {row.get("tx_id") for row in tx_jsonl_lines}
    assert "TX-NW-001" in jsonl_ids
    assert "TX-NW-P01" not in jsonl_ids
    assert "TX-CC-P01" not in jsonl_ids

    with (archive_dir / "transactions.csv").open(encoding="utf-8", newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    assert csv_rows
    assert all(row.get("status", "posted") == "posted" for row in csv_rows)
    csv_text = (archive_dir / "transactions.csv").read_text(encoding="utf-8")
    assert "TX-NW-P01" not in csv_text
    assert "TX-CC-P01" not in csv_text

    status_raw = status_file.read_text(encoding="utf-8")
    status_payload = json.loads(status_raw)
    assert validate_allowlist_telemetry(status_payload) is not False
    for raw_name in _RAW_ACCOUNT_NAMES:
        assert raw_name not in status_raw
    for amount_str in _DOLLAR_AMOUNTS:
        assert amount_str not in status_raw

    pass_one = _snapshot_bean_files(ledger_dir)
    rc_second = cli.main(args)
    capsys.readouterr()
    assert rc_second in (0, 2)
    pass_two = _snapshot_bean_files(ledger_dir)
    assert pass_two == pass_one


def test_hand_edit_preservation_and_tombstone_suppression(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean_check = _require_bean_check()
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"
    _copy_manual_files(ledger_dir)

    args = _sync_args(
        snapshot=SNAPSHOT_PATH,
        ledger_dir=ledger_dir,
        archive_dir=archive_dir,
        status_file=status_file,
    )
    assert cli.main(args) in (0, 2)
    capsys.readouterr()

    tx_path = ledger_dir / "transactions.bean"
    original_text = tx_path.read_text(encoding="utf-8")
    edited_narration = "Hand-edited morning coffee"
    if '"Morning latte"' in original_text:
        updated_text = original_text.replace('"Morning latte"', f'"{edited_narration}"', 1)
    else:
        updated_text, count = re.subn(
            r'(2026-12-14\s+\*\s+"[^"]*"\s+)"[^"]*"',
            rf'\1"{edited_narration}"',
            original_text,
            count=1,
        )
        assert count == 1, "Expected 2026-12-14 transaction header in transactions.bean"

    tombstone_line = "; ledgercomb-ignore-tx: simplefin:northwind-bank:ACCT-CHK-01:TX-NW-999"
    updated_text = updated_text.rstrip("\n") + f"\n\n{tombstone_line}\n"
    tx_path.write_text(updated_text, encoding="utf-8")

    assert cli.main(args) in (0, 2)
    capsys.readouterr()

    resynced_text = tx_path.read_text(encoding="utf-8")
    assert f'"{edited_narration}"' in resynced_text
    assert tombstone_line in resynced_text
    _run_bean_check(bean_check, ledger_dir / "main.bean")


def test_tier3_to_tier1_lots_overlay_upgrade_real_bean_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean_check = _require_bean_check()
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"
    _copy_manual_files(ledger_dir)

    base_args = _sync_args(
        snapshot=SNAPSHOT_PATH,
        ledger_dir=ledger_dir,
        archive_dir=archive_dir,
        status_file=status_file,
    )
    assert cli.main(base_args) in (0, 2)
    capsys.readouterr()

    holdings_tier3 = (ledger_dir / "holdings_units.bean").read_text(encoding="utf-8")
    assert "VTI" in holdings_tier3
    assert "lot_tier: 3" in holdings_tier3

    overlay_args = _sync_args(
        snapshot=SNAPSHOT_PATH,
        ledger_dir=ledger_dir,
        archive_dir=archive_dir,
        status_file=status_file,
        lots_csv=LOTS_OVERLAY_PATH,
    )
    assert cli.main(overlay_args) in (0, 2)
    capsys.readouterr()

    holdings_tier1 = (ledger_dir / "holdings_units.bean").read_text(encoding="utf-8")
    assert "VTI" in holdings_tier1
    assert "lot_tier: 1" in holdings_tier1
    assert "190.00" in holdings_tier1
    assert "2024-03-15" in holdings_tier1
    assert "206.67" in holdings_tier1
    assert "2025-06-20" in holdings_tier1
    vti_total = _sum_commodity_shares(holdings_tier1, "Assets:Brokerage:Fabrikam", "VTI")
    assert vti_total == Decimal("10.0000")
    _run_bean_check(bean_check, ledger_dir / "main.bean")


def test_empty_holdings_outage_quarantine_preserves_prior_holdings(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bean_check = _require_bean_check()
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"
    _copy_manual_files(ledger_dir)

    assert cli.main(
        _sync_args(
            snapshot=SNAPSHOT_PATH,
            ledger_dir=ledger_dir,
            archive_dir=archive_dir,
            status_file=status_file,
        )
    ) in (0, 2)
    capsys.readouterr()
    assert "HSABND" in (ledger_dir / "holdings_units.bean").read_text(encoding="utf-8")

    assert cli.main(
        _sync_args(
            snapshot=OUTAGE_SNAPSHOT_PATH,
            ledger_dir=ledger_dir,
            archive_dir=archive_dir,
            status_file=status_file,
        )
    ) in (0, 2)
    capsys.readouterr()

    holdings_after = (ledger_dir / "holdings_units.bean").read_text(encoding="utf-8")
    assert "HSABND" in holdings_after

    status_raw = status_file.read_text(encoding="utf-8")
    status_payload = json.loads(status_raw)
    assert "EMPTY_HOLDINGS_QUARANTINED" in status_raw
    assert status_payload.get("quarantined_account_ids")
    _run_bean_check(bean_check, ledger_dir / "main.bean")


def test_rollback_on_malformed_staged_bean(tmp_path: Path) -> None:
    bean_check = _require_bean_check()
    ledger_dir = tmp_path / "ledger"
    _copy_manual_files(ledger_dir)

    tx_path = ledger_dir / "transactions.bean"
    original_tx = (
        b'2026-12-14 * "Corner Roasters" "Morning latte"\n'
        b"  Assets:RealEstate:PineCottage   -5.00 USD\n"
        b"  Liabilities:Mortgage:PineCottage 5.00 USD\n"
    )
    tx_path.write_bytes(original_tx)

    main_bean = ledger_dir / "main.bean"
    main_bean.write_text(
        'option "operating_currency" "USD"\n'
        'include "manual_accounts.bean"\n'
        'include "manual_assets.bean"\n'
        'include "transactions.bean"\n',
        encoding="utf-8",
    )
    _run_bean_check(bean_check, main_bean)

    broken_tx = (
        b'2026-12-15 * "Broken Entry" "Unbalanced posting"\n'
        b"  Assets:RealEstate:PineCottage  -10.00 USD\n"
        b"  Liabilities:Mortgage:PineCottage 4.00 USD\n"
    )
    cursor_called = False

    def _on_commit() -> None:
        nonlocal cursor_called
        cursor_called = True

    with pytest.raises(LedgerRollbackError):
        atomic_validated_commit(
            ledger_dir,
            {"transactions.bean": broken_tx},
            validate_with_bean_check=True,
            on_commit_cursors=_on_commit,
        )

    assert tx_path.read_bytes() == original_tx
    assert not (ledger_dir / ".ledgercomb-staging").exists()
    assert cursor_called is False


def test_plugin_directive_refused_without_opt_in(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ledger_dir = tmp_path / "ledger"
    archive_dir = tmp_path / "archive"
    status_file = tmp_path / "status.json"
    _copy_manual_files(ledger_dir)

    main_bean = ledger_dir / "main.bean"
    main_bean.write_text(
        'option "operating_currency" "USD"\n'
        'plugin "beancount.plugins.auto_accounts"\n'
        'include "manual_accounts.bean"\n'
        'include "manual_assets.bean"\n',
        encoding="utf-8",
    )

    rc = cli.main(
        _sync_args(
            snapshot=SNAPSHOT_PATH,
            ledger_dir=ledger_dir,
            archive_dir=archive_dir,
            status_file=status_file,
        )
    )
    capsys.readouterr()
    assert rc == 1

    with pytest.raises(PluginRefusedError):
        atomic_validated_commit(
            ledger_dir,
            {"transactions.bean": b""},
            allow_beancount_plugins=False,
        )
