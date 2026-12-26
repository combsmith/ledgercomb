"""Tests for ToS-compliant periodic real-estate valuation updater."""

from __future__ import annotations

import io
import json
import stat
import urllib.error
from datetime import date
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ledgercomb import cli
from ledgercomb.exceptions import ConfigurationError, MalformedImportError, UnsafeEndpointError
from ledgercomb.realestate import (
    apply_valuation_updates,
    default_rentcast_quota_guard,
    estimate_from_fhfa_hpi,
    fetch_fhfa_hpi_csv,
    fetch_rentcast_estimate,
    load_snapshot_estimates,
    load_valuation_config,
    parse_fhfa_hpi_csv,
)

_SYNTHETIC_HPI_CSV = """hpi_type,level,place_id,yr,period,index_nsa
traditional,USA,USA,2024,1,390.00
traditional,USA,USA,2025,4,409.50
traditional,MSA,12345,2024,1,200.00
traditional,MSA,12345,2025,4,220.00
traditional,MSA,12345,2026,1,bad
"""


def _fake_http_response(body: bytes) -> MagicMock:
    resp = MagicMock()
    resp.read.side_effect = [body, b""]
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = None
    return resp


def test_load_valuation_config_and_validation(tmp_path: Path) -> None:
    cfg_path = tmp_path / "props.yaml"
    cfg_path.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    label: "100 Oak Street"
    provider: fhfa_hpi
    anchor_date: "2024-02-01"
    anchor_value: "300000.00"
    geography_type: msa
    geography_code: "12345"
    gain_treatment: equity
    directive_style: pad_balance
  - account: Assets:RealEstate:MapleRental
    label: "200 Maple Avenue"
    provider: snapshot
    gain_treatment: unrealized_income
    directive_style: transaction
    min_change_amount: "500.00"
""",
        encoding="utf-8",
    )
    props = load_valuation_config(cfg_path)
    assert len(props) == 2
    assert props[0].gain_account == "Equity:Valuation-Adjustments:RealEstate"
    assert props[1].gain_account == "Income:Unrealized:RealEstate"
    assert props[1].min_change_amount == Decimal("500.00")

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "properties:\n  - account: Assets:Home\n    provider: scrape\n", encoding="utf-8"
    )
    with pytest.raises(ConfigurationError, match="Unsupported provider"):
        load_valuation_config(bad)

    dup = tmp_path / "dup.yaml"
    dup.write_text(
        "properties:\n  - account: Assets:Home\n  - account: Assets:Home\n", encoding="utf-8"
    )
    with pytest.raises(ConfigurationError, match="Duplicate property"):
        load_valuation_config(dup)


def test_snapshot_json_and_csv_loading(tmp_path: Path) -> None:
    jpath = tmp_path / "vals.json"
    jpath.write_text(
        json.dumps(
            {
                "valuations": [
                    {
                        "account": "Assets:RealEstate:OakHouse",
                        "as_of_date": "2026-12-01",
                        "estimated_value": "335000.00",
                        "currency": "USD",
                        "source_note": "County assessment",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    res_j = load_snapshot_estimates(jpath)
    assert res_j["Assets:RealEstate:OakHouse"].estimated_value == Decimal("335000.00")

    cpath = tmp_path / "vals.csv"
    cpath.write_text(
        "account,as_of_date,estimated_value,currency,source_note\n"
        "Assets:RealEstate:MapleRental,2026-12-01,280000.50,USD,Annual appraisal\n",
        encoding="utf-8",
    )
    res_c = load_snapshot_estimates(cpath)
    assert res_c["Assets:RealEstate:MapleRental"].estimated_value == Decimal("280000.50")


def test_fhfa_hpi_parse_fetch_and_estimate() -> None:
    series = parse_fhfa_hpi_csv(_SYNTHETIC_HPI_CSV)
    assert ("msa", "12345") in series

    cfg_yaml = """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: fhfa_hpi
    anchor_date: "2024-02-15"
    anchor_value: "300000.00"
    geography_type: msa
    geography_code: "12345"
"""
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as td:
        p = Path(td) / "p.yaml"
        p.write_text(cfg_yaml, encoding="utf-8")
        prop = load_valuation_config(p)[0]

    est = estimate_from_fhfa_hpi(prop, series)
    assert est.estimated_value == Decimal("330000.00")
    assert est.as_of_date == date(2025, 12, 31)

    with pytest.raises(UnsafeEndpointError, match="non-FHFA"):
        fetch_fhfa_hpi_csv("https://example.com/hpi.csv")

    fake_opener = MagicMock()
    fake_opener.open.return_value = _fake_http_response(_SYNTHETIC_HPI_CSV.encode("utf-8"))
    fetched = fetch_fhfa_hpi_csv("https://www.fhfa.gov/hpi/data.csv", opener=fake_opener)
    assert "index_nsa" in fetched


def test_rentcast_provider_quota_and_redaction(tmp_path: Path) -> None:
    key_file = tmp_path / "rentcast.key"
    key_file.write_text("demo-key-value\n", encoding="utf-8")
    key_file.chmod(0o600)
    cfg_path = tmp_path / "rc.yaml"
    cfg_path.write_text(
        f"""
properties:
  - account: Assets:RealEstate:OakHouse
    provider: rentcast
    address: "100 Oak Street, Springfield, IL 62701"
    api_key_file: "{key_file}"
""",
        encoding="utf-8",
    )
    prop = load_valuation_config(cfg_path)[0]
    guard = default_rentcast_quota_guard(tmp_path / "rc_quota.json")
    opener = MagicMock()
    opener.open.return_value = _fake_http_response(
        json.dumps({"price": 342500, "asOfDate": "2026-12-15T00:00:00Z"}).encode("utf-8")
    )
    est = fetch_rentcast_estimate(prop, guard, opener=opener)
    assert est.estimated_value == Decimal("342500.00")
    assert est.as_of_date == date(2026, 12, 15)

    # HTTP 429 trips circuit breaker and redacts address.
    err_429 = urllib.error.HTTPError(
        url="https://api.rentcast.io/v1/avm/value",
        code=429,
        msg="Too Many Requests",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b""),
    )
    opener.open.side_effect = err_429
    with pytest.raises(MalformedImportError) as exc:
        fetch_rentcast_estimate(prop, guard, opener=opener)
    assert "100 Oak Street" not in str(exc.value)
    assert "<redacted-address>" in str(exc.value)
    assert guard.status()[2] is True


def test_apply_valuation_updates_non_destructive_and_bean_check(tmp_path: Path) -> None:
    (tmp_path / "main.bean").write_text(
        'option "title" "Synthetic"\n'
        'option "operating_currency" "USD"\n'
        "2000-01-01 open Assets:RealEstate:OakHouse USD\n"
        "2000-01-01 open Assets:RealEstate:MapleRental USD\n"
        "2000-01-01 open Assets:Vehicles:Sedan USD\n"
        "2000-01-01 open Equity:Opening-Balances USD\n"
        "2000-01-01 open Equity:Valuation-Adjustments:RealEstate USD\n"
        "2000-01-01 open Income:Unrealized:RealEstate USD\n"
        'include "manual_assets.bean"\n',
        encoding="utf-8",
    )
    (tmp_path / "manual_assets.bean").write_text(
        "; Unrelated vehicle line preserved byte-for-byte\n"
        "2020-01-01 pad Assets:Vehicles:Sedan Equity:Opening-Balances\n"
        "2026-01-01 balance Assets:Vehicles:Sedan 18000.00 USD\n\n"
        "2020-01-01 pad Assets:RealEstate:OakHouse Equity:Opening-Balances\n"
        "2026-01-01 balance Assets:RealEstate:OakHouse 300000.00 USD\n"
        "2020-01-01 pad Assets:RealEstate:MapleRental Equity:Opening-Balances\n"
        "2026-01-01 balance Assets:RealEstate:MapleRental 250000.00 USD\n",
        encoding="utf-8",
    )
    cfg_path = tmp_path / "props.yaml"
    cfg_path.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: snapshot
    directive_style: pad_balance
  - account: Assets:RealEstate:MapleRental
    provider: snapshot
    gain_treatment: unrealized_income
    directive_style: transaction
    min_change_amount: "1000.00"
""",
        encoding="utf-8",
    )
    configs = load_valuation_config(cfg_path)
    snap_path = tmp_path / "vals.json"
    snap_path.write_text(
        json.dumps(
            {
                "valuations": [
                    {
                        "account": "Assets:RealEstate:OakHouse",
                        "as_of_date": "2026-12-20",
                        "estimated_value": "330000.00",
                    },
                    {
                        "account": "Assets:RealEstate:MapleRental",
                        "as_of_date": "2026-12-20",
                        "estimated_value": "262000.00",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    estimates = load_snapshot_estimates(snap_path)

    # Dry run does not mutate file.
    res_dry = apply_valuation_updates(tmp_path, configs, estimates, dry_run=True)
    assert res_dry.changed is True
    assert "330000.00" not in (tmp_path / "manual_assets.bean").read_text(encoding="utf-8")

    # Live write passes real bean-check!
    res = apply_valuation_updates(
        tmp_path,
        configs,
        estimates,
        dry_run=False,
        validate_with_bean_check=True,
    )
    assert res.changed is True
    assert set(res.updated_accounts) == {
        "Assets:RealEstate:OakHouse",
        "Assets:RealEstate:MapleRental",
    }
    text = (tmp_path / "manual_assets.bean").read_text(encoding="utf-8")
    assert "Assets:Vehicles:Sedan 18000.00 USD" in text
    assert "2026-12-21 balance Assets:RealEstate:OakHouse 330000.00 USD" in text
    assert "12000.00 USD" in text

    # Re-run is byte-idempotent.
    res2 = apply_valuation_updates(tmp_path, configs, estimates, dry_run=False)
    assert res2.changed is False
    assert res2.updated_accounts == ()


def test_rentcast_rejects_insecure_key_and_redacts_url_error(tmp_path: Path) -> None:
    key_file = tmp_path / "rentcast.key"
    key_file.write_text("demo-key-value\n", encoding="utf-8")
    key_file.chmod(0o600)
    cfg_path = tmp_path / "rc.yaml"
    cfg_path.write_text(
        f"""
properties:
  - account: Assets:RealEstate:OakHouse
    provider: rentcast
    address: "100 Oak Street, Springfield, IL 62701"
    api_key_file: "{key_file}"
""",
        encoding="utf-8",
    )
    prop = load_valuation_config(cfg_path)[0]
    guard = default_rentcast_quota_guard(tmp_path / "rc_quota.json")

    with patch("os.lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644)):
        with pytest.raises(ConfigurationError, match="mode-0600"):
            fetch_rentcast_estimate(prop, guard)

    with patch("os.lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o600)):
        with pytest.raises(ConfigurationError, match="mode-0600"):
            fetch_rentcast_estimate(prop, guard)

    opener = MagicMock()
    opener.open.side_effect = urllib.error.URLError("timeout")
    with pytest.raises(MalformedImportError) as exc:
        fetch_rentcast_estimate(prop, guard, opener=opener)
    assert "100 Oak Street" not in str(exc.value)
    assert "<redacted-address>" in str(exc.value)

    opener.open.side_effect = None
    opener.open.return_value = _fake_http_response(json.dumps({"price": 310000}).encode("utf-8"))
    est = fetch_rentcast_estimate(prop, guard, opener=opener, as_of_date=date(2026, 12, 20))
    assert est.as_of_date == date(2026, 12, 20)
    assert est.estimated_value == Decimal("310000.00")


def test_thresholds_fallbacks_and_edge_cases(tmp_path: Path) -> None:
    # Missing CSV headers.
    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("col_a,col_b\n1,2\n", encoding="utf-8")
    with pytest.raises(MalformedImportError, match="header columns"):
        load_snapshot_estimates(bad_csv)

    # Earlier-quarter fallback in FHFA HPI.
    series = parse_fhfa_hpi_csv(_SYNTHETIC_HPI_CSV)
    cfg_path = tmp_path / "hpi.yaml"
    cfg_path.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: fhfa_hpi
    anchor_date: "2024-08-15"
    anchor_value: "300000.00"
    geography_type: msa
    geography_code: "12345"
    min_change_pct: "15.0"
""",
        encoding="utf-8",
    )
    prop = load_valuation_config(cfg_path)[0]
    est = estimate_from_fhfa_hpi(prop, series)
    # Closest earlier quarter to 2024Q3 is 2024Q1 (200.00 -> 220.00 = +10%).
    assert est.estimated_value == Decimal("330000.00")

    # Skip due to min_change_pct (10% < 15%).
    (tmp_path / "manual_assets.bean").write_text(
        "2024-08-15 balance Assets:RealEstate:OakHouse 300000.00 USD\n",
        encoding="utf-8",
    )
    res_pct = apply_valuation_updates(tmp_path, (prop,), {prop.account: est}, dry_run=True)
    assert res_pct.changed is False
    assert res_pct.skipped_accounts == (prop.account,)

    # Skip due to stale estimate date < latest balance date.
    (tmp_path / "manual_assets.bean").write_text(
        "2026-06-01 balance Assets:RealEstate:OakHouse 300000.00 USD\n",
        encoding="utf-8",
    )
    res_stale = apply_valuation_updates(tmp_path, (prop,), {prop.account: est}, dry_run=True)
    assert res_stale.changed is False
    assert res_stale.skipped_accounts == (prop.account,)

    # Invalid target_file traversal.
    with pytest.raises(ConfigurationError, match="Invalid target_file"):
        apply_valuation_updates(
            tmp_path, (prop,), {prop.account: est}, target_file="../evil.bean", dry_run=True
        )

    # FHFA HPI missing header & missing geography.
    with pytest.raises(MalformedImportError, match="requires columns"):
        parse_fhfa_hpi_csv("a,b\n1,2\n")
    missing_geo_path = tmp_path / "missing_geo.yaml"
    missing_geo_path.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: fhfa_hpi
    anchor_date: "2024-02-01"
    anchor_value: "300000.00"
    geography_type: msa
    geography_code: "99999"
""",
        encoding="utf-8",
    )
    missing_geo = load_valuation_config(missing_geo_path)[0]
    with pytest.raises(MalformedImportError, match="No FHFA HPI series"):
        estimate_from_fhfa_hpi(missing_geo, series)


def test_cli_update_valuations_snapshot_and_hpi(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snap_cfg = tmp_path / "snap_props.yaml"
    snap_cfg.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: snapshot
    directive_style: pad_balance
""",
        encoding="utf-8",
    )
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    snap_file = tmp_path / "vals.json"
    snap_file.write_text(
        json.dumps(
            {
                "valuations": [
                    {
                        "account": "Assets:RealEstate:OakHouse",
                        "as_of_date": "2026-12-20",
                        "estimated_value": "340000.00",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    # Missing --snapshot returns 1.
    rc_err = cli.main(
        [
            "update-valuations",
            "--config",
            str(snap_cfg),
            "--ledger-dir",
            str(ledger_dir),
            "--dry-run",
        ]
    )
    assert rc_err == 1
    capsys.readouterr()

    # Dry-run succeeds without writing.
    rc_dry = cli.main(
        [
            "update-valuations",
            "--config",
            str(snap_cfg),
            "--ledger-dir",
            str(ledger_dir),
            "--snapshot",
            str(snap_file),
            "--dry-run",
        ]
    )
    assert rc_dry == 0
    assert not (ledger_dir / "manual_assets.bean").exists()
    capsys.readouterr()

    # --write --json writes file and reports JSON.
    rc_write = cli.main(
        [
            "update-valuations",
            "--config",
            str(snap_cfg),
            "--ledger-dir",
            str(ledger_dir),
            "--snapshot",
            str(snap_file),
            "--write",
            "--no-bean-check",
            "--json",
        ]
    )
    assert rc_write == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["changed"] is True
    assert payload["mode"] == "write"
    assert payload["updated_accounts"] == ["Assets:RealEstate:OakHouse"]
    assert "340000.00 USD" in (ledger_dir / "manual_assets.bean").read_text(encoding="utf-8")

    # FHFA HPI CSV via CLI (and missing CSV error).
    hpi_cfg = tmp_path / "hpi_props.yaml"
    hpi_cfg.write_text(
        """
properties:
  - account: Assets:RealEstate:MapleRental
    provider: fhfa_hpi
    anchor_date: "2024-02-01"
    anchor_value: "200000.00"
    geography_type: msa
    geography_code: "12345"
""",
        encoding="utf-8",
    )
    rc_hpi_err = cli.main(
        [
            "update-valuations",
            "--config",
            str(hpi_cfg),
            "--ledger-dir",
            str(ledger_dir),
        ]
    )
    assert rc_hpi_err == 1
    capsys.readouterr()

    hpi_csv = tmp_path / "hpi.csv"
    hpi_csv.write_text(_SYNTHETIC_HPI_CSV, encoding="utf-8")
    rc_hpi = cli.main(
        [
            "update-valuations",
            "--config",
            str(hpi_cfg),
            "--ledger-dir",
            str(ledger_dir),
            "--hpi-csv",
            str(hpi_csv),
            "--write",
            "--no-bean-check",
            "--json",
        ]
    )
    assert rc_hpi == 0
    hpi_payload = json.loads(capsys.readouterr().out)
    assert hpi_payload["changed"] is True
    assert hpi_payload["updated_accounts"] == ["Assets:RealEstate:MapleRental"]
    assert "220000.00 USD" in (ledger_dir / "manual_assets.bean").read_text(encoding="utf-8")


def test_realestate_validation_errors_and_hpi_levels(tmp_path: Path) -> None:
    from ledgercomb.realestate import (
        ValuationEstimate,
        _parse_iso_date,
        _parse_nonneg_decimal,
        _parse_positive_decimal,
        _quarter_end_date,
        _redact_address,
        _should_skip_update,
    )

    # Decimal and date parsers.
    for bad_pos in (True, None, "abc", "-5", "0", "NaN"):
        with pytest.raises(ConfigurationError):
            _parse_positive_decimal(bad_pos, "val")
    assert _parse_nonneg_decimal(None, "min") == Decimal("0.00")
    for bad_nn in (True, "xyz", "-1", "Infinity"):
        with pytest.raises(ConfigurationError):
            _parse_nonneg_decimal(bad_nn, "min")
    assert _parse_iso_date(date(2026, 1, 2), "d") == date(2026, 1, 2)
    with pytest.raises(ConfigurationError):
        _parse_iso_date("", "d")
    with pytest.raises(ConfigurationError):
        _parse_iso_date("not-a-date", "d")
    assert _redact_address(None) == "property"
    assert _redact_address("100 Oak") == "<redacted-address>"

    # Quarter ends Q1-Q4.
    assert _quarter_end_date(2026, 1) == date(2026, 3, 31)
    assert _quarter_end_date(2026, 2) == date(2026, 6, 30)
    assert _quarter_end_date(2026, 3) == date(2026, 9, 30)
    assert _quarter_end_date(2026, 4) == date(2026, 12, 31)

    # Config error branches.
    for idx, body in enumerate(
        (
            "- not-a-mapping\n",
            "properties: []\n",
            "properties:\n  - just-a-string\n",
            "properties:\n  - account: Assets:Home\n    gain_treatment: magic\n",
            "properties:\n  - account: Assets:Home\n    directive_style: magic\n",
            "properties:\n  - account: Assets:Home\n    provider: fhfa_hpi\n",
            "properties:\n  - account: Assets:Home\n    provider: rentcast\n",
        )
    ):
        p = tmp_path / f"bad_{idx}.yaml"
        p.write_text(body, encoding="utf-8")
        with pytest.raises(ConfigurationError):
            load_valuation_config(p)

    # Snapshot JSON error branches.
    sj1 = tmp_path / "sj1.json"
    sj1.write_text('{"valuations": "nope"}', encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_snapshot_estimates(sj1)
    sj2 = tmp_path / "sj2.json"
    sj2.write_text('{"valuations": ["nope"]}', encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_snapshot_estimates(sj2)

    # HPI parsing across usa, state, msa, unknown, blank, and invalid rows.
    hpi_mixed = (
        "hpi_type,level,place_id,yr,period,index_nsa\n"
        "traditional,USA,USA,2024,1,100.0\n"
        "traditional,State,CA,2024,1,150.0\n"
        "traditional,Metro,12345,2024,1,200.0\n"
        "traditional,Custom,999,2024,1,50.0\n"
        "traditional,USA,USA,2024,2,\n"
        "traditional,USA,USA,2024,5,105.0\n"
        "traditional,USA,USA,2024,2,notnum\n"
        "traditional,USA,USA,2024,2,-1.0\n"
    )
    parsed = parse_fhfa_hpi_csv(hpi_mixed)
    assert ("usa", "USA") in parsed
    assert ("state", "CA") in parsed
    assert ("msa", "12345") in parsed
    assert ("custom", "999") in parsed

    # Empty header CSV.
    with pytest.raises(MalformedImportError):
        parse_fhfa_hpi_csv("")

    # Estimate with anchor before earliest available HPI point.
    early_cfg = tmp_path / "early.yaml"
    early_cfg.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: fhfa_hpi
    anchor_date: "2000-01-01"
    anchor_value: "100000.00"
    geography_type: state
    geography_code: "CA"
""",
        encoding="utf-8",
    )
    early_prop = load_valuation_config(early_cfg)[0]
    with pytest.raises(MalformedImportError, match="on or before"):
        estimate_from_fhfa_hpi(early_prop, parsed)

    # _should_skip_update: diff==0, min_change_amount, and missing estimate.
    same_est = ValuationEstimate(
        account=early_prop.account,
        as_of_date=date(2026, 12, 1),
        estimated_value=Decimal("100000.00"),
        currency="USD",
        provider="snapshot",
        source_note="same",
    )
    assert _should_skip_update(early_prop, same_est, (date(2026, 1, 1), Decimal("100000.00")))
    amt_cfg = tmp_path / "amt.yaml"
    amt_cfg.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: snapshot
    min_change_amount: "5000.00"
""",
        encoding="utf-8",
    )
    amt_prop = load_valuation_config(amt_cfg)[0]
    small_est = ValuationEstimate(
        account=amt_prop.account,
        as_of_date=date(2026, 12, 1),
        estimated_value=Decimal("101000.00"),
        currency="USD",
        provider="snapshot",
        source_note="small",
    )
    assert _should_skip_update(amt_prop, small_est, (date(2026, 1, 1), Decimal("100000.00")))
    res_missing = apply_valuation_updates(tmp_path, (amt_prop,), {}, dry_run=True)
    assert res_missing.changed is False
    assert res_missing.skipped_accounts == (amt_prop.account,)

    # RentCast missing/empty key, bad JSON price, and unparseable date.
    rc_cfg = tmp_path / "rc2.yaml"
    empty_key = tmp_path / "empty.key"
    empty_key.write_text("   \n", encoding="utf-8")
    empty_key.chmod(0o600)
    rc_cfg.write_text(
        f"""
properties:
  - account: Assets:RealEstate:OakHouse
    provider: rentcast
    address: "100 Oak St"
    api_key_file: "{empty_key}"
""",
        encoding="utf-8",
    )
    rc_prop = load_valuation_config(rc_cfg)[0]
    guard = default_rentcast_quota_guard(tmp_path / "rc2_quota.json")
    with pytest.raises(ConfigurationError, match="empty"):
        fetch_rentcast_estimate(rc_prop, guard)

    missing_key_cfg = tmp_path / "rc3.yaml"
    missing_key_cfg.write_text(
        f"""
properties:
  - account: Assets:RealEstate:OakHouse
    provider: rentcast
    address: "100 Oak St"
    api_key_file: "{tmp_path / "nonexistent.key"}"
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="Cannot inspect"):
        fetch_rentcast_estimate(load_valuation_config(missing_key_cfg)[0], guard)

    valid_key = tmp_path / "valid.key"
    valid_key.write_text("demo-key-value\n", encoding="utf-8")
    valid_key.chmod(0o600)
    rc_cfg4 = tmp_path / "rc4.yaml"
    rc_cfg4.write_text(
        f"""
properties:
  - account: Assets:RealEstate:OakHouse
    provider: rentcast
    address: "100 Oak St"
    api_key_file: "{valid_key}"
""",
        encoding="utf-8",
    )
    rc_prop4 = load_valuation_config(rc_cfg4)[0]
    opener = MagicMock()
    opener.open.return_value = _fake_http_response(json.dumps({"not_price": 1}).encode("utf-8"))
    with pytest.raises(MalformedImportError, match="missing price"):
        fetch_rentcast_estimate(rc_prop4, guard, opener=opener)

    opener.open.return_value = _fake_http_response(
        json.dumps({"price": 325000, "asOfDate": "bad-date-format"}).encode("utf-8")
    )
    est_fb = fetch_rentcast_estimate(rc_prop4, guard, opener=opener, as_of_date=date(2026, 12, 22))
    assert est_fb.as_of_date == date(2026, 12, 22)

    # Cross-currency balance line (EUR) must not suppress or distort a USD estimate.
    fx_dir = tmp_path / "fx_ledger"
    fx_dir.mkdir()
    (fx_dir / "manual_assets.bean").write_text(
        "2026-12-01 balance Assets:RealEstate:OakHouse 300000.00 USD\n"
        "2026-12-10 balance Assets:RealEstate:OakHouse 325000.00 EUR\n",
        encoding="utf-8",
    )
    tx_cfg = tmp_path / "tx_usd.yaml"
    tx_cfg.write_text(
        """
properties:
  - account: Assets:RealEstate:OakHouse
    provider: snapshot
    directive_style: transaction
""",
        encoding="utf-8",
    )
    tx_prop = load_valuation_config(tx_cfg)[0]
    fx_res = apply_valuation_updates(
        fx_dir, (tx_prop,), {tx_prop.account: est_fb}, dry_run=False, validate_with_bean_check=False
    )
    assert fx_res.changed is True
    fx_text = (fx_dir / "manual_assets.bean").read_text(encoding="utf-8")
    assert "Assets:RealEstate:OakHouse 25000.00 USD" in fx_text
    assert "325000.00 USD" in fx_text
