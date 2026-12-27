"""Tests for experimental Lunch Flow REST API connector."""

from __future__ import annotations

import io
import json
import os
import stat
import urllib.error
import urllib.request
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ledgercomb.connectors.lunchflow import (
    DEFAULT_LUNCHFLOW_BASE_URL,
    DEFAULT_USER_AGENT,
    LunchFlowConnector,
    _read_api_key_file,
    _scrub,
    _validate_lunchflow_url,
    fetch_lunchflow,
    load_lunchflow_snapshot,
    parse_lunchflow_payload,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    MalformedImportError,
    QuotaExceededError,
    RateLimitCircuitOpenError,
    UnsafeEndpointError,
)
from ledgercomb.normalizer import NormalizerConfig
from ledgercomb.protocols import SourceConnector
from ledgercomb.quota import RollingQuotaGuard


def _fake_api_key() -> str:
    return "-".join(("lf", "synth", "tok", "alpha"))


def _write_key_file(tmp_path: Path, content: str | None = None) -> Path:
    secret_dir = tmp_path / "keys"
    secret_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    key_path = secret_dir / "lunchflow.key"
    data = (_fake_api_key() if content is None else content).encode("utf-8")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return key_path


def _public_dns_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_addrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        del host, type
        return [(2, 1, 6, "", ("93.184.216.34", port))]  # NOSONAR(S1313) test fixture IP

    monkeypatch.setattr("socket.getaddrinfo", _fake_addrinfo)


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._stream = io.BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, routes: dict[str, bytes | Exception] | list[bytes | Exception]) -> None:
        self._routes = routes
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeResponse:
        del timeout
        self.requests.append(req)
        if isinstance(self._routes, list):
            outcome = self._routes.pop(0)
        else:
            outcome = self._routes[req.full_url]
        if isinstance(outcome, Exception):
            raise outcome
        return _FakeResponse(outcome)


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _http_error(url: str, code: int, reason: str = "") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url,
        code,
        reason or f"HTTP {code}",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(b"err"),
    )


def _make_quota_guard(tmp_path: Path, cap: int = 12) -> RollingQuotaGuard:
    state_dir = tmp_path / "quota"
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    return RollingQuotaGuard(state_dir / "state.json", cap=cap)


def test_parse_multicurrency_pending_and_posted() -> None:
    payload: dict[str, Any] = {
        "source": "lunchflow",
        "schema_version": 1,
        "accounts": [
            {
                "id": "eu-chk",
                "name": "Giro EUR",
                "institution": "EuroBank Berlin",
                "type": "checking",
                "currency": "EUR",
                "status": "ok",
                "consentExpiresAt": "2027-03-15",
            },
            {
                "id": "uk-sav",
                "name": "Saver GBP",
                "institution": {"id": "albion-uk", "name": "Albion Bank UK"},
                "type": "savings",
                "currency": "GBP",
            },
            {
                "id": "jp-chk",
                "name": "Ordinary JPY",
                "institution_name": "Sakura Bank JP",
                "institution_id": "sakura-jp",
                "type": "checking",
                "currency": "JPY",
            },
            {
                "id": "us-chk",
                "name": "Demo Checking",
                "institution": "Demo US Bank",
                "currency": "USD",
            },
        ],
        "balances": {
            "eu-chk": {
                "balance": {"amount": "1234.56", "available": "1200.00"},
                "date": "2026-12-20",
            },
            "uk-sav": {"amount": "900.25", "currency": "GBP", "as_of": "2026-12-20T09:30:00Z"},
            "jp-chk": {"amount": "150000", "currency": "JPY", "date": "2026-12-20"},
            "us-chk": {"amount": "450.00"},
        },
        "transactions": {
            "eu-chk": [
                {
                    "id": "tx-eu-1",
                    "date": "2026-12-19",
                    "amount": "-42.10",
                    "pending": True,
                    "merchant": "Berlin Cafe",
                    "description": "BERLIN CAFE CARD",
                },
                {
                    "id": "tx-eu-2",
                    "date": "2026-12-18",
                    "posted_date": "2026-12-19",
                    "amount": "2500.00",
                    "pending": False,
                    "description": "Monthly Payroll",
                    "notes": "dec",
                    "pending_ref": "pref-1",
                },
            ],
            "uk-sav": [
                {
                    "id": "tx-uk-1",
                    "date": "2026-12-17",
                    "amount": "12.50",
                    "currency": "GBP",
                    "description": "Interest",
                }
            ],
            "jp-chk": [
                {
                    "id": "tx-jp-1",
                    "date": "2026-12-17",
                    "amount": "-3200",
                    "description": "Metro Pass",
                }
            ],
            "us-chk": [],
        },
        "holdings": {},
    }

    ds = parse_lunchflow_payload(payload, reference_date=date(2026, 12, 20), tz_name="UTC")

    assert len(ds.connections) == 4
    assert all(c.status == "ok" and c.error_codes == () for c in ds.connections)
    assert ds.warnings == ()

    accts = {a.id: a for a in ds.accounts}
    assert accts["eu-chk"].currency == "EUR"
    assert accts["eu-chk"].cash_balance == Decimal("1234.56")
    assert accts["eu-chk"].available_balance == Decimal("1200.00")
    assert accts["eu-chk"].conn_id == "eurobank-berlin"
    assert accts["uk-sav"].conn_id == "albion-uk"
    assert accts["uk-sav"].currency == "GBP"
    assert accts["uk-sav"].balance_date == date(2026, 12, 20)
    assert accts["jp-chk"].cash_balance == Decimal("150000")
    assert accts["us-chk"].currency == "USD"
    assert accts["us-chk"].account_type == "checking"

    txs = {t.tx_id: t for t in ds.transactions}
    assert txs["tx-eu-1"].status == "pending"
    assert txs["tx-eu-1"].posted_date is None
    assert txs["tx-eu-1"].transacted_date == date(2026, 12, 19)
    assert txs["tx-eu-1"].amount == Decimal("-42.10")
    assert txs["tx-eu-1"].payee == "Berlin Cafe"
    assert txs["tx-eu-2"].status == "posted"
    assert txs["tx-eu-2"].posted_date == date(2026, 12, 19)
    assert txs["tx-eu-2"].transacted_date == date(2026, 12, 18)
    assert txs["tx-eu-2"].memo == "dec"
    assert txs["tx-eu-2"].pending_ref == "pref-1"
    assert txs["tx-jp-1"].amount == Decimal("-3200")
    assert all(isinstance(s.balance, Decimal) for s in ds.snapshots)


def test_investment_holdings_total_and_quarantine() -> None:
    payload: dict[str, Any] = {
        "accounts": [
            {
                "id": "inv-1",
                "name": "Demo Brokerage",
                "institution": "Demo US Bank",
                "type": "brokerage",
                "currency": "USD",
            },
            {
                "id": "inv-empty",
                "name": "Albion ISA",
                "institution": "Albion Bank UK",
                "type": "investment",
                "currency": "GBP",
            },
            {
                "id": "inv-no-hold",
                "name": "Euro Pension",
                "institution": "EuroBank Berlin",
                "type": "pension",
                "currency": "EUR",
            },
        ],
        "balances": {
            "inv-1": {"amount": "1500.00", "date": "2026-12-20"},
            "inv-empty": {"amount": "2000.00", "date": "2026-12-20"},
            "inv-no-hold": {"amount": "3500.00", "date": "2026-12-20"},
        },
        "transactions": {},
        "holdings": {
            "inv-1": [
                {
                    "id": "h-1",
                    "symbol": "DEMOETF",
                    "description": "Demo Global Index",
                    "shares": "10",
                    "market_value": "1200.00",
                    "cost_basis": "1000.00",
                }
            ],
            "inv-empty": [],
        },
    }
    cfg = NormalizerConfig(prior_investment_accounts=frozenset({"inv-empty"}))
    ds = parse_lunchflow_payload(payload, config=cfg, reference_date=date(2026, 12, 20))

    accts = {a.id: a for a in ds.accounts}
    assert accts["inv-1"].balance_mode == "total_value"
    assert accts["inv-1"].total_value == Decimal("1500.00")
    assert accts["inv-1"].cash_balance == Decimal("300.00")
    assert len(ds.holdings) == 1
    assert ds.holdings[0].commodity == "DEMOETF"

    assert accts["inv-empty"].quarantined_empty_holdings is True
    assert any(w.code == "EMPTY_HOLDINGS_QUARANTINED" for w in ds.warnings)
    snap_ids = {s.account_id for s in ds.snapshots}
    assert "inv-empty" not in snap_ids

    snaps = {s.account_id: s for s in ds.snapshots}
    assert snaps["inv-1"].unit_type == "cash"
    assert snaps["inv-1"].balance == Decimal("300.00")
    assert snaps["inv-no-hold"].unit_type == "total"
    assert snaps["inv-no-hold"].balance == Decimal("3500.00")


def test_balance_mode_override_from_config() -> None:
    payload: dict[str, Any] = {
        "accounts": [
            {
                "id": "inv-x",
                "institution_id": "demo-us",
                "institution_name": "Demo US Bank",
                "type": "brokerage",
                "currency": "USD",
                "balance": "500.00",
                "holdings": [
                    {
                        "id": "h-x",
                        "symbol": "TST",
                        "shares": "5",
                        "market_value": "500.00",
                    }
                ],
            }
        ],
    }
    cfg_conn = NormalizerConfig(balance_modes={"demo-us:inv-x": "holdings_only"})
    ds_conn = parse_lunchflow_payload(payload, config=cfg_conn, reference_date=date(2026, 12, 20))
    assert ds_conn.accounts[0].balance_mode == "holdings_only"
    assert ds_conn.snapshots == ()

    cfg_acct = NormalizerConfig(balance_modes={"inv-x": "cash_only"})
    ds_acct = parse_lunchflow_payload(payload, config=cfg_acct, reference_date=date(2026, 12, 20))
    assert ds_acct.accounts[0].balance_mode == "cash_only"
    assert ds_acct.accounts[0].total_value == Decimal("1000.00")


def test_psd2_reauth_and_consent_expiry_windows() -> None:
    ref = date(2026, 12, 20)
    payload: dict[str, Any] = {
        "accounts": [
            {
                "id": "a-reauth",
                "institution": "EuroBank Berlin",
                "currency": "EUR",
                "status": "reauth_required",
                "balance": "10.00",
            },
            {
                "id": "a-reauth-dup",
                "institution": "EuroBank Berlin",
                "currency": "EUR",
                "status": "expired",
                "balance": "20.00",
            },
            {
                "id": "a-exp-past",
                "institution": "Albion Bank UK",
                "currency": "GBP",
                "consentExpiresAt": "2026-12-20T00:00:00+00:00",
                "balance": "30.00",
            },
            {
                "id": "a-exp-soon",
                "institution": "Sakura Bank JP",
                "currency": "JPY",
                "consent_expires_at": "2026-12-27",
                "balance": "4000",
            },
            {
                "id": "a-healthy",
                "institution": "Demo US Bank",
                "currency": "USD",
                "consentExpiresAt": "2026-12-28",
                "balance": "50.00",
            },
        ]
    }
    ds = parse_lunchflow_payload(payload, reference_date=ref)
    conns = {c.conn_id: c for c in ds.connections}

    assert conns["eurobank-berlin"].status == "reauth_required"
    assert conns["eurobank-berlin"].error_codes == ("PSD2_RECONSENT_REQUIRED",)
    assert conns["albion-bank-uk"].status == "reauth_required"
    assert conns["albion-bank-uk"].error_codes == ("PSD2_RECONSENT_REQUIRED",)
    assert conns["sakura-bank-jp"].status == "ok"
    assert conns["demo-us-bank"].status == "ok"

    warn_codes = [(w.account_key, w.code) for w in ds.warnings]
    assert warn_codes == [
        ("eurobank-berlin:a-reauth", "PSD2_RECONSENT_REQUIRED"),
        ("albion-bank-uk:a-exp-past", "PSD2_RECONSENT_REQUIRED"),
        ("sakura-bank-jp:a-exp-soon", "PSD2_CONSENT_EXPIRING"),
    ]


def test_parse_validation_errors() -> None:
    with pytest.raises(ConfigurationError):
        parse_lunchflow_payload({"accounts": []}, tz_name="  ")
    with pytest.raises(ConfigurationError):
        parse_lunchflow_payload({"accounts": []}, tz_name="Mars/Olympus")
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": "bad"})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": [], "balances": []})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": ["bad"]})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": [{"name": "missing-id"}]})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {"accounts": [{"id": "a1", "currency": "EUR"}], "balances": {"a1": "nope"}}
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {"accounts": [{"id": "a1", "currency": "EUR", "balance": "1.00", "holdings": "bad"}]}
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {"accounts": [{"id": "a1", "currency": "EUR", "balance": "1.00", "holdings": ["x"]}]}
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {"id": "a1", "currency": "EUR", "balance": "1.00", "transactions": "bad"}
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {"id": "a1", "currency": "EUR", "balance": "1.00", "transactions": ["bad"]}
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {"accounts": [{"id": "a1", "currency": "EUR", "balance": "1.00", "transactions": [{}]}]}
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {
                        "id": "a1",
                        "currency": "EUR",
                        "balance": "1.00",
                        "transactions": [{"id": "t1", "amount": "1.00"}],
                    }
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {
                        "id": "a1",
                        "currency": "EUR",
                        "balance": "1.00",
                        "transactions": [{"id": "t1", "amount": "1.00", "pending": "yes"}],
                    }
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": [{"id": "a1", "balance": "1.00"}]})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": [{"id": "a1", "currency": "BAD$!", "balance": "1"}]})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload({"accounts": [{"id": "a1", "currency": "EUR", "balance": 1.25}]})
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {"accounts": [{"id": "a1", "currency": "EUR", "balance": "1", "balance_date": 12345}]}
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {
                        "id": "a1",
                        "currency": "EUR",
                        "balance": "1",
                        "consentExpiresAt": "2026-99-99",
                    }
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_lunchflow_payload(
            {
                "accounts": [
                    {
                        "id": "a1",
                        "currency": "EUR",
                        "balance": "1",
                        "consentExpiresAt": "not-a-timestamp",
                    }
                ]
            }
        )


def test_parse_date_objects_and_blank_values() -> None:
    payload: dict[str, Any] = {
        "accounts": [
            {
                "id": "a-dt",
                "currency": "EUR",
                "balance": "100.00",
                "balance_date": datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
                "consentExpiresAt": "  ",
                "transactions": [
                    {
                        "id": "t-1",
                        "date": datetime(2026, 12, 19, 8, 0),
                        "amount": "5.00",
                        "description": "Item",
                    }
                ],
            },
            {
                "id": "a-d",
                "currency": "USD",
                "balance": "50.00",
                "balance_date": date(2026, 12, 20),
                "consentExpiresAt": date(2026, 12, 22),
            },
        ]
    }
    ds = parse_lunchflow_payload(payload, reference_date=date(2026, 12, 20))
    assert ds.accounts[0].balance_date == date(2026, 12, 20)
    assert ds.transactions[0].posted_date == date(2026, 12, 19)
    assert any(w.code == "PSD2_CONSENT_EXPIRING" for w in ds.warnings)


def test_api_key_file_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_path = _write_key_file(tmp_path)
    assert _read_api_key_file(key_path) == _fake_api_key()

    with pytest.raises(ConfigurationError):
        _read_api_key_file(tmp_path / "missing.key")

    with pytest.raises(ConfigurationError):
        _read_api_key_file(tmp_path / ".." / "key")

    empty_key = _write_key_file(tmp_path, "   \n")
    with pytest.raises(ConfigurationError, match="empty"):
        _read_api_key_file(empty_key)

    multiline_key = _write_key_file(tmp_path, "line1\nline2")
    with pytest.raises(ConfigurationError, match="control"):
        _read_api_key_file(multiline_key)

    bad_utf8 = tmp_path / "keys" / "bad.key"
    fd = os.open(bad_utf8, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, b"\xff\xfe")
    finally:
        os.close(fd)
    with pytest.raises(ConfigurationError, match="UTF-8"):
        _read_api_key_file(bad_utf8)

    oversized = _write_key_file(tmp_path, "k" * 5000)
    with pytest.raises(ConfigurationError, match="bytes"):
        _read_api_key_file(oversized)

    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: SimpleNamespace(st_mode=stat.S_IFREG | 0o644),
    )
    with pytest.raises(ConfigurationError, match="permissions"):
        _read_api_key_file(key_path)

    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: SimpleNamespace(st_mode=stat.S_IFLNK | 0o600),
    )
    with pytest.raises(ConfigurationError, match="symlink"):
        _read_api_key_file(key_path)

    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: SimpleNamespace(st_mode=stat.S_IFDIR | 0o700),
    )
    with pytest.raises(ConfigurationError, match="regular"):
        _read_api_key_file(key_path)

    monkeypatch.setattr(
        "ledgercomb.connectors.lunchflow.read_bounded_text",
        lambda _p, limit=4096: (_ for _ in ()).throw(InputLimitError("too big")),
    )
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: SimpleNamespace(st_mode=stat.S_IFREG | 0o600),
    )
    with pytest.raises(ConfigurationError, match="exceeds"):
        _read_api_key_file(key_path)


def test_validate_url_and_scrub(monkeypatch: pytest.MonkeyPatch) -> None:
    _public_dns_patch(monkeypatch)
    assert _validate_lunchflow_url(DEFAULT_LUNCHFLOW_BASE_URL + "/") == DEFAULT_LUNCHFLOW_BASE_URL
    assert _validate_lunchflow_url("https://www.lunchflow.app/api/v1") == (
        "https://www.lunchflow.app/api/v1"
    )

    with pytest.raises(UnsafeEndpointError):
        _validate_lunchflow_url("")
    with pytest.raises(UnsafeEndpointError):
        _validate_lunchflow_url("https://evil.example/api/v1")
    with pytest.raises(UnsafeEndpointError):
        _validate_lunchflow_url("https://lunchflow.app.evil.example/api/v1")
    with pytest.raises(UnsafeEndpointError):
        _validate_lunchflow_url("http://lunchflow.app/api/v1")
    with pytest.raises(UnsafeEndpointError):
        _validate_lunchflow_url("https://lunchflow.app/api/v1?x=1")

    key = _fake_api_key()
    assert key not in _scrub(f"err x-api-key: {key} raw={key}\x1b[31m!", key)
    assert _scrub("clean msg", "") == "clean msg"


def test_fetch_lunchflow_success_and_optional_holdings_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _public_dns_patch(monkeypatch)
    key_path = _write_key_file(tmp_path)
    guard = _make_quota_guard(tmp_path)
    base = DEFAULT_LUNCHFLOW_BASE_URL

    routes: dict[str, bytes | Exception] = {
        f"{base}/accounts": _json_bytes(
            {
                "accounts": [
                    "skip-non-mapping",
                    {"id": "  "},
                    {
                        "id": "eu/1",
                        "name": "Giro EUR",
                        "institution": "EuroBank Berlin",
                        "type": "checking",
                        "currency": "EUR",
                    },
                    {
                        "id": "inv-ok",
                        "name": "Brokerage",
                        "institution": "Demo US Bank",
                        "type": "brokerage",
                        "currency": "USD",
                    },
                    {
                        "id": "inv-404",
                        "name": "Pension 404",
                        "institution": "Albion Bank UK",
                        "type": "pension",
                        "currency": "GBP",
                    },
                    {
                        "id": "inv-501",
                        "name": "IRA 501",
                        "institution": "Demo US Bank",
                        "type": "ira",
                        "currency": "USD",
                    },
                ]
            }
        ),
        f"{base}/accounts/eu%2F1/balance": _json_bytes({"amount": "100.00", "currency": "EUR"}),
        f"{base}/accounts/eu%2F1/transactions?include_pending=true": _json_bytes(
            [{"id": "t1", "date": "2026-12-20", "amount": "5.00"}]
        ),
        f"{base}/accounts/inv-ok/balance": _json_bytes({"amount": "200.00", "currency": "USD"}),
        f"{base}/accounts/inv-ok/transactions?include_pending=true": _json_bytes(
            {"transactions": []}
        ),
        f"{base}/accounts/inv-ok/holdings": _json_bytes(
            {"holdings": [{"id": "h1", "symbol": "ETF", "shares": "2", "market_value": "150.00"}]}
        ),
        f"{base}/accounts/inv-404/balance": _json_bytes({"amount": "300.00", "currency": "GBP"}),
        f"{base}/accounts/inv-404/transactions?include_pending=true": _json_bytes(
            {"transactions": []}
        ),
        f"{base}/accounts/inv-404/holdings": _http_error(f"{base}/accounts/inv-404/holdings", 404),
        f"{base}/accounts/inv-501/balance": _json_bytes({"amount": "400.00", "currency": "USD"}),
        f"{base}/accounts/inv-501/transactions?include_pending=true": _json_bytes(
            {"transactions": []}
        ),
        f"{base}/accounts/inv-501/holdings": _http_error(f"{base}/accounts/inv-501/holdings", 501),
    }
    opener = _FakeOpener(routes)

    raw_bytes, payload = fetch_lunchflow(key_path, guard, opener=opener)  # type: ignore[arg-type]

    assert json.loads(raw_bytes.decode("utf-8"))["source"] == "lunchflow"
    assert payload["schema_version"] == 1
    assert payload["holdings"]["inv-404"] == []
    assert payload["holdings"]["inv-501"] == []
    assert len(payload["holdings"]["inv-ok"]) == 1
    assert "eu/1" not in payload["holdings"]
    used, _cap, circuit_open, _reason = guard.status()
    assert used == 12
    assert circuit_open is False

    for req in opener.requests:
        assert req.get_header("X-api-key") == _fake_api_key()
        assert req.get_header("Accept") == "application/json"
        assert req.get_header("User-agent") == DEFAULT_USER_AGENT


def test_fetch_lunchflow_429_circuit_breaker_and_secret_scrub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _public_dns_patch(monkeypatch)
    key = _fake_api_key()
    key_path = _write_key_file(tmp_path)
    guard = _make_quota_guard(tmp_path)
    base = DEFAULT_LUNCHFLOW_BASE_URL

    opener_429 = _FakeOpener([_http_error(f"{base}/accounts", 429, f"rate limit {key}")])
    with pytest.raises(RateLimitCircuitOpenError) as exc_429:
        fetch_lunchflow(key_path, guard, opener=opener_429)  # type: ignore[arg-type]
    assert key not in str(exc_429.value)
    assert "429" in str(exc_429.value)
    _used, _cap, circuit_open, reason = guard.status()
    assert circuit_open is True
    assert reason == "LUNCHFLOW_HTTP_429"

    guard_other = _make_quota_guard(tmp_path / "other")
    opener_500 = _FakeOpener([_http_error(f"{base}/accounts", 500, f"fail {key}")])
    with pytest.raises(MalformedImportError) as exc_500:
        fetch_lunchflow(key_path, guard_other, opener=opener_500)  # type: ignore[arg-type]
    assert key not in str(exc_500.value)

    opener_urlerr = _FakeOpener([urllib.error.URLError(f"boom {key}")])
    with pytest.raises(MalformedImportError) as exc_url:
        fetch_lunchflow(key_path, guard_other, opener=opener_urlerr)  # type: ignore[arg-type]
    assert key not in str(exc_url.value)

    opener_bad_utf8 = _FakeOpener([b"\xff\xfe"])
    with pytest.raises(MalformedImportError):
        fetch_lunchflow(key_path, guard_other, opener=opener_bad_utf8)  # type: ignore[arg-type]

    opener_bad_json = _FakeOpener([f"{{bad {key}".encode()])
    with pytest.raises(MalformedImportError) as exc_json:
        fetch_lunchflow(key_path, guard_other, opener=opener_bad_json)  # type: ignore[arg-type]
    assert key not in str(exc_json.value)

    opener_bad_accounts = _FakeOpener([_json_bytes({"wrong": []})])
    with pytest.raises(MalformedImportError):
        fetch_lunchflow(key_path, guard_other, opener=opener_bad_accounts)  # type: ignore[arg-type]

    opener_bad_bal = _FakeOpener(
        [
            _json_bytes([{"id": "a1", "currency": "EUR"}]),
            _json_bytes(["not-an-object"]),
        ]
    )
    with pytest.raises(MalformedImportError):
        fetch_lunchflow(key_path, guard_other, opener=opener_bad_bal)  # type: ignore[arg-type]

    opener_400_hold = _FakeOpener(
        [
            _json_bytes([{"id": "inv-400", "type": "brokerage", "currency": "USD"}]),
            _json_bytes({"amount": "10.00"}),
            _json_bytes([]),
            _http_error(f"{base}/accounts/inv-400/holdings", 400),
        ]
    )
    _raw, payload_400 = fetch_lunchflow(
        key_path,
        guard_other,
        opener=opener_400_hold,  # type: ignore[arg-type]
    )
    assert payload_400["holdings"]["inv-400"] == []


def test_snapshot_and_connector_offline_and_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _public_dns_patch(monkeypatch)
    sample: dict[str, Any] = {
        "source": "lunchflow",
        "schema_version": 1,
        "accounts": [
            {
                "id": "eu-1",
                "name": "Giro",
                "institution": "EuroBank Berlin",
                "type": "checking",
                "currency": "EUR",
            }
        ],
        "balances": {"eu-1": {"amount": 250.75, "date": "2026-12-20"}},
        "transactions": {
            "eu-1": [
                {"id": "tx-1", "date": "2026-12-19", "amount": -10.25, "description": "Bakery"}
            ]
        },
        "holdings": {},
    }
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(sample), encoding="utf-8")

    ds_snap = load_lunchflow_snapshot(snap_path, reference_date=date(2026, 12, 20))
    assert ds_snap.accounts[0].cash_balance == Decimal("250.75")
    assert ds_snap.transactions[0].amount == Decimal("-10.25")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{oops", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_lunchflow_snapshot(bad_json)

    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_lunchflow_snapshot(list_json)

    offline = LunchFlowConnector(snapshot_path=snap_path, reference_date=date(2026, 12, 20))
    assert isinstance(offline, SourceConnector)
    assert offline.name == "lunchflow"
    assert len(offline.fetch().accounts) == 1

    key_path = _write_key_file(tmp_path)
    guard = _make_quota_guard(tmp_path)
    with pytest.raises(ConfigurationError):
        LunchFlowConnector()
    with pytest.raises(ConfigurationError):
        LunchFlowConnector(snapshot_path=snap_path, api_key_file=key_path, quota_guard=guard)

    out_path = tmp_path / "nested_cache" / "latest.json"
    opener = _FakeOpener(
        [
            _json_bytes({"accounts": sample["accounts"]}),
            _json_bytes(sample["balances"]["eu-1"]),
            _json_bytes({"transactions": sample["transactions"]["eu-1"]}),
        ]
    )
    live = LunchFlowConnector(
        api_key_file=key_path,
        quota_guard=guard,
        opener=opener,  # type: ignore[arg-type]
        snapshot_out_path=out_path,
        reference_date=date(2026, 12, 20),
        include_holdings=False,
    )
    ds_live = live.fetch()
    assert ds_live.accounts[0].cash_balance == Decimal("250.75")
    assert out_path.exists()
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(out_path.parent.stat().st_mode) == 0o700

    symlink_out = tmp_path / "link.json"
    symlink_out.symlink_to(out_path)
    opener2 = _FakeOpener(
        [
            _json_bytes({"accounts": sample["accounts"]}),
            _json_bytes(sample["balances"]["eu-1"]),
            _json_bytes({"transactions": sample["transactions"]["eu-1"]}),
        ]
    )
    live_link = LunchFlowConnector(
        api_key_file=key_path,
        quota_guard=guard,
        opener=opener2,  # type: ignore[arg-type]
        snapshot_out_path=symlink_out,
    )
    with pytest.raises(ConfigurationError, match="symlink"):
        live_link.fetch()
    with pytest.raises(ConfigurationError, match="Unsafe"):
        LunchFlowConnector(
            api_key_file=key_path,
            quota_guard=guard,
            opener=_FakeOpener(
                [
                    _json_bytes({"accounts": sample["accounts"]}),
                    _json_bytes(sample["balances"]["eu-1"]),
                    _json_bytes({"transactions": []}),
                ]
            ),  # type: ignore[arg-type]
            snapshot_out_path=tmp_path / ".." / "bad.json",
        ).fetch()


def test_cli_lunchflow_fetch_inspect_and_sync_psd2_attention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ledgercomb import cli

    key_path = _write_key_file(tmp_path)
    out_snap = tmp_path / "lf_snap.json"
    sample: dict[str, Any] = {
        "source": "lunchflow",
        "schema_version": 1,
        "accounts": [
            {
                "id": "eu-1",
                "name": "EuroBank Checking",
                "institution": "EuroBank Berlin",
                "type": "checking",
                "currency": "EUR",
                "status": "reauth_required",
            }
        ],
        "balances": {
            "eu-1": {"current": "250.75", "currency": "EUR", "updatedAt": "2026-12-20T09:00:00Z"}
        },
        "transactions": {
            "eu-1": [
                {"id": "tx-1", "date": "2026-12-19", "amount": "-10.25", "description": "Bakery"}
            ]
        },
        "holdings": {},
    }

    def _fake_fetch(*_args: Any, **_kwargs: Any) -> tuple[bytes, dict[str, Any]]:
        raw = json.dumps(sample, sort_keys=True, default=str).encode("utf-8")
        return raw, sample

    monkeypatch.setattr(cli, "fetch_lunchflow", _fake_fetch)
    rc_fetch = cli.main(
        [
            "fetch",
            "--source",
            "lunchflow",
            "--lunchflow-key-file",
            str(key_path),
            "--quota-file",
            str(tmp_path / "quota.json"),
            "--out",
            str(out_snap),
            "--json",
        ]
    )
    assert rc_fetch == 0
    assert out_snap.is_file()
    assert json.loads(capsys.readouterr().out)["ok"] is True

    rc_inspect = cli.main(["inspect", "--snapshot", str(out_snap), "--json"])
    assert rc_inspect == 0
    inspected = json.loads(capsys.readouterr().out)
    assert "PSD2_RECONSENT_REQUIRED" in inspected["warning_codes"]

    status_file = tmp_path / "status.json"
    rc_sync = cli.main(
        [
            "sync",
            "--snapshot",
            str(out_snap),
            "--status-file",
            str(status_file),
            "--dry-run",
            "--json",
        ]
    )
    assert rc_sync == 2
    status = json.loads(capsys.readouterr().out)
    assert status["state"] == "Attention needed"
    assert "PSD2_RECONSENT_REQUIRED" in status["warning_codes"]


def test_cli_lunchflow_mutual_exclusion_env_and_429_degraded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ledgercomb import cli

    sf_file = _write_key_file(tmp_path / "sf")
    lf_file = _write_key_file(tmp_path / "lf")
    out_snap = tmp_path / "out.json"
    quota_file = tmp_path / "quota.json"

    for argv in (
        [
            "fetch",
            "--access-url-file",
            str(sf_file),
            "--lunchflow-key-file",
            str(lf_file),
            "--out",
            str(out_snap),
        ],
        [
            "fetch",
            "--source",
            "lunchflow",
            "--access-url-file",
            str(sf_file),
            "--out",
            str(out_snap),
        ],
        [
            "fetch",
            "--source",
            "simplefin",
            "--lunchflow-key-file",
            str(lf_file),
            "--out",
            str(out_snap),
        ],
    ):
        assert cli.main(argv) == 1
        capsys.readouterr()

    monkeypatch.setenv("LEDGERCOMB_SIMPLEFIN_ACCESS_URL_FILE", str(sf_file))
    monkeypatch.setenv("LEDGERCOMB_LUNCHFLOW_API_KEY_FILE", str(lf_file))
    assert cli.main(["fetch", "--out", str(out_snap), "--quota-file", str(quota_file)]) == 1
    assert cli.main(["sync", "--dry-run", "--quota-file", str(quota_file)]) == 1
    capsys.readouterr()

    # Env-only Lunch Flow key selects Lunch Flow and maps mid-fetch 429 to Degraded telemetry.
    monkeypatch.delenv("LEDGERCOMB_SIMPLEFIN_ACCESS_URL_FILE")

    def _raise_429(*_args: Any, **_kwargs: Any) -> tuple[bytes, dict[str, Any]]:
        raise RateLimitCircuitOpenError("HTTP 429")

    monkeypatch.setattr(cli, "fetch_lunchflow", _raise_429)
    rc_deg = cli.main(["sync", "--dry-run", "--quota-file", str(quota_file), "--json"])
    assert rc_deg == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "Degraded"
    assert "RATE_LIMIT_CIRCUIT_OPEN" in payload["error_codes"]


def test_lunchflow_api_v1_regressions_and_init_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ledgercomb import cli

    _public_dns_patch(monkeypatch)
    key_path = _write_key_file(tmp_path)

    # Per-request quota reservation blocks fetching account endpoints when cap=1.
    guard_cap1 = _make_quota_guard(tmp_path / "cap1", cap=1)
    opener_cap1 = _FakeOpener(
        [
            _json_bytes([{"id": "a1", "type": "checking", "currency": "EUR"}]),
            _json_bytes({"amount": "10.00"}),
        ]
    )
    with pytest.raises(QuotaExceededError):
        fetch_lunchflow(key_path, guard_cap1, opener=opener_cap1)  # type: ignore[arg-type]
    assert len(opener_cap1.requests) == 1

    # Shared investment types (roth_ira, 529, 403b) fetch holdings & translate API v1 fields.
    guard_inv = _make_quota_guard(tmp_path / "inv", cap=12)
    opener_inv = _FakeOpener(
        [
            _json_bytes([{"id": "r1", "type": "roth_ira", "currency": "USD"}]),
            _json_bytes({"balance": {"amount": "1500.00"}, "date": "2026-12-20"}),
            _json_bytes(
                [
                    {
                        "id": "tx-p",
                        "date": "2026-12-19",
                        "amount": "-5.00",
                        "isPending": True,
                        "description": "Pending Cafe",
                    }
                ]
            ),
            _json_bytes(
                [
                    {
                        "id": "h-v1",
                        "quantity": "10",
                        "value": "1200.00",
                        "security": {
                            "tickerSymbol": "VTI",
                            "name": "Total Market",
                            "currency": "USD",
                        },
                    }
                ]
            ),
        ]
    )
    raw_bytes, payload_inv = fetch_lunchflow(key_path, guard_inv, opener=opener_inv)  # type: ignore[arg-type]
    ds = parse_lunchflow_payload(payload_inv, reference_date=date(2026, 12, 20))
    assert ds.accounts[0].balance_mode == "total_value"
    assert ds.accounts[0].balance_date == date(2026, 12, 20)
    assert ds.transactions[0].status == "pending"
    assert ds.transactions[0].posted_date is None
    assert ds.holdings[0].commodity == "VTI"
    assert ds.holdings[0].shares == Decimal("10")
    assert ds.holdings[0].market_value == Decimal("1200.00")

    # Combined snapshot cap fails closed before writing oversized snapshots.
    monkeypatch.setenv("LEDGERCOMB_MAX_DOCUMENT_BYTES", "16")
    guard_cap = _make_quota_guard(tmp_path / "sz", cap=12)
    opener_sz = _FakeOpener([_json_bytes([])])
    with pytest.raises(InputLimitError, match="Combined Lunch Flow snapshot"):
        fetch_lunchflow(key_path, guard_cap, opener=opener_sz)  # type: ignore[arg-type]
    monkeypatch.delenv("LEDGERCOMB_MAX_DOCUMENT_BYTES")

    # PSD2_CONSENT_EXPIRING records code in Connection.error_codes while keeping status ok.
    exp_ds = parse_lunchflow_payload(
        {
            "accounts": [
                {
                    "id": "exp1",
                    "institution": "NordicBank",
                    "currency": "EUR",
                    "consentExpiresAt": "2026-12-27",
                    "balance": "100.00",
                }
            ]
        },
        reference_date=date(2026, 12, 20),
    )
    assert exp_ds.connections[0].status == "ok"
    assert "PSD2_CONSENT_EXPIRING" in exp_ds.connections[0].error_codes

    # init and check support Lunch Flow snapshots and LEDGERCOMB_LUNCHFLOW_API_KEY_FILE.
    snap = tmp_path / "lf_v1.json"
    snap.write_bytes(raw_bytes)
    monkeypatch.setenv("LEDGERCOMB_LUNCHFLOW_API_KEY_FILE", str(key_path))
    assert (
        cli.main(
            [
                "init",
                "--ledger-dir",
                str(tmp_path / "ledger"),
                "--snapshot",
                str(snap),
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["unmapped_account_count"] == 1
    assert cli.main(["check", "--snapshot", str(snap), "--json"]) in (0, 2)
    chk = json.loads(capsys.readouterr().out)
    assert any(c["name"] == "lunchflow_key_file" and c["status"] == "ok" for c in chk["checks"])
    assert any(c["name"] == "unmapped_accounts" and c["status"] == "warn" for c in chk["checks"])

    bad_key = _write_key_file(tmp_path / "badkey", "line1\nline2\n")
    assert cli.main(["check", "--lunchflow-key-file", str(bad_key), "--json"]) == 1
    bad_chk = json.loads(capsys.readouterr().out)
    assert any(
        c["name"] == "lunchflow_key_file" and c["status"] == "fail" for c in bad_chk["checks"]
    )
    assert cli.main(["check", "--lunchflow-key-file", str(tmp_path / "nope.key"), "--json"]) == 1
    miss_chk = json.loads(capsys.readouterr().out)
    assert any(
        c["name"] == "lunchflow_key_file" and c["status"] == "fail" for c in miss_chk["checks"]
    )
