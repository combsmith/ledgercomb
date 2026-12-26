"""Tests for Ring 1 SimpleFIN connector (1.0 GA, 2.0 Experimental, SSRF, quota)."""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from ledgercomb.connectors import (
    SimpleFINConnector,
    claim_setup_token,
    fetch_backfill_chunks,
    fetch_simplefin,
    load_simplefin_snapshot,
    parse_simplefin_payload,
)
from ledgercomb.connectors.simplefin import DEFAULT_DAYS, DEFAULT_USER_AGENT, has_rate_limit_error
from ledgercomb.exceptions import (
    ConfigurationError,
    LedgerCombError,
    MalformedImportError,
    QuotaExceededError,
    RateLimitCircuitOpenError,
    UnsafeEndpointError,
)
from ledgercomb.models import VerifiedLotInput
from ledgercomb.normalizer import NormalizerConfig
from ledgercomb.protocols import SourceConnector
from ledgercomb.quota import RollingQuotaGuard


def _fake_access_url(host: str = "bridge.northwind.example") -> str:
    user = "usr" + "-alpha"
    pw = "key" + "-beta"
    return f"https://{user}:{pw}@{host}/simplefin"


def _make_private_dir(tmp_path: Path, name: str = "state") -> Path:
    d = tmp_path / name
    d.mkdir(mode=0o700)
    os.chmod(d, 0o700)
    return d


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
    def __init__(self, outcomes: list[bytes | Exception]) -> None:
        self._outcomes = list(outcomes)
        self.requests: list[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeResponse:
        del timeout
        self.requests.append(req)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return _FakeResponse(outcome)


def _http_error(url: str, code: int, body: bytes = b"err") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url,
        code,
        f"HTTP {code}",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(body),
    )


def _public_dns_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_addrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        del host, type
        return [(2, 1, 6, "", ("93.184.216.34", port))]  # NOSONAR(S1313) test fixture IP

    monkeypatch.setattr("socket.getaddrinfo", _fake_addrinfo)


def test_claim_setup_token_success_and_unpadded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    claim_url = "https://bridge.northwind.example/claim/" + "tok" + "-x9"
    token = base64.b64encode(claim_url.encode("utf-8")).decode("ascii").rstrip("=")
    access_url = _fake_access_url()
    opener = _FakeOpener([access_url.encode("utf-8")])
    state_dir = _make_private_dir(tmp_path)
    dest = state_dir / "access_url"

    out = claim_setup_token(token, dest, opener=opener)  # type: ignore[arg-type]

    assert out == dest
    assert dest.read_text(encoding="utf-8") == f"{access_url}\n"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert len(opener.requests) == 1
    req = opener.requests[0]
    assert req.get_method() == "POST"
    assert req.data == b""
    assert req.get_header("User-agent") == DEFAULT_USER_AGENT
    assert req.get_header("Content-length") == "0"


def test_claim_setup_token_preflight_blocks_before_http(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    claim_url = "https://bridge.northwind.example/claim/" + "tok" + "-y1"
    token = base64.b64encode(claim_url.encode("utf-8")).decode("ascii")
    opener = _FakeOpener([_fake_access_url().encode("utf-8")])
    insecure_dir = tmp_path / "open_dir"
    insecure_dir.mkdir(mode=0o700)
    target_st = os.lstat(insecure_dir)
    target_id = (target_st.st_dev, target_st.st_ino)
    real_fstat = os.fstat

    def _fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if (st.st_dev, st.st_ino) == target_id:
            return os.stat_result(
                (
                    stat.S_IFDIR | 0o750,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid,
                    st.st_gid,
                    st.st_size,
                    int(st.st_atime),
                    int(st.st_mtime),
                    int(st.st_ctime),
                )
            )
        return st

    monkeypatch.setattr(os, "fstat", _fake_fstat)

    with pytest.raises(ConfigurationError):
        claim_setup_token(
            token,
            insecure_dir / "access_url",
            opener=opener,  # type: ignore[arg-type]
        )
    assert opener.requests == []


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "   ",
        "QXZZQ",
        "***invalid***",
        "not-utf8-\xff",
        base64.b64encode(b"\xff\xfe").decode("ascii"),
        base64.b64encode(b"   ").decode("ascii"),
    ],
)
def test_claim_setup_token_rejects_bad_tokens_without_echoing(
    tmp_path: Path,
    bad_token: str,
) -> None:
    state_dir = _make_private_dir(tmp_path)
    with pytest.raises(ConfigurationError) as exc_info:
        claim_setup_token(bad_token, state_dir / "access_url")
    if bad_token.strip():
        assert bad_token.strip() not in str(exc_info.value)


def test_claim_setup_token_rejects_non_https_and_bad_responses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    state_dir = _make_private_dir(tmp_path)
    dest = state_dir / "access_url"

    http_token = base64.b64encode(b"http://bridge.northwind.example/claim/t").decode("ascii")
    with pytest.raises(UnsafeEndpointError):
        claim_setup_token(http_token, dest)

    claim_url = "https://bridge.northwind.example/claim/" + "tok" + "-err"
    good_token = base64.b64encode(claim_url.encode("utf-8")).decode("ascii")

    opener_403 = _FakeOpener([_http_error(claim_url, 403)])
    with pytest.raises(LedgerCombError) as exc_403:
        claim_setup_token(good_token, dest, opener=opener_403)  # type: ignore[arg-type]
    assert "403" in str(exc_403.value)
    assert "tok-err" not in str(exc_403.value)

    opener_net = _FakeOpener([urllib.error.URLError("connection refused")])
    with pytest.raises(LedgerCombError, match="connection refused"):
        claim_setup_token(good_token, dest, opener=opener_net)  # type: ignore[arg-type]

    opener_bad_utf8 = _FakeOpener([b"\xff\xfe"])
    with pytest.raises(LedgerCombError, match="UTF-8"):
        claim_setup_token(good_token, dest, opener=opener_bad_utf8)  # type: ignore[arg-type]

    opener_no_creds = _FakeOpener([b"https://bridge.northwind.example/simplefin"])
    with pytest.raises(LedgerCombError, match="Basic Auth"):
        claim_setup_token(good_token, dest, opener=opener_no_creds)  # type: ignore[arg-type]


def test_claim_setup_token_non_str_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        claim_setup_token(123, tmp_path / "url")  # type: ignore[arg-type]


def test_parse_simplefin_v1_ga_full_dataset() -> None:
    payload: dict[str, Any] = {
        "errors": [
            "Date range exceeded maximum 60 days window",
            "Northwind auth warning: Authorization: Bearer " + "abc" + "12345",
        ],
        "accounts": [
            {
                "org": {
                    "domain": "northwind.example",
                    "sfin-url": "https://sfin.northwind.example",
                    "name": "Northwind Bank",
                },
                "id": "CHK-101",
                "name": "Primary Checking",
                "currency": "USD",
                "balance": "1234.56",
                "available-balance": "1200.00",
                "balance-date": 1700000000,
                "transactions": [
                    {
                        "id": "TX-1",
                        "posted": 1699990000,
                        "transacted": 1699980000,
                        "amount": "-42.75",
                        "payee": "Contoso Market",
                        "description": "CONTOSO MARKET #101",
                        "memo": "Groceries",
                    },
                    {
                        "id": "TX-2",
                        "posted": 0,
                        "pending": True,
                        "amount": "-15.00",
                        "description": "Fabrikam Cafe",
                    },
                    {
                        "id": "TX-3",
                        "posted": 1699990000,
                        "amount": "10.00",
                        "currency": "CAD",
                        "description": "FX Refund",
                    },
                ],
                "holdings": [],
            },
            {
                "org": {"name": "Fabrikam Custody"},
                "id": "INV-201",
                "name": "Brokerage",
                "type": "brokerage",
                "currency": "USD",
                "balance": "1050.00",
                "balance-date": 1700000000,
                "holdings": [
                    {
                        "id": "H-1",
                        "symbol": "VTI",
                        "description": "Total Stock ETF",
                        "shares": "10",
                        "market_value": "1000.00",
                        "currency": "USD",
                    }
                ],
                "transactions": [],
            },
            {
                "org": {"sfin-url": "https://custody.contoso.example/sfin"},
                "id": "IRA-301",
                "name": "Empty IRA",
                "type": "ira",
                "currency": "USD",
                "balance": "5000.00",
                "balance-date": 1700000000,
                "holdings": [],
            },
            {
                "org": {"id": "org-hold"},
                "id": "HLD-401",
                "name": "Holdings Only",
                "type": "brokerage",
                "currency": "USD",
                "balance": "0.00",
                "balance-date": 1700000000,
                "holdings": [
                    {
                        "id": "H-2",
                        "symbol": "VXUS",
                        "description": "Intl ETF",
                        "shares": "5",
                        "market_value": "300.00",
                    }
                ],
            },
            {
                "org": {},
                "id": "TOT-501",
                "name": "Empty Total Mode",
                "type": "401k",
                "currency": "USD",
                "balance": "900.00",
                "balance-date": 1700000000,
            },
        ],
    }
    cfg = NormalizerConfig(
        prior_investment_accounts=frozenset({"custody.contoso.example:IRA-301"}),
        balance_modes={"org-hold:HLD-401": "holdings_only", "TOT-501": "total_value"},
    )
    lots = (
        VerifiedLotInput(
            account_id="INV-201",
            holding_id_or_symbol="H-1",
            acquisition_date=date(2025, 1, 10),
            shares=Decimal("10"),
            per_unit_cost=Decimal("90.00"),
            cost_currency="USD",
        ),
    )

    ds = parse_simplefin_payload(
        payload,
        config=cfg,
        verified_lots=lots,
        tz_name="America/New_York",
        warn_default_tz=True,
    )

    warn_codes = {w.code for w in ds.warnings}
    assert "DEFAULT_UTC_TIMEZONE" in warn_codes
    assert "SIMPLEFIN_RANGE_WARNING" in warn_codes
    assert "SIMPLEFIN_UPSTREAM_ERROR" in warn_codes
    assert "EMPTY_HOLDINGS_QUARANTINED" in warn_codes
    assert all("abc12345" not in w.detail for w in ds.warnings)

    acct_map = {a.id: a for a in ds.accounts}
    assert acct_map["CHK-101"].conn_id == "northwind.example"
    assert acct_map["CHK-101"].balance_mode == "cash_only"
    assert acct_map["CHK-101"].cash_balance == Decimal("1234.56")
    assert acct_map["INV-201"].conn_id == "fabrikam-custody"
    assert acct_map["INV-201"].balance_mode == "total_value"
    assert acct_map["INV-201"].cash_balance == Decimal("50.00")
    assert acct_map["INV-201"].total_value == Decimal("1050.00")
    assert acct_map["IRA-301"].quarantined_empty_holdings is True
    assert acct_map["HLD-401"].balance_mode == "holdings_only"
    assert acct_map["TOT-501"].conn_id == "simplefin"

    snap_by_acct = {s.account_id: s for s in ds.snapshots}
    assert set(snap_by_acct.keys()) == {"CHK-101", "INV-201", "TOT-501"}
    assert snap_by_acct["CHK-101"].unit_type == "cash"
    assert snap_by_acct["INV-201"].unit_type == "cash"
    assert snap_by_acct["INV-201"].balance == Decimal("50.00")
    assert snap_by_acct["TOT-501"].unit_type == "total"

    tx_map = {t.tx_id: t for t in ds.transactions}
    assert tx_map["TX-1"].status == "posted"
    assert tx_map["TX-1"].amount == Decimal("-42.75")
    assert tx_map["TX-2"].status == "pending"
    assert tx_map["TX-2"].posted_date is None
    assert tx_map["TX-3"].currency == "CAD"
    assert ds.holdings[0].lot_tier == 1


def test_parse_simplefin_v2_experimental_and_rate_limit() -> None:
    payload: dict[str, Any] = {
        "connections": [
            {"conn_id": "conn-nw", "name": "Northwind Bank", "org_id": "nw"},
            {"conn_id": "conn-idle", "name": "Idle Credit", "org_id": "ic"},
        ],
        "errlist": [
            {"code": "ERR_RL", "conn_id": "conn-idle", "msg": "HTTP 429 Too Many Requests"},
            {"conn_id": "conn-nw", "account_id": "CHK-9", "message": "Sync delayed"},
            "standalone v2 error",
        ],
        "accounts": [
            {
                "conn_id": "conn-nw",
                "id": "CHK-9",
                "name": "Checking",
                "currency": "USD",
                "balance": Decimal("250.00"),
                "balance-date": Decimal("1700000000"),
                "transactions": [],
            }
        ],
    }

    assert has_rate_limit_error(payload) is True
    ds = parse_simplefin_payload(payload)
    conn_map = {c.conn_id: c for c in ds.connections}
    assert set(conn_map.keys()) == {"conn-nw", "conn-idle"}
    assert conn_map["conn-idle"].status == "degraded"
    assert "ERR_RL" in conn_map["conn-idle"].error_codes
    assert conn_map["conn-nw"].status == "degraded"
    warn_codes = [w.code for w in ds.warnings]
    assert "SIMPLEFIN_RATE_LIMIT" in warn_codes
    assert "SIMPLEFIN_UPSTREAM_ERROR" in warn_codes


def test_parse_simplefin_validation_errors() -> None:
    with pytest.raises(ConfigurationError):
        parse_simplefin_payload({"accounts": []}, tz_name="Mars/Olympus")
    with pytest.raises(ConfigurationError):
        parse_simplefin_payload({"accounts": []}, tz_name="")
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"accounts": {}})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"connections": "bad", "accounts": []})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"connections": ["bad"], "accounts": []})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"errors": "bad", "accounts": []})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"errlist": "bad", "accounts": []})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"accounts": ["bad"]})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"accounts": [{"id": "", "currency": "USD", "balance": "1"}]})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"accounts": [{"id": "A", "currency": "", "balance": "1"}]})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload({"accounts": [{"id": "A", "currency": "123!", "balance": "1"}]})
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "balance-date": True}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {
                "accounts": [
                    {
                        "id": "A",
                        "currency": "USD",
                        "balance": "1",
                        "balance-date": Decimal("1.5"),
                    }
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "balance-date": "bad"}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "holdings": "bad"}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "holdings": ["bad"]}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "transactions": "bad"}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {"accounts": [{"id": "A", "currency": "USD", "balance": "1", "transactions": ["bad"]}]}
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {
                "accounts": [
                    {
                        "id": "A",
                        "currency": "USD",
                        "balance": "1",
                        "transactions": [{"id": "", "amount": "1"}],
                    }
                ]
            }
        )
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {
                "accounts": [
                    {
                        "id": "A",
                        "currency": "USD",
                        "balance": "1",
                        "transactions": [{"id": "T1", "posted": False, "amount": "1"}],
                    }
                ]
            }
        )


def test_parse_simplefin_epoch_overflow_and_sfin_url_fallback() -> None:
    with pytest.raises(MalformedImportError):
        parse_simplefin_payload(
            {
                "accounts": [
                    {
                        "id": "A",
                        "currency": "USD",
                        "balance": "1",
                        "balance-date": 10**20,
                    }
                ]
            }
        )
    ds = parse_simplefin_payload(
        {
            "accounts": [
                {
                    "org": {"sfin-url": "http://[invalid"},
                    "id": "A",
                    "currency": "USD",
                    "balance": "1.23",
                }
            ]
        }
    )
    assert ds.accounts[0].conn_id == "simplefin"


def test_load_simplefin_snapshot_offline_and_decimal_exact(tmp_path: Path) -> None:
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(
        json.dumps(
            {
                "accounts": [
                    {
                        "org": {"domain": "northwind.example", "name": "Northwind Bank"},
                        "id": "CHK-1",
                        "currency": "USD",
                        "balance": 0.1,
                        "transactions": [
                            {"id": "T1", "posted": 1700000000, "amount": 0.2, "description": "In"}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ds = load_simplefin_snapshot(snap_path)
    assert ds.accounts[0].cash_balance == Decimal("0.1")
    assert ds.transactions[0].amount == Decimal("0.2")
    assert any(w.code == "DEFAULT_UTC_TIMEZONE" for w in ds.warnings)

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(MalformedImportError):
        load_simplefin_snapshot(bad_utf8)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_simplefin_snapshot(bad_json)

    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    with pytest.raises(MalformedImportError):
        load_simplefin_snapshot(list_json)


def test_fetch_simplefin_headers_window_and_snapshot_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    state_dir = _make_private_dir(tmp_path)
    url_file = state_dir / "access_url"
    access_url = _fake_access_url()
    url_file.write_text(f"{access_url}\n", encoding="utf-8")
    guard = RollingQuotaGuard(state_dir / "quota.json", cap=5)
    body = b'{"accounts": [], "errors": []}'
    opener = _FakeOpener([body])
    snap_out = state_dir / "snap.json"

    raw, payload = fetch_simplefin(
        url_file,
        guard,
        days=DEFAULT_DAYS,
        end_date=1700000000,
        pending=True,
        opener=opener,  # type: ignore[arg-type]
        snapshot_out_path=snap_out,
    )

    assert raw == body
    assert payload == {"accounts": [], "errors": []}
    assert snap_out.read_bytes() == body
    assert stat.S_IMODE(snap_out.stat().st_mode) == 0o600
    assert guard.status()[0] == 1

    req = opener.requests[0]
    parsed = urllib.parse.urlsplit(req.full_url)
    assert parsed.username is None
    assert parsed.password is None
    assert parsed.path == "/simplefin/accounts"
    qs = urllib.parse.parse_qs(parsed.query)
    assert int(qs["end-date"][0]) - int(qs["start-date"][0]) == 44 * 86_400
    assert qs["pending"] == ["1"]
    assert req.get_header("Authorization", "").startswith("Basic ")
    assert req.get_header("User-agent") == DEFAULT_USER_AGENT


def test_fetch_simplefin_error_paths_and_circuit_breaker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    state_dir = _make_private_dir(tmp_path)
    access_url = _fake_access_url()

    guard_429 = RollingQuotaGuard(state_dir / "q429.json", cap=5)
    opener_429 = _FakeOpener([_http_error("https://bridge.northwind.example/accounts", 429)])
    with pytest.raises(RateLimitCircuitOpenError):
        fetch_simplefin(access_url, guard_429, opener=opener_429)  # type: ignore[arg-type]
    assert guard_429.status()[2] is True
    assert guard_429.status()[3] == "HTTP_429"

    guard_soft_rl = RollingQuotaGuard(state_dir / "qsoft.json", cap=5)
    opener_soft_rl = _FakeOpener([b'{"accounts": [], "errors": ["Quota exceeded today"]}'])
    fetch_simplefin(access_url, guard_soft_rl, opener=opener_soft_rl)  # type: ignore[arg-type]
    assert guard_soft_rl.status()[2] is True
    assert guard_soft_rl.status()[3] == "UPSTREAM_RATE_LIMIT"

    guard_misc = RollingQuotaGuard(state_dir / "qmisc.json", cap=10)
    opener_402 = _FakeOpener([_http_error("https://bridge.northwind.example/accounts", 402)])
    with pytest.raises(LedgerCombError, match="billing"):
        fetch_simplefin(access_url, guard_misc, opener=opener_402)  # type: ignore[arg-type]

    opener_500 = _FakeOpener([_http_error("https://bridge.northwind.example/accounts", 500)])
    with pytest.raises(LedgerCombError, match="500"):
        fetch_simplefin(access_url, guard_misc, opener=opener_500)  # type: ignore[arg-type]

    opener_net = _FakeOpener([urllib.error.URLError("timeout")])
    with pytest.raises(LedgerCombError, match="timeout"):
        fetch_simplefin(access_url, guard_misc, opener=opener_net)  # type: ignore[arg-type]

    bad_url_file = state_dir / "bad_url"
    bad_url_file.write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigurationError):
        fetch_simplefin(bad_url_file, guard_misc)

    with pytest.raises(ConfigurationError):
        fetch_simplefin(access_url, guard_misc, days=0)
    with pytest.raises(ConfigurationError):
        fetch_simplefin(access_url, guard_misc, start_date=200, end_date=100)
    with pytest.raises(ConfigurationError):
        fetch_simplefin(access_url, guard_misc, end_date=-1)

    exhausted = RollingQuotaGuard(state_dir / "q1.json", cap=1)
    exhausted.reserve_slot()
    with pytest.raises(QuotaExceededError):
        fetch_simplefin(
            access_url,
            exhausted,
            opener=_FakeOpener([b'{"accounts": []}']),  # type: ignore[arg-type]
        )


def test_fetch_backfill_chunks_contiguous_and_capped(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    state_dir = _make_private_dir(tmp_path)
    guard = RollingQuotaGuard(state_dir / "qbackfill.json", cap=5)
    access_url = _fake_access_url()
    opener = _FakeOpener([b'{"accounts": []}' for _ in range(3)])

    results = fetch_backfill_chunks(
        access_url,
        guard,
        chunks=3,
        chunk_days=45,
        end_timestamp=1700000000,
        opener=opener,  # type: ignore[arg-type]
    )

    assert len(results) == 3
    assert guard.status()[0] == 3
    ranges: list[tuple[int, int]] = []
    for req in opener.requests:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)
        ranges.append((int(qs["start-date"][0]), int(qs["end-date"][0])))
    assert ranges[0][1] == 1700000000
    assert ranges[1][1] == ranges[0][0] - 1
    assert ranges[2][1] == ranges[1][0] - 1

    with pytest.raises(ConfigurationError):
        fetch_backfill_chunks(access_url, guard, chunks=4)
    with pytest.raises(ConfigurationError):
        fetch_backfill_chunks(access_url, guard, chunks=0)
    with pytest.raises(ConfigurationError):
        fetch_backfill_chunks(access_url, guard, chunk_days=0)


def test_simplefin_connector_protocol_offline_and_live(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    snap = tmp_path / "snap.json"
    snap.write_text('{"accounts": []}', encoding="utf-8")
    offline = SimpleFINConnector(snapshot_path=snap)
    assert isinstance(offline, SourceConnector)
    assert offline.name == "simplefin"
    assert offline.fetch().accounts == ()

    state_dir = _make_private_dir(tmp_path)
    guard = RollingQuotaGuard(state_dir / "qconn.json", cap=5)
    opener = _FakeOpener([b'{"accounts": []}'])
    live = SimpleFINConnector(
        access_url=_fake_access_url(),
        quota_guard=guard,
        opener=opener,  # type: ignore[arg-type]
        tz_name="UTC",
    )
    assert live.fetch().accounts == ()

    with pytest.raises(ConfigurationError):
        SimpleFINConnector()
    with pytest.raises(ConfigurationError):
        SimpleFINConnector(
            snapshot_path=snap,
            access_url=_fake_access_url(),
            quota_guard=guard,
        )


def test_claim_setup_token_blocks_symlink_and_dir_dest_before_http(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    claim_url = "https://bridge.northwind.example/claim/" + "tok" + "-dest"
    token = base64.b64encode(claim_url.encode("utf-8")).decode("ascii")
    opener = _FakeOpener([_fake_access_url().encode("utf-8")])
    state_dir = _make_private_dir(tmp_path)

    target = tmp_path / "real_target"
    target.write_text("x", encoding="utf-8")
    symlink_dest = state_dir / "link_url"
    symlink_dest.symlink_to(target)
    with pytest.raises(ConfigurationError, match="symlink"):
        claim_setup_token(token, symlink_dest, opener=opener)  # type: ignore[arg-type]
    assert opener.requests == []

    dir_dest = state_dir / "dir_url"
    dir_dest.mkdir(mode=0o700)
    with pytest.raises(ConfigurationError, match="regular file"):
        claim_setup_token(token, dir_dest, opener=opener)  # type: ignore[arg-type]
    assert opener.requests == []


def test_epoch_bounds_and_access_url_hardening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _public_dns_patch(monkeypatch)
    for bad_ts in (Decimal("1e9999999"), Decimal("1e-9999999"), 10**5000, -1, -100):
        with pytest.raises(MalformedImportError):
            parse_simplefin_payload(
                {
                    "accounts": [
                        {
                            "id": "A",
                            "currency": "USD",
                            "balance": "1",
                            "balance-date": bad_ts,
                        }
                    ]
                }
            )

    # balance-date == 0 is treated as None, matching posted == 0
    ds_zero = parse_simplefin_payload(
        {
            "accounts": [
                {
                    "id": "A",
                    "currency": "USD",
                    "balance": "10.00",
                    "balance-date": 0,
                    "transactions": [
                        {
                            "id": "T-PEND",
                            "posted": 1700000000,
                            "pending": "true",
                            "amount": "-2.00",
                        },
                        {
                            "id": "T-POST",
                            "posted": 1700000000,
                            "pending": 0,
                            "amount": "-3.00",
                        },
                    ],
                }
            ]
        }
    )
    assert ds_zero.accounts[0].balance_date is None
    tx_map = {t.tx_id: t for t in ds_zero.transactions}
    assert tx_map["T-PEND"].status == "pending"
    assert tx_map["T-POST"].status == "posted"

    with pytest.raises(MalformedImportError, match="pending"):
        parse_simplefin_payload(
            {
                "accounts": [
                    {
                        "id": "A",
                        "currency": "USD",
                        "balance": "1",
                        "transactions": [
                            {"id": "T1", "posted": 1700000000, "pending": "maybe", "amount": "1"}
                        ],
                    }
                ]
            }
        )

    state_dir = _make_private_dir(tmp_path)
    guard = RollingQuotaGuard(state_dir / "qharden.json", cap=5)
    with pytest.raises(LedgerCombError, match="query or fragment"):
        fetch_simplefin(_fake_access_url() + "?extra=1", guard)
    with pytest.raises(LedgerCombError, match="query or fragment"):
        fetch_simplefin(_fake_access_url() + "#frag", guard)

    opener = _FakeOpener([b'{"accounts": []}'])
    user = "usr" + "-slash"
    pw = "key" + "-slash"
    fetch_simplefin(
        f"https://{user}:{pw}@bridge.northwind.example//simplefin///accounts/",
        guard,
        opener=opener,  # type: ignore[arg-type]
    )
    assert urllib.parse.urlsplit(opener.requests[0].full_url).path == "/simplefin/accounts"


def test_error_dict_secret_stripping_cap_truncation_and_429_word_boundary() -> None:
    assert has_rate_limit_error({"errors": ["Account *4290 failed"]}) is False
    assert has_rate_limit_error({"errors": ["HTTP 429 from upstream"]}) is True
    assert has_rate_limit_error({"errlist": [{"msg": "rate_limited retry later"}]}) is True
    assert has_rate_limit_error({"errlist": [{"msg": "quota reached"}]}) is True
    assert has_rate_limit_error({"errors": ["quota note unrelated"]}) is False

    secret_val = "sfin" + "-priv-" + "xyz"
    payload: dict[str, Any] = {
        "errors": [f"msg-{i}-" + ("x" * 600) for i in range(150)],
        "errlist": [
            {
                "code": "E_BANK",
                "conn_id": "conn-1",
                "msg": "Sync issue",
                "api_key": secret_val,
                "token": secret_val,
            }
        ],
        "accounts": [],
    }
    assert has_rate_limit_error(payload) is False
    ds = parse_simplefin_payload(payload)
    # 100 from errors + 1 from errlist
    assert len(ds.warnings) == 101
    assert all(len(w.detail) <= 512 for w in ds.warnings)
    assert all(secret_val not in w.detail for w in ds.warnings)
