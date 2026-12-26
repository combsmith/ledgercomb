"""Tests for Ring 1 experimental Plaid /transactions/sync connector."""

from __future__ import annotations

import io
import json
import sys
import urllib.error
import urllib.request
from collections.abc import Mapping
from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from ledgercomb.connectors import PlaidConnector, PlaidSyncResult, sync_plaid_transactions
from ledgercomb.connectors.plaid_connector import make_plaid_https_transport
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerCombError,
    MalformedImportError,
)
from ledgercomb.protocols import SourceConnector


def _fake_tok() -> str:
    return "tok" + "-plaid-demo"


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


def _public_dns_patch(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_addrinfo(
        host: str, port: int, type: int = 0
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        del host, type
        return [(2, 1, 6, "", ("93.184.216.34", port))]  # NOSONAR(S1313) test fixture IP

    monkeypatch.setattr("socket.getaddrinfo", _fake_addrinfo)


def test_zero_top_level_plaid_import() -> None:
    assert "plaid" not in sys.modules


def test_sync_plaid_pagination_sign_inversion_modified_and_removed() -> None:
    pages: list[Mapping[str, Any]] = [
        {
            "accounts": [
                {
                    "account_id": "ACC-1",
                    "name": "Northwind Checking",
                    "subtype": "checking",
                    "balances": {
                        "current": Decimal("1200.50"),
                        "available": Decimal("1150.00"),
                        "iso_currency_code": "USD",
                    },
                },
                {
                    "account_id": "ACC-2",
                    "name": "Pending Balance Acct",
                    "type": "depository",
                    "balances": {
                        "current": None,
                        "unofficial_currency_code": "USD",
                    },
                },
            ],
            "added": [
                {
                    "transaction_id": "TX-OUT",
                    "account_id": "ACC-1",
                    "amount": Decimal("42.50"),
                    "iso_currency_code": "USD",
                    "date": "2026-11-01",
                    "authorized_date": "2026-10-31",
                    "name": "CONTOSO MARKET #1",
                    "merchant_name": "Contoso Market",
                    "pending": False,
                    "pending_transaction_id": "TX-PEND-OLD",
                },
                {
                    "transaction_id": "TX-ZERO",
                    "account_id": "ACC-1",
                    "amount": Decimal("0.00"),
                    "iso_currency_code": "USD",
                    "date": "2026-11-01",
                    "name": "Zero Entry",
                    "pending": False,
                },
                {
                    "transaction_id": "TX-PEND-DROP",
                    "account_id": "ACC-1",
                    "amount": Decimal("15.00"),
                    "iso_currency_code": "USD",
                    "date": "2026-11-02",
                    "name": "Fabrikam Hold",
                    "pending": True,
                },
            ],
            "modified": [],
            "removed": [],
            "next_cursor": "cur-2",
            "has_more": True,
        },
        {
            "accounts": [],
            "added": [],
            "modified": [
                {
                    "transaction_id": "TX-OUT",
                    "account_id": "ACC-1",
                    "amount": Decimal("45.00"),
                    "iso_currency_code": "USD",
                    "date": "2026-11-02",
                    "name": "Contoso Market Final",
                    "pending": False,
                    "pending_transaction_id": "TX-PEND-OLD",
                },
            ],
            "removed": [
                {"transaction_id": "TX-PEND-DROP"},
                {"transaction_id": "TX-PRIOR-SETTLED"},
                "TX-PRIOR-SETTLED",
            ],
            "next_cursor": "cur-3",
            "has_more": False,
        },
    ]
    seen_cursors: list[str | None] = []

    def _transport(token: str, cursor: str | None) -> Mapping[str, Any]:
        assert token == _fake_tok()
        seen_cursors.append(cursor)
        return pages.pop(0)

    res = sync_plaid_transactions(
        _fake_tok(),
        _transport,
        cursor="cur-1",
        conn_id="plaid-nw",
        institution="Northwind Bank",
    )

    assert isinstance(res, PlaidSyncResult)
    assert seen_cursors == ["cur-1", "cur-2"]
    assert res.next_cursor == "cur-3"
    assert res.removed_pending_tx_ids == ("TX-PEND-DROP",)
    assert res.removed_settled_tx_ids == ("TX-PRIOR-SETTLED",)

    tx_map = {t.tx_id: t for t in res.dataset.transactions}
    assert set(tx_map.keys()) == {"TX-OUT", "TX-ZERO"}
    assert tx_map["TX-OUT"].amount == Decimal("-45.00")
    assert tx_map["TX-OUT"].posted_date == date(2026, 11, 2)
    assert tx_map["TX-OUT"].pending_ref == "TX-PEND-OLD"
    assert tx_map["TX-ZERO"].amount == Decimal("0.00")
    assert len(res.dataset.snapshots) == 1
    assert res.dataset.snapshots[0].balance == Decimal("1200.50")
    assert len(res.dataset.warnings) == 1
    assert res.dataset.warnings[0].code == "PLAID_SETTLED_TX_REMOVED_REVIEW"


def test_sync_plaid_mutation_restart_and_exhaustion() -> None:
    calls: list[str | None] = []
    responses: list[Mapping[str, Any]] = [
        {
            "accounts": [],
            "added": [
                {
                    "transaction_id": "STALE-TX",
                    "account_id": "A1",
                    "amount": "1.00",
                    "iso_currency_code": "USD",
                    "date": "2026-11-01",
                    "name": "Stale",
                    "pending": False,
                }
            ],
            "modified": [],
            "removed": [],
            "next_cursor": "mid-cur",
            "has_more": True,
        },
        {"error_code": "TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION"},
        {
            "accounts": [],
            "added": [
                {
                    "transaction_id": "FRESH-TX",
                    "account_id": "A1",
                    "amount": "-20.00",
                    "iso_currency_code": "USD",
                    "date": "2026-11-02",
                    "name": "Refund",
                    "pending": False,
                }
            ],
            "modified": [],
            "removed": [],
            "next_cursor": "final-cur",
            "has_more": False,
        },
    ]

    def _transport(_token: str, cursor: str | None) -> Mapping[str, Any]:
        calls.append(cursor)
        return responses.pop(0)

    res = sync_plaid_transactions(_fake_tok(), _transport, cursor="start-cur")
    assert calls == ["start-cur", "mid-cur", "start-cur"]
    assert [t.tx_id for t in res.dataset.transactions] == ["FRESH-TX"]
    assert res.dataset.transactions[0].amount == Decimal("20.00")

    def _always_mutate(_token: str, _cursor: str | None) -> Mapping[str, Any]:
        return {"error_code": "TRANSACTIONS_SYNC_MUTATION_DURING_PAGINATION"}

    with pytest.raises(LedgerCombError, match="restarts"):
        sync_plaid_transactions(
            _fake_tok(),
            _always_mutate,
            max_pagination_restarts=1,
        )


def test_sync_plaid_login_required_other_errors_and_max_pages() -> None:
    res = sync_plaid_transactions(
        _fake_tok(),
        lambda _t, _c: {"error_code": "ITEM_LOGIN_REQUIRED"},
        cursor="keep-cur",
    )
    assert res.next_cursor == "keep-cur"
    assert res.dataset.connections[0].status == "degraded"
    assert res.dataset.connections[0].error_codes == ("PLAID_LOGIN_REQUIRED",)
    assert res.dataset.warnings[0].code == "PLAID_LOGIN_REQUIRED"

    tok = _fake_tok()
    with pytest.raises(LedgerCombError) as exc_info:
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {"error_code": "INTERNAL_ERR", "error_message": f"bad {tok}"},
        )
    assert tok not in str(exc_info.value)

    counter = 0

    def _advancing(_t: str, _c: str | None) -> Mapping[str, Any]:
        nonlocal counter
        counter += 1
        return {
            "accounts": [],
            "added": [],
            "modified": [],
            "removed": [],
            "next_cursor": f"cur-{counter}",
            "has_more": True,
        }

    with pytest.raises(InputLimitError):
        sync_plaid_transactions(tok, _advancing, max_pages=2)

    with pytest.raises(LedgerCombError, match="repeating"):
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {
                "accounts": [],
                "added": [],
                "modified": [],
                "removed": [],
                "next_cursor": "same-cur",
                "has_more": True,
            },
            cursor="same-cur",
        )

    with pytest.raises(LedgerCombError, match="repeating"):
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {"next_cursor": "", "has_more": True},
        )

    ctrl_res = sync_plaid_transactions(
        tok,
        lambda _t, _c: {
            "removed": [{"transaction_id": "TX\x1b[31m-BAD"}],
            "next_cursor": "c-done",
            "has_more": False,
        },
        as_of_fallback=date(2026, 12, 1),
    )
    assert "\x1b" not in ctrl_res.dataset.warnings[0].detail


def test_sync_plaid_validation_errors() -> None:
    tok = _fake_tok()
    ok_page: dict[str, Any] = {"next_cursor": "c1", "has_more": False}
    with pytest.raises(ConfigurationError):
        sync_plaid_transactions("", lambda _t, _c: ok_page)
    with pytest.raises(ConfigurationError):
        sync_plaid_transactions(tok, lambda _t, _c: ok_page, max_pages=0)
    with pytest.raises(ConfigurationError):
        sync_plaid_transactions(tok, lambda _t, _c: ok_page, max_pagination_restarts=-1)
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: "bad")  # type: ignore[arg-type,return-value]
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"added": "bad", "next_cursor": "c"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"accounts": ["bad"], "next_cursor": "c"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"accounts": [{}], "next_cursor": "c"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"removed": [123], "next_cursor": "c"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"removed": [{}], "next_cursor": "c"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"has_more": False})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(tok, lambda _t, _c: {"next_cursor": "c", "has_more": "yes"})
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {
                "next_cursor": "c",
                "added": [
                    {
                        "transaction_id": "T1",
                        "account_id": "A1",
                        "amount": "1",
                        "date": "2026-11-01",
                    }
                ],
            },
        )
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {
                "next_cursor": "c",
                "added": [
                    {
                        "transaction_id": "T1",
                        "account_id": "A1",
                        "amount": "1",
                        "iso_currency_code": "USD",
                        "date": "bad-date",
                    }
                ],
            },
        )
    with pytest.raises(MalformedImportError):
        sync_plaid_transactions(
            tok,
            lambda _t, _c: {
                "next_cursor": "c",
                "added": [
                    {
                        "transaction_id": "T1",
                        "account_id": "A1",
                        "amount": "1",
                        "iso_currency_code": "USD",
                        "date": "2026-11-01",
                        "pending": "nope",
                    }
                ],
            },
        )


def test_make_plaid_https_transport_and_connector(monkeypatch: pytest.MonkeyPatch) -> None:
    _public_dns_patch(monkeypatch)
    cid = "cid" + "-demo"
    sec = "sec" + "-demo"
    tok = _fake_tok()

    with pytest.raises(ConfigurationError):
        make_plaid_https_transport("", sec)
    with pytest.raises(ConfigurationError):
        make_plaid_https_transport(cid, "")
    with pytest.raises(ConfigurationError):
        make_plaid_https_transport(cid, sec, environment="invalid")

    body = json.dumps({"accounts": [], "added": [], "next_cursor": "c2", "has_more": False}).encode(
        "utf-8"
    )
    http_400_body = json.dumps(
        {"error_code": "ITEM_LOGIN_REQUIRED", "error_message": f"bad {sec}"}
    ).encode("utf-8")
    err_400 = urllib.error.HTTPError(
        "https://sandbox.plaid.com/transactions/sync",
        400,
        "Bad Request",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(http_400_body),
    )
    err_500 = urllib.error.HTTPError(
        "https://sandbox.plaid.com/transactions/sync",
        500,
        "Server Error",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(b"not-json"),
    )
    opener = _FakeOpener([body, err_400, err_500, urllib.error.URLError(f"boom {cid}")])
    transport = make_plaid_https_transport(
        cid,
        sec,
        environment="sandbox",
        opener=opener,  # type: ignore[arg-type]
    )

    connector = PlaidConnector(tok, transport, cursor="c1")
    assert isinstance(connector, SourceConnector)
    assert connector.name == "plaid"
    ds = connector.fetch()
    assert ds.transactions == ()
    assert connector.last_result is not None
    assert connector.last_result.next_cursor == "c2"

    err_resp = transport(tok, "c2")
    assert err_resp["error_code"] == "ITEM_LOGIN_REQUIRED"
    assert sec not in str(err_resp["error_message"])

    with pytest.raises(LedgerCombError, match="500"):
        transport(tok, "c2")

    with pytest.raises(LedgerCombError) as net_exc:
        transport(tok, "c2")
    assert cid not in str(net_exc.value)

    class _HtmlResponse(_FakeResponse):
        headers = {"Content-Type": "text/html; charset=utf-8"}

    class _HtmlOpener:
        def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _HtmlResponse:
            del req, timeout
            return _HtmlResponse(b"<html>bad</html>")

    html_transport = make_plaid_https_transport(
        cid,
        sec,
        environment="sandbox",
        opener=_HtmlOpener(),  # type: ignore[arg-type]
    )
    with pytest.raises(LedgerCombError, match="Content-Type"):
        html_transport(tok, "c1")

    err_code_leak = urllib.error.HTTPError(
        "https://sandbox.plaid.com/transactions/sync",
        400,
        "Bad Request",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(
            json.dumps({"error_code": f"ERR_{sec}_{tok}", "error_message": "oops"}).encode("utf-8")
        ),
    )
    leak_transport = make_plaid_https_transport(
        cid,
        sec,
        environment="sandbox",
        opener=_FakeOpener([err_code_leak]),  # type: ignore[arg-type]
    )
    scrubbed = leak_transport(tok, "c1")
    assert sec not in str(scrubbed["error_code"])
    assert tok not in str(scrubbed["error_code"])


def test_plaid_prior_pending_removed_on_second_sync() -> None:
    tok = _fake_tok()
    pages: list[Mapping[str, Any]] = [
        {
            "accounts": [],
            "added": [
                {
                    "transaction_id": "TX-PEND-1",
                    "account_id": "ACC-1",
                    "amount": Decimal("18.00"),
                    "iso_currency_code": "USD",
                    "date": "2026-12-01",
                    "name": "Northwind Cafe",
                    "pending": True,
                }
            ],
            "modified": [],
            "removed": [],
            "next_cursor": "cur-run1",
            "has_more": False,
        },
        {
            "accounts": [],
            "added": [],
            "modified": [],
            "removed": [{"transaction_id": "TX-PEND-1"}],
            "next_cursor": "cur-run2",
            "has_more": False,
        },
    ]

    connector = PlaidConnector(tok, lambda _t, _c: pages.pop(0), conn_id="plaid-nw")
    ds1 = connector.fetch()
    assert [t.tx_id for t in ds1.transactions] == ["TX-PEND-1"]
    assert ds1.transactions[0].status == "pending"

    ds2 = connector.fetch()
    assert connector.last_result is not None
    assert connector.last_result.removed_pending_tx_ids == ("TX-PEND-1",)
    assert connector.last_result.removed_settled_tx_ids == ()
    assert ds2.warnings == ()

    # Explicit prior_pending_tx_ids also suppresses settled-removal warning in direct calls.
    direct = sync_plaid_transactions(
        tok,
        lambda _t, _c: {
            "removed": [{"transaction_id": "TX-OLD-PEND"}, {"transaction_id": "TX-UNKNOWN"}],
            "next_cursor": "cur-3",
            "has_more": False,
        },
        prior_pending_tx_ids=("TX-OLD-PEND",),
    )
    assert direct.removed_pending_tx_ids == ("TX-OLD-PEND",)
    assert direct.removed_settled_tx_ids == ("TX-UNKNOWN",)
    assert len(direct.dataset.warnings) == 1
    assert direct.dataset.warnings[0].code == "PLAID_SETTLED_TX_REMOVED_REVIEW"
