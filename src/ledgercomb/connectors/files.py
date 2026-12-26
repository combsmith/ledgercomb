"""Offline CSV, CSV lot-overlay, and OFX/QFX (1.x SGML & 2.x XML) importers."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import re
import xml.parsers.expat as expat
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import ROUND_HALF_UP, Decimal, DivisionByZero, InvalidOperation, Overflow, localcontext
from pathlib import Path
from typing import NoReturn

from ledgercomb._safe_io import read_bounded_bytes
from ledgercomb.exceptions import ConfigurationError, MalformedImportError
from ledgercomb.models import (
    BalanceMode,
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
    TxStatus,
    VerifiedLotInput,
)
from ledgercomb.normalizer import (
    NormalizerConfig,
    compute_account_total,
    normalize_holding,
    parse_decimal_strict,
    should_quarantine_empty_holdings,
)
from ledgercomb.sanitizers import clean_text, validate_currency

_ZERO = Decimal("0.00")
_DECIMAL_PREC = 38
_PER_UNIT_COST_SCALES: tuple[int, ...] = (6, 8, 10, 12, 16, 20, 24)
_OFX_MAX_NODES = 50_000
_OFX_MAX_DEPTH = 32

_THOUSANDS_GROUP_RE = re.compile(r"^[+-]?\d{1,3}(?:,\d{3})+(?:\.\d+)?$", re.ASCII)
_DTD_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY|ATTLIST|ELEMENT)\b", re.IGNORECASE)
_OFX_TAG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$", re.ASCII)
_OFX_DATE_RE = re.compile(r"^(\d{8})", re.ASCII)
_OFX_XML_PI_RE = re.compile(r"^\s*<\?(?:xml|OFX)\b", re.IGNORECASE)
_OFX_START_RE = re.compile(r"<OFX\s*>", re.IGNORECASE)
_OFX_HEADER_RE = re.compile(r"OFXHEADER\s*:", re.IGNORECASE)
_OFX_V2_HEADER_RE = re.compile(r"(?:^|[\r\n])\s*VERSION\s*:\s*2\d{2}\b", re.IGNORECASE)
_OFX_CP1252_RE = re.compile(r"(?:CHARSET\s*:\s*1252|ENCODING\s*:\s*USASCII)", re.IGNORECASE)

_INV_TX_CONTAINERS: frozenset[str] = frozenset(
    {
        "BUYSTOCK",
        "BUYMF",
        "BUYOTHER",
        "BUYDEBT",
        "SELLSTOCK",
        "SELLMF",
        "SELLOTHER",
        "SELLDEBT",
        "INCOME",
        "REINVEST",
    }
)
_INV_POS_CONTAINERS: tuple[str, ...] = ("POSMF", "POSSTOCK", "POSOTHER", "POSDEBT", "POSOPT")
_SEC_INFO_CONTAINERS: tuple[str, ...] = ("MFINFO", "STOCKINFO", "OPTINFO", "DEBTINFO", "OTHERINFO")
_OFX_LEAF_TAGS: frozenset[str] = frozenset(
    {
        "ACCTID",
        "ACCTKEY",
        "ACCTTYPE",
        "AVAILCASH",
        "BALAMT",
        "BANKID",
        "BRANCHID",
        "BROKERID",
        "BUYINGPOWER",
        "CHECKNUM",
        "CODE",
        "CURDEF",
        "CURRATE",
        "CURSYM",
        "DTASOF",
        "DTAVAIL",
        "DTEND",
        "DTPOSTED",
        "DTPRICEASOF",
        "DTSERVER",
        "DTSETTLE",
        "DTSTART",
        "DTTRADE",
        "DTUSER",
        "FID",
        "FITID",
        "HELDINACCT",
        "LANGUAGE",
        "MARGINBALANCE",
        "MEMO",
        "MESSAGE",
        "MKTVAL",
        "NAME",
        "ORG",
        "PAYEEID",
        "POSTYPE",
        "REFNUM",
        "SECNAME",
        "SEVERITY",
        "SHORTBALANCE",
        "SIC",
        "SUBACCTFUND",
        "SUBACCTSEC",
        "TICKER",
        "TOTAL",
        "TRNAMT",
        "TRNTYPE",
        "TRNUID",
        "UNIQUEID",
        "UNIQUEIDTYPE",
        "UNITPRICE",
        "UNITS",
    }
)
_STATUS_POSTED_VALUES: frozenset[str] = frozenset({"posted", "cleared", "settled"})


@dataclass(frozen=True, slots=True)
class CsvPreset:
    """Column mapping and parsing rules for a CSV transaction statement."""

    date_col: str
    payee_col: str
    amount_col: str | None = None
    memo_col: str | None = None
    debit_col: str | None = None
    credit_col: str | None = None
    currency_col: str | None = None
    tx_id_col: str | None = None
    status_col: str | None = None
    date_format: str = "%Y-%m-%d"
    invert_amount: bool = False
    allow_thousands_sep: bool = False
    default_currency: str = "USD"
    account_id: str = "csv-account"
    conn_id: str = "csv"
    institution: str = "CSV Import"
    account_name: str = "CSV Account"
    account_type: str = "checking"


CSV_PRESETS: dict[str, CsvPreset] = {
    "generic": CsvPreset(
        date_col="Date",
        payee_col="Payee",
        amount_col="Amount",
        memo_col="Memo",
        currency_col="Currency",
        tx_id_col="ID",
        status_col="Status",
    ),
    "credit_card_inverted": CsvPreset(
        date_col="Date",
        payee_col="Description",
        amount_col="Amount",
        memo_col="Memo",
        invert_amount=True,
        account_type="credit",
    ),
    "split_debit_credit": CsvPreset(
        date_col="Date",
        payee_col="Description",
        debit_col="Debit",
        credit_col="Credit",
        memo_col="Memo",
    ),
}


def _validate_currency_or_raise(raw: str, *, context: str) -> str:
    try:
        return validate_currency(raw)
    except ValueError as exc:
        raise MalformedImportError(f"{context}: invalid currency code {raw!r}") from exc


def _resolve_csv_preset(preset: CsvPreset | str) -> CsvPreset:
    if isinstance(preset, str):
        if preset not in CSV_PRESETS:
            raise ConfigurationError(f"Unknown CSV preset: {preset!r}")
        resolved = CSV_PRESETS[preset]
    else:
        resolved = preset
    has_amount = resolved.amount_col is not None
    has_split = resolved.debit_col is not None or resolved.credit_col is not None
    if has_amount == has_split:
        raise ConfigurationError(
            "CsvPreset must configure either amount_col or debit_col/credit_col, not both/neither"
        )
    if has_split and (resolved.debit_col is None or resolved.credit_col is None):
        raise ConfigurationError("CsvPreset split mode requires both debit_col and credit_col")
    return resolved


def _parse_csv_amount(
    raw: str,
    *,
    allow_thousands_sep: bool,
    field_name: str,
    line_no: int,
) -> Decimal:
    text = raw.strip()
    if not text:
        raise MalformedImportError(f"Line {line_no}: {field_name} is empty")
    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
        if not text or text.startswith(("+", "-")):
            raise MalformedImportError(f"Line {line_no}: invalid parenthesized {field_name}")
    if "," in text:
        if not allow_thousands_sep:
            raise MalformedImportError(
                f"Line {line_no}: {field_name} contains locale comma separator"
            )
        if not _THOUSANDS_GROUP_RE.fullmatch(text):
            raise MalformedImportError(
                f"Line {line_no}: {field_name} has malformed thousands grouping"
            )
        text = text.replace(",", "")
    try:
        parsed = parse_decimal_strict(text, field=field_name)
    except MalformedImportError as exc:
        raise MalformedImportError(f"Line {line_no}: {exc}") from exc
    if parsed is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError(f"Line {line_no}: {field_name} is required")
    return -parsed if negative else parsed


def _canonical_amount_str(amount: Decimal) -> str:
    if amount == 0:
        return "0"
    with localcontext() as ctx:
        ctx.prec = _DECIMAL_PREC
        return format(amount.normalize(), "f")


def _derive_exact_per_unit_cost(
    cost_basis: Decimal,
    shares: Decimal,
    *,
    line_no: int,
) -> Decimal:
    if cost_basis <= 0:
        raise MalformedImportError(f"Line {line_no}: cost_basis must be positive")
    with localcontext() as ctx:
        ctx.prec = _DECIMAL_PREC
        try:
            target_total = cost_basis.quantize(_ZERO, rounding=ROUND_HALF_UP)
            raw_unit = cost_basis / shares
            for scale in _PER_UNIT_COST_SCALES:
                quantum = Decimal(1).scaleb(-scale)
                candidate = raw_unit.quantize(quantum, rounding=ROUND_HALF_UP)
                rounded = (shares * candidate).quantize(_ZERO, rounding=ROUND_HALF_UP)
                if candidate > 0 and rounded == target_total:
                    return candidate
        except (InvalidOperation, DivisionByZero, Overflow) as exc:
            raise MalformedImportError(
                f"Line {line_no}: cost_basis/shares arithmetic overflow"
            ) from exc
    raise MalformedImportError(
        f"Line {line_no}: cannot derive per_unit_cost reproducing cost_basis {target_total}"
    )


def _deterministic_csv_tx_id(base_key: tuple[str, ...], occurrence: int) -> str:
    seed = "\x1f".join((*base_key, str(occurrence)))
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return f"csv-{digest}"


def _read_csv_text(path: Path) -> str:
    raw = read_bounded_bytes(path)
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise MalformedImportError(f"CSV file is not valid UTF-8: {path.name}") from exc


def import_csv_transactions(
    csv_path: Path,
    preset: CsvPreset | str = "generic",
) -> NormalizedDataset:
    """Import a bank or credit-card CSV statement into a ``NormalizedDataset``."""
    spec = _resolve_csv_preset(preset)
    default_currency = _validate_currency_or_raise(
        spec.default_currency,
        context="CsvPreset default_currency",
    )
    text = _read_csv_text(csv_path)
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fieldnames = reader.fieldnames
    if not fieldnames:
        raise MalformedImportError("CSV file is missing header row")
    if len(set(fieldnames)) != len(fieldnames):
        raise MalformedImportError("CSV file contains duplicate header column(s)")
    header_set = set(fieldnames)

    required_cols = [spec.date_col, spec.payee_col]
    if spec.amount_col is not None:
        required_cols.append(spec.amount_col)
    else:
        assert spec.debit_col is not None and spec.credit_col is not None
        required_cols.extend((spec.debit_col, spec.credit_col))
    missing = [col for col in required_cols if col not in header_set]
    if missing:
        raise MalformedImportError(f"CSV file missing required column(s): {', '.join(missing)}")

    transactions: list[CanonicalTransaction] = []
    seen_counts: dict[tuple[str, ...], int] = {}

    for line_no, row in enumerate(reader, start=2):
        if None in row:
            raise MalformedImportError(f"Line {line_no}: unexpected extra column(s)")
        for col in required_cols:
            if row.get(col) is None:
                raise MalformedImportError(f"Line {line_no}: missing value for column {col!r}")

        raw_date = (row[spec.date_col] or "").strip()
        if not raw_date:
            raise MalformedImportError(f"Line {line_no}: empty date value")
        try:
            tx_date = datetime.strptime(raw_date, spec.date_format).date()
        except ValueError as exc:
            raise MalformedImportError(
                f"Line {line_no}: invalid date {raw_date!r} for format {spec.date_format!r}"
            ) from exc

        if spec.amount_col is not None:
            amount = _parse_csv_amount(
                row[spec.amount_col] or "",
                allow_thousands_sep=spec.allow_thousands_sep,
                field_name=spec.amount_col,
                line_no=line_no,
            )
        else:
            assert spec.debit_col is not None and spec.credit_col is not None
            raw_debit = (row[spec.debit_col] or "").strip()
            raw_credit = (row[spec.credit_col] or "").strip()
            if not raw_debit and not raw_credit:
                raise MalformedImportError(
                    f"Line {line_no}: both {spec.debit_col!r} and {spec.credit_col!r} are empty"
                )
            debit = (
                _parse_csv_amount(
                    raw_debit,
                    allow_thousands_sep=spec.allow_thousands_sep,
                    field_name=spec.debit_col,
                    line_no=line_no,
                )
                if raw_debit
                else _ZERO
            )
            credit = (
                _parse_csv_amount(
                    raw_credit,
                    allow_thousands_sep=spec.allow_thousands_sep,
                    field_name=spec.credit_col,
                    line_no=line_no,
                )
                if raw_credit
                else _ZERO
            )
            with localcontext() as ctx:
                ctx.prec = _DECIMAL_PREC
                try:
                    amount = credit - debit
                except (InvalidOperation, Overflow) as exc:
                    raise MalformedImportError(
                        f"Line {line_no}: decimal overflow computing debit/credit net"
                    ) from exc

        if spec.invert_amount and amount != 0:
            amount = -amount

        payee = clean_text(row.get(spec.payee_col))
        memo = (
            clean_text(row.get(spec.memo_col))
            if spec.memo_col and spec.memo_col in header_set
            else ""
        )
        raw_ccy = (
            clean_text(row.get(spec.currency_col))
            if spec.currency_col and spec.currency_col in header_set
            else ""
        )
        currency = (
            _validate_currency_or_raise(raw_ccy, context=f"Line {line_no}")
            if raw_ccy
            else default_currency
        )

        status: TxStatus = "posted"
        if spec.status_col and spec.status_col in header_set:
            raw_status = clean_text(row.get(spec.status_col)).lower()
            if raw_status == "pending":
                status = "pending"
            elif raw_status and raw_status not in _STATUS_POSTED_VALUES:
                raise MalformedImportError(
                    f"Line {line_no}: unsupported transaction status {raw_status!r}"
                )

        explicit_id = (
            clean_text(row.get(spec.tx_id_col))
            if spec.tx_id_col and spec.tx_id_col in header_set
            else ""
        )
        if explicit_id:
            tx_id = explicit_id
        else:
            base_key = (
                spec.conn_id,
                spec.account_id,
                tx_date.isoformat(),
                _canonical_amount_str(amount),
                currency,
                payee,
                memo,
            )
            occ = seen_counts.get(base_key, 0)
            seen_counts[base_key] = occ + 1
            tx_id = _deterministic_csv_tx_id(base_key, occ)

        raw_desc = f"{payee} {memo}".strip() if memo else payee
        transactions.append(
            CanonicalTransaction(
                source="csv",
                conn_id=spec.conn_id,
                tx_id=tx_id,
                account_id=spec.account_id,
                posted_date=None if status == "pending" else tx_date,
                transacted_date=tx_date,
                amount=amount,
                currency=currency,
                status=status,
                payee=payee,
                memo=memo,
                raw_description=raw_desc,
            )
        )

    connection = Connection(source="csv", conn_id=spec.conn_id, institution=spec.institution)
    account = CanonicalAccount(
        source="csv",
        conn_id=spec.conn_id,
        id=spec.account_id,
        name=spec.account_name,
        institution=spec.institution,
        account_type=spec.account_type,
        currency=default_currency,
        balance_mode="cash_only",
        cash_balance=_ZERO,
        total_value=_ZERO,
    )
    return NormalizedDataset(
        connections=(connection,),
        accounts=(account,),
        snapshots=(),
        transactions=tuple(transactions),
        holdings=(),
        warnings=(),
    )


def load_csv_lot_overlay(
    csv_path: Path,
    *,
    default_currency: str = "USD",
    conn_id: str | None = None,
) -> tuple[VerifiedLotInput, ...]:
    """Load verified per-lot cost-basis records from a brokerage CSV overlay."""
    norm_default_ccy = _validate_currency_or_raise(
        default_currency,
        context="default_currency",
    )
    text = _read_csv_text(csv_path)
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fieldnames = reader.fieldnames
    if not fieldnames:
        raise MalformedImportError("CSV lot overlay is missing header row")
    if len(set(fieldnames)) != len(fieldnames):
        raise MalformedImportError("CSV lot overlay contains duplicate header column(s)")
    header_set = set(fieldnames)

    required = [
        col for col in ("account_id", "acquisition_date", "shares") if col not in header_set
    ]
    if required:
        raise MalformedImportError(
            f"CSV lot overlay missing required column(s): {', '.join(required)}"
        )
    if "symbol" not in header_set and "holding_id" not in header_set:
        raise MalformedImportError("CSV lot overlay requires 'symbol' or 'holding_id' column")
    if "per_unit_cost" not in header_set and "cost_basis" not in header_set:
        raise MalformedImportError(
            "CSV lot overlay requires 'per_unit_cost' or 'cost_basis' column"
        )

    lots: list[VerifiedLotInput] = []
    for line_no, row in enumerate(reader, start=2):
        if None in row:
            raise MalformedImportError(f"Line {line_no}: unexpected extra column(s)")
        acct_id = clean_text(row.get("account_id"))
        if not acct_id:
            raise MalformedImportError(f"Line {line_no}: empty account_id")
        ref = clean_text(row.get("holding_id")) or clean_text(row.get("symbol"))
        if not ref:
            raise MalformedImportError(f"Line {line_no}: empty symbol/holding_id")
        raw_date = clean_text(row.get("acquisition_date"))
        try:
            acq_date = date.fromisoformat(raw_date)
        except ValueError as exc:
            raise MalformedImportError(
                f"Line {line_no}: invalid acquisition_date {raw_date!r}"
            ) from exc
        try:
            shares = parse_decimal_strict(row.get("shares"), field="shares")
        except MalformedImportError as exc:
            raise MalformedImportError(f"Line {line_no}: {exc}") from exc
        if shares is None or shares <= 0:
            raise MalformedImportError(f"Line {line_no}: shares must be positive")

        raw_puc = clean_text(row.get("per_unit_cost")) if "per_unit_cost" in header_set else ""
        raw_cb = clean_text(row.get("cost_basis")) if "cost_basis" in header_set else ""
        if raw_puc:
            try:
                per_unit_cost = parse_decimal_strict(raw_puc, field="per_unit_cost")
            except MalformedImportError as exc:
                raise MalformedImportError(f"Line {line_no}: {exc}") from exc
            if per_unit_cost is None:  # pragma: no cover - allow_none defaults to False
                raise MalformedImportError(f"Line {line_no}: per_unit_cost is required")
        elif raw_cb:
            try:
                cost_basis = parse_decimal_strict(raw_cb, field="cost_basis")
            except MalformedImportError as exc:
                raise MalformedImportError(f"Line {line_no}: {exc}") from exc
            if cost_basis is None:  # pragma: no cover - allow_none defaults to False
                raise MalformedImportError(f"Line {line_no}: cost_basis is required")
            per_unit_cost = _derive_exact_per_unit_cost(cost_basis, shares, line_no=line_no)
        else:
            raise MalformedImportError(
                f"Line {line_no}: either per_unit_cost or cost_basis is required"
            )

        raw_ccy = clean_text(row.get("cost_currency")) if "cost_currency" in header_set else ""
        cost_ccy = (
            _validate_currency_or_raise(raw_ccy, context=f"Line {line_no}")
            if raw_ccy
            else norm_default_ccy
        )
        row_conn_id = (
            (clean_text(row.get("conn_id")) or conn_id) if "conn_id" in header_set else conn_id
        )
        try:
            lots.append(
                VerifiedLotInput(
                    account_id=acct_id,
                    holding_id_or_symbol=ref,
                    acquisition_date=acq_date,
                    shares=shares,
                    per_unit_cost=per_unit_cost,
                    cost_currency=cost_ccy,
                    source="csv_lot_overlay",
                    conn_id=row_conn_id,
                )
            )
        except ValueError as exc:
            raise MalformedImportError(f"Line {line_no}: {exc}") from exc
    return tuple(lots)


@dataclass(slots=True)
class _OfxNode:
    tag: str
    text: str = ""
    children: list[_OfxNode] = field(default_factory=list)

    def child(self, tag: str) -> _OfxNode | None:
        target = tag.upper()
        for item in self.children:
            if item.tag == target:
                return item
        return None

    def children_named(self, tag: str) -> list[_OfxNode]:
        target = tag.upper()
        return [item for item in self.children if item.tag == target]

    def child_text(self, tag: str) -> str:
        node = self.child(tag)
        return clean_text(node.text) if node is not None else ""


def _decode_ofx_bytes(raw: bytes, path_name: str) -> str:
    prefix = raw[:2048].decode("latin-1")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        if _OFX_CP1252_RE.search(prefix):
            try:
                return raw.decode("cp1252")
            except UnicodeDecodeError as cp_exc:
                raise MalformedImportError(
                    f"OFX file has invalid CP1252 bytes: {path_name}"
                ) from cp_exc
        raise MalformedImportError(f"OFX file is not valid UTF-8: {path_name}") from exc


def _parse_ofx_xml(text: str) -> _OfxNode:
    parser = expat.ParserCreate("UTF-8")
    stack: list[_OfxNode] = []
    root_node: _OfxNode | None = None
    node_count = 0

    def _refuse_dtd(*_: object) -> NoReturn:
        raise MalformedImportError("XML DTD/entity declarations are forbidden")

    def _on_start(name: str, _attrs: dict[str, str]) -> None:
        nonlocal node_count, root_node
        node_count += 1
        if node_count > _OFX_MAX_NODES:
            raise MalformedImportError(f"OFX node count exceeds {_OFX_MAX_NODES}")
        if len(stack) + 1 > _OFX_MAX_DEPTH:
            raise MalformedImportError(f"OFX nesting depth exceeds {_OFX_MAX_DEPTH}")
        node = _OfxNode(tag=name.upper())
        if stack:
            stack[-1].children.append(node)
        else:
            root_node = node
        stack.append(node)

    def _on_data(chunk: str) -> None:
        if stack:
            stack[-1].text += chunk

    def _on_end(_name: str) -> None:
        if stack:
            node = stack.pop()
            node.text = node.text.strip()

    parser.StartDoctypeDeclHandler = _refuse_dtd
    parser.EntityDeclHandler = _refuse_dtd
    parser.UnparsedEntityDeclHandler = _refuse_dtd
    parser.ExternalEntityRefHandler = _refuse_dtd
    parser.StartElementHandler = _on_start
    parser.CharacterDataHandler = _on_data
    parser.EndElementHandler = _on_end

    try:
        parser.Parse(text, True)
    except expat.ExpatError as exc:
        raise MalformedImportError(f"Malformed OFX XML: {exc}") from exc

    if root_node is None or root_node.tag != "OFX":
        found = root_node.tag if root_node is not None else "none"
        raise MalformedImportError(f"OFX root element must be <OFX>, got <{found}>")
    return root_node


def _parse_ofx_sgml(text: str) -> _OfxNode:
    match = _OFX_START_RE.search(text)
    if match is None:
        raise MalformedImportError("OFX SGML document is missing <OFX> root tag")
    body = text[match.start() :]
    pos = 0
    length = len(body)
    stack: list[_OfxNode] = []
    root: _OfxNode | None = None
    node_count = 0

    while pos < length:
        lt = body.find("<", pos)
        if lt == -1:
            break
        if lt > pos and stack:
            chunk = html.unescape(body[pos:lt]).strip()
            if chunk:
                stack[-1].text = f"{stack[-1].text} {chunk}".strip() if stack[-1].text else chunk
        gt = body.find(">", lt + 1)
        if gt == -1:
            raise MalformedImportError("Unclosed tag in OFX SGML document")
        raw_tag = body[lt + 1 : gt].strip()
        pos = gt + 1
        if not raw_tag:
            raise MalformedImportError("Empty tag in OFX SGML document")
        if raw_tag.startswith("!") or raw_tag.startswith("?"):
            raise MalformedImportError(f"Forbidden directive in OFX SGML: <{raw_tag[:16]}>")
        if raw_tag.startswith("/"):
            close_name = raw_tag[1:].strip().upper()
            if not _OFX_TAG_NAME_RE.fullmatch(close_name):
                raise MalformedImportError(f"Invalid OFX closing tag: </{close_name}>")
            while stack and stack[-1].tag != close_name and not stack[-1].children:
                stack.pop()
            if not stack or stack[-1].tag != close_name:
                raise MalformedImportError(f"Mismatched closing tag </{close_name}> in OFX SGML")
            stack.pop()
            continue

        open_name = raw_tag.upper()
        if not _OFX_TAG_NAME_RE.fullmatch(open_name):
            raise MalformedImportError(f"Invalid OFX opening tag: <{open_name}>")
        if stack and not stack[-1].children and (stack[-1].text or stack[-1].tag in _OFX_LEAF_TAGS):
            stack.pop()

        node_count += 1
        if node_count > _OFX_MAX_NODES:
            raise MalformedImportError(f"OFX node count exceeds {_OFX_MAX_NODES}")
        node = _OfxNode(tag=open_name)
        if stack:
            stack[-1].children.append(node)
        else:
            if root is not None:
                raise MalformedImportError("Multiple root tags in OFX SGML document")
            root = node
        stack.append(node)
        if len(stack) > _OFX_MAX_DEPTH:
            raise MalformedImportError(f"OFX nesting depth exceeds {_OFX_MAX_DEPTH}")

    if stack:
        raise MalformedImportError(f"Unclosed OFX container tag <{stack[-1].tag}>")
    if root is None or root.tag != "OFX":
        raise MalformedImportError("OFX root element must be <OFX>")
    return root


def _parse_ofx_tree(text: str) -> _OfxNode:
    if _DTD_DECL_RE.search(text):
        raise MalformedImportError("XML DTD/entity declarations are forbidden")
    if _OFX_XML_PI_RE.match(text):
        return _parse_ofx_xml(text)
    header_match = _OFX_START_RE.search(text)
    header = text[: header_match.start()] if header_match is not None else ""
    if _OFX_HEADER_RE.search(header) and not _OFX_V2_HEADER_RE.search(header):
        return _parse_ofx_sgml(text)
    if _OFX_V2_HEADER_RE.search(header) and header_match is not None:
        return _parse_ofx_xml(text[header_match.start() :])
    if not header.strip():
        return _parse_ofx_xml(text)
    return _parse_ofx_sgml(text)


def _parse_ofx_date(raw: str, *, field_name: str) -> date:
    cleaned = raw.strip()
    match = _OFX_DATE_RE.match(cleaned)
    if match is None:
        raise MalformedImportError(f"Invalid OFX date for {field_name}: {cleaned!r}")
    ymd = match.group(1)
    try:
        return date(int(ymd[0:4]), int(ymd[4:6]), int(ymd[6:8]))
    except ValueError as exc:
        raise MalformedImportError(f"Invalid calendar date for {field_name}: {cleaned!r}") from exc


def _parse_ofx_stmt_trn(
    node: _OfxNode,
    *,
    conn_id: str,
    acct_id: str,
    default_currency: str,
) -> CanonicalTransaction:
    tx_id = node.child_text("FITID")
    if not tx_id:
        raise MalformedImportError("OFX STMTTRN is missing FITID")
    posted = _parse_ofx_date(node.child_text("DTPOSTED"), field_name="DTPOSTED")
    raw_user_dt = node.child_text("DTUSER")
    transacted = _parse_ofx_date(raw_user_dt, field_name="DTUSER") if raw_user_dt else posted
    amount = parse_decimal_strict(node.child_text("TRNAMT"), field="TRNAMT")
    if amount is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError("OFX STMTTRN is missing TRNAMT")
    ccy_node = node.child("CURRENCY")
    raw_ccy = ccy_node.child_text("CURSYM") if ccy_node is not None else ""
    currency = (
        _validate_currency_or_raise(raw_ccy, context="OFX STMTTRN CURSYM")
        if raw_ccy
        else default_currency
    )
    payee = node.child_text("NAME")
    memo = node.child_text("MEMO")
    raw_desc = f"{payee} {memo}".strip() if memo else payee
    return CanonicalTransaction(
        source="ofx",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=acct_id,
        posted_date=posted,
        transacted_date=transacted,
        amount=amount,
        currency=currency,
        status="posted",
        payee=payee,
        memo=memo,
        raw_description=raw_desc,
    )


def _extract_fi_info(root: _OfxNode) -> tuple[str, str]:
    signon = root.child("SIGNONMSGSRSV1")
    sonrs = signon.child("SONRS") if signon is not None else None
    fi = sonrs.child("FI") if sonrs is not None else None
    if fi is None:
        return "", ""
    return fi.child_text("ORG"), fi.child_text("FID")


def _extract_security_map(root: _OfxNode) -> dict[str, tuple[str, str]]:
    sec_map: dict[str, tuple[str, str]] = {}
    seclist_msg = root.child("SECLISTMSGSRSV1")
    seclist = seclist_msg.child("SECLIST") if seclist_msg is not None else None
    if seclist is None:
        return sec_map
    for container_tag in _SEC_INFO_CONTAINERS:
        for entry in seclist.children_named(container_tag):
            secinfo = entry.child("SECINFO")
            if secinfo is None:
                continue
            secid = secinfo.child("SECID")
            unique_id = secid.child_text("UNIQUEID") if secid is not None else ""
            if not unique_id:
                continue
            sec_map[unique_id] = (secinfo.child_text("TICKER"), secinfo.child_text("SECNAME"))
    return sec_map


def _extract_inv_tx(
    node: _OfxNode,
    *,
    conn_id: str,
    acct_id: str,
    default_currency: str,
    sec_map: dict[str, tuple[str, str]],
) -> CanonicalTransaction | None:
    inner = node.child("INVBUY") or node.child("INVSELL") or node
    invtran = inner.child("INVTRAN")
    if invtran is None:
        return None
    tx_id = invtran.child_text("FITID")
    if not tx_id:
        raise MalformedImportError(f"OFX {node.tag} is missing INVTRAN/FITID")
    raw_trade = invtran.child_text("DTTRADE")
    raw_settle = invtran.child_text("DTSETTLE")
    if not raw_trade and not raw_settle:
        raise MalformedImportError(f"OFX {node.tag} is missing DTTRADE/DTSETTLE")
    trade_date = _parse_ofx_date(raw_trade or raw_settle, field_name="DTTRADE")
    posted_date = _parse_ofx_date(raw_settle, field_name="DTSETTLE") if raw_settle else trade_date

    raw_total = inner.child_text("TOTAL") or node.child_text("TOTAL")
    amount = parse_decimal_strict(raw_total, field="TOTAL")
    if amount is None:  # pragma: no cover - allow_none defaults to False
        raise MalformedImportError(f"OFX {node.tag} is missing TOTAL")

    ccy_node = inner.child("CURRENCY") or node.child("CURRENCY")
    raw_ccy = ccy_node.child_text("CURSYM") if ccy_node is not None else ""
    currency = (
        _validate_currency_or_raise(raw_ccy, context=f"OFX {node.tag} CURSYM")
        if raw_ccy
        else default_currency
    )
    secid = inner.child("SECID") or node.child("SECID")
    unique_id = secid.child_text("UNIQUEID") if secid is not None else ""
    ticker, secname = sec_map.get(unique_id, ("", ""))
    label = ticker or secname or unique_id
    payee = f"{node.tag} {label}".strip()
    memo = invtran.child_text("MEMO")
    raw_desc = f"{payee} {memo}".strip() if memo else payee
    return CanonicalTransaction(
        source="ofx",
        conn_id=conn_id,
        tx_id=tx_id,
        account_id=acct_id,
        posted_date=posted_date,
        transacted_date=trade_date,
        amount=amount,
        currency=currency,
        status="posted",
        payee=payee,
        memo=memo,
        raw_description=raw_desc,
    )


def _process_bank_or_cc_stmt(
    stmt: _OfxNode,
    *,
    is_credit: bool,
    fi_org: str,
    fi_fid: str,
    connections: dict[str, Connection],
    accounts: list[CanonicalAccount],
    snapshots: list[BalanceSnapshot],
    transactions: list[CanonicalTransaction],
) -> None:
    acct_from = stmt.child("CCACCTFROM" if is_credit else "BANKACCTFROM")
    if acct_from is None:
        raise MalformedImportError("OFX statement missing account identifier block")
    acct_id = acct_from.child_text("ACCTID")
    if not acct_id:
        raise MalformedImportError("OFX statement missing ACCTID")
    if is_credit:
        conn_id = fi_fid or "ofx-cc"
        acct_type = "credit"
    else:
        conn_id = acct_from.child_text("BANKID") or fi_fid or "ofx"
        acct_type = (acct_from.child_text("ACCTTYPE") or "checking").lower()
    institution = fi_org or f"OFX {conn_id}"
    connections.setdefault(
        conn_id,
        Connection(source="ofx", conn_id=conn_id, institution=institution),
    )

    currency = _validate_currency_or_raise(
        stmt.child_text("CURDEF"),
        context="OFX CURDEF",
    )
    ledger_bal = stmt.child("LEDGERBAL")
    bal_amt = _ZERO
    bal_date: date | None = None
    if ledger_bal is not None:
        parsed_bal = parse_decimal_strict(ledger_bal.child_text("BALAMT"), field="LEDGERBAL/BALAMT")
        if parsed_bal is not None:
            bal_amt = parsed_bal
        raw_dtasof = ledger_bal.child_text("DTASOF")
        if raw_dtasof:
            bal_date = _parse_ofx_date(raw_dtasof, field_name="LEDGERBAL/DTASOF")
        snapshots.append(
            BalanceSnapshot(
                source="ofx",
                conn_id=conn_id,
                account_id=acct_id,
                as_of_date=bal_date or date.today(),
                balance=bal_amt,
                currency=currency,
                unit_type="cash",
            )
        )

    avail_bal = stmt.child("AVAILBAL")
    avail_amt = (
        parse_decimal_strict(
            avail_bal.child_text("BALAMT") or None,
            field="AVAILBAL/BALAMT",
            allow_none=True,
        )
        if avail_bal is not None
        else None
    )
    accounts.append(
        CanonicalAccount(
            source="ofx",
            conn_id=conn_id,
            id=acct_id,
            name=f"{institution} {acct_id}",
            institution=institution,
            account_type=acct_type,
            currency=currency,
            balance_mode="cash_only",
            cash_balance=bal_amt,
            total_value=bal_amt,
            available_balance=avail_amt,
            balance_date=bal_date,
        )
    )

    tranlist = stmt.child("BANKTRANLIST")
    if tranlist is not None:
        for trn in tranlist.children_named("STMTTRN"):
            transactions.append(
                _parse_ofx_stmt_trn(
                    trn,
                    conn_id=conn_id,
                    acct_id=acct_id,
                    default_currency=currency,
                )
            )


def _process_inv_stmt(
    stmt: _OfxNode,
    *,
    fi_org: str,
    fi_fid: str,
    sec_map: dict[str, tuple[str, str]],
    cfg: NormalizerConfig,
    verified_lots: Sequence[VerifiedLotInput],
    consumed_lot_indices: set[int],
    connections: dict[str, Connection],
    accounts: list[CanonicalAccount],
    snapshots: list[BalanceSnapshot],
    transactions: list[CanonicalTransaction],
    holdings: list[HoldingLot],
    warnings: list[NormalizationWarning],
) -> None:
    acct_from = stmt.child("INVACCTFROM")
    if acct_from is None:
        raise MalformedImportError("OFX INVSTMTRS missing INVACCTFROM")
    acct_id = acct_from.child_text("ACCTID")
    if not acct_id:
        raise MalformedImportError("OFX INVSTMTRS missing ACCTID")
    conn_id = acct_from.child_text("BROKERID") or fi_fid or "ofx-inv"
    institution = fi_org or f"OFX {conn_id}"
    connections.setdefault(
        conn_id,
        Connection(source="ofx", conn_id=conn_id, institution=institution),
    )

    currency = _validate_currency_or_raise(
        stmt.child_text("CURDEF"),
        context="OFX INVSTMTRS CURDEF",
    )
    raw_dtasof = stmt.child_text("DTASOF")
    stmt_date = _parse_ofx_date(raw_dtasof, field_name="INVSTMTRS/DTASOF") if raw_dtasof else None
    as_of = stmt_date or date.today()

    invbal = stmt.child("INVBAL")
    has_avail_cash = False
    cash_raw = _ZERO
    margin_bal: Decimal | None = None
    if invbal is not None:
        raw_avail = invbal.child_text("AVAILCASH")
        if raw_avail:
            parsed_cash = parse_decimal_strict(raw_avail, field="INVBAL/AVAILCASH")
            if parsed_cash is not None:
                cash_raw = parsed_cash
                has_avail_cash = True
        raw_margin = invbal.child_text("MARGINBALANCE")
        if raw_margin:
            margin_bal = parse_decimal_strict(raw_margin, field="INVBAL/MARGINBALANCE")

    acct_holdings: list[HoldingLot] = []
    raw_holdings_count = 0
    poslist = stmt.child("INVPOSLIST")
    if poslist is not None:
        for pos_tag in _INV_POS_CONTAINERS:
            for pos_wrapper in poslist.children_named(pos_tag):
                invpos = pos_wrapper.child("INVPOS")
                if invpos is None:
                    continue
                raw_holdings_count += 1
                secid = invpos.child("SECID")
                unique_id = secid.child_text("UNIQUEID") if secid is not None else ""
                if not unique_id:
                    raise MalformedImportError(f"OFX {pos_tag} missing SECID/UNIQUEID")
                ticker, secname = sec_map.get(unique_id, ("", ""))
                shares_str = invpos.child_text("UNITS")
                mktval_str = invpos.child_text("MKTVAL")
                unitprice_str = invpos.child_text("UNITPRICE")
                mktval_value: Decimal | str | None = mktval_str or None
                if mktval_value is None and shares_str and unitprice_str:
                    shares_dec = parse_decimal_strict(shares_str, field="INVPOS/UNITS")
                    price_dec = parse_decimal_strict(unitprice_str, field="INVPOS/UNITPRICE")
                    if shares_dec is not None and price_dec is not None:
                        with localcontext() as ctx:
                            ctx.prec = _DECIMAL_PREC
                            try:
                                mktval_value = (shares_dec * price_dec).quantize(
                                    _ZERO, rounding=ROUND_HALF_UP
                                )
                            except (InvalidOperation, Overflow) as exc:
                                raise MalformedImportError(
                                    "OFX INVPOS market value overflow"
                                ) from exc
                raw_price_date = invpos.child_text("DTPRICEASOF")
                price_date = (
                    _parse_ofx_date(raw_price_date, field_name="DTPRICEASOF")
                    if raw_price_date
                    else as_of
                )
                raw_holding: dict[str, object] = {
                    "id": unique_id,
                    "symbol": ticker or unique_id,
                    "description": secname,
                    "shares": shares_str,
                    "market_value": mktval_value,
                    "currency": currency,
                }
                norm_lots, hold_warnings = normalize_holding(
                    source="ofx",
                    conn_id=conn_id,
                    account_id=acct_id,
                    raw_holding=raw_holding,
                    as_of_date=price_date,
                    account_currency=currency,
                    config=cfg,
                    verified_lots=verified_lots,
                    consumed_lot_indices=consumed_lot_indices,
                )
                acct_holdings.extend(norm_lots)
                warnings.extend(hold_warnings)

    account_key = f"{conn_id}:{acct_id}"
    account_type = "brokerage"
    quarantined = should_quarantine_empty_holdings(
        account_key=account_key,
        account_type=account_type,
        raw_holdings_count=raw_holdings_count,
        prior_investment_accounts=cfg.prior_investment_accounts,
    )
    if quarantined:
        warnings.append(
            NormalizationWarning(
                code="EMPTY_HOLDINGS_QUARANTINED",
                account_key=account_key,
                detail=(
                    "OFX investment account returned empty holdings; prior positions quarantined"
                ),
            )
        )
    default_mode: BalanceMode = (
        "cash_only" if has_avail_cash or not acct_holdings else "holdings_only"
    )
    balance_mode = (
        cfg.balance_modes.get(account_key) or cfg.balance_modes.get(acct_id) or default_mode
    )
    cash_balance, total_value, total_warnings = compute_account_total(
        cash_raw,
        acct_holdings,
        balance_mode,
        cfg.cash_sweep_keys,
        cfg.discrepancy_epsilon,
        account_key=account_key,
        account_currency=currency,
    )
    warnings.extend(total_warnings)

    accounts.append(
        CanonicalAccount(
            source="ofx",
            conn_id=conn_id,
            id=acct_id,
            name=f"{institution} {acct_id}",
            institution=institution,
            account_type=account_type,
            currency=currency,
            balance_mode=balance_mode,
            cash_balance=cash_balance,
            total_value=total_value,
            available_balance=(
                margin_bal if margin_bal is not None else (cash_raw if has_avail_cash else None)
            ),
            balance_date=stmt_date,
            quarantined_empty_holdings=quarantined,
        )
    )
    holdings.extend(acct_holdings)
    if not quarantined and balance_mode == "cash_only" and has_avail_cash:
        snapshots.append(
            BalanceSnapshot(
                source="ofx",
                conn_id=conn_id,
                account_id=acct_id,
                as_of_date=as_of,
                balance=cash_balance,
                currency=currency,
                unit_type="cash",
            )
        )

    invtranlist = stmt.child("INVTRANLIST")
    if invtranlist is not None:
        for child in invtranlist.children:
            if child.tag == "INVBANKTRAN":
                stmttrn = child.child("STMTTRN")
                if stmttrn is not None:
                    transactions.append(
                        _parse_ofx_stmt_trn(
                            stmttrn,
                            conn_id=conn_id,
                            acct_id=acct_id,
                            default_currency=currency,
                        )
                    )
            elif child.tag in _INV_TX_CONTAINERS:
                tx = _extract_inv_tx(
                    child,
                    conn_id=conn_id,
                    acct_id=acct_id,
                    default_currency=currency,
                    sec_map=sec_map,
                )
                if tx is not None:
                    transactions.append(tx)


def import_ofx_statement(
    ofx_path: Path,
    *,
    config: NormalizerConfig | None = None,
    verified_lots: Sequence[VerifiedLotInput] = (),
) -> NormalizedDataset:
    """Import an OFX/QFX 1.x SGML or 2.x XML statement into a ``NormalizedDataset``."""
    raw_bytes = read_bounded_bytes(ofx_path)
    text = _decode_ofx_bytes(raw_bytes, ofx_path.name)
    root = _parse_ofx_tree(text)

    cfg = config if config is not None else NormalizerConfig()
    fi_org, fi_fid = _extract_fi_info(root)
    sec_map = _extract_security_map(root)

    connections: dict[str, Connection] = {}
    accounts: list[CanonicalAccount] = []
    snapshots: list[BalanceSnapshot] = []
    transactions: list[CanonicalTransaction] = []
    holdings: list[HoldingLot] = []
    warnings: list[NormalizationWarning] = []
    consumed_lot_indices: set[int] = set()

    bank_msg = root.child("BANKMSGSRSV1")
    if bank_msg is not None:
        for trnrs in bank_msg.children_named("STMTTRNRS"):
            stmtrs = trnrs.child("STMTRS")
            if stmtrs is not None:
                _process_bank_or_cc_stmt(
                    stmtrs,
                    is_credit=False,
                    fi_org=fi_org,
                    fi_fid=fi_fid,
                    connections=connections,
                    accounts=accounts,
                    snapshots=snapshots,
                    transactions=transactions,
                )

    cc_msg = root.child("CREDITCARDMSGSRSV1")
    if cc_msg is not None:
        for trnrs in cc_msg.children_named("CCSTMTTRNRS"):
            ccstmtrs = trnrs.child("CCSTMTRS")
            if ccstmtrs is not None:
                _process_bank_or_cc_stmt(
                    ccstmtrs,
                    is_credit=True,
                    fi_org=fi_org,
                    fi_fid=fi_fid,
                    connections=connections,
                    accounts=accounts,
                    snapshots=snapshots,
                    transactions=transactions,
                )

    inv_msg = root.child("INVSTMTMSGSRSV1")
    if inv_msg is not None:
        for trnrs in inv_msg.children_named("INVSTMTTRNRS"):
            invstmtrs = trnrs.child("INVSTMTRS")
            if invstmtrs is not None:
                _process_inv_stmt(
                    invstmtrs,
                    fi_org=fi_org,
                    fi_fid=fi_fid,
                    sec_map=sec_map,
                    cfg=cfg,
                    verified_lots=verified_lots,
                    consumed_lot_indices=consumed_lot_indices,
                    connections=connections,
                    accounts=accounts,
                    snapshots=snapshots,
                    transactions=transactions,
                    holdings=holdings,
                    warnings=warnings,
                )

    return NormalizedDataset(
        connections=tuple(connections.values()),
        accounts=tuple(accounts),
        snapshots=tuple(snapshots),
        transactions=tuple(transactions),
        holdings=tuple(holdings),
        warnings=tuple(warnings),
    )


class FileImportConnector:
    """``SourceConnector`` bundling offline CSV, OFX/QFX, and optional CSV lot-overlay imports."""

    def __init__(
        self,
        *,
        csv_path: Path | None = None,
        csv_preset: CsvPreset | str = "generic",
        ofx_path: Path | None = None,
        lot_overlay_path: Path | None = None,
        config: NormalizerConfig | None = None,
        verified_lots: Sequence[VerifiedLotInput] = (),
    ) -> None:
        if csv_path is None and ofx_path is None:
            raise ConfigurationError("FileImportConnector requires csv_path and/or ofx_path")
        self._csv_path = csv_path
        self._csv_preset = csv_preset
        self._ofx_path = ofx_path
        self._lot_overlay_path = lot_overlay_path
        self._config = config
        self._verified_lots = tuple(verified_lots)

    @property
    def name(self) -> str:
        """Return connector identifier."""
        return "files"

    def fetch(self) -> NormalizedDataset:
        """Read configured offline files and return a merged ``NormalizedDataset``."""
        merged_lots: list[VerifiedLotInput] = list(self._verified_lots)
        if self._lot_overlay_path is not None:
            merged_lots.extend(load_csv_lot_overlay(self._lot_overlay_path))

        connections: list[Connection] = []
        accounts: list[CanonicalAccount] = []
        snapshots: list[BalanceSnapshot] = []
        transactions: list[CanonicalTransaction] = []
        holdings: list[HoldingLot] = []
        warnings: list[NormalizationWarning] = []

        if self._csv_path is not None:
            csv_ds = import_csv_transactions(self._csv_path, preset=self._csv_preset)
            connections.extend(csv_ds.connections)
            accounts.extend(csv_ds.accounts)
            snapshots.extend(csv_ds.snapshots)
            transactions.extend(csv_ds.transactions)
            holdings.extend(csv_ds.holdings)
            warnings.extend(csv_ds.warnings)

        if self._ofx_path is not None:
            ofx_ds = import_ofx_statement(
                self._ofx_path,
                config=self._config,
                verified_lots=merged_lots,
            )
            connections.extend(ofx_ds.connections)
            accounts.extend(ofx_ds.accounts)
            snapshots.extend(ofx_ds.snapshots)
            transactions.extend(ofx_ds.transactions)
            holdings.extend(ofx_ds.holdings)
            warnings.extend(ofx_ds.warnings)

        return NormalizedDataset(
            connections=tuple(connections),
            accounts=tuple(accounts),
            snapshots=tuple(snapshots),
            transactions=tuple(transactions),
            holdings=tuple(holdings),
            warnings=tuple(warnings),
        )


__all__ = [
    "CSV_PRESETS",
    "CsvPreset",
    "FileImportConnector",
    "import_csv_transactions",
    "import_ofx_statement",
    "load_csv_lot_overlay",
]
