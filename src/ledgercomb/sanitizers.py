"""Text sanitization, validation, redaction, and Beancount directive-injection guards."""

from __future__ import annotations

import datetime
import re
from typing import Any

_MULTI_SPACE_RE = re.compile(r" {2,}")
_TERMINAL_ESCAPE_RE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|\x1b[ -/]*[0-~]?"
)
_TERMINAL_WHITESPACE_RE = re.compile(r"[\t\n\v\f\r\u2028\u2029]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_BEAN_WHITESPACE_RE = re.compile(r"[\r\n\t\u2028\u2029]+")

_ISO_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_CURRENCY_RE = re.compile(r"[A-Z][A-Z0-9'._-]{0,23}")
_BEAN_ACCOUNT_RE = re.compile(
    r"(Assets|Liabilities|Equity|Income|Expenses)"
    r":[A-Z0-9][A-Za-z0-9\-]*(?::[A-Z0-9][A-Za-z0-9\-]*)*"
)
_BEAN_TAG_OR_LINK_RE = re.compile(r"[A-Za-z0-9\-_/.]+")

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s?#]+@")
_CLAIM_TOKEN_RE = re.compile(
    r"((?:\\/|%2f|/)claim(?:\\/|%2f|/))"
    r"(?!<REDACTED>)(?:(?!\\/|%2[fF]|%3[fF]|%26|%23)[^\s/?#\"'<>),;])+",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)((?:authorization['\"]?\s*[:=]\s*['\"]?(?:basic|bearer|token|apikey|digest)\s+)"
    r"|(?:x-api-key['\"]?\s*[:=]\s*['\"]?))"
    r"(?![ \t'\"=]*<REDACTED>)[^\s,;\"'<>]+"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)((?:set-)?cookie['\"]?[ \t]*[:=][ \t]*['\"]?)"
    r"(?![ \t'\"]*<REDACTED>)[^\r\n'\"]+"
)
_RAW_AUTH_TOKEN_RE = re.compile(
    r"(?i)\b(basic|bearer|token|apikey|digest)\s+"
    r"(?!<REDACTED>)"
    r"(?=[A-Za-z0-9._~+/=%:-]*[0-9._~+/=%:-]|[A-Za-z0-9._~+/=%:-]{8,})"
    r"[A-Za-z0-9._~+/=%:-]{4,}"
)


def clean_text(val: Any) -> str:
    """Remove U+FFFD replacement characters and collapse irregular spaces."""
    if val is None:
        return ""
    text = str(val).replace("\ufffd", "")
    return _MULTI_SPACE_RE.sub(" ", text).strip()


def terminal_safe_text(val: Any) -> str:
    """Strip ANSI/ECMA-48 escapes (incl. OSC 52) and control characters."""
    if val is None:
        return ""
    text = str(val).replace("\ufffd", "")
    text = _TERMINAL_ESCAPE_RE.sub("", text)
    text = _TERMINAL_WHITESPACE_RE.sub(" ", text)
    text = _CONTROL_CHAR_RE.sub("", text)
    return _MULTI_SPACE_RE.sub(" ", text).strip()


def quote_beancount_string(val: Any) -> str:
    """Quote a single-line string literal safely for Beancount directives."""
    text = "" if val is None else str(val)
    text = _BEAN_WHITESPACE_RE.sub(" ", text)
    text = _CONTROL_CHAR_RE.sub("", text)
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def validate_iso_date(value: str) -> str:
    """Validate YYYY-MM-DD format and calendar validity."""
    if not _ISO_DATE_RE.fullmatch(value):
        raise ValueError(f"Invalid ISO date (expected YYYY-MM-DD): {value!r}")
    datetime.date.fromisoformat(value)
    return value


def validate_currency(value: str) -> str:
    """Validate an uppercase ISO/Beancount currency or commodity ticker."""
    normalized = value.strip().upper()
    if not _CURRENCY_RE.fullmatch(normalized):
        raise ValueError(f"Invalid currency code: {value!r}")
    return normalized


def validate_beancount_account(value: str) -> str:
    """Reject newlines or invalid characters in Beancount account names."""
    if not _BEAN_ACCOUNT_RE.fullmatch(value):
        raise ValueError(f"Invalid Beancount account name: {value!r}")
    return value


def validate_beancount_tag_or_link(value: str) -> str:
    """Validate bare Beancount tag or link identifier (without leading # or ^)."""
    if not _BEAN_TAG_OR_LINK_RE.fullmatch(value):
        raise ValueError(f"Invalid Beancount tag or link: {value!r}")
    return value


def redact_secrets(text: str) -> str:
    """Mask URL credentials, claim tokens, auth/API-key/cookie headers, and raw auth tokens."""
    redacted = _URL_USERINFO_RE.sub(r"\1<REDACTED>@", text)
    redacted = _CLAIM_TOKEN_RE.sub(r"\1<REDACTED>", redacted)
    redacted = _AUTH_HEADER_RE.sub(r"\1<REDACTED>", redacted)
    redacted = _COOKIE_HEADER_RE.sub(r"\1<REDACTED>", redacted)
    return _RAW_AUTH_TOKEN_RE.sub(r"\1 <REDACTED>", redacted)
