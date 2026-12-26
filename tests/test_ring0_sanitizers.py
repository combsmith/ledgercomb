"""Tests for Ring 0 text sanitization, validation, and secret redaction."""

from __future__ import annotations

import pytest

from ledgercomb.sanitizers import (
    clean_text,
    quote_beancount_string,
    redact_secrets,
    terminal_safe_text,
    validate_beancount_account,
    validate_beancount_tag_or_link,
    validate_currency,
    validate_iso_date,
)


class TestCleanAndTerminalSafeText:
    def test_clean_text_handles_none_replacement_and_spaces(self) -> None:
        assert clean_text(None) == ""
        assert clean_text("  Acme\ufffd   Market  ") == "Acme Market"
        assert clean_text(42) == "42"

    def test_terminal_safe_text_strips_ansi_osc52_c1_and_controls(self) -> None:
        assert terminal_safe_text(None) == ""
        payload = (
            "\x1b[31mRed\x1b[0m\t"
            "\x1b]52;c;c3ludGhldGlj\x07"
            "\x1bP1+q544e\x1b\\"
            "\x9b1;32mBold\x9bm\n"
            "\x9d52;c;ZmFrZQ==\x9c"
            "Line\r\nTwo\x00\x07\x7f\x85\ufffd"
        )
        assert terminal_safe_text(payload) == "Red Bold Line Two"

    def test_terminal_safe_text_strips_short_esc_sequence(self) -> None:
        assert terminal_safe_text("Hello\x1b=World\x1b") == "HelloWorld"


class TestQuoteBeancountString:
    def test_none_and_plain_string(self) -> None:
        assert quote_beancount_string(None) == '""'
        assert quote_beancount_string("Corner Bakery") == '"Corner Bakery"'
        assert quote_beancount_string(123) == '"123"'

    def test_neutralizes_directive_injection_payloads(self) -> None:
        assert quote_beancount_string('foo\r\nplugin "evil"') == '"foo plugin \\"evil\\""'
        assert quote_beancount_string("a\nb\tc\rd") == '"a b c d"'
        assert quote_beancount_string('back\\slash and "quote"') == (
            '"back\\\\slash and \\"quote\\""'
        )
        assert quote_beancount_string('x\\"y') == '"x\\\\\\"y"'

    def test_strips_other_control_chars(self) -> None:
        raw = "ok\x00\x01\x0b\x0c\x1b\x1f\x7f\x80\x9f!"
        assert quote_beancount_string(raw) == '"ok!"'


class TestValidators:
    def test_validate_iso_date(self) -> None:
        assert validate_iso_date("2026-12-26") == "2026-12-26"
        assert validate_iso_date("2024-02-29") == "2024-02-29"
        for bad in ("2026-1-1", "26-12-26", "2026-12-26\n", "2026-02-30", "not-a-date"):
            with pytest.raises(ValueError):
                validate_iso_date(bad)

    def test_validate_currency(self) -> None:
        assert validate_currency(" usd ") == "USD"
        assert validate_currency("vti") == "VTI"
        assert validate_currency("BRK.B") == "BRK.B"
        assert validate_currency("A'1_2-3") == "A'1_2-3"
        assert validate_currency("A" * 24) == "A" * 24
        for bad in ("", "1USD", "A" * 25, "USD!", "US D", "USD\nX"):
            with pytest.raises(ValueError):
                validate_currency(bad)

    def test_validate_beancount_account(self) -> None:
        for ok in (
            "Assets:Checking",
            "Liabilities:Card-One:Primary",
            "Equity:Opening-Balances",
            "Income:Salary",
            "Expenses:Food:Groceries",
            "Assets:0-Cash",
        ):
            assert validate_beancount_account(ok) == ok
        for bad in (
            "Root:Checking",
            "Assets",
            "Assets:lowercase",
            "Assets:Checking\nplugin evil",
            "Assets:Checking\n",
            "Assets:Checking:bad name",
        ):
            with pytest.raises(ValueError):
                validate_beancount_account(bad)

    def test_validate_beancount_tag_or_link(self) -> None:
        assert validate_beancount_tag_or_link("trip-2026/day_1.a") == "trip-2026/day_1.a"
        for bad in ("", "#tag", "^link", "bad tag", "tag\n"):
            with pytest.raises(ValueError):
                validate_beancount_tag_or_link(bad)


class TestRedactSecrets:
    def test_redacts_url_credentials_and_preserves_query_email(self) -> None:
        raw = "GET https://demo_user:demo_pass@bridge.example:8443/api?email=a@example.com"
        expected = "GET https://<REDACTED>@bridge.example:8443/api?email=a@example.com"
        assert redact_secrets(raw) == expected

    def test_redacts_url_with_at_sign_in_password_and_single_token(self) -> None:
        assert redact_secrets("https://u:p@ss@bridge.example/path") == (
            "https://<REDACTED>@bridge.example/path"
        )
        assert redact_secrets("https://onlytok@bridge.example/path") == (
            "https://<REDACTED>@bridge.example/path"
        )

    def test_redacts_claim_tokens(self) -> None:
        raw = "POST https://bridge.example/simplefin/claim/c3ludGhldGljLXRva2Vu==?foo=1"
        assert redact_secrets(raw) == (
            "POST https://bridge.example/simplefin/claim/<REDACTED>?foo=1"
        )
        assert redact_secrets("path /CLAIM/tok_abc123)") == "path /CLAIM/<REDACTED>)"

    def test_redacts_authorization_headers_case_insensitively(self) -> None:
        assert redact_secrets("Authorization: Basic dXNlcjpwYXNz") == (
            "Authorization: Basic <REDACTED>"
        )
        assert redact_secrets("authorization: bearer short") == ("authorization: bearer <REDACTED>")
        assert redact_secrets("{'Authorization': 'Bearer tok_xyz_123'}") == (
            "{'Authorization': 'Bearer <REDACTED>'}"
        )

    def test_redacts_raw_basic_and_bearer_tokens_idempotently(self) -> None:
        raw = "err Basic Zm9vOmJhcg== and Bearer syn_tok-123.45 and basic dGVzdDp0ZXN0"
        once = redact_secrets(raw)
        assert once == "err Basic <REDACTED> and Bearer <REDACTED> and basic <REDACTED>"
        assert redact_secrets(once) == once

    def test_does_not_clobber_plain_email_or_prose(self) -> None:
        prose = "Contact help@example.com about Basic auth or Bearer token usage"
        assert redact_secrets(prose) == prose
