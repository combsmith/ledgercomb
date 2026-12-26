"""Tests for the fail-closed PII scanner and repository cleanliness."""

from __future__ import annotations

from scripts.check_no_pii import luhn_valid, main, scan_text


def test_luhn_and_hash_exclusion() -> None:
    sample = "4" + "1" * 14 + "1"
    assert luhn_valid("4111" + "1111" + "1111" + "1111") is True
    assert luhn_valid("4111" + "1111" + "1111" + "1112") is False
    assert scan_text(sample, "examples/bad.csv") != []
    hash_line = "pyyaml==6.0.5 --hash=sha256:" + "4" * 16 + "a" * 48
    assert scan_text(hash_line, "requirements/ci/requirements.txt") == []
    assert scan_text("bad: " + "4111" + "1111" + "1111" + "1111", "examples/x.csv") != []


def test_ssn_and_private_path_detection() -> None:
    assert scan_text("ssn=123-" + "45-6789", "docs/note.md") != []
    assert scan_text("path=/home/" + "alice/repos/secret", "docs/note.md") != []
    assert scan_text("path=/home/runner/work/ledgercomb", "docs/note.md") == []
    assert scan_text("path=/Users/" + "alice/secret", "docs/note.md") != []
    assert scan_text("amex " + "3782 8224" + "63 10005", "docs/note.md") != []


def test_repository_contains_no_pii() -> None:
    assert main([]) == 0


def test_pan_followed_by_numeric_field_is_detected() -> None:
    assert scan_text(("4" + "1" * 15) + " 123", "examples/x.csv") != []


def test_utf16_encoded_ssn_is_detected() -> None:
    from scripts.check_no_pii import decode_for_scan

    payload = ("ssn=123-" + "45-6789").encode("utf-16")
    assert scan_text(decode_for_scan(payload), "docs/note.md") != []


def test_pan_after_date_prefix_is_detected() -> None:
    pan = " ".join(["4111"] * 4)
    assert scan_text("2026-12-26 " + pan, "examples/x.csv") != []


def test_contiguous_date_prefixed_pan_is_detected() -> None:
    assert scan_text("20261226" + "4" + "1" * 15, "examples/x.csv") != []


def test_interior_luhn_window_in_long_numeric_field_is_not_flagged() -> None:
    assert scan_text("2026" + "0" * 13 + "12345", "examples/x.csv") == []


def test_date_prefixed_pan_inside_hex_token_is_not_flagged() -> None:
    assert scan_text("a" * 16 + "20261226" + "4" + "1" * 15, "examples/x.txt") == []


def test_long_non_luhn_numeric_run_scans_in_bounded_time() -> None:
    import time

    start = time.monotonic()
    assert scan_text(" ".join(["99"] * 3000), "examples/x.csv") == []
    assert time.monotonic() - start < 5
