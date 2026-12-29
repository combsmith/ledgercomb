"""Linear-runtime and behavior-pinning tests for ledger line parsing (SonarCloud S8786)."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from ledgercomb.exceptions import ConfigurationError
from ledgercomb.reconcile import extract_tombstones_from_text
from ledgercomb.rollback_gate import parse_bean_check_output, scan_for_beancount_plugins
from ledgercomb.sinks import beancount_sink, journal_sink

# Quadratic matching takes many seconds at this size; linear matching takes milliseconds.
_SIZE = 60_000
_BUDGET_SECONDS = 1.0
_GAP = " " * _SIZE


def _parse_bean_meta(value: str) -> str | None:
    lines = ['2026-01-02 * "Payee"\n', f"  ledgercomb_key:{value}\n"]
    return beancount_sink._parse_tx_block_meta(lines).lc_key


def _parse_journal_meta(value: str) -> str | None:
    blocks, _keys = journal_sink._parse_journal_tx_blocks(
        f"2026-01-02 * Payee\n    ; ledgercomb_key:{value}\n"
    )
    return blocks[0].lc_key


def _write_journal(tmp_path: Path, text: str) -> None:
    journal_sink._write_validated_overrides(tmp_path, {"main.journal": text.encode("utf-8")})


@pytest.mark.parametrize(
    "parse",
    [
        pytest.param(
            lambda: extract_tombstones_from_text(f"; ledgercomb-ignore-tx: a{_GAP}b"),
            id="ignore-tx-inner-gap",
        ),
        pytest.param(
            lambda: extract_tombstones_from_text(f"; ledgercomb-ignore-fingerprint: a{_GAP}b"),
            id="ignore-fingerprint-inner-gap",
        ),
        pytest.param(
            lambda: extract_tombstones_from_text("\n" * _SIZE + "x"),
            id="tombstone-blank-lines",
        ),
        pytest.param(lambda: _parse_bean_meta(f" a{_GAP}b"), id="bean-meta-inner-gap"),
        pytest.param(lambda: _parse_journal_meta(f" a{_GAP}b"), id="journal-meta-inner-gap"),
        pytest.param(
            lambda: beancount_sink._add_or_replace_xfer_link(
                f"2026-01-02 * a{_GAP}b", "xfer-0123456789ab"
            ),
            id="xfer-link-gap",
        ),
        pytest.param(
            lambda: beancount_sink._HOLDING_COST_CURRENCY_RE.findall("{" * _SIZE),
            id="cost-currency-braces",
        ),
    ],
)
def test_adversarial_input_parses_in_linear_time(parse: Callable[[], object]) -> None:
    start = time.process_time()
    parse()
    assert time.process_time() - start < _BUDGET_SECONDS


def test_include_with_long_inner_gap_parses_in_linear_time(tmp_path: Path) -> None:
    start = time.process_time()
    _write_journal(tmp_path, f"include a{_GAP}b.journal\n")
    assert time.process_time() - start < _BUDGET_SECONDS


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("; ledgercomb-ignore-tx: key one  \n", {"key one"}),
        ("\n\n \t; LEDGERCOMB-IGNORE-TX:k1\n\n  ;ledgercomb-ignore-tx:\tk2", {"k1", "k2"}),
        ("; ledgercomb-ignore-tx:   ", set()),
        ("; ledgercomb-ignore-tx:\n  next-line\n", {"next-line"}),
        ("text ; ledgercomb-ignore-tx: k\n", set()),
    ],
)
def test_tombstone_edge_cases(text: str, expected: set[str]) -> None:
    assert extract_tombstones_from_text(text).ignored_tx_keys == expected
    fp_text = text.replace("ignore-tx", "ignore-fingerprint").replace(
        "IGNORE-TX", "IGNORE-FINGERPRINT"
    )
    assert extract_tombstones_from_text(fp_text).ignored_fingerprints == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [(" k 1 \t", "k 1"), ("k", "k"), ("  ", ""), ("", None)],
)
def test_transaction_metadata_edge_cases(value: str, expected: str | None) -> None:
    assert _parse_bean_meta(value) == expected
    assert _parse_journal_meta(value) == expected


def test_xfer_link_replacement_removes_every_prior_link_and_its_leading_space() -> None:
    old = "^xfer-aaaaaaaaaaaa"
    header = f'2026-01-02 * "a  {old}"  \t{old} #tag{old}  {old} ^keep {old}z\n'
    assert beancount_sink._add_or_replace_xfer_link(header, "xfer-0123456789ab") == (
        f'2026-01-02 * "a  {old}" #tag ^keep {old}z ^xfer-0123456789ab\n'
    )


def test_holding_cost_currency_edge_cases() -> None:
    find = beancount_sink._HOLDING_COST_CURRENCY_RE.findall
    assert find("  A:B 1 X {1.5 USD} {{ # 20 EUR}} {-3 GBP, 2026-01-02}") == ["USD", "EUR", "GBP"]
    assert find("  A:B 1 X {}") == []


def test_journal_include_edge_cases(tmp_path: Path) -> None:
    _write_journal(tmp_path, "include \t prices.journal  ; note\ninclude\n; include /etc/x\n")
    with pytest.raises(ConfigurationError, match="Unsafe journal include path"):
        _write_journal(tmp_path, "  include   /etc/x  \n")
    with pytest.raises(ConfigurationError, match="Empty include target"):
        _write_journal(tmp_path, "include   \n")


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("/x/a.bean:12: Bad thing", ("a.bean", "Bad thing")),
        ("/x/a.bean:12:7:   Bad thing ", ("a.bean", "Bad thing")),
        ("/x/a.bean:1:2:", ("a.bean", "2:")),
        ("/x/a.bean:1: at :3: again", ("a.bean", "at :<LINE>: again")),
        ("/x/a.bean:12:", None),
        (":12: no file", None),
        ("a.bean: no line", None),
    ],
)
def test_bean_check_line_edge_cases(
    tmp_path: Path, line: str, expected: tuple[str, str] | None
) -> None:
    parsed = parse_bean_check_output(line.replace("/x", str(tmp_path)), tmp_path)
    assert [(e.rel_file, e.normalized_message) for e in parsed] == ([expected] if expected else [])


def test_plugin_line_edge_cases(tmp_path: Path) -> None:
    text = '  plugin \t "a.b"  "cfg" \nplugin   \nplugin\npluginx "no"\n; plugin "no"\n'
    (tmp_path / "main.bean").write_text(text, encoding="utf-8")
    assert scan_for_beancount_plugins(tmp_path) == [
        "main.bean: plugin ",
        'main.bean: plugin "a.b" "cfg"',
    ]
