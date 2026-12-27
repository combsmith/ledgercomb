"""Tests for onboarding scaffolding, custom PII scanning, and preflight checks."""

from __future__ import annotations

import json
import os
import re
import stat
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from ledgercomb.exceptions import ConfigurationError, InputLimitError
from ledgercomb.models import CanonicalAccount, NormalizedDataset
from ledgercomb.onboarding import (
    PII_RULES_FILE_ENV,
    STATE_DIR_ENV,
    load_custom_pii_patterns,
    resolve_state_dir,
    run_preflight_checks,
    scaffold_workspace,
    scan_custom_pii,
)
from ledgercomb.quota import RollingQuotaGuard
from ledgercomb.rules import MappingRuleset, load_mapping_ruleset
from ledgercomb.telemetry import opaque_account_slug
from scripts import check_no_pii


def _make_dataset(accounts: list[CanonicalAccount]) -> NormalizedDataset:
    return NormalizedDataset(
        connections=(),
        accounts=tuple(accounts),
        snapshots=(),
        transactions=(),
        holdings=(),
        warnings=(),
    )


def _sample_account(
    conn_id: str,
    account_id: str,
    *,
    name: str = "Demo Checking",
    account_type: str = "checking",
    balance: str = "1234.56",
) -> CanonicalAccount:
    return CanonicalAccount(
        source="simplefin",
        conn_id=conn_id,
        id=account_id,
        name=name,
        institution="EuroBank",
        account_type=account_type,
        currency="USD",
        balance_mode="cash_only",
        cash_balance=Decimal(balance),
        total_value=Decimal(balance),
    )


def _write_mode_0600(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


# --- resolve_state_dir ---


def test_resolve_state_dir_default_and_empty() -> None:
    expected = Path.home() / ".local" / "state" / "ledgercomb"
    assert resolve_state_dir({}) == expected
    assert resolve_state_dir({STATE_DIR_ENV: "   "}) == expected


def test_resolve_state_dir_custom_and_tilde(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom = tmp_path / "state"
    assert resolve_state_dir({STATE_DIR_ENV: f"  {custom}  "}) == Path(os.path.abspath(str(custom)))
    monkeypatch.setenv("HOME", str(tmp_path))
    assert resolve_state_dir({STATE_DIR_ENV: "~/lc-state"}) == tmp_path / "lc-state"


@pytest.mark.parametrize(
    "bad_value",
    ["/nonexistent/bad\x00path", "/nonexistent/a/../b", "../relative"],
)
def test_resolve_state_dir_rejects_unsafe_paths(bad_value: str) -> None:
    with pytest.raises(ConfigurationError):
        resolve_state_dir({STATE_DIR_ENV: bad_value})


# --- load_custom_pii_patterns & scan_custom_pii ---


def test_load_custom_pii_patterns_unset_and_whitespace() -> None:
    assert load_custom_pii_patterns(env={}) == ((), ())
    assert load_custom_pii_patterns(env={PII_RULES_FILE_ENV: "  "}) == ((), ())


def test_load_custom_pii_patterns_valid_and_precedence(tmp_path: Path) -> None:
    env_rules = tmp_path / "env.json"
    env_rules.write_text(json.dumps({"forbidden_literals": ["EnvOnly"]}), encoding="utf-8")
    arg_rules = tmp_path / "arg.json"
    arg_rules.write_text(
        json.dumps(
            {
                "forbidden_literals": ["  EuroBank  "],
                "forbidden_regexes": [r"acct-\d+-\d+", r"\\1"],
            }
        ),
        encoding="utf-8",
    )
    literals, regexes = load_custom_pii_patterns(
        rules_file=arg_rules,
        env={PII_RULES_FILE_ENV: str(env_rules)},
    )
    assert literals == ("EuroBank",)
    assert len(regexes) == 2

    findings = scan_custom_pii(
        "clean line\nhello eurobank\nid=acct-12-34\n",
        "docs/sample.md",
        literals,
        regexes,
    )
    assert findings == [
        "docs/sample.md:2: custom PII rule violation",
        "docs/sample.md:3: custom PII rule violation",
    ]
    joined = "\n".join(findings)
    assert "eurobank" not in joined.casefold()
    assert "acct-12-34" not in joined


def test_load_custom_pii_patterns_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    rules_path = tmp_path / "custom.json"
    rules_path.write_text(json.dumps({"forbidden_literals": ["DemoBank"]}), encoding="utf-8")
    literals, regexes = load_custom_pii_patterns(env={PII_RULES_FILE_ENV: "~/custom.json"})
    assert literals == ("DemoBank",)
    assert regexes == ()


def test_load_custom_pii_patterns_empty_object_and_null_sections(tmp_path: Path) -> None:
    rules_path = tmp_path / "empty.json"
    rules_path.write_text(
        json.dumps({"forbidden_literals": None, "forbidden_regexes": None}),
        encoding="utf-8",
    )
    assert load_custom_pii_patterns(rules_file=rules_path) == ((), ())
    assert scan_custom_pii("anything", "a.txt", (), ()) == []


def test_load_custom_pii_patterns_missing_and_oversized_and_symlink(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        load_custom_pii_patterns(rules_file=tmp_path / "missing.json")

    huge = tmp_path / "huge.json"
    huge.write_text('{"forbidden_literals": ["' + "a" * 66_000 + '"]}', encoding="utf-8")
    with pytest.raises(InputLimitError):
        load_custom_pii_patterns(rules_file=huge)

    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(InputLimitError):
        load_custom_pii_patterns(rules_file=link)


@pytest.mark.parametrize(
    "payload",
    [
        "not-json",
        "[]",
        json.dumps({"forbidden_literals": "not-a-list"}),
        json.dumps({"forbidden_literals": [f"x{i}" for i in range(65)]}),
        json.dumps({"forbidden_literals": [123]}),
        json.dumps({"forbidden_literals": ["a"]}),
        json.dumps({"forbidden_literals": ["a" * 257]}),
        json.dumps({"forbidden_regexes": "not-a-list"}),
        json.dumps({"forbidden_regexes": ["abc" for _ in range(33)]}),
        json.dumps({"forbidden_regexes": [42]}),
        json.dumps({"forbidden_regexes": [""]}),
        json.dumps({"forbidden_regexes": ["a" * 257]}),
        json.dumps({"forbidden_regexes": ["["]}),
    ],
)
def test_load_custom_pii_patterns_invalid_schemas(tmp_path: Path, payload: str) -> None:
    rules_path = tmp_path / "bad.json"
    rules_path.write_text(payload, encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_custom_pii_patterns(rules_file=rules_path)


def test_load_custom_pii_patterns_rejects_invalid_utf8(tmp_path: Path) -> None:
    rules_path = tmp_path / "bad_utf8.json"
    rules_path.write_bytes(b'{"forbidden_literals": ["\xff\xfe"]}')
    with pytest.raises(ConfigurationError):
        load_custom_pii_patterns(rules_file=rules_path)


@pytest.mark.parametrize(
    "pattern",
    [
        r"(demo)\1",
        r"(a+)+",
        r"(a*)*",
        r"(a{1,2}){2}",
        r".*.*",
    ],
)
def test_load_custom_pii_patterns_redos_rejected_without_echo(tmp_path: Path, pattern: str) -> None:
    rules_path = tmp_path / "redos.json"
    rules_path.write_text(json.dumps({"forbidden_regexes": [pattern]}), encoding="utf-8")
    with pytest.raises(ConfigurationError) as exc_info:
        load_custom_pii_patterns(rules_file=rules_path)
    assert pattern not in str(exc_info.value)


# --- scaffold_workspace ---


def test_scaffold_workspace_dry_run_does_not_create_files(tmp_path: Path) -> None:
    ledger_dir = tmp_path / "new-ledger"
    rules_out = tmp_path / "rules" / "mapping.yaml"
    dataset = _make_dataset([_sample_account("c1", "a1")])
    result = scaffold_workspace(
        ledger_dir,
        rules_out=rules_out,
        dataset=dataset,
        dry_run=True,
    )
    assert not ledger_dir.exists()
    assert not rules_out.exists()
    assert result.unmapped_account_count == 1
    assert len(result.created_files) == 10
    assert result.skipped_existing == ()


def test_scaffold_workspace_beancount_writes_0600_and_idempotent(tmp_path: Path) -> None:
    ledger_dir = tmp_path / "ledger"
    rules_out = tmp_path / "config" / "mapping.yaml"
    dataset = _make_dataset(
        [
            _sample_account(
                "c1",
                "chk-1",
                name="Demo Checking 987654\n\x1b[31m",
                account_type="checking",
                balance="4567.89",
            ),
            _sample_account(
                "c1",
                "cc-2",
                name="EuroBank Card",
                account_type="credit_card",
                balance="-321.00",
            ),
        ]
    )
    result = scaffold_workspace(
        ledger_dir,
        rules_out=rules_out,
        dataset=dataset,
        dialect="beancount",
        primary_currency="eur",
        dry_run=False,
    )
    assert result.unmapped_account_count == 2
    assert len(result.created_files) == 10
    assert result.skipped_existing == ()

    for created in result.created_files:
        p = Path(created)
        assert p.is_file()
        assert (os.lstat(p).st_mode & 0o077) == 0

    gitignore = (ledger_dir / ".gitignore").read_text(encoding="utf-8")
    for entry in (
        ".ledgercomb-staging/",
        "*.key",
        "*access_url*",
        "*snapshot*.json",
        "quota*.json",
    ):
        assert entry in gitignore

    main_bean = (ledger_dir / "main.bean").read_text(encoding="utf-8")
    assert 'option "operating_currency" "EUR"' in main_bean
    for inc in (
        "accounts.bean",
        "transactions.bean",
        "balances.bean",
        "holdings_units.bean",
        "prices.bean",
    ):
        assert f'include "{inc}"' in main_bean
        assert (ledger_dir / inc).is_file()

    rules_text = rules_out.read_text(encoding="utf-8")
    assert "Assets:Unmapped:Acct001" in rules_text
    assert "Liabilities:Unmapped:Acct002" in rules_text
    assert "4567.89" not in rules_text
    assert "-321.00" not in rules_text
    assert "987654" not in rules_text
    assert "\x1b" not in rules_text

    ruleset = load_mapping_ruleset(rules_out)
    assert ruleset.accounts == {
        "c1:chk-1": "Assets:Unmapped:Acct001",
        "c1:cc-2": "Liabilities:Unmapped:Acct002",
    }

    (ledger_dir / "main.bean").write_text("; custom keep\n", encoding="utf-8")
    second = scaffold_workspace(
        ledger_dir,
        rules_out=rules_out,
        dataset=dataset,
        dialect="beancount",
        dry_run=False,
    )
    assert second.created_files == ()
    assert len(second.skipped_existing) == 10
    assert (ledger_dir / "main.bean").read_text(encoding="utf-8") == "; custom keep\n"


@pytest.mark.parametrize("dialect", ["hledger", "ledger"])
def test_scaffold_workspace_journal_dialects(tmp_path: Path, dialect: Any) -> None:
    ledger_dir = tmp_path / dialect
    rules_out = tmp_path / f"{dialect}.yaml"
    result = scaffold_workspace(
        ledger_dir,
        rules_out=rules_out,
        dialect=dialect,
        dry_run=False,
    )
    assert (ledger_dir / "main.journal").is_file()
    assert (ledger_dir / "manual_accounts.journal").is_file()
    assert (ledger_dir / "manual_assets.journal").is_file()
    main_journal = (ledger_dir / "main.journal").read_text(encoding="utf-8")
    for inc in (
        "accounts.journal",
        "prices.journal",
        "balances.journal",
        "transactions.journal",
    ):
        assert f"include {inc}" in main_journal
        assert (ledger_dir / inc).is_file()
    assert (ledger_dir / ".gitignore").is_file()
    assert len(result.created_files) == 9
    assert load_mapping_ruleset(rules_out).accounts == {}


def test_scaffold_workspace_empty_dataset(tmp_path: Path) -> None:
    ledger_dir = tmp_path / "empty-ds"
    rules_out = tmp_path / "empty-ds.yaml"
    result = scaffold_workspace(
        ledger_dir,
        rules_out=rules_out,
        dataset=_make_dataset([]),
        dry_run=False,
    )
    assert result.unmapped_account_count == 0
    assert load_mapping_ruleset(rules_out).accounts == {}


def test_scaffold_workspace_dry_run_reports_skipped(tmp_path: Path) -> None:
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    (ledger_dir / "main.bean").write_text("; existing\n", encoding="utf-8")
    result = scaffold_workspace(ledger_dir, dry_run=True)
    assert str(ledger_dir / "main.bean") in result.skipped_existing
    assert len(result.created_files) == 8


def test_scaffold_workspace_rejects_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        scaffold_workspace(tmp_path / "l", dialect="gnucash")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        scaffold_workspace(tmp_path / "l", primary_currency="bad currency!")
    with pytest.raises(ConfigurationError):
        scaffold_workspace(tmp_path / "a" / ".." / "b")
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(ConfigurationError):
        scaffold_workspace(link)


# --- run_preflight_checks ---


def _check_map(checks: tuple[Any, ...]) -> dict[str, Any]:
    return {item.name: item for item in checks}


def test_run_preflight_checks_all_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger_dir = tmp_path / "ledger"
    ledger_dir.mkdir()
    access_file = tmp_path / "access_url"
    _write_mode_0600(access_file, "https://demo-user:demo-key-value@example.invalid/simplefin\n")
    quota_file = tmp_path / "quota.json"
    guard = RollingQuotaGuard(quota_file, cap=12)
    guard.reserve_slot(now=1_000_000.0)
    monkeypatch.setattr("ledgercomb.quota.time.time", lambda: 1_000_001.0)
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text(
        "accounts:\n  c1:a1: Assets:Checking:Demo\n",
        encoding="utf-8",
    )
    dataset = _make_dataset([_sample_account("c1", "a1")])
    monkeypatch.setattr("ledgercomb.onboarding.shutil.which", lambda name: f"/usr/bin/{name}")

    report = run_preflight_checks(
        rules_path=rules_file,
        ledger_dir=ledger_dir,
        access_url_file=access_file,
        quota_file=quota_file,
        dataset=dataset,
        dialect="beancount",
        env={STATE_DIR_ENV: str(tmp_path / "state")},
    )
    assert report.ok is True
    assert report.has_warnings is False
    assert report.exit_code == 0
    by_name = _check_map(report.checks)
    assert by_name["access_url_file"].status == "ok"
    assert "demo-key-value" not in by_name["access_url_file"].detail
    assert by_name["quota_file"].status == "ok"
    assert by_name["unmapped_accounts"].status == "ok"
    assert by_name["validator_binary"].status == "ok"


def test_run_preflight_checks_access_url_lstat_rejections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url_file = tmp_path / "access_url"
    _write_mode_0600(url_file, "https://example.invalid/api\n")
    real_lstat = os.lstat

    for bad_mode in (
        stat.S_IFREG | 0o644,
        stat.S_IFLNK | 0o600,
        stat.S_IFIFO | 0o600,
    ):

        def fake_lstat(path: Any, *args: Any, _mode: int = bad_mode, **kwargs: Any) -> Any:
            if Path(path) == url_file:
                return SimpleNamespace(st_mode=_mode)
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", fake_lstat)
        report = run_preflight_checks(access_url_file=url_file, env={})
        assert report.ok is False
        assert report.exit_code == 1
        assert _check_map(report.checks)["access_url_file"].status == "fail"

    monkeypatch.setattr(os, "lstat", real_lstat)

    def os_error_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
        if Path(path) == url_file:
            raise PermissionError("denied")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", os_error_lstat)
    report = run_preflight_checks(access_url_file=url_file, env={})
    assert _check_map(report.checks)["access_url_file"].status == "fail"


def test_run_preflight_checks_access_url_content_errors(tmp_path: Path) -> None:
    missing_report = run_preflight_checks(access_url_file=tmp_path / "nope", env={})
    assert _check_map(missing_report.checks)["access_url_file"].status == "fail"

    empty_file = tmp_path / "empty_url"
    _write_mode_0600(empty_file, "   \n")
    empty_report = run_preflight_checks(access_url_file=empty_file, env={})
    assert _check_map(empty_report.checks)["access_url_file"].status == "fail"

    http_file = tmp_path / "http_url"
    _write_mode_0600(http_file, "http://demo-user:demo-key-value@example.invalid/api\n")
    http_report = run_preflight_checks(access_url_file=http_file, env={})
    detail = _check_map(http_report.checks)["access_url_file"].detail
    assert _check_map(http_report.checks)["access_url_file"].status == "fail"
    assert "demo-user" not in detail
    assert "demo-key-value" not in detail
    assert "example.invalid" not in detail

    for name, bad_url in (
        ("schemeless", "demo-user:demo-key-value@example.invalid/api\n"),
        ("bare_https", "https://\n"),
        ("no_auth", "https://example.invalid/api\n"),
        ("query_param", "https://demo-user:demo-key-value@example.invalid/api?x=1\n"),
        ("with_space", "https://demo-user:demo-key-value@example.invalid/a b\n"),
    ):
        bad_file = tmp_path / f"{name}_url"
        _write_mode_0600(bad_file, bad_url)
        rep = run_preflight_checks(access_url_file=bad_file, env={})
        item = _check_map(rep.checks)["access_url_file"]
        assert item.status == "fail", name
        assert "demo-user" not in item.detail
        assert "demo-key-value" not in item.detail

    bad_utf8_url = tmp_path / "bad_utf8_url"
    fd = os.open(bad_utf8_url, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, b"https://u:p@example.invalid/\xff")
    finally:
        os.close(fd)
    utf8_report = run_preflight_checks(access_url_file=bad_utf8_url, env={})
    assert _check_map(utf8_report.checks)["access_url_file"].status == "fail"

    big_file = tmp_path / "big_url"
    _write_mode_0600(big_file, "https://example.invalid/" + "a" * 5000)
    big_report = run_preflight_checks(access_url_file=big_file, env={})
    assert _check_map(big_report.checks)["access_url_file"].status == "fail"


def test_run_preflight_checks_warnings_and_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ledgercomb.onboarding.shutil.which", lambda _name: None)
    monkeypatch.setattr("ledgercomb.quota.time.time", lambda: 1_000_000.0)

    low_quota = tmp_path / "low_quota.json"
    low_guard = RollingQuotaGuard(low_quota, cap=12)
    for idx in range(10):
        low_guard.reserve_slot(now=1_000_000.0 - idx)

    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text("accounts: {}\n", encoding="utf-8")
    accounts = [_sample_account("c1", f"acct-{i}", name=f"Demo {i}") for i in range(7)]
    report = run_preflight_checks(
        rules_path=rules_file,
        ledger_dir=tmp_path / "missing-ledger",
        quota_file=low_quota,
        dataset=_make_dataset(accounts),
        dialect="hledger",
        env={},
    )
    assert report.ok is True
    assert report.has_warnings is True
    assert report.exit_code == 2
    by_name = _check_map(report.checks)
    assert by_name["quota_file"].status == "warn"
    assert by_name["ledger_dir"].status == "warn"
    assert by_name["validator_binary"].status == "warn"
    unmapped_detail = by_name["unmapped_accounts"].detail
    assert by_name["unmapped_accounts"].status == "warn"
    assert "7 unmapped account(s)" in unmapped_detail
    assert "(+2 more)" in unmapped_detail
    assert len(re.findall(r"acct-[0-9a-f]{10}", unmapped_detail)) == 5
    assert opaque_account_slug("c1", "acct-0") in unmapped_detail
    assert "Demo 0" not in unmapped_detail

    open_quota = tmp_path / "open_quota.json"
    open_guard = RollingQuotaGuard(open_quota, cap=12)
    open_guard.trip_circuit_breaker("rate_limit_429", now=1_000_000.0)
    open_report = run_preflight_checks(quota_file=open_quota, env={})
    assert _check_map(open_report.checks)["quota_file"].status == "warn"

    corrupt_quota = tmp_path / "corrupt_quota.json"
    corrupt_quota.write_text("{bad json", encoding="utf-8")
    bad_rules = tmp_path / "bad_rules.yaml"
    bad_rules.write_text("accounts: [1, 2]\n", encoding="utf-8")
    ledger_is_file = tmp_path / "not-a-dir"
    ledger_is_file.write_text("x", encoding="utf-8")
    fail_report = run_preflight_checks(
        rules_path=bad_rules,
        ledger_dir=ledger_is_file,
        quota_file=corrupt_quota,
        env={STATE_DIR_ENV: str(tmp_path / "a" / ".." / "b")},
    )
    assert fail_report.ok is False
    assert fail_report.exit_code == 1
    fail_map = _check_map(fail_report.checks)
    assert fail_map["state_dir"].status == "fail"
    assert fail_map["quota_file"].status == "fail"
    assert fail_map["rules"].status == "fail"
    assert fail_map["ledger_dir"].status == "fail"

    bad_ledger = run_preflight_checks(ledger_dir=tmp_path / "a" / ".." / "b", env={})
    assert _check_map(bad_ledger.checks)["ledger_dir"].status == "fail"

    with pytest.raises(ConfigurationError):
        run_preflight_checks(dialect="invalid")  # type: ignore[arg-type]


# --- scripts/check_no_pii.py standalone LEDGERCOMB_PII_RULES_FILE ---


def test_check_no_pii_script_custom_rules_literal_and_regex(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sample.txt").write_text("notes for eurobank acct-12-34\n", encoding="utf-8")
    rules = tmp_path / "pii.json"
    rules.write_text(
        json.dumps(
            {
                "forbidden_literals": ["EuroBank"],
                "forbidden_regexes": [r"acct-\d+-\d+"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(rules))
    rc = check_no_pii.main(["--root", str(repo)])
    err = capsys.readouterr().err
    assert rc == 1
    assert "sample.txt:1: custom PII rule violation" in err
    assert "eurobank" not in err.casefold()
    assert "acct-12-34" not in err

    (repo / "sample.txt").write_text("clean synthetic notes\n", encoding="utf-8")
    rc_ok = check_no_pii.main(["--root", str(repo)])
    assert rc_ok == 0


@pytest.mark.parametrize(
    "bad_rules_content",
    [
        "not-json",
        "[]",
        json.dumps({"forbidden_literals": ["a"]}),
        json.dumps({"forbidden_regexes": [r"(a+)+"]}),
        json.dumps({"forbidden_regexes": [r"(a|aa)+$"]}),
        json.dumps({"forbidden_regexes": [r"(a)\1"]}),
        json.dumps({"forbidden_regexes": [r".*.*"]}),
        json.dumps({"forbidden_regexes": [r"(a{1,2}){2}"]}),
        json.dumps({"forbidden_literals": ["x" * 66_000]}),
    ],
)
def test_check_no_pii_script_rejects_bad_rules_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_rules_content: str,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.txt").write_text("clean\n", encoding="utf-8")
    rules = tmp_path / "bad.json"
    rules.write_text(bad_rules_content, encoding="utf-8")
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(rules))
    assert check_no_pii.main(["--root", str(repo)]) == 1
    err = capsys.readouterr().err
    assert "PII CHECK FAILED:" in err
    assert "(a+)+" not in err


def test_check_no_pii_script_missing_and_symlink_and_nul(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.txt").write_text("clean\n", encoding="utf-8")

    monkeypatch.setenv(PII_RULES_FILE_ENV, str(tmp_path / "missing.json"))
    assert check_no_pii.main(["--root", str(repo)]) == 1

    real = tmp_path / "real.json"
    real.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(link))
    assert check_no_pii.main(["--root", str(repo)]) == 1

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b'{"forbidden_literals": ["\xff\xfe"]}')
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(bad_utf8))
    assert check_no_pii.main(["--root", str(repo)]) == 1

    monkeypatch.setattr(os, "environ", {PII_RULES_FILE_ENV: "bad\x00path"})
    assert check_no_pii.main(["--root", str(repo)]) == 1


def test_cli_init_check_and_custom_pii_publish_ready(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import shutil
    import subprocess

    from ledgercomb import cli

    state_dir = tmp_path / "state"
    monkeypatch.setenv("LEDGERCOMB_STATE_DIR", str(state_dir))

    ledger_dir = tmp_path / "ledger"
    rules_out = tmp_path / "rules.yaml"
    fixture_snap = Path(__file__).parent / "fixtures" / "synthetic" / "simplefin_snapshot.json"

    assert (
        cli.main(
            [
                "init",
                "--ledger-dir",
                str(ledger_dir),
                "--rules-out",
                str(rules_out),
                "--snapshot",
                str(fixture_snap),
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["mode"] == "dry-run"
    assert not ledger_dir.exists()

    assert (
        cli.main(
            [
                "init",
                "--ledger-dir",
                str(ledger_dir),
                "--rules-out",
                str(rules_out),
                "--snapshot",
                str(fixture_snap),
                "--write",
            ]
        )
        == 0
    )
    assert (ledger_dir / "main.bean").is_file()
    assert rules_out.is_file()
    capsys.readouterr()

    rc_check = cli.main(
        [
            "check",
            "--rules",
            str(rules_out),
            "--ledger-dir",
            str(ledger_dir),
            "--snapshot",
            str(fixture_snap),
            "--json",
        ]
    )
    assert rc_check in (0, 2)
    check_payload = json.loads(capsys.readouterr().out)
    assert check_payload["ok"] is True

    # Invalid rules file with --snapshot still returns structured JSON report.
    bad_rules = tmp_path / "bad_rules.yaml"
    bad_rules.write_text("accounts: [1, 2]\n", encoding="utf-8")
    rc_bad = cli.main(
        ["check", "--rules", str(bad_rules), "--snapshot", str(fixture_snap), "--json"]
    )
    assert rc_bad == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["ok"] is False
    assert any(c["name"] == "rules" and c["status"] == "fail" for c in bad_payload["checks"])

    # Invalid snapshot with valid rules returns structured failed snapshot check.
    bad_snap = tmp_path / "bad_snap.json"
    bad_snap.write_text("{bad json", encoding="utf-8")
    rc_bad_snap = cli.main(
        ["check", "--rules", str(rules_out), "--snapshot", str(bad_snap), "--json"]
    )
    assert rc_bad_snap == 1
    snap_payload = json.loads(capsys.readouterr().out)
    assert snap_payload["ok"] is False
    assert any(c["name"] == "snapshot" and c["status"] == "fail" for c in snap_payload["checks"])

    # Invalid snapshot combined with another failing check still reports snapshot failure.
    monkeypatch.setenv(STATE_DIR_ENV, "../bad-state")
    assert (
        cli.main(["check", "--rules", str(rules_out), "--snapshot", str(bad_snap), "--json"]) == 1
    )
    both_payload = json.loads(capsys.readouterr().out)
    assert any(c["name"] == "state_dir" and c["status"] == "fail" for c in both_payload["checks"])
    assert any(c["name"] == "snapshot" and c["status"] == "fail" for c in both_payload["checks"])
    monkeypatch.setenv(STATE_DIR_ENV, str(state_dir))

    # Verify validate-publish-ready enforces LEDGERCOMB_PII_RULES_FILE.
    repo = tmp_path / "pubrepo"
    repo.mkdir()
    git_exe = shutil.which("git")
    assert git_exe is not None
    subprocess.run([git_exe, "-C", str(repo), "init", "-q"], check=True)  # noqa: S603
    auto_dir = repo / "ledger" / "auto"
    auto_dir.mkdir(parents=True)
    (auto_dir / "sample.bean").write_text('2026-12-01 note Assets:Cash "synmarker"\n', "utf-8")
    custom_rules = tmp_path / "pii_rules.json"
    custom_rules.write_text(json.dumps({"forbidden_literals": ["synmarker"]}), encoding="utf-8")
    monkeypatch.setenv("LEDGERCOMB_PII_RULES_FILE", str(custom_rules))

    rc_pub = cli.main(
        [
            "validate-publish-ready",
            "--repo",
            str(repo),
            "--allow-prefix",
            "ledger/auto/",
            "--json",
        ]
    )
    assert rc_pub == 1
    pub_payload = json.loads(capsys.readouterr().out)
    assert pub_payload["ok"] is False
    assert any("custom PII rule violation" in v for v in pub_payload["violations"])
    assert "synmarker" not in json.dumps(pub_payload)


def test_review_regressions_pii_and_onboarding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ledgercomb import cli
    from ledgercomb.sinks.beancount_sink import BeancountSink
    from ledgercomb.sinks.journal_sink import JournalSink

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sample.txt").write_text("clean text\n", encoding="utf-8")

    # Safe repeated alternation accepted (parity with runtime validator).
    safe_alt = tmp_path / "safe_alt.json"
    safe_alt.write_text(json.dumps({"forbidden_regexes": ["(ab|cd)+"]}), encoding="utf-8")
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(safe_alt))
    assert check_no_pii.main(["--root", str(repo)]) == 0

    # Ambiguous, empty, nested, and case-insensitive overlapping repeats rejected.
    for bad_pattern in ("(?i:a+A+)$", "(?i)(a+A+)$", "(a|)+", "(a+|b)+"):
        bad_alt = tmp_path / "bad_alt.json"
        bad_alt.write_text(json.dumps({"forbidden_regexes": [bad_pattern]}), encoding="utf-8")
        monkeypatch.setenv(PII_RULES_FILE_ENV, str(bad_alt))
        assert check_no_pii.main(["--root", str(repo)]) == 1, bad_pattern

    # FIFO rules file fails closed without blocking.
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    monkeypatch.setenv(PII_RULES_FILE_ENV, str(fifo))
    assert check_no_pii.main(["--root", str(repo)]) == 1
    monkeypatch.delenv(PII_RULES_FILE_ENV, raising=False)

    # Invalid LEDGERCOMB_STATE_DIR still produces structured JSON from `check`.
    capsys.readouterr()
    monkeypatch.setenv(STATE_DIR_ENV, "../bad-state")
    assert cli.main(["check", "--json"]) == 1
    bad_state_json = json.loads(capsys.readouterr().out)
    assert any(c["name"] == "state_dir" and c["status"] == "fail" for c in bad_state_json["checks"])

    # Existing regular file as LEDGERCOMB_STATE_DIR fails state_dir check.
    state_file = tmp_path / "state-file"
    state_file.write_text("not a dir", encoding="utf-8")
    file_state_report = run_preflight_checks(env={STATE_DIR_ENV: str(state_file)})
    assert _check_map(file_state_report.checks)["state_dir"].status == "fail"

    # Unmapped check runs when rules_path is None and flags starter placeholders.
    ds = _make_dataset([_sample_account("c1", "a1"), _sample_account("c1", "a2")])
    no_rules_report = run_preflight_checks(dataset=ds, env={})
    assert _check_map(no_rules_report.checks)["unmapped_accounts"].status == "warn"
    assert "2 unmapped account(s)" in _check_map(no_rules_report.checks)["unmapped_accounts"].detail

    placeholder_rules = tmp_path / "placeholders.yaml"
    placeholder_rules.write_text(
        "accounts:\n  c1:a1: Assets:Unmapped:Acct001\n  c1:a2: Liabilities:Unmapped:Acct002\n",
        encoding="utf-8",
    )
    placeholder_report = run_preflight_checks(rules_path=placeholder_rules, dataset=ds, env={})
    assert _check_map(placeholder_report.checks)["unmapped_accounts"].status == "warn"
    assert (
        "2 unmapped account(s)" in _check_map(placeholder_report.checks)["unmapped_accounts"].detail
    )

    # First sink sync into scaffolded workspaces stays wired to main.{bean,journal}.
    bean_dir = tmp_path / "bean-ws"
    scaffold_workspace(bean_dir, dialect="beancount", dry_run=False)
    BeancountSink(bean_dir, MappingRuleset()).write(ds, dry_run=False)
    bean_main = (bean_dir / "main.bean").read_text(encoding="utf-8")
    assert 'include "accounts.bean"' in bean_main
    assert 'include "transactions.bean"' in bean_main

    jnl_dir = tmp_path / "jnl-ws"
    scaffold_workspace(jnl_dir, dialect="hledger", dry_run=False)
    JournalSink(jnl_dir, MappingRuleset()).write(ds, dry_run=False)
    jnl_main = (jnl_dir / "main.journal").read_text(encoding="utf-8")
    assert "include accounts.journal" in jnl_main
    assert "include transactions.journal" in jnl_main
