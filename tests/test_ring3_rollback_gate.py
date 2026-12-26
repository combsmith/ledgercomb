"""Tests for plugin refusal, isolated bean-check execution, and atomic staging rollback."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from ledgercomb.exceptions import ConfigurationError, LedgerRollbackError, PluginRefusedError
from ledgercomb.rollback_gate import (
    MANIFEST_NAME,
    STAGING_DIR_NAME,
    BeanCheckErrorIdentity,
    atomic_validated_commit,
    parse_bean_check_output,
    recover_interrupted_staging,
    run_isolated_bean_check,
    scan_for_beancount_plugins,
)


def _write_fake_bean_check(tmp_path: Path, body: str) -> str:
    script = tmp_path / "fake_bean_check.py"
    script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    os.chmod(script, 0o700)
    return str(script)


def test_scan_detects_plugins_on_disk_candidates_and_includes(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    sub = ledger / "sub"
    sub.mkdir(parents=True)
    (ledger / "main.bean").write_text(
        '; comment plugin "ignored"\n* org heading plugin "ignored"\ninclude "sub/extra.bean"\n',
        encoding="utf-8",
    )
    (sub / "extra.bean").write_text(
        'plugin "beancount.plugins.auto_accounts"\n',
        encoding="utf-8",
    )

    found = scan_for_beancount_plugins(ledger)
    assert len(found) == 1
    assert "sub/extra.bean" in found[0]
    assert "auto_accounts" in found[0]

    # Candidate override removes the plugin.
    assert scan_for_beancount_plugins(ledger, {"sub/extra.bean": "; clean\n"}) == []

    # Candidate introduces plugin in main.bean without touching disk.
    cand = scan_for_beancount_plugins(ledger, {"main.bean": 'plugin "custom.mod"\n'})
    assert any("custom.mod" in item for item in cand)

    # Staging directory contents are ignored during scan.
    staging = ledger / STAGING_DIR_NAME
    staging.mkdir()
    (staging / "bak.bean").write_text('plugin "stale.staging"\n', encoding="utf-8")
    assert scan_for_beancount_plugins(ledger, {"sub/extra.bean": "; clean\n"}) == []


def test_scan_handles_include_cycles_and_refuses_escape_or_symlink(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    (ledger / "a.bean").write_text('include "b.bean"\n', encoding="utf-8")
    (ledger / "b.bean").write_text('include "a.bean"\n', encoding="utf-8")
    assert scan_for_beancount_plugins(ledger) == []

    outside = tmp_path / "outside.bean"
    outside.write_text('plugin "evil.mod"\n', encoding="utf-8")

    with pytest.raises(ConfigurationError):
        scan_for_beancount_plugins(ledger, {"main.bean": 'include "../outside.bean"\n'})

    with pytest.raises(ConfigurationError):
        scan_for_beancount_plugins(ledger, {"main.bean": f'include "{outside}"\n'})

    link_path = ledger / "link.bean"
    link_path.symlink_to(outside)
    with pytest.raises(ConfigurationError):
        scan_for_beancount_plugins(ledger, {"main.bean": 'include "link.bean"\n'})


def test_scan_nonexistent_root_only_checks_candidates(tmp_path: Path) -> None:
    missing = tmp_path / "not_created_yet"
    assert scan_for_beancount_plugins(missing) == []
    found = scan_for_beancount_plugins(missing, {"main.bean": 'plugin "sample.plug"\n'})
    assert len(found) == 1


def test_parse_bean_check_output_strips_line_numbers(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    out_a = (
        f"{ledger}/balances.bean:12: Balance failed for 'Assets:Checking': "
        "expected 100.00 USD != accumulated 90.00 USD\n"
        "   2026-01-02 balance Assets:Checking 100.00 USD\n"
    )
    out_b = (
        f"{ledger}/balances.bean:47: Balance failed for 'Assets:Checking': "
        "expected 100.00 USD != accumulated 90.00 USD\n"
    )
    parsed_a = parse_bean_check_output(out_a, ledger)
    parsed_b = parse_bean_check_output(out_b, ledger)
    assert parsed_a == parsed_b
    assert parsed_a == (
        BeanCheckErrorIdentity(
            rel_file="balances.bean",
            error_kind="Balance failed",
            subject="Assets:Checking",
            normalized_message=(
                "Balance failed for 'Assets:Checking': expected 100.00 USD != accumulated 90.00 USD"
            ),
        ),
    )


def test_run_isolated_bean_check_sanitizes_env_and_refuses_plugins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main = ledger / "main.bean"
    main.write_text('option "title" "Test"\n', encoding="utf-8")

    env_dump = tmp_path / "env.json"
    fake_exe = _write_fake_bean_check(
        tmp_path,
        f"import json, os, pathlib\n"
        f"pathlib.Path({str(env_dump)!r}).write_text(json.dumps(dict(os.environ)))\n",
    )

    monkeypatch.setenv("SIMPLEFIN_ACCESS_URL", "https://example.invalid/claim/demo")
    monkeypatch.setenv("PLAID_SECRET", "placeholder-value")
    monkeypatch.setenv("LEDGERCOMB_TEST_VAR", "must-strip")
    monkeypatch.setenv("GITHUB_TOKEN", "must-strip")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-strip")
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.example.invalid")

    errors = run_isolated_bean_check(
        main,
        ledger_root=ledger,
        bean_check_executable=fake_exe,
    )
    assert errors == ()
    captured = json.loads(env_dump.read_text(encoding="utf-8"))
    for forbidden in (
        "SIMPLEFIN_ACCESS_URL",
        "PLAID_SECRET",
        "LEDGERCOMB_TEST_VAR",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "HTTPS_PROXY",
    ):
        assert forbidden not in captured
    assert captured["PYTHONNOUSERSITE"] == "1"
    assert captured["PYTHONDONTWRITEBYTECODE"] == "1"
    assert captured["HOME"] != os.environ.get("HOME")

    main.write_text('plugin "beancount.plugins.auto_accounts"\n', encoding="utf-8")
    with pytest.raises(PluginRefusedError):
        run_isolated_bean_check(main, ledger_root=ledger, bean_check_executable=fake_exe)
    assert (
        run_isolated_bean_check(
            main,
            ledger_root=ledger,
            allow_beancount_plugins=True,
            bean_check_executable=fake_exe,
        )
        == ()
    )


def test_run_isolated_bean_check_timeout_and_fallback_error(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main = ledger / "main.bean"
    main.write_text('option "title" "Test"\n', encoding="utf-8")

    fallback_exe = _write_fake_bean_check(
        tmp_path,
        "import sys\nsys.stderr.write('ModuleNotFoundError: No module named beancount\\n')\n"
        "sys.exit(1)\n",
    )
    with pytest.raises(LedgerRollbackError, match="exit 1") as exc_info:
        run_isolated_bean_check(main, ledger_root=ledger, bean_check_executable=fallback_exe)
    assert "ModuleNotFoundError" in str(exc_info.value)

    # atomic_validated_commit must NOT subtract away unparseable checker crashes on baseline+post.
    callbacks: list[str] = []
    with pytest.raises(LedgerRollbackError, match="ModuleNotFoundError"):
        atomic_validated_commit(
            ledger,
            {"main.bean": b'option "title" "Updated"\n'},
            bean_check_executable=fallback_exe,
            on_commit_cursors=lambda: callbacks.append("committed"),
        )
    assert main.read_text(encoding="utf-8") == 'option "title" "Test"\n'
    assert callbacks == []

    slow_exe = _write_fake_bean_check(tmp_path, "import time\ntime.sleep(5)\n")
    with pytest.raises(LedgerRollbackError):
        run_isolated_bean_check(
            main,
            ledger_root=ledger,
            bean_check_executable=slow_exe,
            timeout_seconds=0.1,
        )


def test_atomic_commit_rolls_back_on_new_error_and_skips_cursor_callback(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main = ledger / "main.bean"
    tx = ledger / "transactions.bean"
    original_main = b'option "title" "Original"\ninclude "transactions.bean"\n'
    original_tx = b"; original tx content\n"
    main.write_bytes(original_main)
    tx.write_bytes(original_tx)

    fake_exe = _write_fake_bean_check(
        tmp_path,
        "import pathlib, sys\n"
        "root = pathlib.Path(sys.argv[1]).parent\n"
        "tx = (root / 'transactions.bean').read_text(encoding='utf-8')\n"
        "if 'BAD' in tx:\n"
        "    sys.stderr.write(f\"{root / 'transactions.bean'}:5: Transaction does not balance: "
        '(1.00 USD)\\n")\n'
        "    sys.exit(1)\n",
    )
    callbacks: list[str] = []

    with pytest.raises(LedgerRollbackError) as exc_info:
        atomic_validated_commit(
            ledger,
            {
                "transactions.bean": b"; BAD tx\n",
                "new_file.bean": b"; brand new\n",
            },
            bean_check_executable=fake_exe,
            on_commit_cursors=lambda: callbacks.append("committed"),
        )
    assert "Transaction does not balance" in str(exc_info.value)
    assert main.read_bytes() == original_main
    assert tx.read_bytes() == original_tx
    assert not (ledger / "new_file.bean").exists()
    assert not (ledger / STAGING_DIR_NAME).exists()
    assert callbacks == []


def test_atomic_commit_ignores_preexisting_shifted_error_and_commits(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main = ledger / "main.bean"
    tx = ledger / "transactions.bean"
    main.write_text('include "transactions.bean"\n', encoding="utf-8")
    tx.write_text("OLD_ERR\n", encoding="utf-8")

    fake_exe = _write_fake_bean_check(
        tmp_path,
        "import pathlib, sys\n"
        "root = pathlib.Path(sys.argv[1]).parent\n"
        "lines = (root / 'transactions.bean').read_text(encoding='utf-8').splitlines()\n"
        "for idx, line in enumerate(lines, 1):\n"
        "    if line == 'OLD_ERR':\n"
        "        sys.stderr.write(f\"{root / 'transactions.bean'}:{idx}: "
        "Balance failed for 'Assets:Old': expected 10.00 USD != accumulated 0.00 USD\\n\")\n"
        "        sys.exit(1)\n",
    )
    callbacks: list[str] = []
    updated = atomic_validated_commit(
        ledger,
        {"transactions.bean": b"; shifted comment\n; line 2\nOLD_ERR\n"},
        bean_check_executable=fake_exe,
        on_commit_cursors=lambda: callbacks.append("committed"),
    )
    assert updated == ["transactions.bean"]
    assert callbacks == ["committed"]
    assert stat.S_IMODE(tx.stat().st_mode) == 0o600
    assert not (ledger / STAGING_DIR_NAME).exists()

    # Zero-byte diff skips writes and still returns empty list.
    assert (
        atomic_validated_commit(
            ledger,
            {"transactions.bean": b"; shifted comment\n; line 2\nOLD_ERR\n"},
            bean_check_executable=fake_exe,
        )
        == []
    )


def test_atomic_commit_refuses_plugin_before_writing_and_recovers_staging(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    main = ledger / "main.bean"
    main.write_bytes(b"; safe\n")

    with pytest.raises(PluginRefusedError):
        atomic_validated_commit(
            ledger,
            {"main.bean": b'plugin "beancount.plugins.auto_accounts"\n'},
            validate_with_bean_check=False,
        )
    assert main.read_bytes() == b"; safe\n"
    assert not (ledger / STAGING_DIR_NAME).exists()

    # Simulate an interrupted crash leaving .ledgercomb-staging/manifest.json behind.
    staging = ledger / STAGING_DIR_NAME
    staging.mkdir(mode=0o700)
    (staging / "bak_0.bin").write_bytes(b"; pre-crash\n")
    (staging / MANIFEST_NAME).write_text(
        json.dumps(
            {
                "files": [
                    {"rel_path": "main.bean", "existed": True, "backup_name": "bak_0.bin"},
                    {"rel_path": "created.bean", "existed": False, "backup_name": ""},
                ]
            }
        ),
        encoding="utf-8",
    )
    main.write_bytes(b"; corrupted mid-write\n")
    (ledger / "created.bean").write_bytes(b"; stray\n")

    assert recover_interrupted_staging(ledger) is True
    assert main.read_bytes() == b"; pre-crash\n"
    assert not (ledger / "created.bean").exists()
    assert not staging.exists()
    assert recover_interrupted_staging(ledger) is False


def test_atomic_commit_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    with pytest.raises(ConfigurationError):
        atomic_validated_commit(
            ledger,
            {"../escape.bean": b"; nope\n"},
            validate_with_bean_check=False,
        )
    with pytest.raises(ConfigurationError):
        atomic_validated_commit(
            ledger,
            {f"{STAGING_DIR_NAME}/x.bean": b"; nope\n"},
            validate_with_bean_check=False,
        )
    outside = tmp_path / "outside.bean"
    outside.write_text("; target\n", encoding="utf-8")
    (ledger / "sym.bean").symlink_to(outside)
    with pytest.raises(ConfigurationError):
        atomic_validated_commit(
            ledger,
            {"sym.bean": b"; overwrite\n"},
            validate_with_bean_check=False,
        )


def test_real_bean_check_rollback_if_installed(tmp_path: Path) -> None:
    bean_check = shutil.which("bean-check")
    if bean_check is None:
        pytest.skip("bean-check is not installed in this environment")

    ledger = tmp_path / "ledger"
    ledger.mkdir()
    valid_main = (
        b'option "operating_currency" "USD"\n'
        b"2026-01-01 open Assets:Checking\n"
        b"2026-01-01 open Expenses:Food\n"
        b'include "transactions.bean"\n'
    )
    valid_tx = (
        b'2026-01-02 * "Corner Market" "Groceries"\n'
        b"  Assets:Checking  -25.00 USD\n"
        b"  Expenses:Food     25.00 USD\n"
    )
    updated = atomic_validated_commit(
        ledger,
        {"main.bean": valid_main, "transactions.bean": valid_tx},
        bean_check_executable=bean_check,
    )
    assert updated == ["main.bean", "transactions.bean"]

    bad_tx = (
        b'2026-01-02 * "Corner Market" "Broken"\n'
        b"  Assets:Checking  -25.00 USD\n"
        b"  Expenses:Food     20.00 USD\n"
    )
    with pytest.raises(LedgerRollbackError):
        atomic_validated_commit(
            ledger,
            {"transactions.bean": bad_tx},
            bean_check_executable=bean_check,
        )
    assert (ledger / "transactions.bean").read_bytes() == valid_tx
    check = subprocess.run(  # noqa: S603 - resolved bean-check binary, no shell
        [bean_check, str(ledger / "main.bean")],
        capture_output=True,
        text=True,
    )
    assert check.returncode == 0, check.stderr


def test_scan_rejects_globs_and_detects_bom_prefixed_plugin(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    sub = ledger / "sub"
    sub.mkdir(parents=True)
    (sub / "extra.inc").write_text('plugin "hidden.mod"\n', encoding="utf-8")

    with pytest.raises(ConfigurationError, match="Glob"):
        scan_for_beancount_plugins(ledger, {"main.bean": 'include "sub/*.inc"\n'})

    with pytest.raises(ConfigurationError, match="Glob"):
        scan_for_beancount_plugins(ledger, {"main.bean": 'include "*/*.bean"\n'})

    bom_plugin = '\ufeffplugin "beancount.plugins.auto_accounts"\n'
    (ledger / "bom.bean").write_bytes(bom_plugin.encode("utf-8"))
    found_disk = scan_for_beancount_plugins(ledger)
    assert len(found_disk) == 1
    assert "bom.bean" in found_disk[0]
    assert "auto_accounts" in found_disk[0]

    found_cand = scan_for_beancount_plugins(
        ledger,
        {"bom.bean": "; clean\n", "main.bean": bom_plugin},
    )
    assert len(found_cand) == 1
    assert "main.bean" in found_cand[0]


def test_recover_cleans_orphan_staging_without_manifest(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger"
    ledger.mkdir()
    live = ledger / "main.bean"
    live.write_bytes(b"; keep intact\n")

    # Empty orphaned staging directory is cleaned up.
    staging = ledger / STAGING_DIR_NAME
    staging.mkdir(mode=0o700)
    assert recover_interrupted_staging(ledger) is True
    assert not staging.exists()
    assert live.read_bytes() == b"; keep intact\n"

    # Orphaned staging dir containing only bak_*.bin is cleaned up without touching live files.
    staging.mkdir(mode=0o700)
    (staging / "bak_0.bin").write_bytes(b"; old backup\n")
    assert recover_interrupted_staging(ledger) is True
    assert not staging.exists()
    assert live.read_bytes() == b"; keep intact\n"

    # Unexpected foreign file leaves staging dir untouched.
    staging.mkdir(mode=0o700)
    (staging / "bak_0.bin").write_bytes(b"; old backup\n")
    (staging / "keep.txt").write_bytes(b"foreign\n")
    assert recover_interrupted_staging(ledger) is False
    assert staging.exists()
