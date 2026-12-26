"""Bootstrap smoke tests for ledgercomb package, CLI, and exception hierarchy."""

from __future__ import annotations

import pytest

from ledgercomb import __version__, cli
from ledgercomb.exceptions import (
    ConfigurationError,
    LedgerCombError,
    LedgerRollbackError,
    QuotaExceededError,
    UnsafeEndpointError,
)


def test_version_and_exceptions() -> None:
    assert __version__ == "0.1.0"
    for exc_cls in (
        ConfigurationError,
        LedgerRollbackError,
        QuotaExceededError,
        UnsafeEndpointError,
    ):
        assert issubclass(exc_cls, LedgerCombError)


def test_cli_runs_and_reports_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 0
    assert "LedgerComb 0.1.0" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "ledgercomb 0.1.0" in capsys.readouterr().out
