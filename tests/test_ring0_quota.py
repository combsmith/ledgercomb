"""Tests for Ring 0 rolling quota guard and circuit breaker."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from ledgercomb.exceptions import (
    ConfigurationError,
    QuotaExceededError,
    RateLimitCircuitOpenError,
)
from ledgercomb.quota import RollingQuotaGuard


class TestRollingQuotaGuardValidation:
    def test_validates_path_cap_and_window(self, tmp_path: Path) -> None:
        state_path = tmp_path / "quota.json"
        guard = RollingQuotaGuard(state_path, cap=12, window_seconds=86400)
        assert guard.state_path == state_path.resolve()
        assert guard.cap == 12
        assert guard.window_seconds == 86400

        for bad_path in (Path(""), Path("."), Path("a\x00b"), Path("a/../b"), Path("/")):
            with pytest.raises(ConfigurationError):
                RollingQuotaGuard(bad_path)
        for bad_cap in (0, -1, 21, True):
            with pytest.raises(ConfigurationError):
                RollingQuotaGuard(state_path, cap=bad_cap)
        for bad_window in (0, -10, False):
            with pytest.raises(ConfigurationError):
                RollingQuotaGuard(state_path, window_seconds=bad_window)

    def test_rejects_non_finite_timestamp(self, tmp_path: Path) -> None:
        guard = RollingQuotaGuard(tmp_path / "quota.json")
        with pytest.raises(ConfigurationError):
            guard.reserve_slot(now=float("inf"))
        with pytest.raises(ConfigurationError):
            guard.status(now=float("nan"))
        with pytest.raises(ConfigurationError):
            guard.status(now=-1.0)
        huge_window = RollingQuotaGuard(tmp_path / "huge.json", window_seconds=10**400)
        with pytest.raises(ConfigurationError, match="overflow"):
            huge_window.status(now=1000.0)


class TestRollingQuotaGuardBehavior:
    def test_pre_reservation_window_expiry_and_cap(self, tmp_path: Path) -> None:
        state_path = tmp_path / "nested" / "quota.json"
        guard = RollingQuotaGuard(state_path, cap=3, window_seconds=100)

        assert guard.status(now=1000.0) == (0, 3, False, None)
        assert not state_path.exists()

        assert guard.reserve_slot(now=1000.0) == 1
        assert guard.reserve_slot(now=1020.0) == 2
        assert guard.reserve_slot(now=1040.0) == 3
        assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(state_path.with_name("quota.json.lock").stat().st_mode) == 0o600

        with pytest.raises(QuotaExceededError):
            guard.reserve_slot(now=1099.0)

        # Exactly window_seconds after t=1000 expires the first slot.
        assert guard.status(now=1100.0) == (2, 3, False, None)
        assert guard.reserve_slot(now=1100.0) == 3
        with pytest.raises(QuotaExceededError):
            guard.reserve_slot(now=1119.0)

        # Clock skew forward timestamps are preserved rather than silently bypassed.
        assert guard.status(now=1050.0) == (3, 3, False, None)

        # Default now=None path works.
        fresh = RollingQuotaGuard(tmp_path / "default_now.json", cap=2, window_seconds=60)
        assert fresh.reserve_slot() == 1
        used, cap, is_open, reason = fresh.status()
        assert (used, cap, is_open, reason) == (1, 2, False, None)

    def test_circuit_breaker_trip_persist_and_reset(self, tmp_path: Path) -> None:
        state_path = tmp_path / "quota.json"
        guard = RollingQuotaGuard(state_path, cap=5, window_seconds=100)
        assert guard.reserve_slot(now=1000.0) == 1

        guard.trip_circuit_breaker("http_429\x1b[31m Basic dXNlcjpwYXNz", now=1010.0)
        used, cap, is_open, reason = guard.status(now=1010.0)
        assert (used, cap, is_open) == (1, 5, True)
        assert reason is not None
        assert "http_429" in reason
        assert "dXNlcjpwYXNz" not in reason
        assert "\x1b" not in reason

        # Persists across fresh instances.
        reloaded = RollingQuotaGuard(state_path, cap=5, window_seconds=100)
        with pytest.raises(RateLimitCircuitOpenError):
            reloaded.reserve_slot(now=1020.0)

        reloaded.reset_circuit_breaker()
        assert reloaded.status(now=1020.0) == (1, 5, False, None)
        assert reloaded.reserve_slot(now=1020.0) == 2

    def test_rejects_corrupt_state_and_symlinks(self, tmp_path: Path) -> None:
        state_path = tmp_path / "quota.json"
        guard = RollingQuotaGuard(state_path)

        bad_payloads = [
            b"{bad json",
            b"[]",
            b'{"timestamps":[],"timestamps":[],"circuit_open":false,"circuit_reason":null}',
            json.dumps(
                {"timestamps": "bad", "circuit_open": False, "circuit_reason": None}
            ).encode(),
            json.dumps(
                {"timestamps": [1.0] * 1025, "circuit_open": False, "circuit_reason": None}
            ).encode(),
            json.dumps(
                {"timestamps": [-5.0], "circuit_open": False, "circuit_reason": None}
            ).encode(),
            json.dumps(
                {"timestamps": [True], "circuit_open": False, "circuit_reason": None}
            ).encode(),
            json.dumps(
                {"timestamps": [float("inf")], "circuit_open": False, "circuit_reason": None}
            ).encode(),
            json.dumps({"timestamps": [], "circuit_open": "no", "circuit_reason": None}).encode(),
            json.dumps({"timestamps": [], "circuit_open": False, "circuit_reason": 123}).encode(),
        ]
        for payload in bad_payloads:
            state_path.write_bytes(payload)
            with pytest.raises(ConfigurationError):
                guard.status(now=1000.0)

        # Future timestamps beyond clock-skew tolerance fail closed.
        for future_ts in (1301.0, 1e15):
            state_path.write_bytes(
                json.dumps(
                    {"timestamps": [future_ts], "circuit_open": False, "circuit_reason": None}
                ).encode()
            )
            with pytest.raises(ConfigurationError, match="future timestamp"):
                guard.status(now=1000.0)

        # Persisted unsafe circuit_reason is sanitized on load and in reserve_slot.
        state_path.write_bytes(
            json.dumps(
                {
                    "timestamps": [],
                    "circuit_open": True,
                    "circuit_reason": "err\x1b[31m Bearer syn_tok_999",
                }
            ).encode()
        )
        _, _, is_open, reason = guard.status(now=1000.0)
        assert is_open is True
        assert reason is not None
        assert "\x1b" not in reason
        assert "syn_tok_999" not in reason
        with pytest.raises(RateLimitCircuitOpenError) as excinfo:
            guard.reserve_slot(now=1000.0)
        assert "\x1b" not in str(excinfo.value)
        assert "syn_tok_999" not in str(excinfo.value)

        outside = tmp_path / "outside.json"
        outside.write_bytes(b'{"timestamps":[],"circuit_open":false,"circuit_reason":null}')
        state_path.unlink()
        state_path.symlink_to(outside)
        with pytest.raises(ConfigurationError, match="Unsafe or oversized"):
            guard.status(now=1000.0)

        state_path.unlink()
        lock_path = tmp_path / "quota.json.lock"
        lock_path.unlink(missing_ok=True)
        lock_path.symlink_to(outside)
        with pytest.raises(ConfigurationError, match="symlink lock"):
            guard.status(now=1000.0)

    def test_rejects_fifo_hardlink_and_replaced_lock_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state_path = tmp_path / "quota.json"
        lock_path = tmp_path / "quota.json.lock"
        guard = RollingQuotaGuard(state_path)

        fchmod_called = False
        real_fchmod = os.fchmod

        def _spy_fchmod(fd: int, mode: int) -> None:
            nonlocal fchmod_called
            fchmod_called = True
            real_fchmod(fd, mode)

        monkeypatch.setattr(os, "fchmod", _spy_fchmod)

        # FIFO is refused without blocking or calling fchmod.
        os.mkfifo(lock_path)
        with pytest.raises(ConfigurationError, match="non-regular or hardlinked"):
            guard.status(now=1000.0)
        assert fchmod_called is False
        lock_path.unlink()

        # Hardlinked lock file is refused before fchmod.
        other = tmp_path / "other.lock"
        other.write_bytes(b"")
        os.link(other, lock_path)
        with pytest.raises(ConfigurationError, match="non-regular or hardlinked"):
            guard.status(now=1000.0)
        assert fchmod_called is False
        lock_path.unlink()

        # Replaced/unlinked lock retries once and succeeds, then fails after 5 mismatches.
        monkeypatch.setattr(os, "fchmod", real_fchmod)
        real_lstat = os.lstat
        lstat_calls = 0

        def _unlink_once(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            nonlocal lstat_calls
            lstat_calls += 1
            if lstat_calls == 1:
                raise FileNotFoundError("unlinked")
            return real_lstat(path, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(os, "lstat", _unlink_once)
            assert guard.status(now=1000.0) == (0, 12, False, None)
        assert lstat_calls == 2

        def _always_wrong_ino(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            st = real_lstat(path, *args, **kwargs)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino + 1,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        with monkeypatch.context() as mp:
            mp.setattr(os, "lstat", _always_wrong_ino)
            with pytest.raises(ConfigurationError, match="stable lock"):
                guard.status(now=1000.0)
