"""Rolling request quota guard and circuit breaker for upstream financial APIs."""

from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ledgercomb._safe_io import PinnedDir
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    QuotaExceededError,
    RateLimitCircuitOpenError,
)
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text

_MAX_CAP = 20
_MAX_STATE_BYTES = 1_048_576
_MAX_TIMESTAMPS = 1024
_MAX_FUTURE_SKEW_SECONDS = 300.0
_MAX_LOCK_ATTEMPTS = 5
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _validate_now(now: float | None, window_seconds: int) -> float:
    current = time.time() if now is None else float(now)
    try:
        window_start = current - window_seconds
    except OverflowError as exc:
        raise ConfigurationError(f"Timestamp/window overflow, got {now!r}") from exc
    if not math.isfinite(current) or current < 0 or not math.isfinite(window_start):
        raise ConfigurationError(f"Timestamp must be finite and non-negative, got {now!r}")
    return current


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _parse_state(raw: bytes, state_path: Path) -> tuple[list[float], bool, str | None]:
    try:
        payload: Any = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys_hook,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ConfigurationError(f"Corrupt quota state file: {state_path}") from exc
    if not isinstance(payload, dict):
        raise ConfigurationError(f"Quota state must be a JSON object: {state_path}")
    timestamps_raw = payload.get("timestamps")
    circuit_open = payload.get("circuit_open")
    circuit_reason = payload.get("circuit_reason")
    if not isinstance(timestamps_raw, list):
        raise ConfigurationError(f"Quota state 'timestamps' must be a list: {state_path}")
    if len(timestamps_raw) > _MAX_TIMESTAMPS:
        raise ConfigurationError(
            f"Quota state contains too many timestamps ({len(timestamps_raw)}): {state_path}"
        )
    timestamps: list[float] = []
    for entry in timestamps_raw:
        if isinstance(entry, bool) or not isinstance(entry, int | float):
            raise ConfigurationError(f"Quota state timestamp must be numeric: {state_path}")
        val = float(entry)
        if not math.isfinite(val) or val < 0:
            raise ConfigurationError(
                f"Quota state timestamp must be finite and non-negative: {state_path}"
            )
        timestamps.append(val)
    if not isinstance(circuit_open, bool):
        raise ConfigurationError(f"Quota state 'circuit_open' must be boolean: {state_path}")
    if circuit_reason is not None:
        if not isinstance(circuit_reason, str):
            raise ConfigurationError(
                f"Quota state 'circuit_reason' must be a string or null: {state_path}"
            )
        circuit_reason = redact_secrets(terminal_safe_text(circuit_reason)) or None
    return timestamps, circuit_open, circuit_reason


class RollingQuotaGuard:
    """Process-safe rolling-window request ceiling with persistent circuit breaker."""

    def __init__(
        self,
        state_path: Path,
        cap: int = 12,
        window_seconds: int = 86400,
    ) -> None:
        raw_path = str(state_path)
        if not raw_path or "\x00" in raw_path or ".." in state_path.parts or not state_path.name:
            raise ConfigurationError(f"Invalid quota state path: {state_path!r}")
        abs_path = Path(os.path.abspath(raw_path))
        if not abs_path.name:
            raise ConfigurationError(f"Quota state path must reference a file: {state_path!r}")
        if isinstance(cap, bool) or not (1 <= cap <= _MAX_CAP):
            raise ConfigurationError(f"cap must be between 1 and {_MAX_CAP}, got {cap!r}")
        if isinstance(window_seconds, bool) or window_seconds <= 0:
            raise ConfigurationError(
                f"window_seconds must be a positive integer, got {window_seconds!r}"
            )
        self._state_path = abs_path
        self._state_name = abs_path.name
        self._lock_name = f"{abs_path.name}.lock"
        self._cap = cap
        self._window_seconds = window_seconds

    @property
    def state_path(self) -> Path:
        """Return the absolute path to the persisted JSON state file."""
        return self._state_path

    @property
    def cap(self) -> int:
        """Return the maximum permitted requests per rolling window."""
        return self._cap

    @property
    def window_seconds(self) -> int:
        """Return the rolling window length in seconds."""
        return self._window_seconds

    @contextmanager
    def _locked_dir(self) -> Iterator[PinnedDir]:
        with PinnedDir(self._state_path.parent, create=True) as pdir:
            flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
            lock_path = self._state_path.parent / self._lock_name
            lock_fd: int | None = None
            for _ in range(_MAX_LOCK_ATTEMPTS):
                try:
                    fd = os.open(pdir._target(self._lock_name), flags, 0o600, **pdir._dir_kw())
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ConfigurationError(
                            f"Refusing symlink lock file: {lock_path}"
                        ) from exc
                    raise
                try:
                    fd_st = os.fstat(fd)
                    if not stat.S_ISREG(fd_st.st_mode) or fd_st.st_nlink != 1:
                        raise ConfigurationError(
                            f"Refusing non-regular or hardlinked lock file: {lock_path}"
                        )
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, 0o600)
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    try:
                        path_st = os.lstat(pdir._target(self._lock_name), **pdir._dir_kw())
                    except FileNotFoundError:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                        os.close(fd)
                        continue
                    if stat.S_ISLNK(path_st.st_mode) or (
                        path_st.st_dev,
                        path_st.st_ino,
                    ) != (fd_st.st_dev, fd_st.st_ino):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                        os.close(fd)
                        continue
                    lock_fd = fd
                    break
                except BaseException:
                    os.close(fd)
                    raise
            if lock_fd is None:
                raise ConfigurationError(f"Unable to acquire stable lock file: {lock_path}")
            try:
                yield pdir
            finally:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)

    def _load(self, pdir: PinnedDir) -> tuple[list[float], bool, str | None]:
        try:
            raw = pdir.open_bytes(self._state_name, limit=_MAX_STATE_BYTES)
        except FileNotFoundError:
            return [], False, None
        except InputLimitError as exc:
            raise ConfigurationError(
                f"Unsafe or oversized quota state: {self._state_path}"
            ) from exc
        return _parse_state(raw, self._state_path)

    def _save(
        self,
        pdir: PinnedDir,
        timestamps: list[float],
        circuit_open: bool,
        circuit_reason: str | None,
    ) -> None:
        payload = json.dumps(
            {
                "timestamps": timestamps,
                "circuit_open": circuit_open,
                "circuit_reason": circuit_reason,
            },
            sort_keys=True,
        ).encode("utf-8")
        pdir.write_atomic_bytes(self._state_name, payload, mode=0o600)

    def _prune(self, timestamps: list[float], now: float) -> list[float]:
        max_allowed = now + _MAX_FUTURE_SKEW_SECONDS
        for ts in timestamps:
            if ts > max_allowed:
                raise ConfigurationError(
                    f"Quota state contains future timestamp beyond clock-skew tolerance: {ts!r}"
                )
        cutoff = now - self._window_seconds
        return [ts for ts in timestamps if ts > cutoff]

    def reserve_slot(self, now: float | None = None) -> int:
        """Reserve and persist one quota slot before sending an upstream request."""
        current = _validate_now(now, self._window_seconds)
        with self._locked_dir() as pdir:
            timestamps, circuit_open, circuit_reason = self._load(pdir)
            active = self._prune(timestamps, current)
            if circuit_open:
                reason = redact_secrets(terminal_safe_text(circuit_reason)) or "unknown"
                raise RateLimitCircuitOpenError(f"Quota circuit breaker is open ({reason})")
            if len(active) >= self._cap:
                raise QuotaExceededError(
                    f"Rolling quota ceiling reached ({len(active)}/{self._cap} "
                    f"in {self._window_seconds}s)"
                )
            active.append(current)
            self._save(pdir, active, False, None)
            return len(active)

    def trip_circuit_breaker(self, reason_code: str, now: float | None = None) -> None:
        """Open and persist the circuit breaker with a sanitized reason code."""
        current = _validate_now(now, self._window_seconds)
        safe_reason = redact_secrets(terminal_safe_text(reason_code)) or "rate_limit"
        with self._locked_dir() as pdir:
            timestamps, _circuit_open, _circuit_reason = self._load(pdir)
            active = self._prune(timestamps, current)
            self._save(pdir, active, True, safe_reason)

    def reset_circuit_breaker(self) -> None:
        """Clear the persisted circuit breaker flag while retaining active timestamps."""
        with self._locked_dir() as pdir:
            timestamps, _circuit_open, _circuit_reason = self._load(pdir)
            self._save(pdir, timestamps, False, None)

    def status(self, now: float | None = None) -> tuple[int, int, bool, str | None]:
        """Return (used, cap, circuit_open, circuit_reason) without mutating state."""
        current = _validate_now(now, self._window_seconds)
        with self._locked_dir() as pdir:
            timestamps, circuit_open, circuit_reason = self._load(pdir)
            active = self._prune(timestamps, current)
            return len(active), self._cap, circuit_open, circuit_reason
