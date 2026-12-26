"""Allowlist-only health status telemetry writer and SSRF-guarded webhook notifier."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import re
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ledgercomb import __version__
from ledgercomb._safe_io import (
    atomic_write_0600,
    build_safe_opener,
    read_bounded_response,
    redact_url,
    validate_endpoint_url,
)
from ledgercomb.exceptions import ConfigurationError, LedgerCombError, UnsafeEndpointError
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text

SCHEMA_VERSION = 1
ALLOWED_STATES: frozenset[str] = frozenset({"Healthy", "Attention needed", "Degraded"})
ALLOWED_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
ALLOWED_SLUG_RE = re.compile(r"^acct-[0-9a-f]{10}$")
ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "state",
        "updated_at",
        "dry_run",
        "counts",
        "quota",
        "stale_account_ids",
        "quarantined_account_ids",
        "warning_codes",
        "error_codes",
    }
)
ALLOWED_COUNT_KEYS: frozenset[str] = frozenset(
    {
        "connections",
        "accounts",
        "settled_transactions",
        "pending_transactions",
        "holdings",
        "warnings",
        "updated_files",
    }
)
ALLOWED_QUOTA_KEYS: frozenset[str] = frozenset({"used", "cap", "circuit_open"})

_DEFAULT_USER_AGENT = f"LedgerComb/{__version__}"
_MAX_WEBHOOK_RESPONSE_BYTES = 65_536


def opaque_account_slug(conn_id: str, account_id: str) -> str:
    """Return a non-reversible opaque account slug safe for allowlist telemetry."""
    digest = hashlib.sha256(f"{conn_id}\x1f{account_id}".encode()).hexdigest()[:10]
    return f"acct-{digest}"


def _require_non_negative_int(value: object, field_name: str) -> int:
    if type(value) is not int or value < 0:
        type_name = type(value).__name__
        raise ConfigurationError(
            f"Telemetry field '{field_name}' must be a non-negative int, got {type_name}"
        )
    return value


def _validate_iso_timestamp(value: object) -> str:
    if type(value) is not str or not value.strip():
        raise ConfigurationError("Telemetry field 'updated_at' must be a non-empty ISO timestamp")
    candidate = value.strip()
    if "T" not in candidate and "t" not in candidate:
        raise ConfigurationError(
            "Telemetry field 'updated_at' must include date and time in ISO 8601 format"
        )
    normalized = f"{candidate[:-1]}+00:00" if candidate.endswith(("Z", "z")) else candidate
    try:
        datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ConfigurationError(
            "Telemetry field 'updated_at' is not a valid ISO 8601 timestamp"
        ) from exc
    return candidate


def _validate_pattern_list(
    value: object,
    field_name: str,
    pattern: re.Pattern[str],
) -> list[str]:
    if not isinstance(value, list | tuple):
        raise ConfigurationError(f"Telemetry field '{field_name}' must be a list of strings")
    result: list[str] = []
    for item in value:
        if type(item) is not str or not pattern.fullmatch(item):
            raise ConfigurationError(f"Telemetry field '{field_name}' contains disallowed entry")
        result.append(item)
    return result


def validate_allowlist_telemetry(payload: Mapping[str, object]) -> dict[str, object]:
    """Validate that a telemetry payload strictly matches the zero-PII allowlist schema."""
    if not isinstance(payload, Mapping):
        raise ConfigurationError("Telemetry payload must be a mapping")

    keys = set(payload.keys())
    extra_keys = keys - ALLOWED_TOP_KEYS
    if extra_keys:
        raise ConfigurationError(f"Unexpected top-level telemetry key(s) ({len(extra_keys)})")
    missing_keys = sorted(ALLOWED_TOP_KEYS - keys)
    if missing_keys:
        raise ConfigurationError(
            f"Telemetry payload is missing required key(s): {', '.join(missing_keys)}"
        )

    schema_version = payload["schema_version"]
    if type(schema_version) is not int:
        raise ConfigurationError("Telemetry field 'schema_version' must be int 1")
    if schema_version != SCHEMA_VERSION:
        raise ConfigurationError(
            f"Telemetry field 'schema_version' must equal {SCHEMA_VERSION}, got {schema_version}"
        )

    state = payload["state"]
    if type(state) is not str or state not in ALLOWED_STATES:
        raise ConfigurationError("Telemetry field 'state' must be one of the allowed states")

    updated_at = _validate_iso_timestamp(payload["updated_at"])

    dry_run = payload["dry_run"]
    if type(dry_run) is not bool:
        raise ConfigurationError("Telemetry field 'dry_run' must be a bool")

    counts_raw = payload["counts"]
    if not isinstance(counts_raw, Mapping):
        raise ConfigurationError("Telemetry field 'counts' must be a mapping")
    counts_keys = set(counts_raw.keys())
    extra_counts = counts_keys - ALLOWED_COUNT_KEYS
    if extra_counts:
        raise ConfigurationError(
            f"Telemetry 'counts' contains unexpected key(s) ({len(extra_counts)})"
        )
    missing_counts = sorted(ALLOWED_COUNT_KEYS - counts_keys)
    if missing_counts:
        raise ConfigurationError(
            f"Telemetry 'counts' is missing required key(s): {', '.join(missing_counts)}"
        )
    counts: dict[str, int] = {
        key: _require_non_negative_int(counts_raw[key], f"counts.{key}")
        for key in sorted(ALLOWED_COUNT_KEYS)
    }

    quota_raw = payload["quota"]
    if not isinstance(quota_raw, Mapping):
        raise ConfigurationError("Telemetry field 'quota' must be a mapping")
    quota_keys = set(quota_raw.keys())
    extra_quota = quota_keys - ALLOWED_QUOTA_KEYS
    if extra_quota:
        raise ConfigurationError(
            f"Telemetry 'quota' contains unexpected key(s) ({len(extra_quota)})"
        )
    missing_quota = sorted(ALLOWED_QUOTA_KEYS - quota_keys)
    if missing_quota:
        raise ConfigurationError(
            f"Telemetry 'quota' is missing required key(s): {', '.join(missing_quota)}"
        )
    quota_used = _require_non_negative_int(quota_raw["used"], "quota.used")
    quota_cap = _require_non_negative_int(quota_raw["cap"], "quota.cap")
    circuit_open = quota_raw["circuit_open"]
    if type(circuit_open) is not bool:
        raise ConfigurationError("Telemetry field 'quota.circuit_open' must be a bool")

    stale_account_ids = _validate_pattern_list(
        payload["stale_account_ids"], "stale_account_ids", ALLOWED_SLUG_RE
    )
    quarantined_account_ids = _validate_pattern_list(
        payload["quarantined_account_ids"], "quarantined_account_ids", ALLOWED_SLUG_RE
    )
    warning_codes = _validate_pattern_list(
        payload["warning_codes"], "warning_codes", ALLOWED_CODE_RE
    )
    error_codes = _validate_pattern_list(payload["error_codes"], "error_codes", ALLOWED_CODE_RE)

    return {
        "schema_version": schema_version,
        "state": state,
        "updated_at": updated_at,
        "dry_run": dry_run,
        "counts": counts,
        "quota": {
            "used": quota_used,
            "cap": quota_cap,
            "circuit_open": circuit_open,
        },
        "stale_account_ids": stale_account_ids,
        "quarantined_account_ids": quarantined_account_ids,
        "warning_codes": warning_codes,
        "error_codes": error_codes,
    }


def build_health_status(
    *,
    state: str,
    dry_run: bool,
    counts: Mapping[str, int],
    quota_used: int = 0,
    quota_cap: int = 12,
    circuit_open: bool = False,
    stale_account_ids: Sequence[str] = (),
    quarantined_account_ids: Sequence[str] = (),
    warning_codes: Sequence[str] = (),
    error_codes: Sequence[str] = (),
    updated_at: str | None = None,
) -> dict[str, object]:
    """Construct and validate an allowlist-only health status telemetry document."""
    if not isinstance(counts, Mapping):
        raise ConfigurationError("Telemetry field 'counts' must be a mapping")
    extra_counts = set(counts.keys()) - ALLOWED_COUNT_KEYS
    if extra_counts:
        raise ConfigurationError(
            f"Telemetry 'counts' contains unexpected key(s) ({len(extra_counts)})"
        )
    normalized_counts: dict[str, object] = {key: counts.get(key, 0) for key in ALLOWED_COUNT_KEYS}
    ts = (
        updated_at
        if updated_at is not None
        else datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )
    raw_payload: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "state": state,
        "updated_at": ts,
        "dry_run": dry_run,
        "counts": normalized_counts,
        "quota": {
            "used": quota_used,
            "cap": quota_cap,
            "circuit_open": circuit_open,
        },
        "stale_account_ids": sorted(set(stale_account_ids)),
        "quarantined_account_ids": sorted(set(quarantined_account_ids)),
        "warning_codes": sorted(set(warning_codes)),
        "error_codes": sorted(set(error_codes)),
    }
    return validate_allowlist_telemetry(raw_payload)


def write_status_file(status_path: Path, payload: Mapping[str, object]) -> Path:
    """Validate and atomically write allowlist health telemetry with mode 0o600."""
    validated = validate_allowlist_telemetry(payload)
    encoded = (json.dumps(validated, sort_keys=True, indent=2) + "\n").encode("utf-8")
    atomic_write_0600(status_path, encoded)
    return status_path


def _close_http_error(exc: urllib.error.HTTPError) -> None:
    if exc.fp is not None:
        with contextlib.suppress(OSError):
            exc.fp.close()
    with contextlib.suppress(OSError):
        exc.close()


class WebhookNotifier:
    """``Notifier`` delivering validated allowlist health status JSON over HTTPS."""

    def __init__(
        self,
        webhook_url: str,
        *,
        allowed_private_hosts: frozenset[str] = frozenset(),
        opener: urllib.request.OpenerDirector | None = None,
        timeout: float = 15.0,
    ) -> None:
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ConfigurationError(f"timeout must be a finite positive number, got {timeout!r}")
        validate_endpoint_url(webhook_url, allowed_private_hosts=allowed_private_hosts)
        self._webhook_url = webhook_url
        self._allowed_private_hosts = frozenset(allowed_private_hosts)
        self._opener = opener
        self._timeout = float(timeout)

    @property
    def name(self) -> str:
        """Return notifier identifier."""
        return "webhook"

    def notify(self, status_payload: dict[str, object]) -> bool:
        """Validate allowlist schema and POST telemetry JSON, returning True on HTTP 2xx."""
        validated = validate_allowlist_telemetry(status_payload)
        body = json.dumps(validated, sort_keys=True, separators=(",", ":")).encode("utf-8")
        http_opener = (
            self._opener
            if self._opener is not None
            else build_safe_opener(allowed_private_hosts=self._allowed_private_hosts)
        )
        req = urllib.request.Request(  # noqa: S310 - validated URL via build_safe_opener
            self._webhook_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": _DEFAULT_USER_AGENT,
            },
            method="POST",
        )
        try:
            with http_opener.open(req, timeout=self._timeout) as resp:
                status = int(getattr(resp, "status", resp.getcode()))
                with contextlib.suppress(OSError):
                    read_bounded_response(resp, limit=_MAX_WEBHOOK_RESPONSE_BYTES)
        except UnsafeEndpointError as exc:
            detail = redact_secrets(terminal_safe_text(str(exc)))
            raise UnsafeEndpointError(
                f"Webhook blocked at {redact_url(self._webhook_url)}: {detail}"
            ) from None
        except urllib.error.HTTPError as exc:
            status = exc.code
            _close_http_error(exc)
            url = redact_url(self._webhook_url)
            raise LedgerCombError(f"Webhook HTTP {status} at {url}") from None
        except (urllib.error.URLError, OSError) as exc:
            detail = redact_secrets(terminal_safe_text(str(exc)))
            raise LedgerCombError(
                f"Webhook delivery failed at {redact_url(self._webhook_url)}: {detail}"
            ) from None
        if 200 <= status < 300:
            return True
        raise LedgerCombError(f"Webhook returned HTTP {status} at {redact_url(self._webhook_url)}")


__all__ = [
    "ALLOWED_CODE_RE",
    "ALLOWED_COUNT_KEYS",
    "ALLOWED_QUOTA_KEYS",
    "ALLOWED_SLUG_RE",
    "ALLOWED_STATES",
    "ALLOWED_TOP_KEYS",
    "SCHEMA_VERSION",
    "WebhookNotifier",
    "build_health_status",
    "opaque_account_slug",
    "validate_allowlist_telemetry",
    "write_status_file",
]
