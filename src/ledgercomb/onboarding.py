"""Zero-PII onboarding scaffolding, custom PII rule loading, and preflight checks."""

from __future__ import annotations

import os
import re
import shutil
import stat
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from ledgercomb._safe_io import (
    PinnedDir,
    read_bounded_bytes,
    resolve_ledger_root,
)
from ledgercomb.exceptions import ConfigurationError, InputLimitError
from ledgercomb.models import NormalizedDataset
from ledgercomb.quota import RollingQuotaGuard
from ledgercomb.rules import MappingRuleset, load_mapping_ruleset, validate_safe_regex
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text, validate_currency
from ledgercomb.telemetry import opaque_account_slug

STATE_DIR_ENV = "LEDGERCOMB_STATE_DIR"
PII_RULES_FILE_ENV = "LEDGERCOMB_PII_RULES_FILE"

LedgerDialect = Literal["beancount", "hledger", "ledger"]
CheckStatus = Literal["ok", "warn", "fail"]

_VALID_DIALECTS: frozenset[str] = frozenset({"beancount", "hledger", "ledger"})
_MAX_PII_RULES_BYTES = 65_536
_MAX_FORBIDDEN_LITERALS = 64
_MIN_LITERAL_LEN = 2
_MAX_LITERAL_LEN = 256
_MAX_FORBIDDEN_REGEXES = 32
_MIN_REGEX_LEN = 1
_MAX_REGEX_LEN = 256
_MAX_ACCESS_URL_BYTES = 4_096
_MAX_UNMAPPED_PREVIEW = 5
_LOW_QUOTA_REMAINING_THRESHOLD = 2

_LIABILITY_ACCOUNT_TYPES: frozenset[str] = frozenset(
    {
        "credit",
        "credit_card",
        "card",
        "loan",
        "mortgage",
        "liability",
        "debt",
        "heloc",
        "line_of_credit",
    }
)
_DIGIT_RUN_RE = re.compile(r"\d{4,}")

_STARTER_GITIGNORE = ".ledgercomb-staging/\n*.key\n*access_url*\n*snapshot*.json\nquota*.json\n"


@dataclass(frozen=True, slots=True)
class OnboardingInitResult:
    """Summary of files scaffolded (or planned in dry-run mode) for a ledger workspace."""

    created_files: tuple[str, ...]
    skipped_existing: tuple[str, ...]
    unmapped_account_count: int


@dataclass(frozen=True, slots=True)
class PreflightCheckItem:
    """Result of a single non-destructive preflight validation check."""

    name: str
    status: CheckStatus
    detail: str


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """Aggregated preflight validation report with deterministic CLI exit code."""

    ok: bool
    has_warnings: bool
    exit_code: Literal[0, 1, 2]
    checks: tuple[PreflightCheckItem, ...]


def _safe_detail(text: str) -> str:
    return redact_secrets(terminal_safe_text(text))


def _sanitize_label(text: str) -> str:
    cleaned = _safe_detail(text)
    return _DIGIT_RUN_RE.sub("XXXX", cleaned)


def _validate_env_path(raw: str, label: str) -> Path:
    stripped = raw.strip()
    if "\x00" in stripped:
        raise ConfigurationError(f"{label} must not contain NUL bytes")
    if ".." in Path(stripped).parts:
        raise ConfigurationError(f"{label} must not contain '..' path traversal")
    return Path(os.path.abspath(os.path.expanduser(stripped)))


def resolve_state_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve the LedgerComb state directory from ``LEDGERCOMB_STATE_DIR`` or default XDG path."""
    env_map = env if env is not None else os.environ
    raw = env_map.get(STATE_DIR_ENV)
    if raw is not None and raw.strip():
        return _validate_env_path(raw, STATE_DIR_ENV)
    return Path.home() / ".local" / "state" / "ledgercomb"


def _parse_json_object(raw_text: str, source: Path) -> dict[str, Any]:
    import json

    try:
        loaded: Any = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"Invalid JSON in custom PII rules file: {source}") from exc
    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Custom PII rules root must be a JSON object: {source}")
    return loaded


def _validate_forbidden_literals(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigurationError("forbidden_literals must be a JSON list of strings")
    if len(raw) > _MAX_FORBIDDEN_LITERALS:
        raise ConfigurationError(
            f"forbidden_literals exceeds maximum count of {_MAX_FORBIDDEN_LITERALS}"
        )
    literals: list[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigurationError(f"forbidden_literals[{idx}] must be a string")
        stripped = item.strip()
        if not (_MIN_LITERAL_LEN <= len(stripped) <= _MAX_LITERAL_LEN):
            raise ConfigurationError(
                f"forbidden_literals[{idx}] stripped length must be between "
                f"{_MIN_LITERAL_LEN} and {_MAX_LITERAL_LEN}"
            )
        literals.append(stripped)
    return tuple(literals)


def _validate_forbidden_regexes(raw: Any) -> tuple[re.Pattern[str], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigurationError("forbidden_regexes must be a JSON list of strings")
    if len(raw) > _MAX_FORBIDDEN_REGEXES:
        raise ConfigurationError(
            f"forbidden_regexes exceeds maximum count of {_MAX_FORBIDDEN_REGEXES}"
        )
    compiled: list[re.Pattern[str]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigurationError(f"forbidden_regexes[{idx}] must be a string")
        if not (_MIN_REGEX_LEN <= len(item) <= _MAX_REGEX_LEN):
            raise ConfigurationError(
                f"forbidden_regexes[{idx}] length must be between "
                f"{_MIN_REGEX_LEN} and {_MAX_REGEX_LEN}"
            )
        try:
            validate_safe_regex(item, max_length=_MAX_REGEX_LEN)
            compiled.append(re.compile(item))
        except (ConfigurationError, re.error):
            raise ConfigurationError(
                f"forbidden_regexes[{idx}] is invalid or rejected by ReDoS guard"
            ) from None
    return tuple(compiled)


def load_custom_pii_patterns(
    rules_file: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[tuple[str, ...], tuple[re.Pattern[str], ...]]:
    """Load and validate optional user-supplied custom PII literals and safe regexes."""
    target: Path | None = rules_file
    if target is None:
        env_map = env if env is not None else os.environ
        raw = env_map.get(PII_RULES_FILE_ENV)
        if raw is None or not raw.strip():
            return ((), ())
        target = _validate_env_path(raw, PII_RULES_FILE_ENV)

    try:
        raw_bytes = read_bounded_bytes(target, limit=_MAX_PII_RULES_BYTES)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"Custom PII rules file not found: {target}") from exc
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigurationError(f"Custom PII rules file is not valid UTF-8: {target}") from exc

    data = _parse_json_object(raw_text, target)
    literals = (
        _validate_forbidden_literals(data["forbidden_literals"])
        if "forbidden_literals" in data
        else ()
    )
    regexes = (
        _validate_forbidden_regexes(data["forbidden_regexes"])
        if "forbidden_regexes" in data
        else ()
    )
    return (literals, regexes)


def scan_custom_pii(
    text: str,
    rel_path: str,
    literals: Sequence[str],
    regexes: Sequence[re.Pattern[str]],
) -> list[str]:
    """Scan text line-by-line against custom PII rules without echoing matched content."""
    folded_literals = tuple(item.casefold() for item in literals if item)
    if not folded_literals and not regexes:
        return []
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        folded_line = line.casefold() if folded_literals else ""
        if any(lit in folded_line for lit in folded_literals) or any(
            pattern.search(line) is not None for pattern in regexes
        ):
            findings.append(f"{rel_path}:{lineno}: custom PII rule violation")
    return findings


def _build_ledger_files(dialect: LedgerDialect, currency: str) -> dict[str, bytes]:
    ext = "bean" if dialect == "beancount" else "journal"
    managed_stub = b"; Managed by LedgerComb sync\n"
    managed_names: tuple[str, ...]
    if dialect == "beancount":
        managed_names = (
            "accounts.bean",
            "transactions.bean",
            "balances.bean",
            "holdings_units.bean",
            "prices.bean",
        )
        include_lines = "\n".join(f'include "{name}"' for name in managed_names)
        main_content = (
            "; LedgerComb starter ledger (synthetic template)\n"
            'option "title" "Personal Ledger"\n'
            f'option "operating_currency" "{currency}"\n\n'
            'include "manual_accounts.bean"\n'
            'include "manual_assets.bean"\n'
            f"{include_lines}\n"
        )
        manual_accounts = "; Manually opened accounts (edit or append as needed)\n"
        manual_assets = "; Manually tracked non-synced assets and liabilities\n"
    else:
        managed_names = (
            "accounts.journal",
            "prices.journal",
            "balances.journal",
            "transactions.journal",
        )
        include_lines = "\n".join(f"include {name}" for name in managed_names)
        main_content = (
            "; LedgerComb starter journal (synthetic template)\n"
            f"; Primary currency: {currency}\n\n"
            "include manual_accounts.journal\n"
            "include manual_assets.journal\n"
            f"{include_lines}\n"
        )
        manual_accounts = "; Manually declared accounts (edit or append as needed)\n"
        manual_assets = "; Manually tracked non-synced assets and liabilities\n"
    files: dict[str, bytes] = {
        f"main.{ext}": main_content.encode("utf-8"),
        f"manual_accounts.{ext}": manual_accounts.encode("utf-8"),
        f"manual_assets.{ext}": manual_assets.encode("utf-8"),
    }
    for managed_name in managed_names:
        files[managed_name] = managed_stub
    files[".gitignore"] = _STARTER_GITIGNORE.encode("utf-8")
    return files


def _build_starter_rules_yaml(dataset: NormalizedDataset | None) -> tuple[bytes, int]:
    accounts_map: dict[str, str] = {}
    comments: list[str] = [
        "# LedgerComb starter mapping ruleset",
        "# Replace Assets:Unmapped:* / Liabilities:Unmapped:* placeholders with final accounts.",
    ]
    unmapped_count = 0
    if dataset is not None:
        unmapped_count = len(dataset.accounts)
        if dataset.accounts:
            comments.append("# Discovered accounts (amounts and long digit runs omitted):")
        for idx, acct in enumerate(dataset.accounts, start=1):
            is_liability = acct.account_type.strip().lower() in _LIABILITY_ACCOUNT_TYPES
            prefix = "Liabilities:Unmapped" if is_liability else "Assets:Unmapped"
            placeholder = f"{prefix}:Acct{idx:03d}"
            accounts_map[f"{acct.conn_id}:{acct.id}"] = placeholder
            safe_name = _sanitize_label(acct.name) or f"Account {idx:03d}"
            safe_type = _sanitize_label(acct.account_type) or "unknown"
            comments.append(f"# Acct{idx:03d}: {safe_name} ({safe_type}) -> {placeholder}")

    payload: dict[str, Any] = {
        "defaults": {
            "unmapped_expense": "Expenses:Uncategorized",
            "unmapped_income": "Income:Uncategorized",
            "opening_balances": "Equity:Opening-Balances",
            "holdings_equity": "Equity:Opening-Balances:Holdings",
            "transfers_clearing": "Equity:Transfers",
        },
        "transfers": {
            "window_days": 5,
            "orphan_days": 7,
        },
        "accounts": accounts_map,
        "rules": [],
    }
    body = yaml.safe_dump(payload, sort_keys=False, allow_unicode=False)
    rendered = "\n".join(comments) + "\n\n" + body
    return rendered.encode("utf-8"), unmapped_count


def _write_or_skip(
    parent_dir: Path,
    entries: Sequence[tuple[str, bytes]],
    *,
    dry_run: bool,
    created: list[str],
    skipped: list[str],
) -> None:
    if dry_run:
        for name, _data in entries:
            target = parent_dir / name
            if os.path.lexists(target):
                skipped.append(str(target))
            else:
                created.append(str(target))
        return

    with PinnedDir(parent_dir, create=True) as pdir:
        for name, data in entries:
            target = pdir.path / name
            try:
                os.lstat(pdir._target(name), **pdir._dir_kw())
            except FileNotFoundError:
                pdir.write_atomic_bytes(name, data, mode=0o600)
                created.append(str(target))
            else:
                skipped.append(str(target))


def scaffold_workspace(
    ledger_dir: Path,
    *,
    rules_out: Path | None = None,
    dataset: NormalizedDataset | None = None,
    dialect: LedgerDialect = "beancount",
    primary_currency: str = "USD",
    dry_run: bool = True,
) -> OnboardingInitResult:
    """Scaffold starter ledger files and optional YAML mapping rules without overwriting."""
    if dialect not in _VALID_DIALECTS:
        raise ConfigurationError(
            f"Unsupported dialect {dialect!r}; expected 'beancount', 'hledger', or 'ledger'"
        )
    try:
        currency = validate_currency(primary_currency)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc

    root = resolve_ledger_root(ledger_dir)
    ledger_files = _build_ledger_files(dialect, currency)

    rules_bytes, unmapped_count = _build_starter_rules_yaml(dataset)
    resolved_rules_out: Path | None = None
    if rules_out is not None:
        resolved_rules_out = resolve_ledger_root(rules_out)

    created: list[str] = []
    skipped: list[str] = []
    _write_or_skip(
        root,
        list(ledger_files.items()),
        dry_run=dry_run,
        created=created,
        skipped=skipped,
    )
    if resolved_rules_out is not None:
        _write_or_skip(
            resolved_rules_out.parent,
            [(resolved_rules_out.name, rules_bytes)],
            dry_run=dry_run,
            created=created,
            skipped=skipped,
        )

    return OnboardingInitResult(
        created_files=tuple(created),
        skipped_existing=tuple(skipped),
        unmapped_account_count=unmapped_count,
    )


def _read_checked_secret_file(
    secret_path: Path,
    *,
    check_name: str,
    label: str,
) -> str | PreflightCheckItem:
    safe_path = _safe_detail(str(secret_path))
    try:
        st = os.lstat(secret_path)
    except FileNotFoundError:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} not found: {safe_path}",
        )
    except OSError as exc:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"Cannot stat {label} {safe_path}: {_safe_detail(str(exc))}",
        )

    if stat.S_ISLNK(st.st_mode):
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} must not be a symlink: {safe_path}",
        )
    if not stat.S_ISREG(st.st_mode):
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} must be a regular file: {safe_path}",
        )
    if (st.st_mode & 0o077) != 0:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} permissions allow group/other access (expected 0600): {safe_path}",
        )

    try:
        raw_bytes = read_bounded_bytes(secret_path, limit=_MAX_ACCESS_URL_BYTES)
    except (InputLimitError, OSError) as exc:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"Cannot read {label} {safe_path}: {_safe_detail(str(exc))}",
        )
    try:
        content = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} is not valid UTF-8: {safe_path}",
        )
    if not content:
        return PreflightCheckItem(
            name=check_name,
            status="fail",
            detail=f"{label} is empty: {safe_path}",
        )
    return content


def _check_access_url_file(access_url_file: Path) -> PreflightCheckItem:
    safe_path = _safe_detail(str(access_url_file))
    checked = _read_checked_secret_file(
        access_url_file,
        check_name="access_url_file",
        label="Access URL file",
    )
    if isinstance(checked, PreflightCheckItem):
        return checked
    content = checked
    if any(ch.isspace() or ord(ch) < 32 for ch in content):
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL contains invalid whitespace or control characters: {safe_path}",
        )
    if not content.lower().startswith("https://"):
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL must use https:// scheme: {safe_path}",
        )
    try:
        parsed = urllib.parse.urlsplit(content)
    except ValueError:
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL has invalid syntax: {safe_path}",
        )
    if not parsed.hostname:
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL is missing hostname: {safe_path}",
        )
    if not parsed.username or not parsed.password:
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL is missing Basic Auth credentials: {safe_path}",
        )
    if parsed.query or parsed.fragment:
        return PreflightCheckItem(
            name="access_url_file",
            status="fail",
            detail=f"Access URL must not contain query or fragment parameters: {safe_path}",
        )
    return PreflightCheckItem(
        name="access_url_file",
        status="ok",
        detail=f"Access URL file verified (mode 0600, https): {safe_path}",
    )


def _check_lunchflow_key_file(key_file: Path) -> PreflightCheckItem:
    safe_path = _safe_detail(str(key_file))
    checked = _read_checked_secret_file(
        key_file,
        check_name="lunchflow_key_file",
        label="Lunch Flow API key file",
    )
    if isinstance(checked, PreflightCheckItem):
        return checked
    if any(ord(ch) < 32 for ch in checked):
        return PreflightCheckItem(
            name="lunchflow_key_file",
            status="fail",
            detail=f"Lunch Flow API key file contains invalid control characters: {safe_path}",
        )
    return PreflightCheckItem(
        name="lunchflow_key_file",
        status="ok",
        detail=f"Lunch Flow API key file verified (mode 0600): {safe_path}",
    )


def _check_quota_file(quota_file: Path) -> PreflightCheckItem:
    try:
        used, cap, circuit_open, circuit_reason = RollingQuotaGuard(quota_file).status()
    except (ConfigurationError, InputLimitError, OSError) as exc:
        return PreflightCheckItem(
            name="quota_file",
            status="fail",
            detail=f"Quota state file error: {_safe_detail(str(exc))}",
        )

    remaining = cap - used
    if circuit_open:
        reason = _safe_detail(circuit_reason or "unknown")
        return PreflightCheckItem(
            name="quota_file",
            status="warn",
            detail=f"Quota circuit breaker is open ({reason}); {used}/{cap} used",
        )
    if remaining <= _LOW_QUOTA_REMAINING_THRESHOLD:
        return PreflightCheckItem(
            name="quota_file",
            status="warn",
            detail=f"Quota running low: {used}/{cap} used ({remaining} remaining)",
        )
    return PreflightCheckItem(
        name="quota_file",
        status="ok",
        detail=f"Quota healthy: {used}/{cap} used ({remaining} remaining)",
    )


def _check_ledger_dir(ledger_dir: Path) -> PreflightCheckItem:
    try:
        resolved = resolve_ledger_root(ledger_dir)
    except ConfigurationError as exc:
        return PreflightCheckItem(
            name="ledger_dir",
            status="fail",
            detail=_safe_detail(str(exc)),
        )
    if not resolved.exists():
        return PreflightCheckItem(
            name="ledger_dir",
            status="warn",
            detail=f"Ledger directory does not exist yet: {_safe_detail(str(resolved))}",
        )
    if not resolved.is_dir():
        return PreflightCheckItem(
            name="ledger_dir",
            status="fail",
            detail=f"Ledger path is not a directory: {_safe_detail(str(resolved))}",
        )
    return PreflightCheckItem(
        name="ledger_dir",
        status="ok",
        detail=f"Ledger directory exists: {_safe_detail(str(resolved))}",
    )


def _check_unmapped_accounts(
    dataset: NormalizedDataset,
    ruleset: MappingRuleset,
) -> PreflightCheckItem:
    unmapped_slugs: list[str] = []
    for acct in dataset.accounts:
        compound = f"{acct.conn_id}:{acct.id}"
        target = ruleset.accounts.get(compound, ruleset.accounts.get(acct.id))
        if target is None or target.startswith(("Assets:Unmapped:", "Liabilities:Unmapped:")):
            unmapped_slugs.append(opaque_account_slug(acct.conn_id, acct.id))
    if not unmapped_slugs:
        return PreflightCheckItem(
            name="unmapped_accounts",
            status="ok",
            detail="All accounts matched by mapping ruleset",
        )
    preview = ", ".join(unmapped_slugs[:_MAX_UNMAPPED_PREVIEW])
    extra = len(unmapped_slugs) - _MAX_UNMAPPED_PREVIEW
    suffix = f" (+{extra} more)" if extra > 0 else ""
    return PreflightCheckItem(
        name="unmapped_accounts",
        status="warn",
        detail=f"{len(unmapped_slugs)} unmapped account(s): {preview}{suffix}",
    )


def run_preflight_checks(
    *,
    rules_path: Path | None = None,
    ledger_dir: Path | None = None,
    access_url_file: Path | None = None,
    lunchflow_key_file: Path | None = None,
    quota_file: Path | None = None,
    dataset: NormalizedDataset | None = None,
    dialect: LedgerDialect = "beancount",
    env: Mapping[str, str] | None = None,
) -> PreflightReport:
    """Run non-destructive environment, secret-file, quota, ruleset, and binary checks."""
    if dialect not in _VALID_DIALECTS:
        raise ConfigurationError(
            f"Unsupported dialect {dialect!r}; expected 'beancount', 'hledger', or 'ledger'"
        )

    checks: list[PreflightCheckItem] = []

    try:
        state_dir = resolve_state_dir(env)
    except ConfigurationError as exc:
        checks.append(
            PreflightCheckItem(name="state_dir", status="fail", detail=_safe_detail(str(exc)))
        )
    else:
        if os.path.lexists(state_dir) and (os.path.islink(state_dir) or not state_dir.is_dir()):
            checks.append(
                PreflightCheckItem(
                    name="state_dir",
                    status="fail",
                    detail=f"State path is not a directory: {_safe_detail(str(state_dir))}",
                )
            )
        else:
            checks.append(
                PreflightCheckItem(
                    name="state_dir",
                    status="ok",
                    detail=f"State directory resolved: {_safe_detail(str(state_dir))}",
                )
            )

    if access_url_file is not None:
        checks.append(_check_access_url_file(access_url_file))

    if lunchflow_key_file is not None:
        checks.append(_check_lunchflow_key_file(lunchflow_key_file))

    if quota_file is not None and os.path.lexists(quota_file):
        checks.append(_check_quota_file(quota_file))

    effective_ruleset: MappingRuleset | None = MappingRuleset() if rules_path is None else None
    if rules_path is not None:
        try:
            effective_ruleset = load_mapping_ruleset(rules_path)
        except (ConfigurationError, InputLimitError, OSError) as exc:
            checks.append(
                PreflightCheckItem(name="rules", status="fail", detail=_safe_detail(str(exc)))
            )
        else:
            checks.append(
                PreflightCheckItem(
                    name="rules",
                    status="ok",
                    detail=(
                        f"Loaded mapping ruleset ({len(effective_ruleset.accounts)} mapped "
                        f"accounts, {len(effective_ruleset.rules)} rules)"
                    ),
                )
            )

    if ledger_dir is not None:
        checks.append(_check_ledger_dir(ledger_dir))

    if dataset is not None and effective_ruleset is not None:
        checks.append(_check_unmapped_accounts(dataset, effective_ruleset))

    binary = "bean-check" if dialect == "beancount" else dialect
    if shutil.which(binary) is not None:
        checks.append(
            PreflightCheckItem(
                name="validator_binary",
                status="ok",
                detail=f"Found validator binary: {binary}",
            )
        )
    else:
        checks.append(
            PreflightCheckItem(
                name="validator_binary",
                status="warn",
                detail=f"Validator binary not found on PATH: {binary}",
            )
        )

    ok = all(item.status != "fail" for item in checks)
    has_warnings = any(item.status == "warn" for item in checks)
    exit_code: Literal[0, 1, 2] = 1 if not ok else (2 if has_warnings else 0)
    return PreflightReport(
        ok=ok,
        has_warnings=has_warnings,
        exit_code=exit_code,
        checks=tuple(checks),
    )


__all__ = [
    "OnboardingInitResult",
    "PII_RULES_FILE_ENV",
    "PreflightCheckItem",
    "PreflightReport",
    "STATE_DIR_ENV",
    "load_custom_pii_patterns",
    "resolve_state_dir",
    "run_preflight_checks",
    "scaffold_workspace",
    "scan_custom_pii",
]
