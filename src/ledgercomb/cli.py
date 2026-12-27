"""Command-line interface for LedgerComb."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ledgercomb import __version__
from ledgercomb._safe_io import PinnedDir, read_bounded_bytes, read_bounded_text
from ledgercomb.connectors.files import (
    import_csv_transactions,
    import_ofx_statement,
    load_csv_lot_overlay,
)
from ledgercomb.connectors.lunchflow import (
    fetch_lunchflow,
    load_lunchflow_snapshot,
    parse_lunchflow_payload,
)
from ledgercomb.connectors.simplefin import (
    DEFAULT_DAYS,
    claim_setup_token,
    fetch_simplefin,
    load_simplefin_snapshot,
    parse_simplefin_payload,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    LedgerCombError,
    RateLimitCircuitOpenError,
)
from ledgercomb.models import (
    BalanceSnapshot,
    CanonicalAccount,
    CanonicalTransaction,
    Connection,
    HoldingLot,
    NormalizationWarning,
    NormalizedDataset,
    VerifiedLotInput,
)
from ledgercomb.onboarding import (
    PreflightCheckItem,
    load_custom_pii_patterns,
    resolve_state_dir,
    run_preflight_checks,
    scaffold_workspace,
    scan_custom_pii,
)
from ledgercomb.quota import RollingQuotaGuard
from ledgercomb.realestate import (
    ValuationEstimate,
    apply_valuation_updates,
    default_rentcast_quota_guard,
    estimate_from_fhfa_hpi,
    fetch_fhfa_hpi_csv,
    fetch_rentcast_estimate,
    load_snapshot_estimates,
    load_valuation_config,
    parse_fhfa_hpi_csv,
)
from ledgercomb.reconcile import ReconciliationResult
from ledgercomb.rules import MappingRuleset, load_mapping_ruleset
from ledgercomb.sanitizers import redact_secrets, terminal_safe_text
from ledgercomb.sinks.actual_sink import ActualSink
from ledgercomb.sinks.archive_sink import ArchiveSink, run_spendcomb_hook
from ledgercomb.sinks.firefly_sink import FireflySink
from ledgercomb.suggest import format_suggestions_yaml, suggest_category_rules
from ledgercomb.telemetry import (
    ALLOWED_CODE_RE,
    WebhookNotifier,
    build_health_status,
    opaque_account_slug,
    write_status_file,
)

_MAX_SETUP_TOKEN_BYTES = 16_384
_MAX_PUBLISH_SCAN_BYTES = 16 << 20  # 16 MiB
_ACCESS_URL_ENV = "LEDGERCOMB_SIMPLEFIN_ACCESS_URL_FILE"
_LUNCHFLOW_KEY_ENV = "LEDGERCOMB_LUNCHFLOW_API_KEY_FILE"
_WEBHOOK_URL_ENV = "LEDGERCOMB_WEBHOOK_URL"
_FIREFLY_TOKEN_ENV = "LEDGERCOMB_FIREFLY_TOKEN_FILE"  # noqa: S105 - env var name, not secret

_ATTENTION_CODE_TOKENS: tuple[str, ...] = (
    "AMBIGUOUS",
    "REVIEW",
    "RATE_LIMIT",
    "QUARANTIN",
    "DISCREPANCY",
    "CONFLICT",
    "HAND_EDITED",
    "ORPHANED",
    "MISMATCH",
    "ERROR",
    "STALE",
    "RECONSENT",
    "EXPIRING",
)

_SECRET_BASENAMES: frozenset[str] = frozenset(
    {
        ".env",
        "quota.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    }
)
_SECRET_SUFFIXES: frozenset[str] = frozenset({".pem", ".key", ".p12", ".pfx", ".kdbx"})

_PAN_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F-])\d(?:[ -]?\d){12,18}(?![0-9a-fA-F-])")
_NUMERIC_RUN_RE = re.compile(r"(?<![0-9a-fA-F-])\d+(?:[ -]\d+)*(?![0-9a-fA-F-])")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PRIVATE_PATH_RE = re.compile(
    r"(?:/[U]sers/[a-zA-Z0-9._-]+/|/[h]ome/(?!runner/work\b)[a-zA-Z0-9._-]+/|self-pri[v]ate)"
)
_HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")
_MAX_PAN_DIGITS = 19


def _sanitize_msg(text: str) -> str:
    return redact_secrets(terminal_safe_text(text))


def _sanitize_code(raw_code: str) -> str | None:
    if type(raw_code) is not str:
        return None
    candidate = raw_code.strip()
    return candidate if ALLOWED_CODE_RE.fullmatch(candidate) else None


def _is_attention_code(code: str) -> bool:
    return any(token in code for token in _ATTENTION_CODE_TOKENS)


def _merge_datasets(datasets: Sequence[NormalizedDataset]) -> NormalizedDataset:
    connections: list[Connection] = []
    accounts: list[CanonicalAccount] = []
    snapshots: list[BalanceSnapshot] = []
    transactions: list[CanonicalTransaction] = []
    holdings: list[HoldingLot] = []
    warnings: list[NormalizationWarning] = []
    for ds in datasets:
        connections.extend(ds.connections)
        accounts.extend(ds.accounts)
        snapshots.extend(ds.snapshots)
        transactions.extend(ds.transactions)
        holdings.extend(ds.holdings)
        warnings.extend(ds.warnings)
    return NormalizedDataset(
        connections=tuple(connections),
        accounts=tuple(accounts),
        snapshots=tuple(snapshots),
        transactions=tuple(transactions),
        holdings=tuple(holdings),
        warnings=tuple(warnings),
    )


def _load_ruleset(rules_path: Path | None) -> MappingRuleset:
    if rules_path is None:
        return MappingRuleset()
    return load_mapping_ruleset(rules_path)


def _load_lots(lots_csv: Path | None, primary_currency: str) -> tuple[VerifiedLotInput, ...]:
    if lots_csv is None:
        return ()
    return load_csv_lot_overlay(lots_csv, default_currency=primary_currency)


def _load_offline_dataset(
    *,
    snapshot: Path | None,
    csv_path: Path | None,
    csv_preset: str,
    ofx_path: Path | None,
    ruleset: MappingRuleset,
    verified_lots: Sequence[VerifiedLotInput],
    tz_name: str | None,
) -> NormalizedDataset:
    if snapshot is not None and (csv_path is not None or ofx_path is not None):
        raise ConfigurationError("Pass either --snapshot or --csv/--ofx, not both")
    if snapshot is None and csv_path is None and ofx_path is None:
        raise ConfigurationError("Provide one input source: --snapshot, --csv, or --ofx")
    if snapshot is not None:
        try:
            peek: Any = json.loads(read_bounded_text(snapshot))
        except (OSError, ValueError):
            peek = None
        if isinstance(peek, dict) and str(peek.get("source", "")).strip().lower() == "lunchflow":
            return load_lunchflow_snapshot(
                snapshot,
                config=ruleset.normalizer,
                verified_lots=verified_lots,
                tz_name=tz_name,
            )
        return load_simplefin_snapshot(
            snapshot,
            config=ruleset.normalizer,
            verified_lots=verified_lots,
            tz_name=tz_name,
        )
    parts: list[NormalizedDataset] = []
    if csv_path is not None:
        parts.append(import_csv_transactions(csv_path, preset=csv_preset))
    if ofx_path is not None:
        parts.append(
            import_ofx_statement(
                ofx_path,
                config=ruleset.normalizer,
                verified_lots=verified_lots,
            )
        )
    return _merge_datasets(parts)


def _stale_slugs_from_warnings(warnings: Sequence[NormalizationWarning]) -> list[str]:
    slugs: set[str] = set()
    for warn in warnings:
        code = _sanitize_code(warn.code)
        if code and "STALE" in code and ":" in warn.account_key:
            conn_id, _sep, account_id = warn.account_key.partition(":")
            if conn_id and account_id:
                slugs.add(opaque_account_slug(conn_id, account_id))
    return sorted(slugs)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _any_luhn_candidate(candidate: str) -> bool:
    groups = re.split(r"[ -]", candidate)
    for start in range(len(groups)):
        digits = ""
        for group in groups[start:]:
            digits += group
            if len(digits) > _MAX_PAN_DIGITS:
                break
            if _luhn_valid(digits):
                return True
    return False


def _any_overlapping_luhn(numeric_run: str) -> bool:
    digits = re.sub(r"[ -]", "", numeric_run)
    return any(_luhn_valid(digits[-length:]) for length in range(13, 20) if length <= len(digits))


def _scan_text_for_pii(text: str, rel_path: str) -> list[str]:
    findings: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _HASH_LINE_RE.sub("", raw_line)
        scanned_ends: set[int] = set()
        for match in _PAN_CANDIDATE_RE.finditer(line):
            run = _NUMERIC_RUN_RE.match(line, match.start())
            candidates = [match.group(0)]
            if run and run.end() not in scanned_ends:
                scanned_ends.add(run.end())
                candidates.append(run.group(0))
            if any(_any_luhn_candidate(c) for c in candidates):
                findings.append(f"{rel_path}:{lineno}: possible Luhn-valid payment card number")
                break
        else:
            for run_match in _NUMERIC_RUN_RE.finditer(line):
                digits_only = re.sub(r"[ -]", "", run_match.group(0))
                if len(digits_only) > _MAX_PAN_DIGITS:
                    year_prefix = int(digits_only[:4])
                    if 1900 <= year_prefix < 2100 and _any_overlapping_luhn(run_match.group(0)):
                        findings.append(
                            f"{rel_path}:{lineno}: possible Luhn-valid payment card number"
                        )
                        break
        if _SSN_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: possible US SSN pattern")
        if _PRIVATE_PATH_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: private local path or repo marker")
    return findings


def _normalize_allow_prefixes(raw_prefixes: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for raw in raw_prefixes:
        if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
            raise ConfigurationError(f"Invalid --allow-prefix value: {raw!r}")
        stripped = raw
        while stripped.startswith("./"):
            stripped = stripped.removeprefix("./")
        parts = [p for p in stripped.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise ConfigurationError(f"Invalid --allow-prefix value: {raw!r}")
        prefix = "/".join(parts)
        if raw.endswith("/"):
            prefix = f"{prefix}/"
        normalized.append(prefix)
    return tuple(normalized)


def _path_allowed(rel_posix: str, prefixes: Sequence[str]) -> bool:
    for prefix in prefixes:
        if prefix.endswith("/"):
            if rel_posix.startswith(prefix):
                return True
        elif rel_posix == prefix or rel_posix.startswith(f"{prefix}/"):
            return True
    return False


def _is_secret_filename(rel_posix: str) -> bool:
    lower_path = rel_posix.lower()
    basename = lower_path.rsplit("/", maxsplit=1)[-1]
    if basename in _SECRET_BASENAMES or basename.startswith(".env."):
        return True
    if "access_url" in lower_path or "access-url" in lower_path:
        return True
    return any(basename.endswith(suffix) for suffix in _SECRET_SUFFIXES)


def _has_symlink_component(repo_root: Path, rel_posix: str) -> bool:
    current = repo_root
    for part in rel_posix.split("/"):
        current = current / part
        if current.is_symlink():
            return True
    return False


def _parse_porcelain_z(raw: bytes) -> list[str]:
    if not raw:
        return []
    tokens = raw.split(b"\0")
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4 or entry[2:3] != b" ":
            raise ConfigurationError("Unexpected git status --porcelain=v1 -z entry format")
        status_xy = entry[:2].decode("ascii", errors="replace")
        path_bytes = entry[3:]
        paths.append(path_bytes.decode("utf-8", errors="surrogateescape"))
        if ("R" in status_xy or "C" in status_xy) and idx < len(tokens):
            orig_bytes = tokens[idx]
            idx += 1
            if orig_bytes:
                paths.append(orig_bytes.decode("utf-8", errors="surrogateescape"))
    return paths


def _cmd_claim(args: argparse.Namespace) -> int:
    if args.token_stdin:
        raw_token = sys.stdin.read(_MAX_SETUP_TOKEN_BYTES + 1)
        if len(raw_token.encode("utf-8")) > _MAX_SETUP_TOKEN_BYTES:
            raise ConfigurationError("Setup token from stdin exceeds maximum allowed length")
        token = raw_token.strip()
    else:
        token = read_bounded_text(args.token_file, limit=_MAX_SETUP_TOKEN_BYTES).strip()
        if "\ufffd" in token:
            raise ConfigurationError("Setup token file is not valid UTF-8")
    if not token:
        raise ConfigurationError("Setup token must not be empty")
    out_path = claim_setup_token(token, args.out)
    payload = {"ok": True, "access_url_file": out_path.name}
    if args.json:
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    else:
        sys.stdout.write(f"Saved SimpleFIN Access URL (mode 0600) to {out_path}\n")
    return 0


def _write_out_snapshot_0600(target: Path, data: bytes) -> None:
    raw = str(target)
    if not raw or "\x00" in raw or ".." in target.parts or not target.name:
        raise ConfigurationError(f"Unsafe snapshot output path: {target!r}")
    abs_path = Path(os.path.abspath(raw))
    if not abs_path.name or os.path.islink(abs_path):
        raise ConfigurationError(f"Refusing unsafe snapshot output path: {target}")
    with PinnedDir(abs_path.parent, create=True) as pdir:
        pdir.write_atomic_bytes(abs_path.name, data, mode=0o600)


def _cmd_fetch(args: argparse.Namespace) -> int:
    source: str | None = args.source
    lf_key_file: Path | None = args.lunchflow_key_file
    access_url_file: Path | None = args.access_url_file
    if access_url_file is not None and lf_key_file is not None:
        raise ConfigurationError("Cannot combine --access-url-file and --lunchflow-key-file")
    if source == "lunchflow" and access_url_file is not None:
        raise ConfigurationError("Cannot combine --source lunchflow with --access-url-file")
    if source == "simplefin" and lf_key_file is not None:
        raise ConfigurationError("Cannot combine --source simplefin with --lunchflow-key-file")
    if source is None and lf_key_file is None and access_url_file is None:
        env_sf = os.environ.get(_ACCESS_URL_ENV, "").strip()
        env_lf = os.environ.get(_LUNCHFLOW_KEY_ENV, "").strip()
        if env_sf and env_lf:
            raise ConfigurationError(
                f"Cannot set both {_ACCESS_URL_ENV} and {_LUNCHFLOW_KEY_ENV}; "
                "pass --source or an explicit credential file flag"
            )
        use_lunchflow = bool(env_lf)
    else:
        use_lunchflow = source == "lunchflow" or lf_key_file is not None
    quota_file = (
        args.quota_file if args.quota_file is not None else resolve_state_dir() / "quota.json"
    )
    guard = RollingQuotaGuard(quota_file, cap=args.quota_cap)
    if use_lunchflow:
        if lf_key_file is None:
            env_key = os.environ.get(_LUNCHFLOW_KEY_ENV, "").strip()
            if env_key:
                lf_key_file = Path(env_key)
        if lf_key_file is None:
            raise ConfigurationError(f"Provide --lunchflow-key-file or set {_LUNCHFLOW_KEY_ENV}")
        raw_bytes, response_payload = fetch_lunchflow(lf_key_file, guard)
        _write_out_snapshot_0600(args.out, raw_bytes)
    else:
        if access_url_file is None:
            env_val = os.environ.get(_ACCESS_URL_ENV, "").strip()
            if env_val:
                access_url_file = Path(env_val)
        if access_url_file is None:
            raise ConfigurationError(f"Provide --access-url-file or set {_ACCESS_URL_ENV}")
        raw_bytes, response_payload = fetch_simplefin(
            access_url_file,
            guard,
            days=args.days,
            snapshot_out_path=args.out,
        )
    used, cap, circuit_open, _reason = guard.status()
    raw_accounts = response_payload.get("accounts")
    account_count = len(raw_accounts) if isinstance(raw_accounts, list) else 0
    result = {
        "ok": True,
        "snapshot_file": args.out.name,
        "bytes": len(raw_bytes),
        "accounts": account_count,
        "quota": {"used": used, "cap": cap, "circuit_open": circuit_open},
    }
    if args.json:
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"Fetched {account_count} account(s) ({len(raw_bytes)} bytes) to {args.out} "
            f"[quota {used}/{cap}, circuit_open={circuit_open}]\n"
        )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    ruleset = _load_ruleset(args.rules)
    lots = _load_lots(args.lots_csv, "USD")
    dataset = _load_offline_dataset(
        snapshot=args.snapshot,
        csv_path=args.csv,
        csv_preset=args.csv_preset,
        ofx_path=args.ofx,
        ruleset=ruleset,
        verified_lots=lots,
        tz_name=args.tz,
    )
    tier_counts = {"1": 0, "2": 0, "3": 0}
    for lot in dataset.holdings:
        tier_counts[str(lot.lot_tier)] += 1
    settled_count = sum(1 for tx in dataset.transactions if tx.status == "posted")
    pending_count = sum(1 for tx in dataset.transactions if tx.status == "pending")
    warning_codes = sorted(
        {code for w in dataset.warnings if (code := _sanitize_code(w.code)) is not None}
    )
    quarantined = sorted(
        opaque_account_slug(acct.conn_id, acct.id)
        for acct in dataset.accounts
        if acct.quarantined_empty_holdings
    )
    summary: dict[str, object] = {
        "counts": {
            "connections": len(dataset.connections),
            "accounts": len(dataset.accounts),
            "settled_transactions": settled_count,
            "pending_transactions": pending_count,
            "holdings": len(dataset.holdings),
            "warnings": len(dataset.warnings),
        },
        "lot_tiers": tier_counts,
        "quarantined_account_ids": quarantined,
        "warning_codes": warning_codes,
    }
    if args.json:
        sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"Connections: {len(dataset.connections)} | Accounts: {len(dataset.accounts)} | "
            f"Settled: {settled_count} | Pending: {pending_count} | "
            f"Holdings: {len(dataset.holdings)} (T1={tier_counts['1']}, "
            f"T2={tier_counts['2']}, T3={tier_counts['3']}) | "
            f"Warnings: {', '.join(warning_codes) if warning_codes else 'none'}\n"
        )
    return 0


def _emit_sync_telemetry(
    *,
    status_file: Path | None,
    webhook_url: str | None,
    allowed_private_hosts: frozenset[str],
    payload: dict[str, object],
) -> None:
    if status_file is not None:
        write_status_file(status_file, payload)
    if webhook_url is not None:
        notifier = WebhookNotifier(webhook_url, allowed_private_hosts=allowed_private_hosts)
        notifier.notify(payload)


def _resolve_firefly_token_file(args: argparse.Namespace) -> Path | None:
    token_file: Path | None = args.firefly_token_file
    if args.firefly_url:
        if token_file is None:
            env_token = os.environ.get(_FIREFLY_TOKEN_ENV, "").strip()
            if env_token:
                token_file = Path(env_token)
        if token_file is None:
            raise ConfigurationError(
                f"--firefly-url requires --firefly-token-file or ${_FIREFLY_TOKEN_ENV}"
            )
        return token_file
    if token_file is not None:
        raise ConfigurationError("--firefly-token-file requires --firefly-url")
    return None


def _resolve_webhook_url(args: argparse.Namespace) -> str | None:
    if args.webhook_url_file is not None:
        url = read_bounded_text(args.webhook_url_file, limit=_MAX_SETUP_TOKEN_BYTES).strip()
        if "\ufffd" in url or not url:
            raise ConfigurationError("Webhook URL file must contain a valid non-empty UTF-8 URL")
        return url
    if args.webhook_url is not None:
        return str(args.webhook_url)
    env_url = os.environ.get(_WEBHOOK_URL_ENV, "").strip()
    return env_url or None


def _cmd_sync(args: argparse.Namespace) -> int:
    if args.no_bean_check and args.require_bean_check:
        raise ConfigurationError("--no-bean-check and --require-bean-check cannot be combined")
    if args.run_spendcomb and args.archive_dir is None:
        raise ConfigurationError("--run-spendcomb requires --archive-dir")
    if args.snapshot is not None and args.access_url_file is not None:
        raise ConfigurationError("Pass either --snapshot or --access-url-file, not both")

    has_offline = args.snapshot is not None or args.csv is not None or args.ofx is not None
    lf_key_file: Path | None = args.lunchflow_key_file
    access_url_file: Path | None = args.access_url_file
    if access_url_file is not None and lf_key_file is not None:
        raise ConfigurationError("Cannot combine --access-url-file and --lunchflow-key-file")
    if access_url_file is None and lf_key_file is None and not has_offline:
        env_sf = os.environ.get(_ACCESS_URL_ENV, "").strip()
        env_lf = os.environ.get(_LUNCHFLOW_KEY_ENV, "").strip()
        if env_sf and env_lf:
            raise ConfigurationError(
                f"Cannot set both {_ACCESS_URL_ENV} and {_LUNCHFLOW_KEY_ENV}; "
                "pass an explicit credential file flag"
            )
        if env_sf:
            access_url_file = Path(env_sf)
        elif env_lf:
            lf_key_file = Path(env_lf)
    if (access_url_file is not None or lf_key_file is not None) and has_offline:
        raise ConfigurationError("Cannot combine live credentials with offline inputs")
    if access_url_file is None and lf_key_file is None and not has_offline:
        raise ConfigurationError(
            "Provide an input source: --access-url-file, --lunchflow-key-file, "
            "--snapshot, --csv, or --ofx"
        )

    dry_run = not (args.write or args.apply)
    allowed_private = frozenset(args.allow_private_webhook_host)
    webhook_url = _resolve_webhook_url(args)
    firefly_token_file = _resolve_firefly_token_file(args)

    if (
        args.require_bean_check
        and args.ledger_dir is not None
        and shutil.which("bean-check") is None
    ):
        raise ConfigurationError("bean-check executable not found (--require-bean-check)")

    ruleset = _load_ruleset(args.rules)
    lots = _load_lots(args.lots_csv, args.primary_currency)

    quota_used = 0
    quota_cap = args.quota_cap
    circuit_open = False
    error_codes: list[str] = []

    if access_url_file is not None:
        quota_file = (
            args.quota_file if args.quota_file is not None else resolve_state_dir() / "quota.json"
        )
        guard = RollingQuotaGuard(quota_file, cap=args.quota_cap)
        try:
            _raw, response_payload = fetch_simplefin(
                access_url_file,
                guard,
                days=args.days,
            )
        except RateLimitCircuitOpenError:
            quota_used, quota_cap, circuit_open, _reason = guard.status()
            error_codes.append("RATE_LIMIT_CIRCUIT_OPEN")
            status_payload = build_health_status(
                state="Degraded",
                dry_run=dry_run,
                counts={
                    "connections": 0,
                    "accounts": 0,
                    "settled_transactions": 0,
                    "pending_transactions": 0,
                    "holdings": 0,
                    "warnings": 0,
                    "updated_files": 0,
                },
                quota_used=quota_used,
                quota_cap=quota_cap,
                circuit_open=True,
                error_codes=error_codes,
            )
            _emit_sync_telemetry(
                status_file=args.status_file,
                webhook_url=webhook_url,
                allowed_private_hosts=allowed_private,
                payload=status_payload,
            )
            if args.json:
                sys.stdout.write(json.dumps(status_payload, sort_keys=True) + "\n")
            else:
                sys.stderr.write("Error: RATE_LIMIT_CIRCUIT_OPEN\n")
            return 1
        quota_used, quota_cap, circuit_open, _reason = guard.status()
        dataset = parse_simplefin_payload(
            response_payload,
            config=ruleset.normalizer,
            verified_lots=lots,
            tz_name=args.tz or "UTC",
            warn_default_tz=(args.tz is None),
        )
    elif lf_key_file is not None:
        quota_file = (
            args.quota_file if args.quota_file is not None else resolve_state_dir() / "quota.json"
        )
        guard = RollingQuotaGuard(quota_file, cap=args.quota_cap)
        try:
            _raw, response_payload = fetch_lunchflow(lf_key_file, guard)
        except RateLimitCircuitOpenError:
            quota_used, quota_cap, circuit_open, _reason = guard.status()
            error_codes.append("RATE_LIMIT_CIRCUIT_OPEN")
            status_payload = build_health_status(
                state="Degraded",
                dry_run=dry_run,
                counts={
                    "connections": 0,
                    "accounts": 0,
                    "settled_transactions": 0,
                    "pending_transactions": 0,
                    "holdings": 0,
                    "warnings": 0,
                    "updated_files": 0,
                },
                quota_used=quota_used,
                quota_cap=quota_cap,
                circuit_open=True,
                error_codes=error_codes,
            )
            _emit_sync_telemetry(
                status_file=args.status_file,
                webhook_url=webhook_url,
                allowed_private_hosts=allowed_private,
                payload=status_payload,
            )
            if args.json:
                sys.stdout.write(json.dumps(status_payload, sort_keys=True) + "\n")
            else:
                sys.stderr.write("Error: RATE_LIMIT_CIRCUIT_OPEN\n")
            return 1
        quota_used, quota_cap, circuit_open, _reason = guard.status()
        dataset = parse_lunchflow_payload(
            response_payload,
            config=ruleset.normalizer,
            verified_lots=lots,
            tz_name=args.tz or "UTC",
        )
    else:
        dataset = _load_offline_dataset(
            snapshot=args.snapshot,
            csv_path=args.csv,
            csv_preset=args.csv_preset,
            ofx_path=args.ofx,
            ruleset=ruleset,
            verified_lots=lots,
            tz_name=args.tz,
        )

    updated_files: list[str] = []
    all_warnings: list[NormalizationWarning] = list(dataset.warnings)
    settled_count = sum(1 for tx in dataset.transactions if tx.status == "posted")
    pending_count = sum(1 for tx in dataset.transactions if tx.status == "pending")
    has_ambiguous = False
    shared_reconciliation: ReconciliationResult | None = None

    if args.ledger_dir is not None:
        ledger_format = getattr(args, "format", "beancount")
        if ledger_format in ("hledger", "ledger"):
            from ledgercomb.sinks.journal_sink import JournalDialect, JournalSink

            journal_dialect: JournalDialect = "hledger" if ledger_format == "hledger" else "ledger"
            journal_sink = JournalSink(
                args.ledger_dir,
                ruleset,
                dialect=journal_dialect,
                primary_currency=args.primary_currency,
                emit_pending_journal=args.emit_pending_bean,
                include_pending_in_main=args.include_pending_in_main,
                validate_with_cli=bool(getattr(args, "validate_journal", False)),
            )
            updated_files.extend(journal_sink.write(dataset, dry_run=dry_run))
            all_warnings.extend(journal_sink.last_warnings)
            shared_reconciliation = journal_sink.last_reconciliation
            if shared_reconciliation is not None:
                settled_count = len(shared_reconciliation.settled_transactions)
                pending_count = len(shared_reconciliation.pending_transactions)
                if shared_reconciliation.ambiguous_review_keys:
                    has_ambiguous = True
            j_transfers = journal_sink.last_transfers
            if j_transfers is not None and (
                j_transfers.ambiguous_keys or j_transfers.orphaned_keys
            ):
                has_ambiguous = True
        else:
            from ledgercomb.sinks.beancount_sink import BeancountSink

            bean_sink = BeancountSink(
                args.ledger_dir,
                ruleset,
                primary_currency=args.primary_currency,
                emit_pending_bean=args.emit_pending_bean,
                include_pending_in_main=args.include_pending_in_main,
                validate_with_bean_check=not args.no_bean_check,
                allow_beancount_plugins=args.allow_beancount_plugins,
            )
            updated_files.extend(bean_sink.write(dataset, dry_run=dry_run))
            all_warnings.extend(bean_sink.last_warnings)
            shared_reconciliation = bean_sink.last_reconciliation
            if shared_reconciliation is not None:
                settled_count = len(shared_reconciliation.settled_transactions)
                pending_count = len(shared_reconciliation.pending_transactions)
                if shared_reconciliation.ambiguous_review_keys:
                    has_ambiguous = True
            transfers = bean_sink.last_transfers
            if transfers is not None and (transfers.ambiguous_keys or transfers.orphaned_keys):
                has_ambiguous = True

    if args.archive_dir is not None:
        archive_sink = ArchiveSink(args.archive_dir, ruleset)
        updated_files.extend(
            archive_sink.write(
                dataset,
                dry_run=dry_run,
                reconciliation=shared_reconciliation,
            )
        )

    if args.actual_dir is not None:
        updated_files.extend(ActualSink(args.actual_dir, ruleset).write(dataset, dry_run=dry_run))

    if args.firefly_dir is not None or args.firefly_url:
        ff_sink = FireflySink(args.firefly_dir, ruleset)
        if args.firefly_dir is not None:
            updated_files.extend(ff_sink.write_archive(dataset, dry_run=dry_run))
        if args.firefly_url and firefly_token_file is not None:
            ff_sink.push_transactions(
                dataset,
                base_url=str(args.firefly_url),
                token_file=firefly_token_file,
                allowed_private_hosts=frozenset(args.allow_private_firefly_host),
                dry_run=dry_run,
            )

    hook_failed = False
    if args.run_spendcomb and not dry_run and args.archive_dir is not None:
        hook_rc = run_spendcomb_hook(args.archive_dir)
        if hook_rc != 0:
            hook_failed = True
            error_codes.append("SPENDCOMB_HOOK_FAILED")

    warning_codes = sorted(
        {code for w in all_warnings if (code := _sanitize_code(w.code)) is not None}
    )
    quarantined_ids = sorted(
        opaque_account_slug(acct.conn_id, acct.id)
        for acct in dataset.accounts
        if acct.quarantined_empty_holdings
    )
    stale_ids = _stale_slugs_from_warnings(all_warnings)

    has_degraded_conn = any(conn.status == "degraded" for conn in dataset.connections)
    has_attention_warning = any(_is_attention_code(code) for code in warning_codes)

    if circuit_open or has_degraded_conn or error_codes:
        state = "Degraded"
    elif quarantined_ids or stale_ids or has_ambiguous or has_attention_warning:
        state = "Attention needed"
    else:
        state = "Healthy"

    status_payload = build_health_status(
        state=state,
        dry_run=dry_run,
        counts={
            "connections": len(dataset.connections),
            "accounts": len(dataset.accounts),
            "settled_transactions": settled_count,
            "pending_transactions": pending_count,
            "holdings": len(dataset.holdings),
            "warnings": len(warning_codes),
            "updated_files": len(updated_files),
        },
        quota_used=quota_used,
        quota_cap=quota_cap,
        circuit_open=circuit_open,
        stale_account_ids=stale_ids,
        quarantined_account_ids=quarantined_ids,
        warning_codes=warning_codes,
        error_codes=error_codes,
    )
    _emit_sync_telemetry(
        status_file=args.status_file,
        webhook_url=webhook_url,
        allowed_private_hosts=allowed_private,
        payload=status_payload,
    )
    if args.json:
        sys.stdout.write(json.dumps(status_payload, sort_keys=True) + "\n")
    else:
        mode_label = "dry-run" if dry_run else "write"
        sys.stdout.write(
            f"Sync ({mode_label}): {state} | accounts={len(dataset.accounts)} | "
            f"settled={settled_count} | pending={pending_count} | "
            f"holdings={len(dataset.holdings)} | updated_files={len(updated_files)}\n"
        )

    if hook_failed:
        return 1
    if state != "Healthy" or (args.strict_attention and warning_codes):
        return 2
    return 0


def _cmd_suggest(args: argparse.Namespace) -> int:
    ruleset = _load_ruleset(args.rules)
    dataset = _load_offline_dataset(
        snapshot=args.snapshot,
        csv_path=args.csv,
        csv_preset=args.csv_preset,
        ofx_path=args.ofx,
        ruleset=ruleset,
        verified_lots=(),
        tz_name=args.tz,
    )
    suggestions = suggest_category_rules(
        dataset.transactions,
        ruleset,
        min_occurrences=args.min_occurrences,
    )
    rendered_yaml = format_suggestions_yaml(suggestions)
    if args.json:
        payload = {
            "suggestions": [
                {
                    "pattern": item.pattern,
                    "suggested_account": item.suggested_account,
                    "match_count": item.match_count,
                    "sample_redacted_payee": item.sample_redacted_payee,
                    "confidence": item.confidence,
                }
                for item in suggestions
            ],
            "yaml": rendered_yaml,
        }
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    else:
        sys.stdout.write(rendered_yaml)
    return 0


def _cmd_update_valuations(args: argparse.Namespace) -> int:
    dry_run = not (args.write or args.apply)
    configs = load_valuation_config(args.config)
    estimates: dict[str, ValuationEstimate] = {}

    if any(p.provider == "snapshot" for p in configs):
        if args.snapshot is None:
            raise ConfigurationError("--snapshot is required for 'snapshot' valuation entries")
        snap = load_snapshot_estimates(args.snapshot)
        for prop in configs:
            if prop.provider == "snapshot" and prop.account in snap:
                estimates[prop.account] = snap[prop.account]

    if any(p.provider == "fhfa_hpi" for p in configs):
        if args.hpi_csv is not None:
            hpi_text = read_bounded_text(args.hpi_csv)
        elif args.hpi_url:
            hpi_text = fetch_fhfa_hpi_csv(args.hpi_url)
        else:
            raise ConfigurationError(
                "--hpi-csv or --hpi-url is required for 'fhfa_hpi' valuation entries"
            )
        series = parse_fhfa_hpi_csv(hpi_text)
        for prop in configs:
            if prop.provider == "fhfa_hpi":
                estimates[prop.account] = estimate_from_fhfa_hpi(prop, series)

    if any(p.provider == "rentcast" for p in configs):
        quota_file = (
            args.quota_file
            if args.quota_file is not None
            else resolve_state_dir() / "rentcast_quota.json"
        )
        guard = default_rentcast_quota_guard(quota_file)
        for prop in configs:
            if prop.provider == "rentcast":
                estimates[prop.account] = fetch_rentcast_estimate(prop, guard)

    bean_check_ok = shutil.which("bean-check") is not None
    if args.require_bean_check and not bean_check_ok:
        raise ConfigurationError("bean-check executable not found on PATH")
    validate_bean = (not dry_run) and (not args.no_bean_check) and bean_check_ok

    res = apply_valuation_updates(
        args.ledger_dir,
        configs,
        estimates,
        target_file=args.target_file,
        entry_file=args.entry_file,
        dry_run=dry_run,
        validate_with_bean_check=validate_bean,
        allow_beancount_plugins=args.allow_beancount_plugins,
    )
    mode_label = "dry-run" if dry_run else "write"
    if args.json:
        payload = {
            "changed": res.changed,
            "mode": mode_label,
            "skipped_accounts": list(res.skipped_accounts),
            "target_file": res.target_file,
            "updated_accounts": list(res.updated_accounts),
        }
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"Valuations ({mode_label}): changed={res.changed} | "
            f"updated={len(res.updated_accounts)} | skipped={len(res.skipped_accounts)} | "
            f"target={res.target_file}\n"
        )
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    dry_run = not (args.write or args.apply)
    dataset: NormalizedDataset | None = None
    if args.snapshot is not None:
        ruleset = _load_ruleset(None)
        dataset = _load_offline_dataset(
            snapshot=args.snapshot,
            csv_path=None,
            csv_preset="generic",
            ofx_path=None,
            ruleset=ruleset,
            verified_lots=(),
            tz_name=args.tz,
        )
    res = scaffold_workspace(
        args.ledger_dir,
        rules_out=args.rules_out,
        dataset=dataset,
        dialect=args.format,
        primary_currency=args.primary_currency,
        dry_run=dry_run,
    )
    mode_label = "dry-run" if dry_run else "write"
    if args.json:
        sys.stdout.write(
            json.dumps(
                {
                    "created_files": list(res.created_files),
                    "mode": mode_label,
                    "skipped_existing": list(res.skipped_existing),
                    "unmapped_account_count": res.unmapped_account_count,
                },
                sort_keys=True,
            )
            + "\n"
        )
    else:
        sys.stdout.write(
            f"Init ({mode_label}): created={len(res.created_files)} | "
            f"skipped={len(res.skipped_existing)} | "
            f"unmapped_accounts={res.unmapped_account_count}\n"
        )
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    dataset: NormalizedDataset | None = None
    snapshot_error: str | None = None
    if args.snapshot is not None:
        try:
            ruleset = _load_ruleset(args.rules)
        except (LedgerCombError, OSError, ValueError):
            ruleset = None
        if ruleset is not None:
            try:
                dataset = _load_offline_dataset(
                    snapshot=args.snapshot,
                    csv_path=None,
                    csv_preset="generic",
                    ofx_path=None,
                    ruleset=ruleset,
                    verified_lots=(),
                    tz_name=args.tz,
                )
            except (LedgerCombError, OSError, ValueError) as exc:
                snapshot_error = _sanitize_msg(str(exc))
    quota_file: Path | None = args.quota_file
    if quota_file is None:
        try:
            default_quota: Path | None = resolve_state_dir() / "quota.json"
        except ConfigurationError:
            default_quota = None
        if default_quota is not None and default_quota.exists():
            quota_file = default_quota
    report = run_preflight_checks(
        rules_path=args.rules,
        ledger_dir=args.ledger_dir,
        access_url_file=args.access_url_file,
        quota_file=quota_file,
        dataset=dataset,
        dialect=args.format,
    )
    checks = list(report.checks)
    if snapshot_error is not None:
        checks.append(PreflightCheckItem(name="snapshot", status="fail", detail=snapshot_error))
    ok = all(item.status != "fail" for item in checks)
    has_warnings = any(item.status == "warn" for item in checks)
    exit_code = 1 if not ok else (2 if has_warnings else 0)
    if args.json:
        sys.stdout.write(
            json.dumps(
                {
                    "checks": [
                        {"detail": item.detail, "name": item.name, "status": item.status}
                        for item in checks
                    ],
                    "exit_code": exit_code,
                    "has_warnings": has_warnings,
                    "ok": ok,
                },
                sort_keys=True,
            )
            + "\n"
        )
    else:
        for item in checks:
            sys.stdout.write(f"[{item.status.upper()}] {item.name}: {item.detail}\n")
    return exit_code


def _cmd_validate_publish_ready(args: argparse.Namespace) -> int:
    if shutil.which("git") is None:
        raise ConfigurationError("git executable not found on PATH")
    repo_root = args.repo.resolve()
    if not repo_root.is_dir():
        raise ConfigurationError(f"Repository path is not a directory: {args.repo}")
    prefixes = _normalize_allow_prefixes(args.allow_prefix)
    custom_literals, custom_regexes = load_custom_pii_patterns()

    try:
        proc = subprocess.run(  # noqa: S603 - explicit argv list, shell=False
            ["git", "-C", str(repo_root), "status", "--porcelain=v1", "-z", "-uall"],  # noqa: S607
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise LedgerCombError(f"Failed to invoke git status: {_sanitize_msg(str(exc))}") from exc
    if proc.returncode != 0:
        err = _sanitize_msg(proc.stderr.decode("utf-8", errors="replace"))
        raise LedgerCombError(f"git status failed (exit {proc.returncode}): {err}")

    changed_paths = _parse_porcelain_z(proc.stdout)
    violations: list[str] = []
    seen: set[str] = set()
    for rel_raw in changed_paths:
        if rel_raw in seen:
            continue
        seen.add(rel_raw)
        if (
            not rel_raw
            or "\x00" in rel_raw
            or "\\" in rel_raw
            or rel_raw.startswith("/")
            or rel_raw.endswith("/")
            or ".." in rel_raw.split("/")
        ):
            violations.append(f"{_sanitize_msg(rel_raw)}: unsafe path")
            continue
        if not _path_allowed(rel_raw, prefixes):
            violations.append(f"{_sanitize_msg(rel_raw)}: outside --allow-prefix")
            continue
        if _is_secret_filename(rel_raw):
            violations.append(f"{_sanitize_msg(rel_raw)}: forbidden secret filename pattern")
            continue
        if _has_symlink_component(repo_root, rel_raw):
            violations.append(f"{_sanitize_msg(rel_raw)}: symlink path is forbidden")
            continue
        full_path = repo_root / rel_raw
        try:
            st = os.lstat(full_path)
        except FileNotFoundError:
            continue
        except OSError:
            violations.append(f"{_sanitize_msg(rel_raw)}: unreadable path")
            continue
        if not stat.S_ISREG(st.st_mode):
            violations.append(
                f"{_sanitize_msg(rel_raw)}: non-regular file or nested directory is forbidden"
            )
            continue
        raw = read_bounded_bytes(full_path, limit=_MAX_PUBLISH_SCAN_BYTES)
        if b"\x00" in raw:
            raw = raw.replace(b"\x00", b"")
        text = raw.decode("utf-8-sig", errors="replace")
        safe_rel = _sanitize_msg(rel_raw)
        violations.extend(_scan_text_for_pii(text, safe_rel))
        if custom_literals or custom_regexes:
            violations.extend(scan_custom_pii(text, safe_rel, custom_literals, custom_regexes))

    if violations:
        if args.json:
            sys.stdout.write(
                json.dumps({"ok": False, "violations": violations}, sort_keys=True) + "\n"
            )
        else:
            for item in violations:
                sys.stderr.write(f"PUBLISH-READY CHECK FAILED: {item}\n")
        return 1

    if args.json:
        sys.stdout.write(
            json.dumps({"ok": True, "checked_paths": len(seen)}, sort_keys=True) + "\n"
        )
    else:
        sys.stdout.write(f"OK: publish-ready check passed ({len(seen)} path(s)).\n")
    return 0


def _add_offline_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--snapshot", type=Path, help="Offline SimpleFIN JSON snapshot path.")
    parser.add_argument("--csv", type=Path, help="Offline bank or card CSV statement path.")
    parser.add_argument(
        "--csv-preset",
        default="generic",
        help="CSV preset name (default: generic).",
    )
    parser.add_argument("--ofx", type=Path, help="Offline OFX/QFX statement path.")


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level LedgerComb argument parser and all subcommands."""
    parser = argparse.ArgumentParser(
        prog="ledgercomb",
        description=(
            "ToS-compliant BYOT financial-data extractor and atomic Beancount / "
            "plain-text ledger writer. Software utility only — not tax, "
            "investment, accounting, assurance, or legal advice."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ledgercomb {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    p_claim = subparsers.add_parser(
        "claim",
        help="Exchange a single-use SimpleFIN setup token into a mode-0600 Access URL file.",
    )
    token_group = p_claim.add_mutually_exclusive_group(required=True)
    token_group.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read the single-use setup token from stdin (avoids argv/ps exposure).",
    )
    token_group.add_argument(
        "--token-file",
        type=Path,
        help="Read the single-use setup token from a file.",
    )
    p_claim.add_argument("--out", type=Path, required=True, help="Destination Access URL file.")
    p_claim.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_claim.set_defaults(handler=_cmd_claim)

    p_fetch = subparsers.add_parser(
        "fetch",
        help="Fetch a quota-guarded SimpleFIN snapshot to a mode-0600 file.",
    )
    p_fetch.add_argument(
        "--source",
        choices=("simplefin", "lunchflow"),
        default=None,
        help="Upstream provider for live snapshot fetch (defaults to simplefin or env).",
    )
    p_fetch.add_argument(
        "--access-url-file",
        type=Path,
        default=None,
        help=f"Path to Access URL file (defaults to ${_ACCESS_URL_ENV}).",
    )
    p_fetch.add_argument(
        "--lunchflow-key-file",
        type=Path,
        default=None,
        help=f"Path to mode-0600 Lunch Flow API key file (defaults to ${_LUNCHFLOW_KEY_ENV}).",
    )
    p_fetch.add_argument(
        "--quota-file",
        type=Path,
        default=None,
        help=(
            "Path to rolling quota JSON state file (defaults to $LEDGERCOMB_STATE_DIR/quota.json)."
        ),
    )
    p_fetch.add_argument(
        "--quota-cap",
        type=int,
        default=12,
        help="Rolling 24-hour request cap (1..20, default: 12).",
    )
    p_fetch.add_argument(
        "--days",
        type=int,
        default=DEFAULT_DAYS,
        help=f"Lookback window in days (default: {DEFAULT_DAYS}).",
    )
    p_fetch.add_argument("--out", type=Path, required=True, help="Destination snapshot JSON path.")
    p_fetch.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_fetch.set_defaults(handler=_cmd_fetch)

    p_inspect = subparsers.add_parser(
        "inspect",
        help="Print a sanitized structural summary for an offline snapshot or statement.",
    )
    _add_offline_source_args(p_inspect)
    p_inspect.add_argument("--lots-csv", type=Path, help="Optional verified CSV lot overlay.")
    p_inspect.add_argument("--rules", type=Path, help="Optional YAML/TOML mapping ruleset.")
    p_inspect.add_argument("--tz", default=None, help="IANA timezone name for date conversion.")
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_inspect.set_defaults(handler=_cmd_inspect)

    p_sync = subparsers.add_parser(
        "sync",
        help="Reconcile and render Beancount/archive outputs (dry-run by default).",
    )
    _add_offline_source_args(p_sync)
    p_sync.add_argument(
        "--access-url-file",
        type=Path,
        default=None,
        help=f"Live SimpleFIN Access URL file (or ${_ACCESS_URL_ENV}).",
    )
    p_sync.add_argument(
        "--lunchflow-key-file",
        type=Path,
        default=None,
        help=f"Live mode-0600 Lunch Flow API key file (or ${_LUNCHFLOW_KEY_ENV}).",
    )
    p_sync.add_argument(
        "--quota-file",
        type=Path,
        default=None,
        help=(
            "Path to rolling quota JSON state file (defaults to $LEDGERCOMB_STATE_DIR/quota.json)."
        ),
    )
    p_sync.add_argument(
        "--quota-cap",
        type=int,
        default=12,
        help="Rolling 24-hour request cap (1..20, default: 12).",
    )
    p_sync.add_argument(
        "--days",
        type=int,
        default=DEFAULT_DAYS,
        help=f"Lookback window in days (default: {DEFAULT_DAYS}).",
    )
    p_sync.add_argument("--lots-csv", type=Path, help="Optional verified CSV lot overlay.")
    p_sync.add_argument("--rules", type=Path, help="Optional YAML/TOML mapping ruleset.")
    p_sync.add_argument(
        "--format",
        choices=("beancount", "hledger", "ledger"),
        default="beancount",
        help="Ledger output format (default: beancount).",
    )
    p_sync.add_argument(
        "--validate-journal",
        action="store_true",
        help="Run hledger/ledger CLI validation on staged .journal files before promoting.",
    )
    p_sync.add_argument("--ledger-dir", type=Path, help="Target ledger output directory.")
    p_sync.add_argument("--archive-dir", type=Path, help="Target JSONL/CSV archive directory.")
    p_sync.add_argument(
        "--actual-dir",
        type=Path,
        default=None,
        help="Target Actual Budget CSV/JSON export directory.",
    )
    p_sync.add_argument(
        "--firefly-dir",
        type=Path,
        default=None,
        help="Target Firefly III JSON export directory.",
    )
    p_sync.add_argument(
        "--firefly-url",
        default=None,
        help="Optional Firefly III base URL for idempotent /api/v1/transactions push.",
    )
    p_sync.add_argument(
        "--firefly-token-file",
        type=Path,
        default=None,
        help=f"Mode-0600 Firefly III token file (or ${_FIREFLY_TOKEN_ENV}).",
    )
    p_sync.add_argument(
        "--allow-private-firefly-host",
        action="append",
        default=[],
        help="Explicitly allow a private Firefly III host (repeatable).",
    )
    p_sync.add_argument("--status-file", type=Path, help="Allowlist status.json output path.")
    webhook_group = p_sync.add_mutually_exclusive_group()
    webhook_group.add_argument(
        "--webhook-url-file",
        type=Path,
        default=None,
        help="File containing allowlist HTTPS webhook URL (preferred; avoids ps exposure).",
    )
    webhook_group.add_argument(
        "--webhook-url",
        default=None,
        help=f"Allowlist HTTPS webhook URL (prefer --webhook-url-file or ${_WEBHOOK_URL_ENV}).",
    )
    p_sync.add_argument(
        "--allow-private-webhook-host",
        action="append",
        default=[],
        help="Explicitly allow a private webhook host (repeatable).",
    )
    mode_group = p_sync.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without writing files (default).",
    )
    mode_group.add_argument(
        "--write",
        action="store_true",
        help="Apply atomic writes to configured sinks.",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Alias for --write.",
    )
    p_sync.add_argument(
        "--emit-pending-bean",
        action="store_true",
        help="Write pending transactions to isolated pending.bean.",
    )
    p_sync.add_argument(
        "--include-pending-in-main",
        action="store_true",
        help="Explicitly opt into including pending entries in main ledger.",
    )
    p_sync.add_argument(
        "--no-bean-check",
        action="store_true",
        help="Skip post-write bean-check rollback validation.",
    )
    p_sync.add_argument(
        "--require-bean-check",
        action="store_true",
        help="Fail closed if bean-check is unavailable.",
    )
    p_sync.add_argument(
        "--allow-beancount-plugins",
        action="store_true",
        help="Opt into running Beancount plugin directives during validation.",
    )
    p_sync.add_argument(
        "--run-spendcomb",
        action="store_true",
        help="Invoke spendcomb hook on settled transactions.jsonl after --write.",
    )
    p_sync.add_argument("--tz", default=None, help="IANA timezone name for date conversion.")
    p_sync.add_argument(
        "--primary-currency",
        default="USD",
        help="Primary currency code (default: USD).",
    )
    p_sync.add_argument(
        "--strict-attention",
        action="store_true",
        help="Exit 2 on any warning code or Attention needed state.",
    )
    p_sync.add_argument("--json", action="store_true", help="Emit allowlist JSON status.")
    p_sync.set_defaults(handler=_cmd_sync)

    p_suggest = subparsers.add_parser(
        "suggest",
        help="Emit review-only PII-redacted YAML category rule suggestions.",
    )
    _add_offline_source_args(p_suggest)
    p_suggest.add_argument("--rules", type=Path, help="Optional YAML/TOML mapping ruleset.")
    p_suggest.add_argument(
        "--min-occurrences",
        type=int,
        default=2,
        help="Minimum recurring count for a suggestion (default: 2).",
    )
    p_suggest.add_argument("--tz", default=None, help="IANA timezone name for date conversion.")
    p_suggest.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_suggest.set_defaults(handler=_cmd_suggest)

    p_val = subparsers.add_parser(
        "update-valuations",
        help="Apply ToS-compliant periodic real-estate valuations (dry-run by default).",
    )
    p_val.add_argument(
        "--config",
        type=Path,
        required=True,
        help="YAML property valuation config path.",
    )
    p_val.add_argument(
        "--ledger-dir",
        type=Path,
        required=True,
        help="Target Beancount ledger directory.",
    )
    p_val.add_argument(
        "--target-file",
        default="manual_assets.bean",
        help="Target .bean filename inside --ledger-dir (default: manual_assets.bean).",
    )
    p_val.add_argument(
        "--entry-file",
        default="main.bean",
        help="Root Beancount file for bean-check validation (default: main.bean).",
    )
    p_val.add_argument(
        "--snapshot",
        type=Path,
        default=None,
        help="Local JSON or CSV valuation snapshot for 'snapshot' properties.",
    )
    p_val.add_argument(
        "--hpi-csv",
        type=Path,
        default=None,
        help="Local FHFA HPI CSV file for 'fhfa_hpi' properties.",
    )
    p_val.add_argument(
        "--hpi-url",
        default=None,
        help="Official HTTPS fhfa.gov CSV URL for 'fhfa_hpi' properties.",
    )
    p_val.add_argument(
        "--quota-file",
        type=Path,
        default=None,
        help=(
            "30-day rolling quota state file for 'rentcast' properties "
            "(defaults to $LEDGERCOMB_STATE_DIR/rentcast_quota.json)."
        ),
    )
    val_mode_group = p_val.add_mutually_exclusive_group()
    val_mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without writing files (default).",
    )
    val_mode_group.add_argument(
        "--write",
        action="store_true",
        help="Apply atomic writes to --target-file.",
    )
    val_mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Alias for --write.",
    )
    p_val.add_argument(
        "--no-bean-check",
        action="store_true",
        help="Skip bean-check rollback validation on --write.",
    )
    p_val.add_argument(
        "--require-bean-check",
        action="store_true",
        help="Fail closed if bean-check is unavailable.",
    )
    p_val.add_argument(
        "--allow-beancount-plugins",
        action="store_true",
        help="Opt into running Beancount plugin directives during validation.",
    )
    p_val.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_val.set_defaults(handler=_cmd_update_valuations)

    p_init = subparsers.add_parser(
        "init",
        help="Non-destructively scaffold a workspace and starter rules (dry-run by default).",
    )
    p_init.add_argument("--ledger-dir", type=Path, required=True, help="Target ledger directory.")
    p_init.add_argument("--rules-out", type=Path, default=None, help="Optional starter rules YAML.")
    p_init.add_argument("--snapshot", type=Path, default=None, help="Optional offline snapshot.")
    p_init.add_argument(
        "--format",
        choices=("beancount", "hledger", "ledger"),
        default="beancount",
        help="Ledger dialect to scaffold (default: beancount).",
    )
    p_init.add_argument(
        "--primary-currency",
        default="USD",
        help="Primary currency code (default: USD).",
    )
    p_init.add_argument("--tz", default=None, help="IANA timezone name for date conversion.")
    init_mode = p_init.add_mutually_exclusive_group()
    init_mode.add_argument("--dry-run", action="store_true", help="Preview only (default).")
    init_mode.add_argument("--write", action="store_true", help="Create missing files (mode 0600).")
    init_mode.add_argument("--apply", action="store_true", help="Alias for --write.")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_init.set_defaults(handler=_cmd_init)

    p_check = subparsers.add_parser(
        "check",
        help="Run pre-flight checks on state dir, secrets, quota, rules, and validators.",
    )
    p_check.add_argument("--rules", type=Path, default=None, help="Mapping ruleset YAML/TOML.")
    p_check.add_argument("--ledger-dir", type=Path, default=None, help="Ledger directory.")
    p_check.add_argument(
        "--access-url-file",
        type=Path,
        default=None,
        help="Path to mode-0600 SimpleFIN Access URL file.",
    )
    p_check.add_argument(
        "--quota-file",
        type=Path,
        default=None,
        help="Path to rolling quota JSON state file.",
    )
    p_check.add_argument("--snapshot", type=Path, default=None, help="Optional offline snapshot.")
    p_check.add_argument(
        "--format",
        choices=("beancount", "hledger", "ledger"),
        default="beancount",
        help="Target ledger dialect for validator binary check (default: beancount).",
    )
    p_check.add_argument("--tz", default=None, help="IANA timezone name for date conversion.")
    p_check.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_check.set_defaults(handler=_cmd_check)

    p_pub = subparsers.add_parser(
        "validate-publish-ready",
        help="Fail closed if git changes fall outside allowlisted prefixes or leak secrets/PII.",
    )
    p_pub.add_argument("--repo", type=Path, required=True, help="Git repository path.")
    p_pub.add_argument(
        "--allow-prefix",
        action="append",
        required=True,
        help="Allowed relative path prefix for changed/untracked files (repeatable).",
    )
    p_pub.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_pub.set_defaults(handler=_cmd_validate_publish_ready)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the LedgerComb CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Any = getattr(args, "handler", None)
    if handler is None:
        sys.stdout.write(
            f"LedgerComb {__version__} — ToS-compliant BYOT financial-data extractor "
            "and atomic ledger writer. Run 'ledgercomb --help' for commands.\n"
        )
        return 0
    try:
        rc: int = handler(args)
        return rc
    except (LedgerCombError, OSError, ValueError) as exc:
        msg = _sanitize_msg(str(exc))
        if getattr(args, "json", False):
            sys.stderr.write(json.dumps({"ok": False, "error": msg}, sort_keys=True) + "\n")
        else:
            sys.stderr.write(f"Error: {msg}\n")
        return 1
