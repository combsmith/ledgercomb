---
artifact: roadmap-and-design-v0.3
status: approved
target_release: v0.3.0
date: 2026-12-26
---

# LedgerComb `v0.3.0` — Ideation, Architecture Design & Epic Traceability

## 1. Post-`v0.2.0` Ideation & Prioritization Matrix

With `v0.1.0` (Rings `0`–`3` core, SimpleFIN `1.0` GA, OFX/CSV, experimental Plaid, `BeancountSink`, rollback gate, archive, telemetry, nightly GitHub Actions template) and `v0.2.0` (`hledger`/`Ledger-CLI` `.journal` sink + ToS-compliant periodic real-estate valuation updater) both shipped to GitHub Releases and PyPI (`https://pypi.org/project/ledgercomb/0.2.0/`), three high-impact, zero-new-dependency backlog themes remain across `AGENTS.md`, `prd.md`, and `ost.md`:

| Theme | PRD / Standard Source | Runtime Deps Added | Value / Risk Ratio | Priority |
| :--- | :--- | :--- | :--- | :--- |
| **Epic 1 (`#11`) — Onboarding, Preflight Doctor & Env Overrides** | `AGENTS.md` (`LEDGERCOMB_STATE_DIR`, `LEDGERCOMB_PII_RULES_FILE`), `prd.md` `UJ-1` | None (stdlib + `PyYAML`) | High UX lift, closes documented contract gap, tiny surface | **P0 — `v0.3.0`** |
| **Epic 2 (`#12`) — Global Multi-Currency Lunch Flow Connector** | `prd.md` `v1.1` / `6A`, `ost.md` `S2` | None (stdlib `urllib` + `Decimal`) | Unlocks EU/UK/APAC/multi-currency BYOT coverage & PSD2 consent telemetry | **P0 — `v0.3.0`** |
| **Epic 3 (`#13`) — Firefly III & Actual Budget Native Sinks** | `prd.md` `v1.2`, `ost.md` `S5` | None (stdlib `urllib`/`csv`/`json` + `Decimal`) | Reaches self-hosted budgeting communities beyond plain-text ledgers | **P0 — `v0.3.0`** |
| Deferred — Live GA promotion of `SimpleFIN 2.0`, Lunch Flow, Plaid | `prd.md` Open Question 2 (`6A`) | None | Requires live anonymized fixtures + 30-night soak | `v0.4.0+` |
| Deferred — `SimpleFIN` `tx_id` empirical tolerance tuning | `prd.md` Open Question 1 (`A-3`) | None | Requires 30 consecutive nights of production telemetry | `v0.4.0+` |

> **Scope invariant:** All three `v0.3.0` epics keep `PyYAML` as the sole core runtime dependency, preserve `1A` settled-only isolation, enforce `0o600` file modes on writes and secret checks, and rely exclusively on official APIs and user-supplied files (zero scraping, zero CAPTCHA/WAF bypass). Software utility only — not tax, investment, accounting, assurance, or legal advice.

---

## 2. Architecture & Security Contracts

### 2.1 Epic 1 (`#11`) — `src/ledgercomb/onboarding.py` & `scripts/check_no_pii.py`

- **`resolve_state_dir(env=None) -> Path`:**
  - Reads `LEDGERCOMB_STATE_DIR` (when set and non-empty), rejects `\x00` and `..` path segments (`ConfigurationError`), expands `~`, and returns an absolute `Path`.
  - Falls back to `Path.home() / ".local" / "state" / "ledgercomb"`.
  - CLI subcommands (`fetch`, `sync`, `update-valuations`, `check`) resolve default `quota.json` and `rentcast_quota.json` dynamically at invocation time rather than freezing `Path.home()` at import time.
- **`load_custom_pii_patterns(rules_file=None, env=None)` & `scan_custom_pii(...)`:**
  - Reads `rules_file` or `LEDGERCOMB_PII_RULES_FILE` as bounded strict UTF-8 JSON (`<= 65,536` bytes) via `read_bounded_bytes(...).decode("utf-8")` (rejecting invalid UTF-8 bytes rather than replacing with `U+FFFD`).
  - Validates `"forbidden_literals"` (`<= 64` non-empty strings, length `2..256`) and `"forbidden_regexes"` (`<= 32` strings, length `1..256`), refusing backreferences (`\\[1-9]`) and nested quantifiers (ReDoS guard) before `re.compile`.
  - Reports `<rel_path>:<lineno>: custom PII rule violation` without echoing the matched secret value.
  - Mirrored with a standalone stdlib helper inside `scripts/check_no_pii.py` (works without installing `ledgercomb`) and wired into `ledgercomb validate-publish-ready`.
- **`scaffold_workspace(...)` (`ledgercomb init`):**
  - Default `--dry-run`; writes only when `--write` / `--apply` is specified, via `PinnedDir(..., create=True)` at `mode=0o600`, skipping any existing files non-destructively.
  - Generates `main.{bean,journal}`, `manual_accounts.{bean,journal}`, `manual_assets.{bean,journal}`, `.gitignore` (ignoring `.ledgercomb-staging/`, `*.key`, `*access_url*`, `*snapshot*.json`, `quota*.json`), and optional starter mapping rules YAML emitting placeholder `Assets:Unmapped:Acct<Idx>` / `Liabilities:Unmapped:Acct<Idx>` entries with zero dollar amounts or raw account numbers.
- **`run_preflight_checks(...)` (`ledgercomb check`):**
  - Checks: `state_dir` path validity, `access_url_file` (`os.lstat` regular non-symlink, `(st_mode & 0o077) == 0`, valid HTTPS URL redacted), `quota_file` (`RollingQuotaGuard.status()`), `rules` (`load_mapping_ruleset`), unmapped opaque account slugs (when `--snapshot` + `--rules` supplied), and validator binary (`bean-check` / `hledger` / `ledger`).
  - Exit codes: `0` (all ok), `2` (warnings such as unmapped accounts or missing validator binary), `1` (hard failures such as insecure secret mode or malformed rules).

### 2.2 Epic 2 (`#12`) — `src/ledgercomb/connectors/lunchflow.py`

- **Endpoint & Authentication:**
  - Personal REST API base: `https://lunchflow.app/api/v1` (allowlisted hosts: `lunchflow.app`, `www.lunchflow.app`).
  - API key read strictly from a regular, non-symlink, mode-`0600` file (`<= 4,096` bytes) and sent via `x-api-key` header alongside `Accept: application/json` and `User-Agent: LedgerComb/<version>`. Never accepted via CLI argv.
  - Uses DNS-pinned SSRF opener (`build_safe_opener`), zero redirects, and `RollingQuotaGuard` (1 reserved slot per sync fetch; HTTP `429` trips `LUNCHFLOW_HTTP_429` circuit breaker).
- **Fetch & Snapshot Schema:**
  - Calls `GET /accounts`, then per URL-quoted account ID (`urllib.parse.quote(acct_id, safe="")`): `GET /accounts/{id}/balance`, `GET /accounts/{id}/transactions`, and (when investment-like or requested) `GET /accounts/{id}/holdings` (gracefully treating HTTP `400`/`404`/`501` as empty `[]`).
  - Deterministic snapshot JSON root: `{"source": "lunchflow", "schema_version": 1, "accounts": [...], "balances": {...}, "transactions": {...}, "holdings": {...}}`.
  - `_load_offline_dataset()` auto-detects `"source": "lunchflow"` across `inspect`, `sync`, `suggest`, `init`, and `check`.
- **Multi-Currency Normalization & PSD2 Telemetry:**
  - Strict `Decimal` parsing (`json.loads(..., parse_float=Decimal)` + `parse_decimal_strict`) supporting `EUR`, `GBP`, `CAD`, `AUD`, `JPY`, `USD`, and arbitrary ISO-4217 codes.
  - Reuses `normalize_holding`, `compute_account_total`, and `should_quarantine_empty_holdings`.
  - Account `status` in `{"reauth_required", "expired", "consent_expired", "disconnected"}` emits `PSD2_RECONSENT_REQUIRED`; `consentExpiresAt` within `<= 7` days emits `PSD2_CONSENT_EXPIRING` (both surfaced in `NormalizationWarning` and `Connection.error_codes`).
- **Status label:** Marked **experimental** (`6A`) pending anonymized live non-USD/PSD2 soak fixtures.

### 2.3 Epic 3 (`#13`) — `src/ledgercomb/sinks/firefly_sink.py` & `src/ledgercomb/sinks/actual_sink.py`

- **Shared Safety Guarantees:**
  - Strictly enforces `1A` settled-only isolation (`tx.status == "posted"`, deterministic sort order).
  - Atomic `mode=0o600` file writes via `PinnedDir(..., create=True)` with `0`-byte diff on unchanged re-runs.
  - Zero binary `float` arithmetic.
- **`FireflySink` (`firefly_sink.py`):**
  - When a `MappingRuleset` is available, calls `pair_transfers(settled_txs, ruleset)` and deduplicates returned `TransferDecision` pairs by `link_id` so each matched bilateral transfer emits a single `type: "transfer"` entry instead of duplicate withdrawal/deposit legs.
  - Unpaired outflows emit `type: "withdrawal"`; unpaired inflows emit `type: "deposit"`.
  - Every entry sets `external_id: encode_compound_key(tx.compound_key)` (scalar string) and root payload sets `error_if_duplicate_hash: True`.
  - `write_archive()` writes `firefly_transactions.json`; `push_transactions()` checks `token_file` (`0o600` regular non-symlink), validates `base_url` via `validate_endpoint_url(..., allowed_private_hosts=allowed_private_hosts)` + `build_safe_opener` (opt-in `--allow-private-firefly-host`), skips HTTP `422` duplicate responses idempotently, and redacts tokens from errors.
- **`ActualSink` (`actual_sink.py`):**
  - `quantize_minor_units(amount: Decimal, currency: str) -> int`: exact ISO-4217 minor-unit exponent conversion (`0` decimals for `BIF`, `CLP`, `DJF`, `GNF`, `ISK`, `JPY`, `KMF`, `KRW`, `PYG`, `RWF`, `UGX`, `VND`, `VUV`, `XAF`, `XOF`, `XPF`; `3` decimals for `BHD`, `IQD`, `JOD`, `KWD`, `LYD`, `OMR`, `TND`; `2` decimals default; `ROUND_HALF_UP`).
  - Writes formula-neutralized per-account CSV files (`actual_<slug>.csv` with columns `Date,Payee,Notes,Category,Amount`) and consolidated `actual_import.json` carrying `imported_id: encode_compound_key(tx.compound_key)` (scalar string) and integer `amount` minor units.

---

## 3. Epic & Issue Traceability

| Epic | Sub-Issues | Target Modules | CLI Surface | Delivery Branch |
| :--- | :--- | :--- | :--- | :--- |
| `#11` Onboarding, Preflight Doctor & Env Overrides | `#14`, `#15` | `src/ledgercomb/onboarding.py`, `scripts/check_no_pii.py`, `tests/test_onboarding.py` | `init`, `check`, `LEDGERCOMB_STATE_DIR`, `LEDGERCOMB_PII_RULES_FILE` | `feat/onboarding-init-check` |
| `#12` Lunch Flow Global Multi-Currency Connector | `#16`, `#17` | `src/ledgercomb/connectors/lunchflow.py`, `tests/test_lunchflow.py` | `fetch --source lunchflow`, snapshot auto-detect, `--lunchflow-key-file` | `feat/lunchflow-connector` |
| `#13` Firefly III & Actual Budget Sinks | `#18`, `#19` | `src/ledgercomb/sinks/firefly_sink.py`, `src/ledgercomb/sinks/actual_sink.py`, `tests/test_pfa_sinks.py` | `sync --actual-dir`, `--firefly-dir`, `--firefly-url`, `--firefly-token-file`, `--allow-private-firefly-host` | `feat/firefly-actual-sinks` |

## 4. Verification Bar

Every delivery PR must pass in clean-room `python:3.12-slim` (with `git` installed):
- `ruff format --check .` and `ruff check .`
- `mypy src` plus `mypy` on newly added test modules
- `python scripts/check_no_pii.py`
- `pytest -q --cov=ledgercomb --cov-fail-under=90` (with new modules `>= 92%` coverage)
- GitHub required gates: `CodeQL`, `SonarCloud`, `AgentShield`, `Dependency audit`, `gitleaks`, `minimal-deps-gate`, `python-matrix` (`3.12` / `3.13`), `nosonar-marker-gate`, and `0` unresolved review threads.
