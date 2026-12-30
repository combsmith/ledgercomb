# Changelog

All notable changes to LedgerComb will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **Owner-only journal exports (`#47`):** `ledgercomb sync --format {hledger,ledger} --write` now writes `.journal` files with mode `0o600` instead of `0o644`, matching every other LedgerComb output. Other local users can no longer read these files; if a separate account needs access, grant it explicitly after each sync. Existing journals keep their current mode until a sync changes their content; run `chmod 600` on them to restrict access immediately.

## [0.3.0] - 2026-12-26

### Added
- **Zero-Friction Onboarding & Preflight Doctor (`#11`, `#14`, `#15`, `#21`):** Added `ledgercomb init` (non-destructive workspace & starter rules scaffolder, dry-run by default, connects managed stubs across Beancount/`hledger`/`Ledger-CLI`), `ledgercomb check` (non-destructive state dir, secret file permissions/syntax, quota, ruleset, unmapped placeholder, and validator binary doctor), and `LEDGERCOMB_STATE_DIR` / `LEDGERCOMB_PII_RULES_FILE` environment overrides (including standalone `scripts/check_no_pii.py` support with safe ReDoS guards and non-blocking reads).
- **Settled-Only Firefly III & Actual Budget Sinks (`#13`, `#18`, `#19`, `#22`):** Added `FireflySink` (`--firefly-dir`, `--firefly-url`, `--firefly-token-file`, `--allow-private-firefly-host`, duplicate-safe `external_id` and transfer collapse) and `ActualSink` (`--actual-dir`, formula-neutralized per-account CSVs, integer minor-unit `actual_import.json`, `conn_id`-disambiguated labels, safe stale CSV pruning).
- **Experimental Lunch Flow BYOT Connector (`#12`, `#16`, `#17`, `#23`):** Added `LunchFlowConnector`, `fetch_lunchflow`, `parse_lunchflow_payload`, `--source lunchflow`, `--lunchflow-key-file` / `LEDGERCOMB_LUNCHFLOW_API_KEY_FILE` support across `fetch`, `sync`, and `check`, API v1 normalization (`?include_pending=true`, `isPending`, `quantity`/`value`/`security.tickerSymbol`, outer balance metadata), per-request quota reservation, combined snapshot cap guard, and `PSD2_RECONSENT_REQUIRED` / `PSD2_CONSENT_EXPIRING` warnings and connection error codes.

## [0.2.0] - 2026-12-26

### Added
- **`hledger` & `Ledger-CLI` `.journal` Exporter Sink (`#8`):** Added `JournalSink` and `ledgercomb sync --format {beancount,hledger,ledger} --validate-journal`, preserving hand-edited entries and tombstones while enforcing path-traversal, symlink, UTF-8 BOM, and `include` guards across existing and brand-new ledger directories with sanitized subprocess rollback validation.
- **ToS-Compliant Real-Estate Valuation Updater (`#9`):** Added `ledgercomb.realestate` and `ledgercomb update-valuations` (default `--dry-run`) supporting user-supplied CSV/JSON `snapshot` files, official `fhfa_hpi` CSV indexing (local or SSRF-guarded `fhfa.gov` HTTPS fetch), and optional BYOT `rentcast` AVM lookups (`0o600` key file check, `10/30d` rolling quota guard, HTTP 429 circuit breaker, address redaction). Uses currency-aware `(account, currency)` balance comparisons and `atomic_validated_commit` rollback protection.

## [0.1.0] - 2026-12-26

### Added
- **Ring 0 Core Engine:** Frozen `Decimal` canonical models, strict normalizer, 3-tier holdings classifier, `PinnedDir` `O_NOFOLLOW` atomic I/O, DNS/IP SSRF guard, rolling 24-hour quota guard, and PII/formula/terminal sanitizers.
- **Ring 1 Source Connectors:** SimpleFIN Bridge 1.0/2.0 connector (`claim_setup_token`, `fetch_simplefin`, `parse_simplefin_payload`), streaming Expat OFX 1.x/2.x + QFX + CSV + verified lots overlay importers, and optional BYOT Plaid `/transactions/sync` connector.
- **Ring 2 Rules & Reconciliation:** Structural ReDoS-safe YAML rule compiler, pending-to-posted reconciliation (`FR-8`), bilateral transfer pairing, and `suggest-rules` generator.
- **Ring 3 Sinks, Rollback Gate & CLI:** Modular idempotent `BeancountSink` preserving hand-edited entries, isolated staging `bean-check` rollback gate, `0600` off-Git `ArchiveSink` with `SpendComb` hook, opt-in zero-PII telemetry, full `ledgercomb` CLI (`init`, `claim`, `sync`, `import`, `check`, `suggest-rules`, `validate-publish-ready`), GitHub Actions nightly workflow template, and 7-institution synthetic E2E + Hypothesis property test suites.
- **Packaging & Release Automation:** Added `scripts/pypi_onboard.py` (with unit tests) and `.github/workflows/publish.yml` publishing wheel/sdist assets to GitHub Releases and PyPI via Trusted Publishing (OIDC).
- Initial repository bootstrap from `combsmith/repo-template`.
- Added publicly scrubbed `v1.0` PRD, planning artifacts (`_bmad-output/planning-artifacts/`), and anonymized Phase 1 SimpleFIN Bridge POC evidence (`_bmad-output/evidence/poc-validation.md`).

## [0.0.1] - 2026-12-25

- Placeholder bootstrap package (`ledgercomb --version`) and CI compliance scaffolding.
