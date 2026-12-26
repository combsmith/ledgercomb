# Changelog

All notable changes to LedgerComb will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
