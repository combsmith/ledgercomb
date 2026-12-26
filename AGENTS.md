# AGENTS.md — LedgerComb Agent Guidelines & Development Standards

This repository follows the organization-wide development standards defined in
[`combsmith/.github/AGENTS.md`](https://github.com/combsmith/.github/blob/main/AGENTS.md).

Read that file before making changes that touch CI, agent configuration, repo
settings, or labels. `CLAUDE.md` and `GEMINI.md` are exactly `@AGENTS.md`, and
`.github/copilot-instructions.md` is the verbatim org pointer; add rules here or
in topic docs under `docs/`.

## Overview & Architecture

**LedgerComb** (`ledgercomb`) is a ToS-compliant, Bring-Your-Own-Token (BYOT)
financial-data extractor and atomic Beancount / plain-text ledger writer
(`Python >= 3.12`, sole core runtime dependency `PyYAML`, MIT License). It
graduated from `combsmith/incubator#240` (Discussion `#239`); planning artifacts
live in `_bmad-output/planning-artifacts/` and anonymized validation evidence
lives in `_bmad-output/evidence/`.

Core invariants:
- **Software utility only:** Deterministic data-transport and plain-text ledger formatting utility. Never present outputs as tax, accounting, legal, assurance, or financial advice, and make zero SLA or security-audit commitments.
- **Zero scraping:** Official APIs (`SimpleFIN` `1.0` GA; `SimpleFIN 2.0`, Lunch Flow, and optional `[plaid]` experimental) and user-supplied files only. Zero browser stealth, TLS impersonation, or WAF/anti-bot evasion.
- **Zero-PII mandate:** Public repository — 100% synthetic test fixtures and anonymized aggregate counts only (`scripts/check_no_pii.py` detects only selected patterns in CI: Luhn-valid card numbers, SSNs, and private paths. It does not prove fixtures are synthetic or counts anonymized, so contributors must review remaining data, including names that could identify real people).
- **Financial precision:** Use `decimal.Decimal` for all balance, amount, share, price, cost-basis, and FX calculations — never binary `float`.
- **Safe I/O & licensing:** Keep secrets mode `0o600` outside Git, mask `/claim/<REDACTED>` and `user:pass@`, invoke `bean-check` in a secret-free subprocess alongside the optional `[beancount]` (`GPL-2.0-only`) extra, escape untrusted strings against directive injection, and emit `status.json` strictly from an allowlist schema free of dollar amounts, raw account names, and raw upstream error strings.
- **Hash-locked CI:** Every workflow `pip install` uses `--require-hashes --only-binary :all:` against `requirements/*/requirements.txt`, followed by `pip install --no-deps --no-build-isolation -e .`.
- **SonarCloud isolation (`#1392`):** `sonarcloud.yml` generates `coverage.xml` in a secret-free job and uploads it as an artifact to the token-gated `SonarCloud` job.

## Local Development Commands

- Install (inside Python 3.12 virtualenv or `python:3.12-slim` container):
  `pip install --require-hashes --only-binary :all: -r requirements/ci/requirements.txt && pip install --no-deps --no-build-isolation -e .`
- Lint & format check: `ruff check . && ruff format --check .`
- Typecheck: `mypy`
- PII guard: `python scripts/check_no_pii.py`
- Unit & compliance tests with coverage:
  `pytest --cov --cov-report=xml:coverage.xml --cov-report=term-missing --cov-fail-under=85`
- Minimal-runtime check:
  Install `requirements/minimal/requirements.txt` + `--no-deps --no-build-isolation .` in a clean venv and verify no extra runtime dependencies beyond `PyYAML`.

## Required Environment Variables

- None for local tests or offline CLI usage (100% synthetic fixtures).
- Optional runtime tuning (planned for `v1.0`):
  - `LEDGERCOMB_PII_RULES_FILE` — optional path to gitignored custom PII rules JSON for local scanning.
  - `LEDGERCOMB_STATE_DIR` — optional override for `0o600` state/quota/snapshot storage.
- CI secrets (`SONAR_TOKEN`, `APP_ID`/`APP_PRIVATE_KEY`, `GH_PAT_WORKFLOWS`, `GH_PAT_DON_PETRY`, `CLAUDE_CODE_OAUTH_TOKEN`) are org-level and inherited. Never commit credentials, Access URLs, or Setup Tokens.

## Testing Approach & Coverage

- Use `pytest` (no `unittest.TestCase` in new tests).
- Line/branch coverage threshold: **`>= 85%`** across `src/ledgercomb` (enforced by CI `coverage` job).
- Hermetic compliance tests (`tests/test_agent_pointers.py`, `tests/test_cli_bootstrap.py`, `tests/test_no_pii.py`, `tests/test_packaging.py`) run offline with zero network calls.
