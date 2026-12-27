# LedgerComb

ToS-compliant, Bring-Your-Own-Token (BYOT) financial-data extractor and atomic
Beancount / plain-text ledger writer (**100% MIT open source**, plus a turnkey
free `$0/mo` GitHub Actions PR workflow template).

- **Website:** <https://ledgercomb.combsmith.com>
- **Status:** `v0.3.0` released (`MIT`;
  graduated from [`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240),
  [Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)).

> **Important Notice — Software Utility Only:** LedgerComb is a deterministic
> data-transport and plain-text ledger formatting tool. It does **not** provide
> tax, investment, accounting, legal, assurance, financial-advisory, or
> security-audit services, and it never bypasses anti-bot/WAF gates or stores
> bank passwords.

## Architecture (Four Concentric Rings)

LedgerComb enforces minimal core dependencies and strict license isolation:

| Ring | Activation | Hard Dependencies | Responsibility |
| --- | --- | --- | --- |
| **Ring 0 — Core Engine** | `pip install ledgercomb` | Python `>=3.12` + `PyYAML` (MIT) | Multi-currency `Decimal`-exact canonical models, DNS-pinned SSRF/TLS/redaction guards, pre-reserved `12/24h` quota guard, schema normalizer, Beancount string escaper |
| **Ring 1 — BYOT Connectors** | Built-in or `[plaid]` | Stdlib (`simplefin`, `files`) or optional `[plaid]` | SimpleFIN `1.0` Bridge (**GA**) & CSV/OFX/QFX (**GA**); SimpleFIN `2.0`, Lunch Flow & Plaid BYOT (**experimental**); `0o600` snapshot cache |
| **Ring 2 — Rules & Review Hooks** | `Mapping Ruleset` | Built-in + optional review-only hook | Hardened `yaml.safe_load` / `tomllib` rules, pending isolation (`pending.bean`/`pending.jsonl`), `ledgercomb_auto: TRUE`-guarded transfer pairing, redacted review-only `suggest` |
| **Ring 3 — Sinks & Automation** | Built-in or `[beancount]` | Built-in JSONL/CSV or optional `[beancount]` (`GPL-2.0-only`) | Directive-escaped modular Beancount (`holdings_units.bean`) and `hledger`/`Ledger-CLI` `.journal` writers, secret-free `bean-check` / CLI subprocess rollback gates, periodic real-estate valuation updater, JSONL/CSV archive (`--run-spendcomb`), allowlist `status.json`, turnkey `$0/mo` GitHub Actions PR workflow |

## Key Safety & Accounting Guarantees

- **Pending Isolation (`1A`):** `transactions.bean`, `transactions.jsonl`, and
  `transactions.csv` contain **settled (`status == "posted"`) entries only**.
  Active pending transactions are isolated into `pending.bean` (when
  `--emit-pending-bean` is set) and `pending.jsonl`, preventing double-counting
  or polluted cash-flow exports.
- **Tiered Truthful Booking (`2A`):** Investment holdings preserve exact cost
  provenance without inventing synthetic purchase dates or per-unit prices:
  - **Tier 1 (`verified_lot` / `csv_lot_overlay`):** Exact per-lot cost basis
    and acquisition date (including verified brokerage CSV overlays via
    `--lots-csv`).
  - **Tier 2 (`estimated_avg_purchase_price`):** Opt-in average cost basis when
    explicitly enabled per account in your ruleset.
  - **Tier 3 (`aggregate_cost_basis` / `none`):** Unit-only positions booked
    truthfully in `holdings_units.bean` and `holdings.jsonl` with explicit
    tier metadata.
- **Allowlist-Only Telemetry (`8A`):** `status.json` and optional HTTPS
  webhooks accept only a strict allowlist schema (`schema_version`, `state`,
  `updated_at`, `dry_run`, integer `counts`, `quota`, opaque `acct-<hex>` slugs,
  and uppercase reason codes) — never dollar amounts, account names, raw error
  strings, or credentials.
- **Atomic Writes & Rollback Gate:** All secrets, snapshots, archives, and
  status files are written atomically with mode `0o600` via `dir_fd`/`O_NOFOLLOW`
  confinement. Beancount validation runs `bean-check` in a secret-scrubbed
  subprocess and rolls back on failure.

## Quickstart

Install from the checkout using the minimal locked runtime dependencies (see
[`AGENTS.md`](AGENTS.md) for local development):

```bash
pip install --require-hashes --only-binary :all: -r requirements/minimal/requirements.txt
pip install --no-deps --no-build-isolation -e .
ledgercomb --version
```

Optional extras: `ledgercomb[beancount]`, `ledgercomb[plaid]`.

## CLI Reference

Every subcommand supports `--json` and sanitizes all error output. `sync`
defaults to `--dry-run` unless `--write` (or `--apply`) is passed explicitly.

| Command | Purpose |
| --- | --- |
| `ledgercomb init --ledger-dir <dir> [--rules-out rules.yaml] [--snapshot snapshot.json] [--dry-run \| --write]` | Non-destructively scaffold a starter ledger workspace (wiring managed stubs across `beancount`, `hledger`, and `ledger`), `.gitignore`, and optional placeholder mapping rules without overwriting existing files. |
| `ledgercomb check [--rules rules.yaml] [--ledger-dir <dir>] [--access-url-file <path>] [--lunchflow-key-file <path>] [--snapshot snapshot.json]` | Run non-destructive pre-flight checks across `LEDGERCOMB_STATE_DIR`, secret file permissions and syntax, quota state, mapping rules, unmapped accounts (including starter placeholders), and validator binaries. Exits `0` (ok), `2` (warnings), or `1` (failure). |
| `ledgercomb claim --token-stdin --out ~/.local/state/ledgercomb/access_url` | Exchange a single-use SimpleFIN setup token into a `0o600` Access URL file (also accepts `--token-file`; no raw `--token` argv flag to avoid `ps` leaks). |
| `ledgercomb fetch [--source {simplefin,lunchflow}] [--access-url-file <path> \| --lunchflow-key-file <path>] --out snapshot.json` | Fetch a quota-guarded (`12/24h` default, `--quota-cap 1..20`, per-request reservation) SimpleFIN or experimental Lunch Flow snapshot to a `0o600` JSON file. |
| `ledgercomb inspect --snapshot snapshot.json [--rules rules.yaml] [--tz America/New_York]` | Print sanitized record counts, holding lot-tier breakdown, and opaque warning codes (including PSD2 consent codes) without exposing raw balances. |
| `ledgercomb sync [--dry-run \| --write] [options]` | Reconcile offline (`--snapshot`, `--csv`, `--ofx`, `--lots-csv`) or live (`--access-url-file` or `--lunchflow-key-file`) inputs; write Beancount, `hledger`, or `Ledger-CLI` (`--format {beancount,hledger,ledger}`, `--validate-journal`), archive (`--archive-dir`), Actual Budget (`--actual-dir`), and/or Firefly III (`--firefly-dir`, `--firefly-url`, `--firefly-token-file`, `--allow-private-firefly-host`) outputs; emit allowlist telemetry (`--status-file`, `--webhook-url-file` / `--webhook-url`); and optionally run `--run-spendcomb`. Exits `0` (Healthy), `2` (Attention needed / Degraded / `--strict-attention` warnings), or `1` (error / rollback / validation failure). |
| `ledgercomb update-valuations --config props.yaml --ledger-dir ledger [--dry-run \| --write]` | Append dated, non-destructive real-estate valuation directives to `manual_assets.bean` (with `bean-check` rollback validation when available; pass `--require-bean-check` to fail closed if missing or `--no-bean-check` to skip) using strictly ToS-compliant sources: user `snapshot` (CSV/JSON), official `fhfa_hpi` CSV (`--hpi-csv` or `--hpi-url` restricted to `fhfa.gov`), or optional BYOT `rentcast` (`0o600` API key file, `10/30d` rolling quota guard). |
| `ledgercomb suggest --snapshot snapshot.json [--rules rules.yaml] [--min-occurrences 2]` | Print review-only, PII-redacted YAML category rule suggestions validated against ReDoS guards. |
| `ledgercomb validate-publish-ready --repo . --allow-prefix ledger/auto/` | Fail closed if any changed/untracked Git path lies outside `--allow-prefix`, is a symlink, matches a secret filename pattern, or contains Luhn-valid PAN / SSN / private path / `LEDGERCOMB_PII_RULES_FILE` markers. |

Environment overrides: `LEDGERCOMB_STATE_DIR` (custom state directory for quota files), `LEDGERCOMB_PII_RULES_FILE` (optional JSON file with `forbidden_literals` / ReDoS-checked `forbidden_regexes`), `LEDGERCOMB_SIMPLEFIN_ACCESS_URL_FILE`, and `LEDGERCOMB_LUNCHFLOW_API_KEY_FILE`.

### Example Offline Workflow

```bash
ledgercomb inspect --snapshot snapshot.json --tz America/New_York
ledgercomb suggest --snapshot snapshot.json --rules rules.yaml
ledgercomb sync --dry-run --snapshot snapshot.json --rules rules.yaml \
  --ledger-dir ledger/auto --archive-dir archive --emit-pending-bean
ledgercomb sync --write --snapshot snapshot.json --rules rules.yaml \
  --ledger-dir ledger/auto --archive-dir archive --emit-pending-bean \
  --status-file state/status.json
```

### Periodic Real-Estate Valuation Updates

`ledgercomb update-valuations` refreshes manual property balances in
`manual_assets.bean` without scraping consumer listing sites:

- **`snapshot`:** Local CSV or JSON valuation snapshots supplied by the user.
- **`fhfa_hpi`:** Official Federal Housing Finance Agency House Price Index CSV
  (`--hpi-csv` or HTTPS `--hpi-url` restricted strictly to `fhfa.gov`).
- **`rentcast`:** Optional BYOT licensed RentCast AVM REST API (requires a
  regular mode-`0600` API key file and enforces a persistent `10/30d` rolling
  quota guard plus HTTP 429 circuit breaker).

```bash
ledgercomb update-valuations --config properties.yaml --ledger-dir ledger \
  --hpi-csv hpi.csv --dry-run
ledgercomb update-valuations --config properties.yaml --ledger-dir ledger \
  --snapshot valuations.json --write --allow-beancount-plugins
```

## Nightly `$0/mo` GitHub Actions Workflow (`3A`)

Copy [`examples/github-actions/ledgercomb-nightly.yml`](examples/github-actions/ledgercomb-nightly.yml)
into `.github/workflows/ledgercomb-nightly.yml` in a **private** ledger
repository and add the `SIMPLEFIN_ACCESS_URL` repository secret (plus optional
`LEDGERCOMB_TZ` variable).

The template:

- Runs nightly via `schedule` (`cron: "0 7 * * *"`) and on `workflow_dispatch`.
- Uses least-privilege `contents: write` and `pull-requests: write` permissions
  with SHA-pinned actions (`persist-credentials: false`).
- Passes secrets strictly via `env:` (zero `${{ ... }}` interpolation in `run:`
  blocks), writes the Access URL with `umask 077` under `$RUNNER_TEMP`, and
  deletes it in an `if: always()` cleanup step.
- Runs `ledgercomb sync --write --require-bean-check`, gates output with
  `ledgercomb validate-publish-ready --repo . --allow-prefix ledger/auto/`, and
  opens or updates a pull request from `ledgercomb/nightly-sync` (never pushing
  directly to `main`).

## Planning Artifacts

Incubation package and adversarial-review-hardened `v1.0` PRD (aligned with
[`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240),
[Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)):

- [`_bmad-output/planning-artifacts/`](_bmad-output/planning-artifacts/README.md)
- [`_bmad-output/evidence/poc-validation.md`](_bmad-output/evidence/poc-validation.md)

## Contributing & Security

See [`AGENTS.md`](AGENTS.md) for local development commands and org standards,
and the org-wide [Contributing Guide](https://github.com/combsmith/.github/blob/main/CONTRIBUTING.md)
and [Security Policy](https://github.com/combsmith/.github/blob/main/SECURITY.md).

---

## Community & Support

LedgerComb is 100% MIT-licensed open-source software maintained as a deterministic data-transport and plain-text ledger formatting utility. Community questions, bug reports, and feature proposals are handled through [GitHub Issues](https://github.com/combsmith/ledgercomb/issues) and [Discussions](https://github.com/combsmith/ledgercomb/discussions). No commercial SLA, tax, accounting, investment, assurance, legal, or security-audit services are offered.
