# LedgerComb

Planned ToS-compliant, Bring-Your-Own-Token (BYOT) financial-data extractor and
atomic Beancount / plain-text ledger writer (**100% MIT open source**, plus a
turnkey free GitHub Actions workflow template). **Bootstrap status:** the package
is currently a `0.0.1` bootstrap scaffold (the CLI only reports its version) and
does not yet sync or write ledgers.

- **Website:** <https://ledgercomb.combsmith.com>
- **Status:** Bootstrapped from `combsmith/repo-template`; adversarial-review-hardened `v1.0` PRD (`1A`–`8A`) ready for Ring 0–3 implementation (graduating from [`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240), [Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)).

> **Important Notice — Software Utility Only:** LedgerComb is a deterministic
> data-transport and plain-text ledger formatting tool. It does **not** provide
> tax, investment, accounting, legal, assurance, financial-advisory, or
> security-audit services, and it never bypasses anti-bot/WAF gates or stores
> bank passwords.

## Planned `v1.0` Architecture

LedgerComb's planned `v1.0` design is structured as four concentric rings (none of
the capabilities below are implemented yet) enforcing minimal core dependencies
and strict license isolation:

| Ring | Activation | Hard Dependencies | Responsibility |
| --- | --- | --- | --- |
| **Ring 0 — Core Engine** | `pip install ledgercomb` | Python `>=3.12` + `PyYAML` (MIT) | Multi-currency `Decimal`-exact canonical models, DNS-pinned SSRF/TLS/redaction guards, pre-reserved `12/24h` quota guard, schema normalizer, Beancount string escaper |
| **Ring 1 — BYOT Connectors** | Built-in or `[plaid]` | Stdlib (`simplefin`, `files`) or optional `[plaid]` | SimpleFIN `1.0` Bridge (**GA**) & CSV/OFX/QFX (**GA**); SimpleFIN `2.0`, Lunch Flow & Plaid BYOT (**experimental**); `0o600` snapshot cache |
| **Ring 2 — Rules & Review Hooks** | `Mapping Ruleset` | Built-in + optional review-only hook | Hardened `yaml.safe_load` / `tomllib` rules, pending isolation (`pending.bean`/`pending.jsonl`), `ledgercomb_auto: TRUE`-guarded transfer pairing, redacted review-only `--suggest` |
| **Ring 3 — Sinks & Automation** | Built-in or `[beancount]` | Built-in JSONL/CSV or optional `[beancount]` (`GPL-2.0-only`) | Directive-escaped modular Beancount writer (`holdings_units.bean`), secret-free `bean-check` subprocess rollback gate, JSONL/CSV archive (`--run-spendcomb`), allowlist `status.json`, turnkey `$0/mo` GitHub Actions PR workflow |

## Quickstart (Bootstrap Scaffold)

Install from the checkout using the minimal locked runtime dependencies (see [`AGENTS.md`](AGENTS.md) for local development):

```bash
pip install --require-hashes --only-binary :all: -r requirements/minimal/requirements.txt
pip install --no-deps --no-build-isolation -e .
ledgercomb --version
```

Planned optional extras: `ledgercomb[beancount]`, `ledgercomb[plaid]`.

## Planning Artifacts

Incubation package and adversarial-review-hardened `v1.0` PRD (aligned with [`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240), [Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)):

- [`_bmad-output/planning-artifacts/`](_bmad-output/planning-artifacts/README.md)
- [`_bmad-output/evidence/poc-validation.md`](_bmad-output/evidence/poc-validation.md)

## Contributing & Security

See [`AGENTS.md`](AGENTS.md) for local development commands and org standards,
and the org-wide [Contributing Guide](https://github.com/combsmith/.github/blob/main/CONTRIBUTING.md)
and [Security Policy](https://github.com/combsmith/.github/blob/main/SECURITY.md).

---

## Community & Support

LedgerComb is 100% MIT-licensed open-source software maintained as a deterministic data-transport and plain-text ledger formatting utility. Community questions, bug reports, and feature proposals are handled through [GitHub Issues](https://github.com/combsmith/ledgercomb/issues) and [Discussions](https://github.com/combsmith/ledgercomb/discussions). No commercial SLA, tax, accounting, investment, assurance, legal, or security-audit services are offered.
