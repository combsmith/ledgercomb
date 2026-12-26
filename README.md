# LedgerComb

ToS-compliant, Bring-Your-Own-Token (BYOT) financial-data extractor and atomic
Beancount / plain-text ledger writer. **Planned `v1.0` design:** the package is
currently a bootstrap scaffold (the CLI only reports its version) and does not
yet sync or write ledgers. The planned design supports SimpleFIN Protocol (`1.0`/`2.0`
— SimpleFIN Bridge and Lunch Flow), optional Plaid BYOT, and offline CSV/OFX
files.

- **Website:** <https://ledgercomb.combsmith.com>
- **Status:** Bootstrapped from `combsmith/repo-template`; `v1.0` PRD open for adversarial review (graduating from [`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240), [Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)).

> **Important Notice — Software Utility Only:** LedgerComb is a deterministic
> data-transport and plain-text ledger formatting tool. It does **not** provide
> tax, investment, accounting, legal, assurance, or financial-advisory services,
> and it never bypasses anti-bot/WAF gates or stores bank passwords.

## Architecture

LedgerComb's planned `v1.0` design is structured as four concentric rings (none of the capabilities below are implemented yet) enforcing minimal core
dependencies and strict license isolation:

| Ring | Activation | Hard Dependencies | Responsibility |
| --- | --- | --- | --- |
| **Ring 0 — Core Engine** | `pip install ledgercomb` | Python `>=3.12` + `PyYAML` (MIT) | `Decimal`-exact canonical models (`Connection`, `Account`, `BalanceSnapshot`, `Transaction`, `HoldingLot`), SSRF/TLS guards, rolling-24h quota guard, schema normalizer |
| **Ring 1 — BYOT Connectors** | Built-in or `[plaid]` | Stdlib (`simplefin`, `files`) or optional `[plaid]` | SimpleFIN `1.0`/`2.0` (Bridge + Lunch Flow), `0o600` snapshot cache, offline CSV/OFX/QFX, optional Plaid BYOT cursor sync |
| **Ring 2 — Rules & Review Hooks** | `Mapping Ruleset` | Built-in + optional review-only hook | Deterministic `beancount_map.yaml`-compatible rules, cross-account transfer pairing, pending → posted deduplication, review-only `--suggest` hook |
| **Ring 3 — Sinks & Runner** | Built-in or `[beancount]` | Built-in JSONL/CSV or optional `[beancount]` (`GPL-2.0-only`) | Modular idempotent Beancount writer with `Atomic Rollback Gate`, canonical JSONL/CSV archive (`--run-spendcomb`), zero-dollar `status.json` alerts, stateless runner contract |

## Quickstart (Planned for `v1.0`)

```bash
pip install ledgercomb
ledgercomb --version
```

Optional extras: `ledgercomb[beancount]`, `ledgercomb[plaid]`.

## Planning Artifacts

Incubation package and `v1.0` PRD (seeded from [`combsmith/incubator#240`](https://github.com/combsmith/incubator/pull/240), [Discussion `#239`](https://github.com/combsmith/incubator/discussions/239)):

- [`_bmad-output/planning-artifacts/`](_bmad-output/planning-artifacts/README.md)
- [`_bmad-output/evidence/poc-validation.md`](_bmad-output/evidence/poc-validation.md)

## Contributing & Security

See [`AGENTS.md`](AGENTS.md) for local development commands and org standards,
and the org-wide [Contributing Guide](https://github.com/combsmith/.github/blob/main/CONTRIBUTING.md)
and [Security Policy](https://github.com/combsmith/.github/blob/main/SECURITY.md).

---

## 💼 Commercial Support & Enterprise Services

This project is open source and free for the community. For enterprise deployments, proprietary integration, and priority service, commercial support and custom engineering are provided through [CombSmith LLC](https://combsmith.com):

- **Standard SLA & Priority Support:** $199/month per organization
  - Guaranteed 24-hour issue triage
  - Dedicated private communications channel
  - Upstream bug-fix and security patch prioritization
- **Custom MCP Development & Architecture Advisory:** $250/hour
  - Custom tool, prompt, and resource connector implementation
  - Security audit and containerized deployment assistance
  - Tailored agentic workflow integration

For commercial invoicing, custom service agreements, or enterprise purchase orders, contact **support@combsmith.com** or visit [combsmith.com](https://combsmith.com).
