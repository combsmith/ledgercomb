---
artifact: poc-validation
status: final
---

# SimpleFIN Bridge POC Validation Evidence — LedgerComb (`v0.1` Readiness)

All results below are derived exclusively from anonymized aggregate counts across live protocol testing and synthetic schema examples. No personal identifiers, institution login names, account numbers/masks, transaction dates, real tickers, dollar balances, or private paths are included.

**Test scope:** Single-month `$1.50` SimpleFIN Bridge (`1.0` US/USD) trial against a diverse multi-institution test portfolio spanning national retail banks, regional credit unions, credit cards, residential mortgages, state 529 education plans, workplace 401(k) collective trusts, retail brokerages, donor-advised funds, and clearing-custodian IRAs (BNY Mellon Pershing / Fidelity formats). **Quota consumed:** `5/20` during POC run (default production rolling 24-hour guard cap tightened to `12/24h` after adversarial review `3A`; hard upstream limit `24/day`).

---

## 1. Anonymized Aggregate Coverage Summary (89-Day Snapshot)

| Metric | Measured Result |
| :--- | ---: |
| Connections returning accounts | `14` |
| Accounts returned | `43` |
| Posted transactions (89-day window) | `1,333` |
| Pending transactions (`pending=1`) | `9` |
| Investment holdings across all accounts | `89` |
| Holdings with non-empty `symbol` | `85 / 89` (`95.5%`) |
| Holdings with non-zero `cost_basis` | `0 / 89` (`0.0%` — all returned `"0.00"`) |
| Holdings with non-zero `purchase_price` | `14 / 89` (`15.7%` — retail brokerage non-cash equities/funds) |

### Coverage by Institution Category

| Institution Category | Connections | Accounts | Posted + Pending Tx (89d) | Holdings | Key Observation |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Credit unions | 2 | 4 | 50 | 0 | Full checking, savings, and certificate coverage |
| National retail banks & cards | 5 | 20 | 1,050 | 0 | Broad checking/card coverage; corporate card omitted by MX (hybrid Plaid fallback) |
| Residential mortgages | 2 | 2 | 4 | 0 | Recovered a loan account stale >6 months in legacy Empower feeds |
| Workplace retirement (401(k) / wealth builder) | 1 | 2 | 21 | 2 | Blank `symbol=""` with full trust name in `description`; `"0.00"` basis |
| State 529 plans | 2 | 4 | 18 | 6 | One plan emits 29-character truncated `symbol` strings and `"0.00"` basis |
| Retail brokerage + donor-advised fund | 1 | 6 | 59 | 20 | Recovered a charitable fund stale >3 years; non-zero `purchase_price` on equities/funds |
| Clearing-custodian IRAs (e.g., Pershing format) | 1 (2 logins) | 2 | 19 | 61 | Cash-only `account.balance`; packed `"<TICKER> <SECURITY NAME>"` inside `symbol`; `"0.00"` basis |
| Unclassified residual (accounts on the connections above, not assigned to a category) | 0 | 3 | 121 | 0 | Arithmetic remainder so rows reconcile to the totals: 43 accounts, 1,342 posted + pending tx |

*Counting unit: "Connections" in this table counts one per institution relationship as grouped by the aggregator; the clearing-custodian row has two authenticated logins under one such grouping, so the PRD's one-login-per-Connection definition would yield a slightly higher total than 14. The 14 figure is retained as measured.*

*Note: Category rows plus the residual row sum to the 14 / 43 / 1,342 (1,333 posted + 9 pending) / 89 totals; the residual row is derived by subtraction, not separately measured. SimpleFIN `2.0`, Lunch Flow (non-USD), and `[plaid]` were not exercised in this POC and remain marked `experimental` in `v1.0`.*

---

## 2. Seven Empirical SimpleFIN / MX Protocol & Schema Findings

1. **Cloudflare `Error 1010` on default `Python-urllib` `User-Agent`:** Omitting an explicit `User-Agent` returned `HTTP 403` (`Error 1010`) on both `GET /info` and `POST /claim/<REDACTED>`. Setting an explicit application `User-Agent` (e.g., `LedgerComb/0.1`) returned `HTTP 200 {"versions":["1.0"]}` and completed the single-use claim cleanly.
2. **Protocol `1.0` requires `pending=1`:** `beta-bridge.simplefin.org/simplefin/info` advertises `["1.0"]` (root keys `["accounts", "errors"]`, per-account `org`, no `connections`/`errlist`). Without `pending=1`, pending rows are silently omitted.
3. **45-day recommended / 90-day hard per-request cap:** Requesting `90` days emitted `"Requested date range exceeds limit of 90 days and was capped."`; requesting `89` days emitted `"Requested date range exceeds recommended range of 45 days. In the future, this may be capped."`
4. **Backward `< 90d` chunking works unevenly across institutions:** Pulling a preceding 89-day window returned **`108` older rows** on `5/13` institutions (`1` card issuer: `71`, `1` bank: `15`, `2` credit unions: `15` and `4`, `1` card issuer: `3`) and **`0` rows** on `8/13` institutions. Initial backfills should combine opt-in chunked SimpleFIN pulls with CSV/OFX or experimental Plaid BYOT (`730d`).
5. **Retail brokerages emit `cost_basis: "0.00"` while populating `purchase_price`:** Synthetic example — a brokerage equity holding emits `cost_basis="0.00"` alongside `purchase_price="250.1250"`. Under decision `2A`, these default to uncosted Tier 3 tracking in `holdings_units.bean`; opt-in Tier 2 (`allow_estimated_avg_basis: true` on `"NONE"`-booked accounts) derives `shares × purchase_price` tagged `basis_source: "estimated_avg_purchase_price"` with a non-FIFO warning.
6. **Clearing custodians emit cash-only `account.balance` + packed `symbol`:** Synthetic example — an IRA reports `account.balance="50.00"` (cash sweep only) while its holdings sum to `market_value="125,000.00"`. Each holding packs `"ACME ACME CORP COM"` inside `symbol` with `description=""` and `"0.00"` for both `cost_basis` and `purchase_price`.
7. **Blank and truncated `symbol` values:** Workplace 401(k) collective trusts and brokerage cash sweeps emit `symbol=""` with the full name in `description`; a state 529 plan truncates `symbol` at **29 characters** (synthetic example: `"Target Enrollment 2030 Portfo"`).

---

## 3. Plausibility Verdict

**PASS (`GO` for `v1.0` build).** SimpleFIN Bridge alone captured `14` connections / `43` accounts / `89` holdings — including recovering loan and charitable accounts that legacy scrapers had lost for 6–36+ months — with zero WAF/anti-bot scraping. Combined with offline CSV/OFX and optional experimental Plaid BYOT fallbacks, the hybrid architecture clears the plausibility bar cleanly.

## Compliance Notice

Software Utility Only — Deterministic data-transport and plain-text ledger formatting utility. Not Financial, Tax, Accounting, Assurance, or Legal Advice.
