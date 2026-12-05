---
id: evidence:root/20261204200600
title: Red vs Blue wargame gap-closure hardening and Windows Docker Desktop pilot receipts
status: active
created: 2026-12-04T20:06:00Z
updated: 2026-12-04T20:06:00Z
rel:
  depends_on: [evidence:root/20261204063600, evidence:root/20261204073300, sot:root/delivery, sot:root/client-collector, sot:root/container-test-environments]
files:
  - {path: browser-windows.json, sha256: a0fdff0f8894f521cea4de54f249db6b1939077d2b7fdd19ab37144cf8284543, bytes: 6798, store: repo}
  - {path: browser-product-windows.json, sha256: d5a44220b0a0db7209f799fd03f6df298383cc13fb159dad9e865c888b018a52, bytes: 3121, store: repo}
---

# Red vs Blue Wargame Gap-Closure Hardening Receipts

This bundle records the sanitized public Docker Desktop (`desktop-linux`,
Rule 96 affinity venue) pilot summaries after the sequential Red vs Blue
wargame hardening series on `gemini/wargame-blue-hardening` (12 freeze-safe
Blue fixes across Gateway H2/Overlay/Fast-Path, Pass SoT-36 & A11y, and
Browser Collector/Session fail-closed boundaries, plus the 30s witnessed
browser-pilot timeout bump).

## Measured outcomes

### 1. `pilot browser` (`browser-windows.json`)

- **Source SHA**: `0bef2d0801d841930ce963b01f30a9c7de5896ab` (all 12 hardening fixes)
- **Venue**: `rule-96-affinity` (`qualifying_venue: true`, `isolation: docker`, `runtime: rust`)
- **Assertions**: **119 / 119 passed**, `failed: 0`, `errors: 0`, `exit_code: 2`
- **Wargame (`humanymous.wargame-network.v2`)**: `scoped_passed: true`, `internally_consistent: true`, `evaluated: 19`, `unsupported: 7`, `errors: 0`, `expectation_mismatches: 0`
- **Top-level cases**: `documentation-examples: passed`

### 2. `pilot browser-product` (`browser-product-windows.json`)

- **Source SHA**: `089c876a68ef2cac167ebb9c50a4a79641a54014` (all 12 hardening fixes + 30s witnessed request timeout)
- **Venue**: `rule-96-affinity` (`qualifying_venue: true`, `isolation: docker`, `runtime: rust`)
- **Assertions**: **63 / 63 passed**, `failed: 0`, `errors: 0`, `exit_code: 2`
- **Browser actor**: `exit_code: 0`, `process_success: true`, `test_passed: true`, `parser_summary_matched: true`, `inventory_matched: true` (`67` total, `1` selected, `66` filtered), `dns_finish: "succeeded"`
- **Top-level cases**: `collector-parity: passed`, `missing-signals-closed: passed`

## Hard constraints and honest scope boundary

- **Detection freeze**: Zero edits to `crates/sdk/humanymous-core/src/scoring/` or `signals/`.
- **A11y non-blocking**: Pass keeps `MotorEvidence::Off`; empty motor traces are exempt from global duplicate-trace collision (P-04); zero `web/pass.html` regressions.
- **T4 & human-only boundary**: `qualification` remains `component-only` (`full_product_qualified: false`). The 7 `unsupported` wargame rows remain honestly separated (3 human/AT controls separately attested in PR #266, 1 intentional T4 ceiling `coherent-T4-browser`, and 3 infra rows covered by dedicated Docker `gate_tls`, `target-attestation`, and `witness-transport` labs). Raw private logs and round ledgers remain in `.spec.local/root/evidence/`.
