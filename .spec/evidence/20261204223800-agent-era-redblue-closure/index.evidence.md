---
id: evidence:root/20261204223800
title: Agent-era Red vs Blue wargame hardening and Windows Docker Desktop pilot receipts
status: active
created: 2026-12-04T22:38:00Z
updated: 2026-12-04T22:38:00Z
rel:
  depends_on: [evidence:root/20261204200600, sot:root/delivery, sot:root/client-collector, sot:root/container-test-environments]
files:
  - {path: browser-windows.json, sha256: 1a805d473c06d54c657a7befaf47145fd64affeacdade2cf314e86ced01fb551, bytes: 6798, store: repo}
  - {path: browser-product-windows.json, sha256: 6eb7d8a62a9ff821da39c45c65276f72195b4f45c12d8bed58d69564367fc96b, bytes: 3121, store: repo}
---

# Agent-Era Red vs Blue Wargame Closure Receipts

This bundle records the sanitized public Windows Docker Desktop
(`desktop-linux`, Rule 96 affinity venue) pilot summaries after the
2025–2026 agent-era Red vs Blue wargame hardening series on
`gemini/agent-era-redblue` (AR01–AR05 freeze-safe Blue fixes covering
cross-transport RIT session handoff, TLS-bound `StickyVerdicts` &
anti-hijack re-pinning, `CapturedTls::H2` protocol preservation, Pass
solver-farm fingerprint binding + `/api/pass/pow` rate limiting, and
`control_flood` IPv6 `/48` subnet rotation defense).

## Measured outcomes (`source_sha: 28244f52b88fa69963d814e6e6cd94bc35d35cbe`)

### 1. `pilot browser` (`browser-windows.json`)

- **Venue**: `rule-96-affinity` (`qualifying_venue: true`, `isolation: docker`, `runtime: rust`)
- **Assertions**: **119 / 119 passed**, `failed: 0`, `errors: 0`, `exit_code: 2`
- **Wargame (`humanymous.wargame-network.v2`)**: `scoped_passed: true`, `internally_consistent: true`, `evaluated: 19`, `unsupported: 7`, `errors: 0`, `expectation_mismatches: 0`
- **Top-level cases**: `documentation-examples: passed`

### 2. `pilot browser-product` (`browser-product-windows.json`)

- **Venue**: `rule-96-affinity` (`qualifying_venue: true`, `isolation: docker`, `runtime: rust`)
- **Assertions**: **63 / 63 passed**, `failed: 0`, `errors: 0`, `exit_code: 2`
- **Browser actor**: `exit_code: 0`, `process_success: true`, `test_passed: true`, `parser_summary_matched: true`, `inventory_matched: true` (`67` total, `1` selected, `66` filtered), `dns_finish: "succeeded"`
- **Top-level cases**: `collector-parity: passed`, `missing-signals-closed: passed`

## Hard constraints and honest scope boundary

- **Detection freeze**: Zero edits to `crates/sdk/humanymous-core/src/scoring/` or `signals/`. Three researched gaps requiring new probes, cohort verdict promotion, or non-extractable WebCrypto `CryptoKey` custody (`AR06`–`AR08`) are deferred as explicit `needs-human` SoT deltas.
- **A11y non-blocking**: Pass keeps `MotorEvidence::Off`; zero `web/pass.html` regressions.
- **T4 & human-only boundary**: `qualification` remains `component-only` (`full_product_qualified: false`). `coherent-T4-browser` and human/AT controls remain honestly separated. Raw private research, logs, and round ledgers remain in `.spec.local/root/evidence/`.
