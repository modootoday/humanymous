---
id: evidence:root/20261204073300
title: Windows Docker Desktop browser-product pilot 63/63 passed after 15s witnessed timeout fix
status: active
created: 2026-12-04T07:33:00Z
updated: 2026-12-04T07:33:00Z
rel:
  depends_on: [evidence:root/20261204063600, sot:root/delivery, sot:root/client-collector, sot:root/container-test-environments]
files:
  - {path: browser-product-windows.json, sha256: 58171bd1d237f405a45c4f380ec29d305de69e99abcf516be34ff6dfb4b2e90b, bytes: 3121, store: repo}
---

# Windows Docker Desktop `browser-product` pilot (63/63 passed)

This bundle records the sanitized public summary emitted by
`humanymous-delivery pilot browser-product` on Windows 11 x86_64 with Docker
Desktop (`desktop-linux`, Rule 96 affinity venue) after PR #249 (`d82407e`,
merged to `codex/rust` as `b8c5b49e`) raised the witnessed browser-pilot
request timeout from `5000` ms to `15_000` ms within the `30_000` ms protocol
and operational bound.

## Measured outcome (`browser-product-windows.json`)

- **Source SHA**: `d82407e32d8e6d765e48cb6be8c3259905b47043` (PR #249 tip; merged cleanly into `codex/rust` at `b8c5b49e348bf5274293ee63577b546fb6a7b202`)
- **Venue**: `rule-96-affinity` (`qualifying_venue: true`, `isolation: docker`, `runtime: rust`)
- **Assertions**: **63 / 63 passed**, `failed: 0`, `errors: 0`, `exit_code: 2`
- **Browser actor**: `exit_code: 0`, `process_success: true`, `test_passed: true`, `parser_summary_matched: true`, `inventory_matched: true` (`67` total, `1` selected, `66` filtered), `dns_finish: "succeeded"`
- **Passed top-level cases**:
  - `collector-parity`: **passed**
  - `missing-signals-closed`: **passed**
- **Immutable Docker images**:
  - `sha256:194bf4739ad96449c009d100c96776bb6e98e0b9a35d92100805352e24ab4846`
  - `sha256:9e66fdc6661196c9554d770a9176066ea0a8e06f2933f7ae93ca01715bb25e4a`
  - `sha256:723dc1d0d3e274897ddaf7cc4bf0f0de5dc0c2b46dca2aeef03ad28a84aab116`

## Honest scope boundary

`qualification` remains `component-only` (`full_product_qualified: false`)
because human/AT controls (`challenge-keyboard`, `challenge-assistive`,
`human-control`) and `coherent-browser-ceiling` remain separate non-automated
or unjoined gates. Raw private evidence remains in `.spec.local/root/evidence/`.
