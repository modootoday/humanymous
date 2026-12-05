---
id: evidence:root/20261204063600
title: Windows Docker Desktop (rule-96-affinity) e2e pilot receipts after product.Dockerfile custody-init fix
status: active
created: 2026-12-04T06:36:00Z
updated: 2026-12-04T06:36:00Z
rel:
  depends_on: [sot:root/delivery, sot:root/container-test-environments, sot:root/pass-protocol, sot:root/governance]
files:
  - {path: browser-product-windows.json, sha256: 2a6ad4c05dc861ba6f8be0f8f8ef217257e582e360f4fc9a4b9863e1dbbe3dde, bytes: 3445, store: repo}
  - {path: browser-windows.json, sha256: 062f919e493c0d0ab3935bd0a1b4621fdc5014384e32a773451f23fed8275a61, bytes: 6798, store: repo}
  - {path: docker-windows.json, sha256: 47e44a01485413749f2c84cb1d4521cc618cfb2d85e1c85400552efbeb30fda0, bytes: 7236, store: repo}
  - {path: native-windows.json, sha256: 3579c019d2effe1113cbae2b3c665cafd5f04d4e51cf0f227efe194a39dec254, bytes: 2299, store: repo}
---

# Windows Docker Desktop (`rule-96-affinity`) e2e pilot receipts

This bundle records the sanitized public summaries emitted by
`humanymous-delivery pilot <kind>` on an owner Windows 11 x86_64 workstation
using Docker Desktop (`desktop-linux`, Rule 96 affinity venue). Raw private
bundles remain under `.spec.local/root/evidence/` and are not committed.
No `full_product_qualified` or release-readiness claim is promoted beyond what
each receipt actually measured.

## Pilot summary

| Pilot | Source SHA | Venue | Exit | Assertions | Wargame | Status / Qualification |
|---|---|---|---|---|---|---|
| `native` | `7eeb497f84bc3c6f06e7930fc98290c5cda64d67` | `rule-96-affinity` | 1 | 33/34 harnesses passed (`watchdog_boundary` ignored: requires external native outer supervisor) | n/a | `failed` / `component-only` |
| `docker` | `86bcdf65be16a250fd21c69cd3790882f1c7837d` | `rule-96-affinity` | 1 | 53/55 passed (`origin-isolation` assertion failed on this run) | 19/26 evaluated, 7 unsupported, 0 errors, 0 mismatches | `failed` / `component-only` |
| `browser` (full Docker + `--collector`) | `86bcdf65be16a250fd21c69cd3790882f1c7837d` | `rule-96-affinity` | 2 | **119/119 passed**, 0 failed, 0 errors | 19/26 evaluated, 7 unsupported, 0 errors, 0 mismatches | `blocked` / `component-only` |
| `browser-product` | `86bcdf65be16a250fd21c69cd3790882f1c7837d` | `rule-96-affinity` | 1 | 24/26 passed (`browser-product-actual-test-completion` failed: `browser_panic_effect_ack`) | n/a | `failed` / `component-only` |

## Key automated verification (`browser-windows.json` at `86bcdf65`)

After PR #247 enabled `--features runtime-service` for `humanymous-cli` in
`deployments/lab/images/product.Dockerfile`, `pilot browser` (which executes
the full Docker lab suite plus `--collector`) completed with **0 errors and
119/119 passing assertions** (`exit_code: 2`):

- Passed automated cases: `pass`, `origin-isolation`, `audit-restart`,
  `attack-catalog`, `gate`, `raw-tls-h2`, `documentation-examples`, `deployment`.
- Wargame verifier (`humanymous.wargame-verification.v1`): `internally_consistent: true`,
  `scoped_passed: true`, 19 evaluated, 7 unsupported, 0 errors, 0 expectation mismatches.
- Immutable Docker images built from `86bcdf65`:
  - `sha256:ead16cf180bb08bfe86c065b952675f592892e74933ced801786d13a8ed504cb`
  - `sha256:b9a2a8661f0019a7ed833bd81d0d319be0e85f96d35d04415b06085fd0714b35`
  - `sha256:ae95fd514792f7ee5fc1b0f13d79e6213d2a7f9d965be6ce77d0df9a22bd776e`

## Remaining unfulfilled requirements (kept honest, not fabricated)

- `pilot browser` `required_unavailable` (5 items):
  1. `session-bound real browser collector`
  2. `human/keyboard/assistive controls` (requires real human/AT execution; never agent-fabricated)
  3. `native OS qualification`
  4. `product attack catalog and swarm`
  5. `coherent browser ceiling`
- `pilot browser-product`: `browser-product-actual-test-completion` failed with
  `browser_panic_effect_ack` (24/26 assertions passed).
- `pilot native`: 33/34 harnesses passed; `humanymous-cli` `watchdog_boundary`
  is `#[ignore]` pending an allocated independent native outer supervisor.
