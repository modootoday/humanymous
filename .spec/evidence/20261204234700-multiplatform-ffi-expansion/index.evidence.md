---
id: evidence:root/20261204234700
title: Multi-platform FFI extension and Windows Docker Desktop pilot receipts
status: active
created: 2026-12-04T23:47:00Z
updated: 2026-12-04T23:47:00Z
rel:
  depends_on: [plan:root/20261205074600, plan:root/20261205074700, evidence:root/20261204223800, sot:root/delivery, sot:root/client-collector]
files:
  - {path: browser-windows.json, sha256: 46975276a343be7a67615b3c212c8ea0c7c1a6f90ca5158b278d80f5dc90caab, bytes: 6798, store: repo}
  - {path: browser-product-windows.json, sha256: 4cc2882c44612bc77f7ca8e906251304ded4855b79ee2c7c9978711f5780f0b1, bytes: 3121, store: repo}
---

# Multi-Platform & FFI Expansion Closure Receipts

This bundle records the sanitized public Windows Docker Desktop
(`desktop-linux`, Rule 96 affinity venue) pilot summaries and multi-language
adapter verification outcomes for `gemini/multiplatform-ffi-expansion`:

- **Track A (`plan:root/20261205074600`)**: Documented `AR06`–`AR08`
  owner-gated SoT/freeze deltas.
- **Track B (`plan:root/20261205074700`)**: Defined multi-platform
  `SurfaceKind`, hardware/dual attestation, `Physical-T4` ceiling honesty,
  A11y non-blocking invariants, and the owner-approved `humanymous-adapter-<target>`
  (`adapter-*`) canonical naming convention.
- **Track C (`0b87a98a`)**: Added pointer-free, `#![forbid(unsafe_code)]`
  `SurfaceEnvelope` validation (`Command::VALIDATE_ENVELOPE`) in
  `crates/native-abi` and fail-closed `PlayIntegrity`, `AppAttest`
  (`SignCountLedger` replay defense), and `ElectronDual` verification in
  `crates/sdk/humanymous-runtime/src/gateway/surface_attestation.rs`.

## Measured outcomes (`source_sha: 0b87a98ae0df64f9f0f72b81f0cb3a9b1a847ecc`)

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

### 3. Host Rust & multi-language adapter verification

- `humanymous-native-abi`: 18/18 passed (`clippy -D warnings`: 0 warnings)
- `humanymous-native-abi-export`: 6/6 passed (`clippy -D warnings`: 0 warnings)
- `humanymous-runtime::gateway::surface_attestation`: 3/3 passed
- `humanymous-dotnet-adapter`: 12/12 passed (`.NET 8.0.428` on host)
- `humanymous-adapter-go`: 10/10 passed (`go1.25.3` on host)
- `humanymous-node-adapter`: 4/4 passed (`node v24.18.0` on host)
- `humanymous-collector`: 32/32 + 1/1 contract test passed + `wasm32-unknown-unknown` check passed

## Honest qualification boundary

- **Detection freeze & A11y**: Zero edits to `crates/sdk/humanymous-core/src/scoring/` or `signals/`; zero `Cargo.lock` edits; `accessibility_active=1` never refuses; Pass keeps `MotorEvidence::Off`.
- **Unqualified targets**: Real-device Android/iOS hardware attestation, Unity IL2CPP, and Unreal Engine editor builds require target SDKs/hardware and remain explicitly `unqualified` (not claimed as complete).
