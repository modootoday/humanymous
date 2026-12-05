---
id: evidence:root/20261205150000
title: Native FFI 3-Tier Clean Room and Demo Surface Verification Receipts
status: active
created: 2026-12-05T15:00:00Z
updated: 2026-12-05T15:00:00Z
rel:
  depends_on: [plan:root/20261205145500, plan:root/20261205090500, evidence:root/20261204234700]
files:
  - {path: native-ffi-surface-receipt.json, sha256: 197916e65dbc8a1975b79b954ff131740f438970b43d943b598b4e74d2021def, bytes: 1655, store: repo}
---

# Native FFI 3-Tier Verification Receipts

Measured against `source_sha: 56a2a2dca3f15a86d1583ed1ea2825b909847e9e` and release `humanymous_native_abi_export.dll`
(`sha256: 0998665e02fcaf49446574fb1eebf8271e4aadc53956e0634b95724a37020fb4`):

- **Tier 1 (ABI & Negative Boundary)**: `humanymous-native-abi` 18/18 passed,
  `humanymous-native-abi-export` 10/10 passed, `clippy -D warnings` 0 warnings.
- **Tier 2A (Real Demo Surfaces under `adapters/native/demos/`)**:
  - `c-cpp` (C11 `gcc -Werror` + `LoadLibraryA`): **6/6 passed**, `a11y_preserved: true`
  - `dotnet` (.NET 8 P/Invoke + GC stress loop): **6/6 passed**, `a11y_preserved: true`
  - `go` (Go `cgo` dynamic loader): **5/5 passed**, `a11y_preserved: true`
  - `electron` (Node/Electron `ElectronDual` pairing): **3/3 passed**, `a11y_preserved: true`
- **Tier 3 (Centralized Red vs Blue)**: `humanymous-lab-runner native_ffi_surface` 4/4 passed,
  `humanymous-attacker adapter_redblue` 5/5 passed (72-cell matrix).
- **Honest Unqualified Boundary**: `android-real-device-play-integrity`,
  `ios-real-device-app-attest`, `unity-il2cpp-editor-build`, and
  `unreal-editor-plugin-build` remain explicitly `unqualified`.