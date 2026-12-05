---
id: plan:root/20261205145500
title: Native FFI 3-Tier Verification Architecture (Clean Room + Demo Surfaces + Red vs Blue)
status: active
created: 2026-12-05T14:55:00Z
updated: 2026-12-05T14:55:00Z
rel:
  governs: [adapters/native/pilot-contract.json, crates/native-abi/src/surface.rs, crates/native-abi/export/src/lib.rs]
  depends_on: [plan:root/20261205074700, plan:root/20261205090500, sot:root/delivery, sot:root/native-embedding]
---

# Native FFI 3-Tier Verification Architecture

## Goal

Complete Native FFI (`humanymous_native_abi_v1`) verification across both
deterministic Docker Clean Room ABI proofs and real host Demo Surface
consumers without fragmenting the repository directory layout.

## Non-Fragmentation Topology

All Native FFI verification surfaces remain centralized under existing
repository roots:

- **Single ABI Core**: `crates/native-abi/` + `crates/native-abi/export/`
  (pointer-free by-value `Command -> Response` ABI, `#![forbid(unsafe_code)]`
  core, `cbindgen` C11/C++11 header).
- **Single Demo Surface Home**: `adapters/native/demos/` containing minimal
  Thin Consumers (1–3 files each, zero duplicated scoring/policy logic):
  - `adapters/native/demos/c-cpp/` (C11/C++17 dynamic loader — native C++/Unreal model)
  - `adapters/native/demos/dotnet/` (C# .NET 8 P/Invoke JIT/NativeAOT — .NET/Unity model)
  - `adapters/native/demos/go/` (Go `cgo` / dynamic loader consumer)
  - `adapters/native/demos/electron/` (Electron/Node Main + Renderer `ElectronDual` consumer)
  - `adapters/native/demos/mobile-contract/` (Android JNI `PlayIntegrity` & iOS Swift `AppAttest` header/contract mapping; real-device attestation remains `unqualified`)
- **Single Red vs Blue & Delivery Hub**:
  - `crates/attacker/src/adapter_redblue.rs` (8 universal boundary classes)
  - `test/lab/runner/src/orchestration/native_ffi_surface.rs` (single Rust orchestrator)
  - `scripts/ci/delivery/` (`native-surface` gate) + `.github/workflows/component-validation.yml`

## 3-Tier Verification Contract

### Tier 1: Docker Clean Room ABI Proof
- Exact `cbindgen` C11/C++11 layout equivalence (`sizeof`, `alignof`, `offsetof`, enum values).
- Adversarial negative FFI boundary tests: invalid version/size, non-zero reserved flags, zero/oversized/truncated buffers, invalid `SurfaceKind`, invalid UTF-8, concurrent serialized calls, use-after-close handles, and panic/poison fail-closed containment.

### Tier 2: Real Demo Surface Matrix
- **Tier 2A (CI-automated on hosted Linux/Windows/macOS)**: `c-cpp`, `dotnet`, `go`, `electron` dynamically load the built `humanymous_native_abi` library, exercise `OPEN -> ALLOCATE -> WRITE -> VALIDATE_ENVELOPE -> CLOSE`, and verify fail-closed rejection on malformed envelopes.
- **Tier 2B (Dedicated SDK/device boundary)**: `mobile-contract` (`android-jni`, `ios-xcframework`) and game engine editor builds (`unity-il2cpp-editor`, `unreal-editor-plugin`) stay explicitly listed under `unqualified_surfaces` until real hardware/SDK runners produce verified receipts.

### Tier 3: Centralized Red vs Blue & Receipt Schema (`humanymous.native-ffi-surface-receipt/1`)
- Every Demo Surface is verified against:
  1. Positive control (`ALLOW` + exact byte preservation)
  2. Accessibility non-blocking (`accessibility_active=1`, `MotorEvidence::Off` never denied)
  3. Envelope / attestation tamper (`DENY`, 0 origin contacts)
  4. Replay / monotonic `sign_count` violation (`DENY`, 0 origin contacts)
  5. Authority disconnect (`503` fail-closed, 0 origin contacts)
- Public receipts bind `source_sha`, `abi_library_sha256`, `header_sha256`, `qualified_surfaces`, and `unqualified_surfaces`.

## Constraints

- **Detection Freeze**: No modifications to `crates/sdk/humanymous-core/src/scoring/` or `signals/`.
- **A11y Non-Blocking**: `accessibility_active=1` and `MotorEvidence::Off` never trigger refusals.
- **Human-Gated Separation**: Workflow and root manifest changes stay isolated in `needs-human` PR 3 (no auto-merge).
