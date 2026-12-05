---
id: plan:root/20261205074700
title: Multi-platform and cross-language FFI extension architecture
status: active
created: 2026-12-05T07:47:00Z
updated: 2026-12-05T07:47:00Z
rel:
  depends_on: [sot:root/client-collector, sot:root/runtime-application, sot:root/delivery, sot:root/adapter-authority]
---

# Multi-platform and cross-language FFI extension architecture

## Goal

Extend `humanymous` from web browsers to desktop applications, mobile apps
(Android/iOS), and game engines (Unity/Unreal) across C/C++, C#/.NET, Go,
Rust, Electron/Node, Kotlin, and Swift while preserving a single Rust 1.99.1 /
edition 2024 core, `#![forbid(unsafe_code)]` safety boundaries, Detection
Freeze, A11y non-blocking guarantees, and honest qualification ceilings.

## Architectural principles

0. **Canonical adapter naming (owner decision 2026-12-05)**: All language and
   platform adapters standardize on the `humanymous-adapter-<target>`
   (`adapter-*`) naming convention (existing `apache`, `dotnet`, `framework`,
   `go`, `nginx`, `node`, `python`, `ruby`, plus new `unity`, `unreal`,
   `android`, `ios`). Package/lockfile migration for the seven legacy
   `humanymous-<target>-adapter` crates is separated into a dedicated
   `needs-human` PR because `Cargo.lock` is human-gated.
1. **Single Rust core, zero policy duplication**: Scoring, RIT signing,
   attestation verification, and fail-closed state machines stay exclusively
   in Rust (`humanymous-core`, `humanymous-runtime`, `humanymous-native-abi`).
   Foreign bindings are thin transport/collection adapters only.
2. **Pointer-free versioned C-ABI hub (`crates/native-abi`)**:
   - All foreign calls cross the existing fixed-width `Command`/`Response`
     boundary (`#[repr(C)]`, owned zeroizing buffers, `catch_unwind` panic
     containment, permanent poison on fault).
   - C/C++ and Unreal Engine link the static/dynamic `native-abi-export`
     library with generated C headers (`HumanymousNativeCommandV1`).
   - C#/.NET and Unity (including IL2CPP `__Internal` static linking on iOS
     and per-ABI `.so`/`.dll`/`.dylib` plugins) wrap the C-ABI via `SafeHandle`
     P/Invoke (`crates/dotnet-adapter`).
   - Go uses `crates/go-adapter` (`cgo` C-ABI for low-frequency calls, or local
     sidecar/UDS for high-throughput gateways).
   - Electron uses dual-attestation: Main process native collection via
     `crates/node-adapter` (`napi-rs`) paired with Renderer collection via the
     existing `crates/collector` WASM bundle.
   - Android (Kotlin/JNI `.aar`) and iOS (Swift `XCFramework`) wrap the same
     surface envelope contract via UniFFI or direct C-ABI, keeping OS-specific
     Play Integrity / App Attest token fetching and sensor summaries thin.

## Surface & attestation contract

- **`SurfaceKind`**: `Web`, `Desktop`, `Mobile`, `GameEngine`.
- **`AttestationKind`**: `None`, `PlayIntegrity` (Android JWS nonce/package/cert
  digest + integrity verdict), `AppAttest` (iOS assertion nonce/`app_id` +
  monotonic `sign_count` replay protection), `ElectronDual` (Main-process nonce
  bound to Renderer collector session).
- **`SensorSummary`**: Optional bounded summary (`sample_count`, finite
  `imu_variance`, `touch_area_variance`, `accessibility_active`).
- **A11y non-blocking invariant (Hard Constraint #3)**:
  - `accessibility_active == true` (Android `AccessibilityService`, iOS
    `VoiceOver`, desktop screen readers, switch control) MUST NEVER alone
    refuse an envelope or trigger a block verdict.
  - Pass keeps `MotorEvidence::Off` across every platform.
- **Physical-T4 honest ceiling**:
  - Software UI automation (ADB, Frida, Appium, WDA, root/emulator farms) is
    countered via hardware attestation + runtime integrity + session binding.
  - A single unrooted physical device tapped by a precision robotic stylus or
    digitizer rig at human pace is classified as `Physical-T4` (an intentional
    ceiling): defenses focus on raising farm-scale operational cost via
    server-side cohort, velocity, and attestation-binding controls rather than
    claiming impossible single-device physical-touch perfection.

## Honest qualification separation

- **Host-verified**: Rust workspace crates, `native-abi` C-ABI conformance,
  Docker `desktop-linux` `pilot browser` & `pilot browser-product`, and host
  toolchain probes (`dotnet`, `go`, `node`, `gcc`) executed on this machine.
- **Build-only / Unqualified**: Android `.aar`, iOS `XCFramework`, Unity
  IL2CPP, and Unreal Engine editor builds require target SDKs/hardware and
  remain explicitly marked `unqualified` until executed on real target hosts.

## Steps

- [x] Define `SurfaceKind`, `AttestationKind`, `SensorSummary`, A11y, and `Physical-T4` contracts.
- [x] Extend `crates/native-abi` with pointer-free `SurfaceEnvelope` validation (`Command::VALIDATE_ENVELOPE`).
- [x] Implement fail-closed `PlayIntegrity`, `AppAttest`, and `ElectronDual` server verification boundaries in `crates/sdk/humanymous-runtime/src/gateway/attestation.rs`.
- [x] Verify existing Rust adapters (`native-abi`, `dotnet-adapter`, `go-adapter`, `node-adapter`) and Docker `desktop-linux` pilots.
- [ ] Real-device Android/iOS/Unity/Unreal target-host qualification (separate hardware-gated milestones).
