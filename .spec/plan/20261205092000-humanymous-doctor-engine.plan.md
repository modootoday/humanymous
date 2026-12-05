---
id: plan:root/20261205092000
title: humanymous-doctor Website Defense Posture Diagnostic Engine
status: active
created: 2026-12-05T09:20:00Z
updated: 2026-12-05T09:20:00Z
rel:
  governs: [crates/doctor/Cargo.toml, crates/doctor/src/lib.rs, crates/doctor/src/model.rs, crates/doctor/src/scope.rs, crates/doctor/src/engine.rs, crates/doctor/src/main.rs]
  depends_on: [sot:root/rust-migration, sot:root/crate-architecture]
---

# `humanymous-doctor`: Website Defense Posture Diagnostic Engine

## Goal

Introduce a dedicated Rust 1.99.1 / edition 2024 crate (`crates/doctor`, package
`humanymous-doctor`) that deterministically evaluates whether a target website
implements `humanymous`-grade automation defense posture across 7 measurable
defense pillars, extending beyond the local-service installation checks in
`crates/cli`.

## Scope & Defense-Only Boundary

- **Passive & Authorized Only**: `humanymous-doctor` evaluates structured
  `SiteObservation` inputs (captured HTTP headers, TLS/ALPN metadata, cookie
  flags, collector/Pass markers, fail-closed probe outcomes, and accessibility
  indicators). It never sends offensive payloads, evasion traffic, or
  unconsented third-party scans.
- **Target Scope Guard (`scope.rs`)**: Rejects empty/malformed URLs and
  non-authorized active target scopes fail-closed (`OfflineSnapshot`,
  `LoopbackOrLab`, or `AuthorizedSelfAudit` with explicit owner attestation).
- **Honest Ceiling**: Every `DoctorReport` explicitly records
  `t4_ceiling_acknowledged: true`; passing all 7 pillars raises automation cost
  but never claims immunity against a coherent real browser at human pace (T4).
- **A11y Non-Blocking**: Penalizes motor-gated or pointer-only challenges and
  rewards `MotorEvidence::Off` accessible challenge paths.

## Seven Defense Pillars (100 Points Total)

1. `transport_integrity` (15 pts): TLS 1.2+/1.3, HSTS, H2/H3 ALPN.
2. `challenge_enforcement` (20 pts): Humanymous (`/_humanymous/*`, `hmn_*`) or equivalent bot-defense challenge & signed `HttpOnly; Secure; SameSite` cookies.
3. `client_collector` (15 pts): Client telemetry collector (WASM/JS) with CSP/SRI protection.
4. `step_up_and_replay` (15 pts): Step-up Pass/PoW challenge, `Cache-Control: no-store`, and rate-limit / `Retry-After` signaling.
5. `header_hygiene` (15 pts): No leaked internal verdict/score headers; `nosniff`, frame protection, `Referrer-Policy`.
6. `fail_closed_isolation` (10 pts): Missing-signal / malformed request rejection without leaking origin server identity.
7. `a11y_non_blocking` (10 pts): Accessible challenge flow without motor/pointer-only gating.

## Constraints

- **Detection Freeze**: `humanymous-doctor` is a standalone diagnostic engine and does not alter `humanymous-core` scoring weights, thresholds, or verdict bands.
- **Human-Gated Registration**: Adding `"crates/doctor"` to root `Cargo.toml` and `Cargo.lock` requires a `needs-human` PR (no auto-merge).
