---
id: sot:root/detection-freeze-v011-refinements
title: Owner-approved v0.1.1 detection-freeze refinements
status: active
created: 2026-12-20T03:30:00Z
updated: 2026-12-20T03:30:00Z
verify: cargo test --locked -p humanymous-core --test scoring && cargo test --locked -p humanymous-core --lib challenge::proof_of_work::solve_time
rel:
  governs: [crates/sdk/humanymous-core/src/scoring/policy.rs, crates/sdk/humanymous-core/src/scoring/engine/mod.rs, crates/sdk/humanymous-core/src/scoring/promotion/mod.rs, crates/sdk/humanymous-core/src/scoring/derivation/behavior.rs, crates/sdk/humanymous-core/src/scoring/derivation/environment.rs, crates/sdk/humanymous-core/src/scoring/derivation/advanced.rs, crates/sdk/humanymous-core/src/challenge/proof_of_work/solve_time.rs, crates/sdk/humanymous-core/tests/scoring/v011_refinements.rs]
  depends_on: [sot:root/governance, sot:root/accessibility-agent-tools, sot:root/a11y-offline-benchmark]
---

# Owner-approved v0.1.1 detection-freeze refinements

Document version 0.1.0.

## Decision

Owner approval (2026-12-20): lift the Detection Freeze strictly for the scoped,
versioned `v0.1.1` policy profile (`Policy::V011_VERSION = "1.1.0-v011"`,
`Engine::v011()`, `SolveTime::new_v011()`) while preserving `Policy::default()`
(`"1.0.0"`) and all 3,788 historical Go `981d25c` differential parity fixtures
intact without weakening any existing test or assertion.

Changes under `crates/sdk/humanymous-core/src/{scoring,challenge}/` remain
**A1 human-gated** (`scripts/ci/human-gated-paths.json`) and require explicit
owner review and manual merge (`needs-human`).

## Scoped refinements in `1.1.0-v011`

1. **Probabilistic PoW solve-time guard (`SolveTime::new_v011`)**:
   - Under `1.0.0`, `plausible_browser_solve(d) = 2^d / 3_000_000` compares a
     single geometric draw against its mean (`E[X] = 2^d`), giving an ordinary
     browser solver a `1 - 1/e ≈ 63.2%` probability of tripping permanent `HR-19`
     `DENY` on a lucky nonce.
   - `SolveTime::new_v011` uses `plausible_browser_solve_v011(d) = 0.05 * 2^d / 3_000_000`
     (`V011_FLOOR_FRACTION = 0.05`) and requires `V011_FAST_SOLVE_STREAK = 2`
     consecutive sub-floor solves before latching permanent `too_fast` (`HR-19`),
     reducing lucky-human false positives from `63.2%` to `< 0.25%` while still
     catching sustained native/GPU solvers.
2. **Recoverable Pass upgrade (`Pass-upgrade` in `Engine::v011`)**:
   - Server-verified `l7.pass.solved` (`Source::Server`, `Verdict::Ok`) may
     upgrade numeric `CHALLENGE` scores and recoverable challenge hard rules
     (`HR-11`, `HR-12`, `HR-18`, `HR-22`, `HR-23`, `HR-24`) to `ALLOW`
     (`hard_rule_fired = "Pass-upgrade"`).
   - `Pass-upgrade` NEVER overrides any `DENY` hard rule (`HR-1`..`HR-9`,
     `HR-13`..`HR-16`, `HR-19`..`HR-21`) and NEVER overrides missing-client or
     missing-RIT integrity rules (`HR-10`, `HR-17`).
   - Automated `l7.pow.solved` remains restricted to score-only `CHALLENGE`
     upgrades (`fired.is_empty()`).
3. **Legitimate user & assistive-technology false-positive mitigations**:
   - **Touch & keyboard/AT users**: suppress `l4.event.no_move_click`,
     `l4.mouse.click_no_trajectory`, and `l4.mouse.samples` when
     `advanced.pointer_coarse || advanced.max_touch_points > 0 || (mouse.samples == 0 && key.keystrokes > 0)`.
     Eliminates `HR-20` false positives on touchscreens, VoiceOver/NVDA, and
     single-switch/keyboard-only users while keeping desktop pointer teleport
     attacks detected.
   - **Firefox / Safari / RDP coalesced events**: suppress
     `l4.mouse.coalesced_synthetic` when `coalesced_ratio == 1.0` without
     untrusted events or straight-line synthetic trajectories.
   - **Privacy browsers (GPC / DNT)**: suppress `l2.env.privacy_inconsistent`
     so users enabling GPC or DNT without an ad-blocker are not penalized.
   - **Password managers**: lower `l4.key.paste` confidence from `0.6` to `0.25`
     so credential paste without keystrokes remains observable telemetry without
     alone triggering `CHALLENGE`.
   - **Hybrid-GPU laptops (Intel + NVIDIA / AMD)**: soften
     `l2.adv.webgpu_mismatch` from `Verdict::Bot` (0.9) to `Verdict::Suspicious`
     (0.4) when neither WebGL nor WebGPU reports a software renderer
     (`swiftshader`, `llvmpipe`, `google`, `microsoft`). Software-renderer
     spoofing remains `Verdict::Bot` (`HR-22`).
   - **JS-disabled browsers (`HR-18`)**: demote `HR-18` from `DENY` to
     `CHALLENGE` under `1.1.0-v011` so privacy/NoScript users face a challenge
     rather than an unrecoverable hard block.
