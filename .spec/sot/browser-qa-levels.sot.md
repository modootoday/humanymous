---
id: sot:root/browser-qa-levels
title: Browser QA levels and UI/UX verification canon
status: active
created: 2026-12-07T01:10:00Z
updated: 2026-12-07T01:10:00Z
verify: [manual]
rel:
  governs: [crates/browser/**]
  depends_on: [sot:root/browser-ui, sot:root/chromium-lab-browser, sot:root/cross-os-runners, sot:root/rust-migration]
---

# Browser QA levels and UI/UX verification canon

Document version 0.1.0. Normative QA qualification ladder, UI/UX verification
criteria, and desktop evidence contract for `humanymous-browser` and its
embedded Chromium/CEF + `meari-native` shell.

## 1. Scope, non-coverage and honesty invariants

- **Governs**: `crates/browser/**` (including standalone preview, loopback
  demo observer mode, and embedded desktop CEF host integration) and the
  consumer integration contract for upstream `meari-native`.
- **Non-coverage**: This SoT defines no detection weights, verdict thresholds,
  signal extractors, or bypass exemptions. Detection freeze remains binding on
  `crates/sdk/humanymous-core/src/{scoring,signals}`.
- **Authored code constraint**: All authored application logic and test suites
  remain Rust 1.99.1 / edition 2024 only (excluding external upstream Chromium/CEF
  binaries). Do not introduce JS/TS desktop UI shells or executable foreign
  workarounds.
- **Docker-only product e2e authority**: Host-loopback scripts do not establish
  Core/Gate product e2e readiness. Server/gate topology qualification requires
  the Docker lab suite per `red-blue-validate`.
- **A11y non-motor invariant**: Browser shell controls and any Humanymous
  Pass/challenge integration MUST never gate verdicts or navigation on motor
  richness, pointer velocity, or input timing cadence.
- **Non-substitution rule (honesty)**: Static analysis, unit tests, component
  harness runs, headless renders, and automated accessibility linters NEVER
  substitute for lower-or-higher tier guarantees. Specifically:
  - Unit tests (`QA-L1`) never establish visual layout fidelity (`QA-L2`) or
    live OS UIA/AT exposure (`QA-L3`).
  - Automated GUI/UIA tree inspection (`QA-L3`) NEVER proves real screen-reader
    comprehension or assistive workflow parity (`QA-L5`).
  - Separate all outcomes cleanly as `pass`, `fail`, `blocked`, `not_run`,
    `ignored`, `mock`, `component`, or `full_product`.

## 2. External standards alignment matrix

| Standard / Specification | Desktop Browser Application | Target QA Levels |
| --- | --- | --- |
| **ISO/IEC 25010:2023** | Software product quality characteristics: Functional Suitability, Performance Efficiency, Compatibility, Interaction Capability, Reliability, Security, Maintainability, Flexibility, Safety | `QA-L0` .. `QA-L5` |
| **W3C WCAG 2.2 (Level AA)** | `1.4.3` Contrast (>=4.5:1 normal text, >=3:1 UI/focus indicators); `1.4.4`/`1.4.10` Resize Text & Reflow up to 200% without clipping/overlap; `2.1.1`/`2.1.2` Full keyboard operability & no keyboard trap; `2.4.7`/`2.4.11` Focus Visible & Focus Appearance; `2.4.13` Focus Not Obscured (docked panels must not cover focused widgets); `2.5.7` Dragging Movements (keyboard/button alternatives for window & dock actions); `2.5.8` Target Size Minimum (>=24x24 DIP; tab close >=28x28 DIP per `sot:root/browser-ui` UI-38) | `QA-L0`, `QA-L1`, `QA-L2`, `QA-L3`, `QA-L5` |
| **WAI-ARIA APG 1.2** | Tablist roving `tabindex` (`Left`/`Right`/`Home`/`End`), toolbar keyboard navigation, `aria-selected`/`aria-controls`/`aria-expanded`, concise `role="status"` live regions, Escape dismissal without focus loss | `QA-L0`, `QA-L1`, `QA-L3`, `QA-L5` |
| **EN 301 549 Clause 11 (WCAG2ICT & Clauses 11.5-11.7)** | Native platform accessibility bridge exposure via AccessKit: Windows UI Automation (UIA `ControlView`), macOS NSAccessibility, Linux AT-SPI2. True OS window title (never hardcoded framework placeholder); accurate Role, Name, State, Value, BoundingRectangle, and Action patterns for every interactive control | `QA-L3`, `QA-L5` |
| **W3C WPT / WebDriver BiDi & Visual Pyramid** | Tiered verification: deterministic state-machine/APG unit contracts -> real native render & visual diff -> real OS interactive GUI / BiDi / UIA automation | `QA-L1`, `QA-L2`, `QA-L3` |
| **RAIL / INP & Desktop Performance SLOs** | Interaction to Next Paint (INP) <= 200 ms (standalone and with active AT); 60 fps (16.67 ms/frame budget) on GPU-preferred `Auto` path with zero per-frame GPU->CPU readback; measured `--release` first-window and resize latency (`cpu` and `auto`); zero unintended `stderr` diagnostics on normal operation | `QA-L2`, `QA-L3` |
| **Input Method, Clipboard & HiDPI Ergonomics** | Standard clipboard & text editing (`Ctrl+A`/`Ctrl+C`/`Ctrl+V`/`Ctrl+X` on Windows/Linux, `Cmd+...` on macOS, multi-char entry, Backspace/Delete); real CJK IME composition/preedit, candidate-window placement, commit, and Escape cancel without focus trap or DOM/UIA desync; HiDPI scaling (100%/125%/150%/200%) without clipping or hit-test drift | `QA-L1`, `QA-L2`, `QA-L3`, `QA-L5` |

## 3. Canonical Browser QA Levels (`QA-L0` through `QA-L5`)

Every release candidate claim for `humanymous-browser` MUST report status per
level explicitly rather than collapsing into a single coarse pass/fail boolean.

| Level | Gate Name | Required Proof Scope | Disallowed Shortcut |
| --- | --- | --- | --- |
| `QA-L0` | Static, Policy & Structural Integrity | `cargo fmt --check`, `cargo clippy --locked -- -D warnings`, `#![forbid(unsafe_code)]` compliance, `spec check --no-local` (0 errors/warnings), `humanymous-delivery policy`, LF line endings, zero duplicate chrome controls, static ARIA/target-size/contrast invariants | Ignoring warnings or editing policy suppressions |
| `QA-L1` | Unit, State-Machine & APG Contracts | Scoped Rust unit tests covering tab lifecycle (add/switch/close/overflow), navigation ticket authority & history, inspector dock & sub-tab state preservation, roving tabindex, keyboard shortcuts, clipboard/IME state boundaries, viewport/DPI math, retained-source projection invariants, fail-closed loopback/origin confinement | Claiming live rendering or OS UIA parity from headless DOM unit tests |
| `QA-L2` | Native Rendering, Performance & Visual Integrity | Real `--release` native window run across `cpu` and `auto` (GPU-preferred with explicit fallback accounting) renderers; stage-attributed latency probes (`firstWindowMs`, resize wall/CPU ms); zero unintended `stderr`; visual inspection captures across `Off`/`Right`/`Bottom` docks, single & multi-tab strips, live loopback `humanymous demo` connected mode, and HiDPI scales — verifying zero overlap, zero unreadable truncation, and compliant contrast | Treating `--debug` builds as performance evidence or skipping visual overlap inspection |
| `QA-L3` | Interactive Desktop E2E, Platform UIA/AT & IME | Real OS desktop execution (standalone + live loopback `humanymous demo` + CEF child window where built): OS accessibility inspection (Windows UIA `ControlView` / macOS NSAccessibility / Linux AT-SPI2) confirming true window title and every visible control (`role`, `name`, `state`); real `+` new-tab, tab switch/close; full address-bar editing (`Ctrl+A`/`C`/`V`, multi-char typing, Enter); dock transitions (`Off`/`Right`/`Bottom`) preserving active inspector sub-tab without overlapping content or obscuring focus (WCAG 2.2 `2.4.13`); real CJK IME composition/commit/cancel receipt; clean OS close (`X`/`Alt+F4`) leaving zero orphan processes | Simulating clicks via internal Rust calls instead of real OS input/UIA events, or ignoring missing `ControlView` children |
| `QA-L4` | Security, Sandbox Isolation & Fault Injection | Real CEF renderer/utility sandbox confinement (`ERROR_ACCESS_DENIED` denial receipt), strict loopback/allowlist origin restriction (`not_integrated` honest state for external non-integrated origins), zero privileged alias/credential/PII leakage, fault-injection verification (GPU device loss -> software fallback, child crash/hang recovery, cancelled startup, hard-deadline close wake), plus Docker e2e gate if runtime/gate code changed | Claiming sandbox isolation without OS denial receipt or weakening allowlists/sandbox flags |
| `QA-L5` | Human + Assistive Technology Sign-Off (ACR) | Human operator evaluation using real screen readers (NVDA/Narrator on Windows, VoiceOver on macOS, Orca on Linux), keyboard-only navigation, 200%-400% zoom/reflow, and native CJK IME workflows, recorded in a signed Accessibility Conformance Report mapped to ISO/IEC 25010:2023, WCAG 2.2 AA, and EN 301 549 Clause 11 | **Automated agents MUST report `QA-L5` as `not_run` until a human operator attaches signed evidence** |

### 3.1 Normative UI/UX & Accessibility Rules Enforced Across Levels

1. **No Phantom Controls**: Visible interactive chrome buttons (`+`, tab close,
   Back, Forward, Home, Reload, Stop, Go, Dock triggers, Inspector tabs) MUST
   either perform their real advertised action with state feedback or expose
   explicit `disabled` state and accessible rationale. Silently ignoring clicks
   on an apparently enabled control fails `QA-L3`.
2. **True Window & Control Exposure (EN 301 549 Clause 11.5)**: The OS top-level
   accessibility root MUST expose the window's actual title (e.g., `"humanymous
   research browser"`), never a hardcoded toolkit placeholder (`"Meari Native"`),
   and every interactive chrome element MUST appear in OS `ControlView` / AT
   bridges with non-empty accessible Name, Role, State, and BoundingRectangle.
3. **Single-Source Inspector State**: Switching inspector dock (`Off`, `Right`,
   `Bottom`) MUST preserve the currently active inspector section (`Engine`,
   `Page exposure`, `Server`) and scroll/selection state without resetting
   because of duplicated dock containers.
4. **Non-Overlapping Layout & Concise Unclipped Status**: Under `Off`, `Right`,
   and `Bottom` dock modes at minimum supported viewport (including 1280x800 at
   100%-200% DPI), the inspector MUST allocate from shared layout constants so
   that status cards, CLI hints, tabs, and focused elements never overlap or get
   obscured (WCAG 2.2 `2.4.13`), and primary status pills/labels must fit cleanly
   without mid-word ellipsis corruption.
5. **Throttled Accessibility Synchronization**: Fixing `QA-L3` UIA exposure MUST
   NOT reintroduce per-frame CPU spikes during resize; AccessKit updates during
   continuous resize drags MUST be coalesced/throttled to protect the `QA-L2`
   GPU/CPU latency budget.

## 4. Measured Baseline Gap Inventory (2026-12-07 Windows x64 Live Pilot)

Recorded against `main` (`9e45a9188444084e9c6737621fa5a64b2cd19fc5`, paired with
upstream `meari` `0061178444dfbfe0179de1b50ed39787ec0c7a5f`):

| Level | Baseline Status | Measured Evidence & Concrete Gaps |
| --- | --- | --- |
| `QA-L0` | `pass` | `spec check --no-local`, `humanymous-delivery policy`, `fmt`, `clippy` green on `main` |
| `QA-L1` | `pass` (partial coverage) | 53 existing unit tests in `humanymous-browser` green; new regression tests required for tab add/close, unified inspector state, and clipboard/IME input |
| `QA-L2` | `fail` | Performance improved (`cpu`: `firstWindowMs` 734->550 ms, 40-resize CPU 2141->609 ms; `auto` GPU: `firstWindowMs` 1191->965 ms, 40-resize CPU 2024->531 ms), **but UI defects remain**: (1) `Bottom` dock overlaps the 3rd CLI command line on the standalone preview card; (2) status strings clip with ellipsis (`Listening (fail-close...`, `GPU-preferred (Auto -> VelloGpu/VelloCpu fallbac...`) |
| `QA-L3` | `fail` | Four live desktop gaps observed: (1) Windows UIA exposes hardcoded `"Meari Native"` window name (`meari-native/src/infrastructure/accessibility.rs:7-9`) and zero internal controls in `ControlView`; (2) standalone `+` new-tab click is a no-op; (3) address bar lacks `Ctrl+A`/`Ctrl+C`/`Ctrl+V` clipboard and multi-char entry (only single-char Backspace worked); (4) switching `Right` -> `Bottom` resets selected inspector sub-tab (`Page exposure` -> `Engine`) due to separate dock widget trees in `crates/browser/src/ui.rs:569-570` |
| `QA-L4` | `partial` | Loopback fail-closed probe verified; full Windows x64 CEF sandbox denial receipt + GPU device-loss/hang fault-injection matrix remains to be closed cleanly |
| `QA-L5` | `not_run` | Awaits `QA-L3`/`QA-L4` completion followed by human + screen-reader (NVDA/Narrator) sign-off |

## 5. Critique reflected (multi-perspective review)

- **Accessibility & EN 301 549 reviewer**: Exposing synthetic off-screen proxies
  or claiming DOM `aria-label` strings count as OS UIA parity is prohibited; `QA-L3`
  explicitly requires real OS UIA/AT tree queries on the running native window.
- **Red / Security reviewer**: Adding clipboard paste (`Ctrl+V`) or CJK IME handlers
  must not widen origin allowlists, read clipboard contents unprompted, leak
  keystrokes into telemetry, or disable CEF sandboxing (`windows-x64` CEF host).
- **SRE / Performance reviewer**: Resolving UIA node projection in `meari-native`
  must coalesce resize-storm AccessKit tree updates so release 40-resize CPU time
  does not regress above the measured `531 ms` GPU / `609 ms` CPU baseline.
- **Truthfulness / Release evaluator**: Automated agent runs may qualify `QA-L0`
  through `QA-L4` with attached artifacts; `QA-L5` stays strictly `not_run` until
  a human records assistive-technology testing. Upstream `meari` fixes must land on
  `modootoday/meari` `main` and be pinned by immutable git revision in `Cargo.toml`
  and `Cargo.lock` before closing a `humanymous` PR.

## 6. Verification commands and promotion gate

1. **QA-L0**:
   - `spec check --no-local`
   - `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- policy`
   - `cargo fmt --all -- --check`
   - `cargo clippy --locked -p humanymous-browser --all-targets -- -D warnings`
2. **QA-L1**:
   - `cargo test --locked -p humanymous-browser`
   - `cargo test --locked -p meari-native` (in upstream `meari` workspace when `meari` changes)
3. **QA-L2**:
   - `cargo build --locked --release -p humanymous-browser --bin humanymous-browser`
   - Run release native window latency probes for both `cpu` and `auto` renderers and
     capture visual verification screenshots across `Off`/`Right`/`Bottom` docks
     plus live loopback `humanymous demo`.
4. **QA-L3**:
   - Launch `humanymous-browser` (standalone and alongside `humanymous demo`), verify
     OS UIA/AT tree contains true window title and every chrome control, test `+`
     tab creation/switch/close, test address-bar `Ctrl+A`/`Ctrl+C`/`Ctrl+V`/typing/Enter,
     verify dock sub-tab preservation & zero overlap, verify CJK IME when applicable,
     and confirm clean OS close leaves zero residual processes.
5. **QA-L4**:
   - Verify CEF sandbox denial receipt (`ERROR_ACCESS_DENIED`), origin confinement,
     zero detection-freeze diff (`crates/sdk/humanymous-core/src/{scoring,signals}`),
     and GPU fallback / crash-recovery behavior; run `red-blue-validate` Docker suite
     if any runtime/gate integration files changed.
6. **QA-L5**:
   - Record signed Human + Assistive Technology report (`NVDA`/`Narrator`/`VoiceOver`/`Orca`),
     or keep `not_run` explicitly in release readiness summaries.
