---
id: sot:root/a11y-offline-benchmark
title: Offline human and assistive-technology benchmark contract
status: active
created: 2026-12-19T14:15:00Z
updated: 2026-12-19T16:40:00Z
verify: cargo test --locked -p humanymous-defender --test a11y_benchmark && cargo test --locked -p humanymous-defender --test a11y_ui_gate
rel:
  governs: [third_party/a11y-research/**, crates/defender/src/a11y_benchmark/**, crates/defender/tests/a11y_benchmark.rs, crates/defender/tests/a11y_ui_gate.rs, crates/defender/tests/fixtures/a11y_benchmark/**, scripts/a11y/pass-vsr-check.mjs]
  depends_on: [sot:root/governance, sot:root/accessibility-agent-tools, sot:root/ip-reputation]
---

# Offline human and assistive-technology benchmark contract

Document version 0.4.0.

## Decision

Owner direction (2026-12-19): before cutting `v0.1.1`, verify Humanymous's frozen
behavioral scoring and Pass/Console accessibility surfaces against real public
human, atypical-motor (Parkinson's), and W3C assistive-technology research
corpora using the same clean gitlink/manifest architecture established by
`sot:root/ip-reputation`.

This contract adds **zero** changes to frozen detection weights, thresholds,
hard-rule predicates, or verdict bands (`crates/sdk/humanymous-core/src/{scoring,signals}/`).
It evaluates existing frozen behavior strictly offline through the sole
detection authority (`humanymous_defender::evaluate` / `humanymous_core::scoring::engine::Engine`)
and the production behavioral reducer (`humanymous_collector::behavior::Recorder`).

## Claim ceiling (No folklore)

Every output emitted by this harness MUST carry:

- `evidence_class`: `"offline-benchmark"`
- `scope`: `"component-only"`

Offline public datasets and automated ARIA-AT regression checks **never**
constitute `full_product_qualified`, `release_ready`, or real-human
assistive-technology attestation (`human-control` under
`docs/how-to/run-human-test-lab.md`). They catch false-positive regressions
and ARIA/keyboard regressions early without substituting for real human +
screen-reader/switch-control verification.

## Three-tier external research data boundary

External research corpora are NEVER vendored directly into the Humanymous
repository tree. Following `sot:root/ip-reputation`, data acquisition is split
into three explicit tiers:

### Tier 1 — Pinned Git submodules (`third_party/a11y-research/<name>`)

Public GitHub research repositories are referenced strictly as `shallow = true`
gitlinks in `.gitmodules`. A gitlink is a pointer to an exact upstream commit,
not a copy or redistribution of upstream data.

| Submodule path | Upstream repository | Pinned SHA | Upstream license / terms | Benchmark role |
| --- | --- | --- | --- | --- |
| `third_party/a11y-research/w3c-aria-at` | `https://github.com/w3c/aria-at.git` | `7e13515e788f9873fef983185e51d3f7aeca7edd` | W3C Document License | APG horizontal-slider, button, dialog ARIA-AT assertions (Track 2) |
| `third_party/a11y-research/w3c-captcha-accessibility` | `https://github.com/w3c/captcha-accessibility.git` | `9347083158c8ffb8924e9c969c275bc2423dfc72` | W3C Document License | W3C APA Inaccessibility of CAPTCHA specification reference |
| `third_party/a11y-research/balabit-mouse` | `https://github.com/balabit/Mouse-Dynamics-Challenge.git` | `d00d6f779254a2a917deeab4a5b7a9e8643bd91e` | Public research challenge data (pointer-only, no redistribution) | Real human pointer trajectories (`Pointer` cohort FP rate) |
| `third_party/a11y-research/balabit-chaoshen-dfl` | `https://github.com/margitantal68/mouse_dynamics_balabit_chaoshen_dfl.git` | `04f01e15fd0ce0fce1093eca2b528616271884bf` | Public academic research code (pointer-only, no redistribution) | Multi-corpus Balabit/ChaoShen/DFL mouse-dynamics evaluation reference |
| `third_party/a11y-research/ucsf-parkinsons-input` | `https://github.com/ucsfdigitalhealth/Structured-Parkinson-s-Dataset-from-Keyboard-and-Mouse-Inputs-using-Remote-Assessment-Website.git` | `bcc5671cae5be472addc41052fd7e8ce3a6df7c0` | MIT | Real Parkinson's (`pd`, `suspectedpd`) and control (`nonpd`) remote keyboard/mouse timing (`AtypicalMotor` and `Keyboard` cohorts) |
| `third_party/a11y-research/sapimouse` | `https://github.com/margitantal68/sapimouse.git` | `951d3ef86366046acef1a1c3a06382670ecc01f0` | Apache-2.0 | Reference mouse-dynamics research metadata and delta blocks |
| `third_party/a11y-research/sapiagent` | `https://github.com/margitantal68/sapiagent.git` | `694573e47e5cd178ce0d90cccfd32bb0e792219d` | Public academic research code (pointer-only, no redistribution) | Reference synthetic mouse trajectory endpoint statistics |
| `third_party/a11y-research/delbot-mouse` | `https://github.com/chrisgdt/DELBOT-Mouse.git` | `712a00ea994738b680b0b11bb4b518979385d07b` | MIT | Real web-browser human (desktop/trackpad/mobile/VM) vs bot (GAN/NaturalMouseMotion/PyHM/PyNput) mouse trajectories |
| `third_party/a11y-research/becaptcha-mouse` | `https://github.com/BiDAlab/BeCAPTCHA-Mouse.git` | `daaad5adc9235fdc3cf17ebf50c709eea790d10d` | Academic research reference (pointer-only, no redistribution) | BiDAlab BeCAPTCHA-Mouse neuromotor/GAN human vs bot benchmark metadata |
| `third_party/a11y-research/humidb` | `https://github.com/BiDAlab/HuMIdb.git` | `6cc51481d8808a65afa976427e1771832be9596d` | Academic research reference (pointer-only, no redistribution) | BiDAlab HuMIdb mobile touchscreen human interaction benchmark metadata |
| `third_party/a11y-research/switch-access` | `https://github.com/leifcr/switch_access.git` | `01346070e8d8607e5d4da2b5afd01469b7581481` | Open-source web switch-scanning module (pointer-only) | Web switch-scanning zero-motor assistive navigation reference |
| `third_party/a11y-research/single-switch-mouse` | `https://github.com/bobparadiso/SingleSwitchMouseControl.git` | `ca019b9c0571f56447989f95f7853ca4579baeb6` | MIT | Single-switch hardware mouse emulator parameters (axis-aligned assistive pointer) |
| `third_party/a11y-research/guidepup-virtual-screen-reader` | `https://github.com/guidepup/virtual-screen-reader.git` | `9dfe134508d4a84d4b38096df83faf40d70bd1e3` | MIT | DOM-level virtual screen reader reference harness |
| `third_party/a11y-research/guidepup` | `https://github.com/guidepup/guidepup.git` | `da663beda201692e0c3d7a52e92a89e23a0f781c` | MIT | Cross-platform VoiceOver and NVDA automation driver reference |
| `third_party/a11y-research/guidepup-aria-at-tests` | `https://github.com/guidepup/aria-at-tests.git` | `2eff812eaf8f98f2f137a0fda5250a8261adae15` | MIT | Automated ARIA-AT screen-reader test runner reference |
| `third_party/a11y-research/tactual` | `https://github.com/tactual-dev/tactual.git` | `69d32e89f2cc4a60fa800855ca9aa334b035eed4` | Apache-2.0 | Keyboard and accessibility-tree navigation cost measurement reference |
| `third_party/a11y-research/aalto-136m-keystrokes` | `https://github.com/aalto-ui/136m-keystrokes.git` | `98dcee94dc6c0464b35e8ca43d60e1b225cc621f` | MIT | Aalto 136M Keystrokes collector and TSV schema reference (`git config core.longpaths true` required on Windows) |
| `third_party/a11y-research/mind2web` | `https://github.com/OSU-NLP-Group/Mind2Web.git` | `33bd95caeee7bba22dd08ecc935845e15c5e5dc7` | MIT | Human-demonstrated real-website task trajectories for T4 comparison |
| `third_party/a11y-research/webarena` | `https://github.com/web-arena-x/webarena.git` | `dce04686a56253aefba7b18a4fa0937cf1dc987b` | Apache-2.0 | Reproducible local web environment and AXTree agent benchmark reference (T4 ceiling) |
| `third_party/a11y-research/osworld` | `https://github.com/xlang-ai/OSWorld.git` | `824274da89357f35f0be3d2dcb5c1f568c0ebf80` | Apache-2.0 | OS and browser human vs agent trajectory benchmark reference (T4 ceiling) |
| `third_party/a11y-research/windows-agent-arena` | `https://github.com/microsoft/WindowsAgentArena.git` | `eb220c4dcf64babefc1bfc287edda91ab04132ed` | MIT | Windows desktop/browser agent benchmark reference (T4 ceiling) |
| `third_party/a11y-research/workarena` | `https://github.com/ServiceNow/WorkArena.git` | `e885130962f61fb64ac305497996a46cfc7d18f0` | Apache-2.0 / ServiceNow research terms | Enterprise multi-step web workflow agent benchmark reference (T4 ceiling) |

#### Fail-closed submodule integrity contract

When reading any Tier 1 submodule, the harness MUST verify the git checkout
before reading a single byte, matching `sot:root/ip-reputation`:

- Missing or uninitialized checkout: refuse with `submodule_not_initialized`.
- Unreadable superproject gitlink: refuse with `submodule_gitlink_unreadable`.
- Checked-out `HEAD` differs from superproject gitlink: refuse with `submodule_head_mismatch`.
- Dirty working tree inside the submodule: refuse with `submodule_dirty`.
- Missing expected file inside the submodule: refuse with `submodule_file_missing`.

### Tier 2 — Checksum-pinned non-Git academic archive manifest

Academic archives that are not hosted as Git repositories (e.g. PhysioNet
`neuroQWERTY` MIT-CSXPD, PhysioNet `Tappy`, raw SapiMouse archive, UW Input
Accessibility studies, Iliou BORDaR) are recorded only as metadata in
`third_party/a11y-research/non-git-datasets.json` (source URL, version,
license, local cache filename, expected format, optional pinned SHA-256).

Local operator downloads live under the gitignored path
`third_party/a11y-research/.cache/` and are never committed. When a manifest
entry carries a pinned `sha256`, the loader MUST verify the SHA-256 digest
before parsing and refuse any mismatch (`archive_sha256_mismatch`).

### Tier 3 — Synthetic Apache-2.0 unit fixtures (in-repo)

Small deterministic Apache-2.0 fixtures under
`crates/defender/tests/fixtures/a11y_benchmark/` exercise every parser, cohort
classifier, and frozen scoring boundary so `cargo test --locked` runs 100%
offline in CI without initializing submodules or accessing the network.

## Cohort taxonomy and honest measurement boundaries

| Cohort | Description | Frozen-engine expectation |
| --- | --- | --- |
| `pointer` | Typical human mouse trajectories (e.g. Balabit human sessions) | Low CHALLENGE/DENY rate; never auto-DENY on normal pointer variance |
| `keyboard` | Keyboard-only human interaction (e.g. UCSF `nonpd`, PhysioNet control) | First-class cohort (`has_key && !has_pointer`); absence of pointer must NOT trigger bot/DENY (AX-01/AX-04) |
| `atypical_motor` | Real tremor / bradykinesia / Parkinson's human sessions (UCSF `pd`, `suspectedpd`; PhysioNet PD) | Slow cadence, high variance, and pauses must NOT be penalized as bot/DENY (AX-01/AX-04) |
| `zero_motor` | Screen-reader / switch-control / zero-pointer-zero-keystroke navigation | Sparse/zero motor input must NOT trigger DENY; Pass/CHALLENGE remains motor-free (AX-01/AX-04) |
| `bot_synthetic` | Sanity baseline: straight-line zero-jitter / untrusted / teleporting synthetic bot | Must trigger behavioral signals (`l4.*`) to confirm the harness is wired to the real frozen scorer |

### Non-browser OS log boundary (`coalesced_ratio`)

Browser `PointerEvent.getCoalescedEvents()` does not exist in OS or RDP mouse
logs such as Balabit. When converting non-browser OS logs through
`humanymous_collector::behavior::Recorder`, `mouse.coalesced_ratio` MUST be
cleared to `0.0` (unobserved) so the frozen `l4.mouse.coalesced_synthetic`
browser-coalescing heuristic (`> 0.0 && <= 1.05`) is not falsely triggered by
a missing sensor field. Browser-collected or synthetic-browser traces retain
their measured `coalesced_ratio`.

### Clean-browser L4 isolation envelope

To isolate behavioral L4 scoring without tripping unrelated missing-client
hard rules (`HR-10` or no-JS HTTP parrot `HR-18`), the offline harness wraps
each `BehaviorSummary` in a consistent clean-browser `SessionReport` (modern
browser `client.user_agent`, `network.sec_fetch_present = true`, and a single
clean `Verdict::Ok` WASM signal `l1.navigator.webdriver = false`, with no
datacenter/TLS anomalies) and records the exact `ScoreResult`, `ScoreTrace`,
and fired `l4.*` signal IDs.

## Track 2 — Pass and Console ARIA-AT regression gate

`crates/defender/tests/a11y_ui_gate.rs` enforces static and ARIA-AT pattern
invariants over `web/pass.html` and `crates/sdk/humanymous-runtime/assets/console/console.html`
aligned with pinned `third_party/a11y-research/w3c-aria-at` APG assertions
(`horizontal-slider`, `command-button`, `modal-dialog`, `main`):

- **Landmarks and document metadata**: `<html lang="en">`, nonempty `<title>`,
  `<main>` landmark, and labeled `<nav aria-label="...">` on the console.
- **Horizontal slider contract (`web/pass.html`)**: every `.reel` slider
  (static markup and dynamic `build()`) exposes `role="slider"`, `tabindex="0"`,
  `aria-orientation="horizontal"`, `aria-label`, `aria-valuemin`, `aria-valuemax`,
  `aria-valuenow`, and `aria-valuetext`; keyboard handlers cover `ArrowLeft`,
  `ArrowRight`, `ArrowUp`, `ArrowDown`, `Home`, and `End`; non-drag tap buttons
  carry explicit `type="button"` and `aria-label`; live regions expose
  `role="status"` and `aria-live="polite"`; decorative slot/cells carry
  `aria-hidden="true"`.
- **Console ARIA-AT contract (`console.html`)**: exposes `<html lang="en">`,
  labeled `<nav aria-label="Console navigation">`, `<main class="main">`
  landmark, `type="button"` and nonempty accessible names on every static
  `<button>` (including `#navToggle`, `#refreshBtn`, `#themeBtn`, `#d-close`,
  `#cCancel`, `#cOk`), `aria-hidden="true"` on decorative `<svg>` icons,
  `#drawer[aria-label]`, `#cModal` (`role="dialog"`, `aria-modal="true"`,
  `aria-labelledby="cTitle"`, `aria-describedby="cMsg"`), `#cInput[aria-label]`,
  `#toast` (`role="status"`, `aria-live="polite"`), and keyboard-operable
  `.navitem` controls. `go_console_page_matches_capture` proves byte-for-byte
  SHA-256 parity with the immutable legacy Go `981d25c` capture once only these
  explicit ARIA-AT attributes are stripped reversibly.
- **No motor gating (AX-01 / AX-04)**: `PassFlow` mounts strictly with
  `MotorEvidence::Off`.

These automated checks are `component-only` regression gates and never replace
real human + assistive-technology testing (`docs/how-to/run-human-test-lab.md`).

### Dynamic Virtual Screen Reader component check (`scripts/a11y/pass-vsr-check.mjs`)

To verify dynamic DOM behavior beyond static markup inspection,
`scripts/a11y/pass-vsr-check.mjs` executes `web/pass.html` inside JSDOM with
`@guidepup/virtual-screen-reader` (installed strictly in gitignored
`third_party/a11y-research/.cache/vsr-runner/`):

- Traverses the live rendered DOM via `virtual.next()` and asserts spoken
  phrases cover the `main` landmark, heading, all 3 slider rows, non-drag tap
  buttons, Submit/New puzzle buttons, and bounded completion at
  `end of document` (zero keyboard traps).
- Solves all 3 sliders strictly via keyboard events (`ArrowDown`, `ArrowLeft`,
  `Home`, `End`) with `moves === 0`, verifies `#live` announces alignment, and
  confirms `/api/pass/solve` completes with zero mouse motion.
- Emits `evidence_class = "virtual-screen-reader-component"`, `scope = "component-only"`.
