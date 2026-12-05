---
id: plan:root/20261205074600
title: Agent-era needs-human SoT deltas (AR06-AR08)
status: active
created: 2026-12-05T07:46:00Z
updated: 2026-12-05T07:46:00Z
rel:
  depends_on: [sot:root/client-collector, sot:root/runtime-application, sot:root/delivery, evidence:root/20261204223800]
---

# Agent-era `needs-human` SoT deltas (`AR06`–`AR08`)

## Goal

Record the three owner-gated specification and detection-freeze deltas deferred
from the 2025–2026 agent-era Red vs Blue wargame series (`PR #273`,
`evidence:root/20261204223800`), so the owner can review and authorize each
delta independently without mixing frozen scoring or `human-gated-paths.json`
changes into auto-mergeable hardening PRs.

## Deferred items requiring owner approval

### 1. `AR06` — Zero-`Runtime.enable`, Camoufox & Playwright MCP collector probes

- **Affected human-gated paths**:
  - `crates/sdk/humanymous-core/src/signals/` (new signal IDs)
  - `crates/sdk/humanymous-core/src/scoring/` (weights / hard-rule promotion)
  - `crates/collector/src/browser/` (expanded guard & descriptor integrity probes)
- **Threat basis**: `rebrowser-patches`, `Patchright`, `nodriver`/`zendriver`,
  `Camoufox` (C++ Firefox fork), and Playwright MCP AXTree automation avoid
  `Runtime.enable` and legacy globals currently probed by `cdp.rs` and
  `static_client.rs`.
- **Proposed scope**:
  - Expand `browser/guard` to inspect property descriptors on `Navigator`,
    `WebGLRenderingContext`, `AudioBuffer`, and `Function.prototype.toString`
    without degrading legitimate browser extensions or assistive software.
  - Introduce opt-in `monitor`-mode signal IDs first, measure false-positive
    rates on real browsers before any `enforce` promotion.
- **A11y invariant**: Never penalize screen-reader or keyboard-only AXTree usage.

### 2. `AR07` — Residential proxy cross-subnet cohort verdict promotion

- **Affected human-gated paths**:
  - `crates/sdk/humanymous-core/src/scoring/` & `signals/`
  - `crates/sdk/humanymous-runtime/src/network/history/cohort/mod.rs`
  - `crates/sdk/humanymous-runtime/src/network/correlation/registry.rs` (`observe_ja4_fanout`)
- **Threat basis**: High-volume scrapers pair `wreq`/`curl_cffi` TLS/H2
  impersonation profiles with rotating residential proxies across `/24` IPv4
  and `/48` IPv6 subnets, bypassing single-subnet limits while clustering on
  identical transport + behavioral signatures.
- **Proposed scope**:
  - Promote `observe_ja4_fanout` from producer-only API to a policy-gated
    `monitor` → `challenge` signal when non-empty behavioral/transport clusters
    span distinct residential ASNs/subnets within a bounded window.
  - Keep solo residential users and empty-behavior A11y sessions exempt.

### 3. `AR08` — Non-extractable WebCrypto `CryptoKey` custody & canonical v2

- **Affected human-gated paths**:
  - `crates/sdk/humanymous-core/src/integrity/request/browser/mod.rs`
  - `crates/collector/src/browser/transport/bootstrap.rs` & `request.rs`
- **Threat basis**: Injected `addInitScript` / CDP scripts can intercept raw
  `{session, key}` bytes returned by `/_humanymous/browser/session` and hand
  off the signing secret to an out-of-band worker.
- **Proposed scope**:
  - Define `humanymous.browser/0.2` bootstrap using ephemeral ECDH + HKDF into
    a non-extractable WebCrypto `CryptoKey` (`extractable: false`) and include
    the collector report digest in the signed request canonical.
  - Preserve `humanymous.browser/0.1` compatibility during staged rollout.

## Steps

- [x] Document `AR06`–`AR08` threat basis, exact paths, and A11y invariants.
- [ ] Owner decision on `AR06` monitor-only signal registration and unfreeze window.
- [ ] Owner decision on `AR07` `observe_ja4_fanout` serving activation policy.
- [ ] Owner decision on `AR08` `humanymous.browser/0.2` wire compatibility window.
