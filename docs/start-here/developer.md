---
layout: doc
title: Developer guide
permalink: /start-here/developer.html
reviewed: 2026-12-05
---
# Developer guide

**Diátaxis quadrant:** How-to. **Audience:** project contributors.

The `main` branch ships the pure **Rust 1.99.1 (edition 2024)** workspace (`0.1.0`)
while preserving frozen detection contracts. Building an individual crate does not
qualify the complete Gate, browser flow or activated service installation.

The workspace organizes core detection, runtime, platform, browser collection,
adapters, CLI, and posture diagnostics into focused Rust crates. Core lives at
`crates/sdk/humanymous-core` (signals, behavior, model, scoring, integrity,
challenge, and watermark). Platform lives at
`crates/integrations/humanymous-platform` with optional `testing` and
`windows-object` features disabled by default; neither feature grants provider
authority or turns a fixture into a production observation.

Runtime lives at `crates/sdk/humanymous-runtime` with contextual features
`gateway` (enabled by default), `authority`, `audit`, `capture`, `network`, and
`native-security`. Selecting a feature role does not qualify its native service,
browser flow, or deployment.

## Workspace package roles

| Package | Path | Responsibility |
| --- | --- | --- |
| `humanymous` | `crates/humanymous` | Curated facade and build profiles |
| `humanymous-core` | `crates/sdk/humanymous-core` | Shared safe detection, integrity, and model contexts |
| `humanymous-runtime` | `crates/sdk/humanymous-runtime` | Gateway, authority, audit, capture, and network contexts |
| `humanymous-platform` | `crates/integrations/humanymous-platform` | Explicit testing and Windows object roles |
| `humanymous-collector` | `crates/collector` | Browser/WASM collection (`wasm32-unknown-unknown`) |
| `humanymous-doctor` | `crates/doctor` | Defense-only 7-pillar posture diagnostics |
| `humanymous-native-abi` | `crates/native-abi` | C11/C++17/P/Invoke/cgo/Electron FFI boundary |
| `humanymous-cli` | `crates/cli/humanymous-cli` | CLI provisioning, verification, and qualification tools |

Unit and component tests are separate from actual browser execution and full
isolated Docker product qualification. Machine provenance and per-commit
receipts live in `.spec/evidence/` and `docs/reviews.json`.

## Contributing and checking a component

Read the repository's contributor instructions before editing. Keep security
decisions in the shared authority; adapters translate lifecycle events rather
than copying policy or cryptography. Test exact bytes, invalid inputs and failure
paths as well as successful requests. Preserve accessible recovery and separate
local administration from public routes.

Run the relevant locked workspace tests and record their scope. Full enforcement
claims require the isolated Docker suite and real deployment pilots after Rust
wiring. Documentation describes evidence already obtained and labels unfinished
work explicitly. See [how this is built](../explanation/how-this-was-built.md).

Useful source-bound component commands are:

```console
cargo test --locked -p humanymous-core --lib
cargo test --locked -p humanymous-runtime
cargo test --locked -p humanymous-cli
cargo test --locked -p humanymous-runtime --no-default-features --features native-security --lib
cargo test --locked -p humanymous-native-cli
cargo build --locked -p humanymous-collector --target wasm32-unknown-unknown --release
```

The collector's native tests cover pure logic; a WASM build does not execute
browser APIs. The actual Firefox component lab is Docker-only and has a separate
result from full session/collector/Pass integration. Read the
[collector reference](../reference/browser-collector.md) before interpreting it.
