---
layout: doc
title: Integrator guide
permalink: /start-here/integrator.html
reviewed: 2026-12-05
---
# Integrator guide

**Diátaxis quadrant:** How-to. **Audience:** application and infrastructure integrators.

The Rust reference build (`0.1.0`) is not yet a production-qualified
installation. Begin with a topology and capability review before wiring an
application, and keep all scoring and cryptographic authority inside the shared
Rust core rather than duplicating policy in framework glue.

## Before you integrate

1. Draw the complete client-to-origin path and identify every TLS terminator.
2. Record where original connection facts, exact body bytes, and browser hooks
   are available.
3. Choose required route capabilities and treat missing required evidence as a
   readiness failure (fail-closed).
4. Reserve `/_humanymous/` control routes so they never shadow application
   routes.
5. Keep administration local, authenticated, and separate from adapter
   credentials.

## Choose an integration path

### 1. Rust services (single facade crate)

Add the unified `humanymous` crate with explicit opt-in features:

```toml
[dependencies]
humanymous = { version = "0.1", features = ["core", "runtime"] }
# Optional: "collector", "adapter-go", or "full"
```

Use `humanymous::core` for seven-stage scoring, integrity, and accessible Pass
primitives, and `humanymous::runtime` for bounded HTTP/1.1 gateway, authority,
and tamper-evident audit trails. Build the browser WebAssembly collector when
serving HTML pages:

```console
cargo build --locked -p humanymous-collector --target wasm32-unknown-unknown --release
```

### 2. Web servers and non-Rust backends (Node, Python, Ruby, PHP, .NET, Go, NGINX, Apache)

1. Run the local IPC authority daemon (`humanymous authority < authority-config.json`)
   so decision and audit authority remain in Rust.
2. Load the matching thin `cdylib` adapter (`crates/adapter-{node,python,ruby,dotnet,nginx,apache}`)
   or PHP PSR-15 bridge (`crates/adapter-php`, `adapters/php`) or the Go Gate
   contract crate (`humanymous::adapters::go`) in your host
   process to forward request metadata over IPC and enforce verdicts.
3. Inject the `humanymous-collector` WebAssembly bundle into eligible HTML
   responses.

Note that middleware behind a TLS-terminating CDN cannot reconstruct the
original client TLS handshake. The Node-API, Python, Ruby, .NET, NGINX, and
Apache adapters each require platform- and tuple-specific qualification before
production rollout.

### 3. Desktop and native applications (Electron, Tauri, Flutter, Qt, winit, .NET)

Generate a deterministic integration plan with the unified CLI without modifying
your workspace:

```console
humanymous init --framework electron --target x86_64-pc-windows-msvc --runtime-version 39.0.0 --dry-run
```

Apply the reported host security requirements (for Electron: main-process-only
loading, `sandbox=true`, `contextIsolation=true`, `nodeIntegration=false`) and
link against the versioned C ABI (`humanymous-native-abi-export`).

## Boundaries and verification

The loopback runtime and local IPC authority are distinct profiles: a capability
available in the runtime does not automatically exist on IPC authority routes.
Review [topology boundaries](../reference/supported-topologies.md), the
[origin contract](../reference/gate-origin-contract.md), and the
[implementation map](../standards/draft-v0/validation/implementation-map.md),
and verify every integrated change with the isolated Docker suite:

```console
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot docker
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot browser
```
