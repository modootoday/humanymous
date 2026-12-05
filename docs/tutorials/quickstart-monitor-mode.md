---
layout: doc
title: Quickstart with the unified humanymous CLI
permalink: /tutorials/quickstart-monitor-mode.html
reviewed: 2026-12-05
---
# Quickstart with the unified humanymous CLI

**Diátaxis quadrant:** Tutorial. **Audience:** first-time evaluators, operators, and integrators.

All local evaluation, posture diagnostics, and integration planning run through
the single **`humanymous`** CLI (`crates/cli`). Use a reviewed checkout and Rust
1.99.1 from the repository root.

## 1. Launch the local demo and operator console

Run the loopback-only demo server (which starts Core `/demo`, `/pass`, `/api/*`,
and the authenticated `AdminPlane` console on `/_humanymous/admin/console`):

```console
cargo run --locked -p humanymous-cli --features runtime-service -- demo --print-dev-tokens
```

The command prints a single-line readiness JSON payload on stdout with the exact
loopback `core_url`, `admin_url`, and `console_url`, and writes one-time local
`operator_token` and `approver_token` values to stderr. Because this listener is
loopback-only, it is for local exploration and never substitutes for isolated
Docker product qualification.

## 2. Evaluate website posture (defense-only)

Inspect the structured `SiteObservation` schema and evaluate an owned snapshot
against the 7 defense pillars without issuing third-party probes:

```console
cargo run --locked -p humanymous-cli -- posture schema
cargo run --locked -p humanymous-cli -- posture evaluate --input <observation.json>
```

## 3. Print a deterministic native integration plan

Inspect the native embedding plan without modifying your workspace:

```console
cargo run --locked -p humanymous-cli -- init --framework electron --target x86_64-pc-windows-msvc --runtime-version 39.0.0 --dry-run
```

The runtime version is an example input token, not a supported Electron-version
claim. The target identifies the requested plan; it does not attest the host.
Dry run does not inspect or create a supplied workspace.

The JSON reports `operation: dry_run`, `publication: null`,
`integration_status: not_implemented`, `qualified: false` and no available
capabilities. These are expected limits, not a failed installation.

For Electron, the plan calls for a Rust Node-API addon in the trusted main
process, sandboxing and context isolation, with renderer native access disabled.
Explicit `--write --workspace ABSOLUTE_PATH` can create a new manifest on the
currently implemented Windows path after path/reparse checks and directory
handle pinning; existing files are preserved and unsupported-platform writes are
refused. Continue with the
[CLI reference](../reference/cli-config-policy.md) and [evaluator guide](../start-here/evaluator.md).
