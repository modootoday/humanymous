# Contributing to humanymous

Thanks for your interest in improving humanymous — a defensive, Apache-2.0 Rust reference implementation for browser-automation detection, reverse-proxy enforcement (Gate), native FFI/framework adapters, and tamper-evident audit. This guide covers how to build and test locally, what a pull request must pass, our commit convention, and one policy that surprises most first-time contributors: **detection weights and thresholds are frozen upstream**.

By participating you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
Security vulnerabilities must **not** be filed as normal issues or PRs — follow [SECURITY.md](SECURITY.md) instead (private disclosure).

---

## Prerequisites

- **Rust 1.99.1 (edition 2024)** with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).
- **Docker** (Docker Engine or Docker Desktop) — required for authoritative isolated end-to-end, browser-component, and adapter validation.

---

## Build and test locally

Clone the repository and run the locked Rust checks:

```bash
git clone https://github.com/modootoday/humanymous.git
cd humanymous

# 1. Format and lint the workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# 2. Run scoped or full workspace unit tests
cargo test --workspace --all-targets --locked

# 3. Build the browser WebAssembly collector (wasm32-unknown-unknown)
cargo build --locked -p humanymous-collector --target wasm32-unknown-unknown --release

# 4. Run delivery policy and documentation review gates
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- policy
cargo test --locked --manifest-path scripts/ci/delivery/Cargo.toml
cargo test --locked --manifest-path scripts/ci/docs-review/Cargo.toml
```

### Authoritative Docker validation

Network-layer detection (TLS/HTTP-2 fingerprinting, cross-subnet correlation, origin isolation) and real-browser collector execution cannot be proven over host loopback. Run the isolated Docker pilots via the Rust delivery runner:

| Target | Command | What it validates |
|---|---|---|
| Docker lab pilot | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot docker` | Isolated multi-subnet lab, origin isolation, Gate enforcement, and attack catalog against an owned local deployment. |
| Browser lab pilot | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot browser` | Real browser collector execution and accessibility-preserving challenge checks. |
| Native FFI surface gate | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- native-surface` | Tier 1 ABI boundary tests, release `cdylib` digest, and Tier 3 surface receipts. |

All tests and red-team profiles target only your owned, isolated local deployment. Never aim bundled tools at third-party systems.

---

## What a pull request must pass

Required checks on `main`:

- **`Public surface`** — scans landing ranges for prohibited terms and private artifact leakage.
- **`Secret scan`** — runs checksum-verified `gitleaks` against the PR commit range.
- **`validate / policy`** — verifies workflow authorization, LF line endings, and repository policy invariants.
- **`validate / msrv`** — builds and tests the full Rust 1.99.1 workspace (`--locked`), ClickHouse live audit projection, ACME/Pebble TLS-ALPN-01 units, `humanymous-docs-review`, and `humanymous-delivery`.
- **`validate / quality`** — enforces `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings` across the workspace, `docs-review`, and `delivery`.

Additional CI checks include **CodeQL (`analyze (rust)`)**, cross-OS native/adapter matrices (`ubuntu-24.04`, `macos-15`, `windows-2025`), and `firefox-component`.

---

## Commit and PR conventions

- **Conventional Commits.** Commit subjects must follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, …) and stay at or under 72 characters.
- **Attribution.** Do not add `Co-authored-by` trailers unless the email address uses `@users.noreply.github.com`.
- **LF line endings.** Keep tracked source, docs, and manifest files in LF (never CRLF).
- **Keep PRs focused.** One logical change per PR. Update affected documentation and `docs/reviews.json` digests when changing governed source files.

---

## Detection freeze — do not change upstream weights or thresholds

> [!IMPORTANT]
> **Detection weights, enforcement-rule thresholds, and verdict cut-offs are FROZEN upstream.** Do not change them in a PR — it will not be merged. Tune detection in a **fork**, or propose a **new signal** instead of re-weighting an existing one.

The detection posture in `crates/sdk/humanymous-core/src/scoring/` and `crates/sdk/humanymous-core/src/signals/` is frozen upstream so that evaluation evidence and accessibility/false-positive bounds remain reproducible.

## Accessibility and fail-closed invariants

- **Never** gate Pass or Challenge flows on motor richness, pointer velocity, or interaction speed (`accessibility_active=1` and `MotorEvidence::Off` must remain non-blocking).
- **Fail closed** whenever required security signals, credentials, or verification inputs are missing or malformed.
- Keep security decisions in shared Rust authority crates; adapters translate lifecycle events without duplicating scoring or policy logic.
