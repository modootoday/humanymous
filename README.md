<p align="center">
  <img src="docs/assets/brand/lockup.svg" width="420" alt="humanymous — raise the cost of automation">
</p>

<p align="center">
  Apache-2.0 Rust reference implementation for browser-automation detection, reverse-proxy enforcement, native FFI/framework adapters, and tamper-evident operational audit.
</p>

# humanymous

humanymous raises the cost of automated access to an application you operate. Built in **Rust 1.99.1 (edition 2024)**, it combines browser WebAssembly evidence, server observations, consistency checks, request metering, and edge protections to produce an `ALLOW`, `CHALLENGE`, or `DENY` verdict.

This repository is a reference implementation (`0.1.0`), not a production-hardened service. It does not claim to identify every automated session or to eliminate false positives. A coherent real browser operating at human pace remains an intentional detection ceiling.

[Read the documentation](docs/README.md) · [Start with the glossary](docs/reference/glossary.md) · [Review the detection boundary](docs/explanation/what-gate-is.md)

## Rust architecture and execution surfaces

All scoring, integrity, runtime, and CLI logic lives in `#![forbid(unsafe_code)]` Rust crates (with FFI export shims isolated to dedicated native ABI boundaries):

| Component | Workspace path | Role |
|---|---|---|
| **Core detection & scoring** | `crates/sdk/humanymous-core` | Seven-stage detection pipeline, frozen weights/thresholds, integrity verification, challenge/Pass primitives, and behavioral model |
| **Runtime & Gate** | `crates/sdk/humanymous-runtime` | Bounded HTTP/1.1 reverse-proxy enforcement, authority plane, tamper-evident hash-chained audit trail, rate limiting, and operator console (`Ledger`) |
| **Browser WASM collector** | `crates/collector` | `wasm32-unknown-unknown` client collector for browser and assistive-technology-safe evidence capture |
| **CLI & Posture Doctor** | `crates/cli/humanymous-cli`, `crates/doctor` | Artifact provisioning, `doctor`/`install`/`rollback`, and defense-only 7-pillar posture diagnostics (`humanymous-doctor`) |
| **Native ABI & Adapters** | `crates/native-abi`, `adapters/` | C11/C++17/P/Invoke/cgo/Electron FFI ABI (`humanymous-native-abi-export`), plus thin framework adapters (`nginx`, `apache`, `node`, `python`, `ruby`, `php`, `dotnet`, `go`, `native`) |

Core's measurements are not Gate's measurements. Do not use a Core unit or catalog result as a claim about Gate or deployed edge topology.

## How evaluation works

Core's detection pipeline has seven named stages:

1. Static client inspection
2. Client fingerprinting
3. Client integrity checks
4. Interaction analysis
5. Network and protocol inspection
6. Consistency checks
7. Risk aggregation and verdict selection

The result is a risk score from zero to one hundred. The built-in defaults map scores below `30` to `ALLOW`, scores from `30` through `69` to `CHALLENGE`, and scores from `70` upward to `DENY`. Named enforcement rules can raise a verdict independently of the score.

Runtime settings can adjust thresholds, weights, selected rule modes, network evidence policy, route policy, and request-rate limits. With no active settings overlay, the built-in and startup configuration remains unchanged.

See [How humanymous evaluates a request](docs/concepts/how-gate-sees-a-request.md) for the full flow.

## What Gate enforces

Gate can:

- apply route-specific monitor or enforcement policy;
- refuse request-smuggling shapes and forged internal headers;
- validate fingerprint-bound verdict trust tokens;
- meter requests and apply escalating bans;
- require prior verification before upgrading long-lived connections;
- detect repeated decision probing;
- inject the Rust/WASM browser collector into eligible HTML responses;
- record enforcement and administrative actions in a tamper-evident audit trail;
- require a distinct Approver for protection-reducing runtime settings and destructive actions (dual control);
- expose health, readiness, metrics, audit, policy, Settings, and approval surfaces on a separate administrative listener;
- preserve accessibility by never gating Pass or Challenge flows on motor richness or speed.

Gate does not:

- reproduce Core's complete browser and network evidence;
- see the original client's connection fingerprint behind an intermediary that terminates and recreates TLS;
- provide a production identity provider, independent witness, external immutable archive, or complete appeal system;
- enforce physical retention tiers beyond declared metadata labels;
- reliably separate internally consistent real-browser or human-assisted automation from legitimate traffic.

## Build and test from source

Requirements:

- **Rust 1.99.1** (edition 2024; pinned in `rust-toolchain.toml`) with `rustfmt`, `clippy`, and target `wasm32-unknown-unknown`
- **Docker** (Docker Engine or Docker Desktop) for authoritative isolated end-to-end and browser-component validation

Run locked workspace checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --locked -p humanymous-core --lib
cargo test --locked -p humanymous-runtime
cargo test --locked -p humanymous-cli
cargo test --locked -p humanymous-doctor
```

Build the browser WebAssembly collector:

```bash
cargo build --locked -p humanymous-collector --target wasm32-unknown-unknown --release
```

Build the native C ABI shared library and verify delivery policy:

```bash
cargo build --locked -p humanymous-native-abi-export --release
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- policy
```

## Isolated Docker validation

Authoritative end-to-end validation runs exclusively inside isolated Docker networks via the Rust delivery and lab runner (`scripts/ci/delivery` and `test/lab/runner`), never against third-party systems:

```bash
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot docker
cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot browser
```

Host-loopback runs are useful for unit and component development but do not reproduce multi-subnet network boundaries or origin isolation. Published results must always report setup, failures, skipped cases, and human controls separately.

## Detection boundary and deployment topology

The design is strongest against direct HTTP clients, common browser drivers, and automation that leaves inconsistent browser or protocol evidence. Confidence falls as automation uses a real browser engine and keeps its browser, network, and interaction evidence coherent.

Network fingerprints describe the browser only when the inspection point receives the original encrypted connection:

- a transport-layer pass-through load balancer can preserve the client connection;
- a CDN, reverse proxy, or application-layer load balancer that terminates and recreates TLS replaces the browser's connection fingerprint with its own.

Read [Supported topologies](docs/reference/supported-topologies.md) and [Implementation and release status](docs/reference/production-vs-reference.md) before choosing a deployment shape.

## Audit and privacy limits

The audit chain is tamper-evident, not tamper-proof. Signed tree checkpoints and a local witness reveal several classes of modification, but the witness uses the same process and sealed keystore in the reference build.

Identifiers are stored pseudonymously, not anonymously. Cryptographic erasure destroys a session linkage key while retaining the audit record; it is irreversible and requires dual control. Read the [data-processing inventory](docs/reference/data-processing-inventory.md) and [audit verification guide](docs/how-to/verify-audit-log.md) before making privacy or integrity claims.

## Documentation paths

- [Documentation home](docs/README.md)
- [Implementation and release status](docs/reference/production-vs-reference.md)
- [Glossary](docs/reference/glossary.md)
- [Integrator start](docs/start-here/integrator.md)
- [Operator start](docs/start-here/operator.md)
- [Evaluator start](docs/start-here/evaluator.md)
- [Data protection start](docs/start-here/compliance-dpo.md)
- [Developer start](docs/start-here/developer.md)
- [Command-line and policy reference](docs/reference/cli-config-policy.md)
- [Ledger tour](docs/how-to/audit-console-tour.md)
- [Self-validation guide](docs/how-to/self-validation-red-team.md)
- [Security disclosure policy](SECURITY.md)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the repository `AGENTS.md` before changing code or documentation.

Detection behavior is frozen unless a change is explicitly authorized. Any code change must pass locked Rust unit tests, `rustfmt`, `clippy -D warnings`, and documentation/policy checks; full end-to-end completion authority is Docker.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
