---
layout: doc
title: Implementation and release status
permalink: /reference/production-vs-reference.html
reviewed: 2026-12-08
---
# Implementation and release status

**Diátaxis quadrant:** Reference. **Audience:** adopters and reviewers.

Reviewed 2026-12-08. The `main` branch ships the pure **Rust 1.99.1 (edition 2024)**
reference codebase (`0.1.0`). No production-hardening or universal detection
claim is made, and unqualified surfaces remain explicitly separated below.

| Surface | Qualification state |
| --- | --- |
| Rust libraries (`humanymous-core`) | Shared detection, integrity, audit, and state crates pass locked workspace tests and strict Clippy; unit checks remain narrower than full deployed parity |
| HTTP runtime (`humanymous-runtime`) | Bounded loopback HTTP/1.1 with complete requests, sessions, request integrity, ACME/TLS-ALPN-01 units, ClickHouse audit projection, and durable hash-chained audit; full Docker runtime qualification remains separate |
| Unified CLI (`humanymous-cli`) | Single `humanymous` binary covers `demo`, `check` (7-pillar defense-only evaluation), `init` (deterministic native integration plans), `serve`, `authority`, `audit` (`witness`/`retain`), `service`, `artifact`, `keys`, and `ip-intel`; full runtime qualification remains separate |
| Native FFI ABI & thin demo surfaces (`humanymous-native-abi-export`, `adapters/native/demos/`) | Tier 1 ABI boundary tests, Tier 2A live C11/C++17, .NET 8 P/Invoke, Go cgo, and Electron dual-attestation demos, and cross-OS CI matrix (`ubuntu-24.04`, `macos-15`, `windows-2025`) verified; mobile hardware (`PlayIntegrity`/`AppAttest`) and Unity/Unreal editor builds remain explicitly `unqualified` |
| Framework adapters (`adapters/*`) | Unified `humanymous-adapter-*` crates (including PHP PSR-15 `humanymous-adapter-php`), centralized 9-adapter Red vs Blue boundary harness, and isolated network-none Docker clean-room multi-version pilots across all 9 adapter surfaces (`nginx`, `apache`, `native`, `node`, `dotnet`, `go`, `python`, `ruby`, `php`); each deployment tuple still requires its own platform/packaging qualification (`full_product_qualified=false`) |
| Browser collector (`humanymous-collector`) | `wasm32-unknown-unknown` release build and isolated Firefox component lab verified; full session/collector/Pass product qualification remains separate |
| Laboratory browser | Windows Meari/CEF prototype has native rendering and window controls; full browser readiness, external navigation, and SDK qualification remain separate |
| Registry publication | `crates.io` Trusted Publisher binding verified; external `npm`, `rubygems`, `pypi`, `nuget`, and `packagist` publisher bindings, registry prerequisites, and release tag/signing gates remain owner-held and `unverified` |
| Documentation | Fixed-source pinned-theme builds, rendered-link checks, and `humanymous-docs-review` SHA-256 verification active; complete accessibility qualification remains separate |
| Standards Draft v0 | Independent developing proposal; no external submission or adoption |

## Reference versus production boundaries

- **Intentional detection ceiling**: Internally consistent real-browser automation operating at human pace cannot be reliably separated from legitimate traffic by client and network signals alone.
- **Topology dependence**: Network fingerprints reflect the browser only when the inspection point receives the original encrypted connection; TLS-terminating intermediaries replace the browser fingerprint with their own.
- **Component versus product qualification**: Unit tests, host-loopback runs, and single-component pilots never substitute for isolated Docker end-to-end product qualification or interactive human accessibility attestation.
- **Machine provenance**: Exact commit SHAs, SHA-256 artifact digests, and CI run receipts are maintained in `docs/reviews.json` and the repository's machine provenance ledger rather than embedded in reader prose.
