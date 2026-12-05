---
id: plan:root/20261205090500
title: Centralized Adapter Gate Validation and Non-Fragmented Red vs Blue Harness
status: active
created: 2026-12-05T09:05:00Z
updated: 2026-12-05T09:05:00Z
rel:
  governs: [crates/attacker/src/adapter_redblue.rs, crates/attacker/src/lib.rs]
  depends_on: [sot:root/delivery, sot:root/rust-migration]
---

# Centralized Adapter Gate Validation and Non-Fragmented Red vs Blue Harness

## Goal

Provide a single, centralized Red vs Blue adversarial harness and CI/Docker gate
registry covering all adapter boundaries (`apache`, `dotnet`, `framework`, `go`,
`nginx`, `node`, `python`, `ruby`, and `native-abi`) without fragmenting the
repository into per-adapter standalone test projects or foreign-language scripts.

## Non-Fragmentation Rule (Centralized Topology)

All adapter Red vs Blue expansion MUST live under the existing three centralized
Rust hubs:

1. **Adversarial Specification & Verifier (`crates/attacker/src/adapter_redblue.rs`)**:
   Single canonical registry of all 9 adapter targets (`AdapterKind`) and the 8
   universal adapter-boundary Red vs Blue attack/invariant classes
   (`AdapterAttackClass`).
2. **Docker Lab Orchestration (`test/lab/runner/src/orchestration/`)**:
   Single Docker orchestration hub reusing each adapter's existing
   `adapters/<target>/pilot-contract.json` and `Dockerfile*` recipes on the
   isolated lab network (`humanymous.wargame-network.v2`). Never create
   per-adapter `redblue/` or `examples/` micro-repos.
3. **CI/CD & Delivery Gate (`scripts/ci/delivery/` + `.github/workflows/`)**:
   Single delivery CLI (`humanymous-delivery`) driving GitHub Actions and
   Docker Desktop (`desktop-linux`, Rule 96) gates.

## Adapter Gate Inventory & Remaining Gaps

| Adapter | Canonical Crate | Docker / Host Gate | GitHub Actions Workflow | Remaining Gate / Gap |
|---|---|---|---|---|
| `nginx` | `humanymous-adapter-nginx` | `humanymous-delivery -- nginx` (Docker) | `rust-validation.yml` (`nginx`, in `merge-ready`) | Wire 8-class Red vs Blue boundary assertions |
| `node` | `humanymous-adapter-node` | `component node-host` + `Dockerfile.pilot` | `rust-validation.yml` (`node`, in `merge-ready`) | Wire 8-class Red vs Blue boundary assertions |
| `dotnet` | `humanymous-adapter-dotnet` | `component dotnet-host` / `dotnet-package` | `rust-validation.yml` (`dotnet`, in `merge-ready`) | Wire 8-class Red vs Blue boundary assertions |
| `go` | `humanymous-adapter-go` | `humanymous-delivery -- go-product` (Docker) | `go-validation.yml` (`workflow_dispatch`) | Promote into `rust-validation.yml` after soak + wire Red vs Blue |
| `apache` | `humanymous-adapter-apache` | `humanymous-apache-pilot -- coordinate` (45 MPM) | `apache-validation.yml` (`workflow_dispatch`) | Promote into `rust-validation.yml` after soak + wire Red vs Blue |
| `python` | `humanymous-adapter-python` | `component_controller` (28 WSGI cases) | `python-validation.yml` (`workflow_dispatch`) | Complete shared owned-lifetime review (`NOT_ACCEPTED` gate) |
| `ruby` | `humanymous-adapter-ruby` | `adapters/ruby/pilot-contract.json` (scaffold) | Workspace unit tests only (`msrv`) | Add Docker recipe + dedicated CI workflow (`needs-human`) |
| `native-abi` | `humanymous-native-abi` | `component header` (clang Docker) + `native-component` | `rust-validation.yml` + `component-validation.yml` | Wire `VALIDATE_ENVELOPE` surface attestation Red vs Blue |
| `framework` | `humanymous-adapter-framework` | Pure Rust unit suite (`cargo test --lib`) | `rust-validation.yml` (`msrv`, `quality`) | Shared base verified transitively via host adapters |

## Eight Universal Adapter-Boundary Red vs Blue Classes

1. `SpoofedInternalHeader`: Forged `X-Humanymous-*` / `X-Forwarded-For` / `Forwarded` headers must be stripped and never reach origin or grant `ALLOW`.
2. `AuthorityUnreachableFailClosed`: Authority timeout or socket failure must fail closed (`503` / deny) with `0` origin contacts.
3. `RequestSmugglingFraming`: Duplicate `Content-Length`, conflicting `Transfer-Encoding`, or truncated/oversized bodies must reject before origin handoff.
4. `DecisionBindingMutation`: Mutating `:authority`/`Host`, path, or method after decision admission must block origin replay.
5. `AdmissionReplayAndRevocation`: Replaying an already-consumed `ALLOW` ticket or dispatching after client cancellation/cleanup must fail closed.
6. `BinaryAndHeaderOrderFidelity`: Positive control ensuring raw binary payloads and duplicate header ordering pass intact on `ALLOW`.
7. `SurfaceAttestationBypass`: Malformed Native ABI surface envelopes or missing OS attestation tokens must fail closed without blocking A11y (`MotorEvidence::Off`).
8. `ReservedNamespaceBypass`: External requests targeting `/_humanymous/*` or traversal variants must remain isolated from origin and management routes.

## Constraints

- **Detection Freeze**: Zero modifications to scoring weights, thresholds, hard-rule predicates, or verdict bands.
- **Rust 1.99.1 / Edition 2024**: All authored harness and verifier logic stays in Rust (`#![forbid(unsafe_code)]`).
- **Defense-Only**: Targets local isolated Docker lab and in-process authority harnesses exclusively.
- **A11y Non-Blocking**: Screen readers, `AccessibilityService`, VoiceOver, and `MotorEvidence::Off` never trigger denials.
