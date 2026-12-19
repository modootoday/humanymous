---
id: sot:root/governance
title: Unified agent, human, convention, and architecture governance
status: active
created: 2026-12-04T02:50:00Z
updated: 2026-12-05T07:45:00Z
verify:
  - spec check --no-local
  - cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- policy
  - cargo run --locked --manifest-path scripts/ci/docs-review/Cargo.toml -- .
rel:
  depends_on:
    - sot:root/common-automation-rules
    - sot:root/unattended-operation
    - sot:root/milestones
    - sot:root/crate-architecture
    - sot:root/convention-audit
    - sot:root/structural-development
    - sot:root/agent-maintenance
  governs:
    - AGENTS.md
---

# Unified Governance Canon (Agent, Human, Convention, Architecture)

## Purpose and scope

This document is the single canonical index binding humanymous's four governance
pillars — **Agent**, **Human**, **Convention**, and **Architecture** — into one
enforceable contract. It establishes precedence, non-negotiable invariants,
authority boundaries, and executable verification gates while delegating
detailed registers to their single owning documents so no competing status or
policy tables exist.

## G0. Precedence and hard invariants

Whenever two rules or documents overlap, the **stricter** rule wins, ordered
from highest to lowest authority:

1. **Five hard constraints (`AGENTS.md`)**:
   - **Detection freeze**: scoring weights, thresholds, hard-rule predicates,
     verdict bands, and signal IDs never change without explicit owner
     authorization.
   - **Fail-closed & dual control**: missing required signals or unusable
     configured inputs fail closed; erasure, kill switch, permanent bans,
     protection-reducing runtime settings, and audit key custody require
     independent dual control.
   - **Accessibility (A11y)**: Pass and CHALLENGE never gate on motor richness
     or interaction speed.
   - **Defense-only**: all red catalogs, labs, and harnesses target this owned
     deployment only — never third-party systems.
   - **No folklore**: every shipped tell, rule, or qualification claim traces to
     a source-bound SoT or reviewed evidence receipt.
2. **Human-gated & owner-only boundaries**: `scripts/ci/human-gated-paths.json`,
   [[sot:root/unattended-operation]] (U3, U9), and
   [[sot:root/common-automation-rules]] (sections 2, 7, 8, 12).
3. **Owning domain SoTs and recorded owner decisions**: `.spec/sot/*.sot.md` and
   owner decisions recorded in GitHub Issue #75 (plus Issue #62 for external
   registries).
4. **Executable CI and delivery gates**: `spec check`, `delivery` subcommands,
   `humanymous-docs-review`, `agent-maintenance`, `Public surface`, `Secret scan`,
   and Docker clean-room product e2e.
5. **Local agent rules, skills, and compatibility mirrors**: `.agents/**` and
   generated provider mirrors (`.claude/`, `.codex/`, `.gemini/`, `.grok/`).

## G1. Agent governance

Canon: `AGENTS.md`, [[sot:root/common-automation-rules]],
[[sot:root/unattended-operation]], [[sot:root/agent-maintenance]].

- **G1.1 Single canonical source**: `.agents/{rules,skills,agents,sessions,evals,retirement}`
  and `AGENTS.md` are the provider-neutral canon. Generated vendor mirrors are
  compatibility surfaces pending retirement and are never hand-edited.
- **G1.2 Coordination and locking**:
  - Work-lane ownership uses `.agents/sessions/lanes.json` (one writer per lane;
    `detection-core` and `gate-edge` are mutually exclusive on scoring seams).
  - Local shared-workspace Git writes serialize through `git-ops`
    (`.agents/rules/90-session-overlap.md`, `91-git-contention.md`).
  - Cloud and scheduled sessions treat GitHub (open PRs, Issues, workflow
    concurrency) as the sole arbiter (`.agents/rules/97-github-coordination.md`).
- **G1.3 Change and pull-request flow**:
  - Every change reaches `codex/rust` through a pull request from a clean
    `<provider>/<slug>` topic branch (`C1.1`, `C1.2`, `H3`). Direct pushes to
    `main` or `codex/rust`, tag pushes, and base rewrites are forbidden (`H4`).
  - One coherent slice per pull request (`U2.6`): code and its governing records
    (SoT, plan step, FM11 ledger row, `docs/reviews.json`) land together.
  - Agents enable GitHub auto-merge (merge commit, `H1`, `H7`) immediately after
    opening a non-human-gated PR and never self-approve or directly merge their
    own PR (`C7.1`).
- **G1.4 Evidence honesty**:
  - Unit tests, host/loopback runs, component pilots, and cloud-container runs
    never raise a milestone past `Component-only` and never set
    `full_product_qualified` or `release_ready` (`sot:root/milestones`,
    `sot:root/structural-development`).
  - Agents never skip, disable, or quarantine tests, never push empty commits,
    and never fabricate or relax gates to force green (`U5.4`).

## G2. Human governance

Canon: [[sot:root/unattended-operation]] (U3, U9),
[[sot:root/common-automation-rules]] (sections 2, 7, 8, 12),
`scripts/ci/human-gated-paths.json`, `docs/how-to/run-human-test-lab.md`.

- **G2.1 Three-tier authority model (A0 / A1 / A2)**:
  - **A0 (Agent auto-merge)**: implementing decided SoT/plan slices, stricter
    fail-closed deltas, test fixes, and documentation/review refreshes outside
    `scripts/ci/human-gated-paths.json`. Merged automatically once required
    checks pass (`Public surface`, `Secret scan`, `validate / policy`,
    `validate / quality`, `validate / msrv`).
  - **A1 (Human-gated PR — `needs-human`)**: any PR touching the minimal
    security floor in `scripts/ci/human-gated-paths.json` (`.github/workflows/`,
    `.github/rulesets/`, `.github/settings/`, `.github/CODEOWNERS`,
    `crates/sdk/humanymous-core/src/{scoring,signals}/`,
    `crates/sdk/humanymous-runtime/src/{audit,gateway/control}/`,
    `scripts/agents/hooks/`, `SECURITY.md`, `human-gated-paths.json`, and
    `merge_gate.rs`). The `Merge gate` workflow disables auto-merge and adds
    `needs-human`; the owner reviews and merges. All other PRs (routine Rust
    implementation, adapters, `Cargo.lock`, docs, SoTs) auto-merge once the
    five required CI checks pass.
  - **A2 (Owner-only — `needs-owner`)**: detection-freeze/scoring changes,
    applying GitHub rulesets/settings/labels/secrets/environments, external
    registry ownership and OIDC Trusted Publisher bootstrap (Issue #62), real
    human + assistive-technology Pass attestation, legacy Go tree deletion,
    `codex/rust` → `main` promotion, SemVer release tags, and publication.
- **G2.2 Decision provenance**:
  - Only the owner's direct instruction in this repository's session or the
    owner's action on GitHub counts as approval (`C0.3`, `U3.2`).
  - Owner instructions taken in a session are recorded the same day on GitHub
    Issue #75, quoting the instruction verbatim (`U3.2`).
  - Pending owner questions are raised once on Issue #75 (or a dedicated
    `needs-owner` issue) with SoT citations, 2–3 options, one recommendation,
    and what continues unblocked (`U3.3`).
- **G2.3 Dual control and human attestation**:
  - Destructive or protection-reducing operations (cryptographic erasure,
    signed node kill switch, permanent bans, protection-reducing runtime
    settings, audit key custody) enforce separation of duties and audit-before-effect.
  - Human and assistive-technology Pass receipts (`human-control`,
    `challenge-keyboard`, `challenge-assistive`) must be executed and
    interactively attested by a real person (`docs/how-to/run-human-test-lab.md`).
    Automated browsers never stand in for human attestation.

## G3. Convention governance

Canon: [[sot:root/convention-audit]], [[sot:root/common-automation-rules]]
(sections 4, 5, 10, 13), `.agents/rules/10-rust-conventions.md`,
`.agents/sessions/COMMIT-CONVENTION.md`, `docs/AGENTS.md`.

- **G3.1 Language and safety**:
  - All authored implementation and tests use **Rust 1.99.1 / edition 2024**
    (workspace resolver 3, `--locked` Cargo invocations).
  - `#![forbid(unsafe_code)]` applies workspace-wide; any exception must be
    narrowly scoped, reviewed, and recorded in [[sot:root/convention-audit]].
  - Embedded executable foreign scripts or generated foreign templates as a
    workaround are forbidden. The exact three C# adapter files under
    `adapters/dotnet/` are the only active non-Rust code exceptions.
- **G3.2 File encoding and line endings**:
  - UTF-8 without BOM and **LF (`\n`)** line endings in both worktree and Git
    blob bytes, enforced by `delivery policy` and `agent-maintenance check`.
- **G3.3 Commits, attribution, and history (`H1–H7`, `C10.1–C10.5`)**:
  - Subjects follow Conventional Commits (`<= 72` characters).
  - Topic branches stay linear with no merge commits, `WIP`, `fixup!`,
    `squash!`, or empty commits (`H3`).
  - Commits after `main` Rust-promotion cutoff `b7083a1e` use the owner's GitHub noreply identity
    (`<id>+<login>@users.noreply.github.com`) for both author and committer
    (except GitHub `web-flow` merge commits).
  - No `Co-authored-by` trailers (unless `@users.noreply.github.com`) and no
    machine/session trailers; provider attribution lives in the branch prefix
    and PR body `Agent-Provider:` field (`C10.2`, `C10.3`).
- **G3.4 Public surface and supply chain**:
  - `Public surface` (fail-closed union of `HUMANYMOUS_DENY_TERMS` and
    `HUMANYMOUS_DENY_TERMS_EXTRA`) and `Secret scan` (checksum-verified
    Gitleaks) run on every PR and base push (`C4.1–C4.5`).
  - Zero secrets, personal emails, private hostnames, or local user paths in
    commits, code, docs, issues, or PR text (`C4.6`).
  - Third-party GitHub Actions are pinned to full commit SHAs (`C5.1`);
    workflow permissions default to `{}` or `contents: read` (`C5.2`).
  - Advisory and license gates (`cargo-audit`, `delivery audit-closure`, Trivy,
    third-party license index) must be green before shipping.
- **G3.5 Documentation and review parity**:
  - Authored documentation prose is English (`C10.4`), organized by Diátaxis
    quadrants (`docs/AGENTS.md`), and bound to source SHA-256 digests in
    `docs/reviews.json` (`validate / documentation`).
- **G3.6 Public-surface text governance (Human-Read vs Agent-Read)**:
  - **Two-channel audience separation**: Every document in this repository
    serves either a **Human-Read** audience or an **Agent-Read** audience.
    Never mix raw machine provenance into human prose, and never substitute
    prose summaries for machine-verifiable agent records.
  - **G3.6a Human-Read governance** (Scope: GitHub repository metadata
    `description`/`homepage`/`topics`, root `README.md`, `CONTRIBUTING.md`,
    `SECURITY.md`, `CODE_OF_CONDUCT.md`, `LICENSE`, `NOTICE`, GitHub Pages
    `docs/**` reader pages, and release notes):
    - **Product-first active stack**: Describe the active Rust 1.99.1
      (edition 2024, `0.1.0`) system directly. Do not retain retired-stack
      tombstones ("legacy Go", "Go retired", "historical Go", "incomplete Rust
      migration") on human-facing surfaces; keep only legally required
      third-party copyright notices in `NOTICE` for code actually present in
      tree.
    - **Zero raw machine chronicle in prose**: Do not embed raw commit SHAs,
      GitHub Actions run IDs, internal package-count churn, internal `SoT-NN`
      IDs, `.spec.local/` paths, or chronological CI failure play-by-play in
      human-facing prose. State current capabilities and qualification
      boundaries clearly; link or defer raw provenance to `.spec/evidence/`.
    - **Layout & Diátaxis preservation**: Keep website layouts, theme pins
      (`docs/_config.yml`), styles (`docs/_sass/`), navigation (`docs/_data/`),
      frontmatter `layout`, `permalink`, and Diátaxis quadrant headers intact
      during content updates unless a layout change is explicitly authorized.
    - **Limits-first and anti-hype**: Pair every capability with its explicit
      boundary (T4 coherent-browser ceiling, TLS-termination topology,
      `unqualified_surfaces`, A11y non-blocking). Marketing hype and unverified
      qualification claims are forbidden.
  - **G3.6b Agent-Read governance** (Scope: `AGENTS.md`, `.agents/**`,
    `.spec/sot/**`, `.spec/plan/**`, `.spec/evidence/**`, `docs/reviews.json`,
    `scripts/ci/*.json`, and machine qualification contracts):
    - **Source-bound machine provenance**: Exact commit SHAs, SHA-256 digests,
      CI run IDs, `sot:root/*` links, qualification contracts, and fail-closed
      verification commands live strictly in Agent-Read artifacts.
    - **Deterministic & concise**: High-density, unambiguous rules and schemas
      with zero marketing filler, verified by `spec check --no-local`,
      `humanymous-agent-maintenance check .`, `humanymous-delivery`, and
      `humanymous-docs-review`.
  - **Authority split (A0 / A1 / A2)**:
    - **A0 (Agent auto-merge)**: factual synchronization of `README.md`,
      `CONTRIBUTING.md`, `docs/**` (excluding `docs/standards/**` and
      `docs/CNAME`), and `docs/reviews.json` digests after green CI.
    - **A1 (Human-gated PR — `needs-human`)**: `docs/standards/**`,
      `SECURITY.md`, `.spec/sot/governance.sot.md`,
      `.github/workflows/surface.yml`, and `scripts/ci/human-gated-paths.json`.
    - **A2 (Owner-only)**: GitHub repository metadata (`description`,
      `homepage`, `topics`), `docs/CNAME` / custom domain DNS, security
      advisories, official release announcements, and licensing (`LICENSE`,
      `NOTICE`) or public qualification-claim changes.
  - **Required checks**: Public-surface text changes must pass `Public surface`,
    `Secret scan`, `cargo test --locked --manifest-path docs/tooling/Cargo.toml`
    (`humanymous-pages`), `spec check --no-local`, and a zero-legacy-stack /
    zero-raw-run-ID check on reader prose.

## G4. Architecture governance

Canon: [[sot:root/crate-architecture]], [[sot:root/structural-development]],
[[sot:root/milestones]], [[sot:root/rust-migration]],
[[sot:root/container-test-environments]], `.agents/rules/96-docker-engine-affinity.md`.

- **G4.1 Acyclic ownership and single scoring engine**:
  - `humanymous-core` (`crates/sdk/humanymous-core`) is the sole owner of
    `signals`, `behavior`, `model`, `scoring`, `challenge`, `integrity`, and
    `watermark`. Core and Gate share this single scoring implementation.
  - `humanymous-runtime` (`crates/sdk/humanymous-runtime`) owns `gateway`,
    `authority`, `audit`, `capture`, `network`, and `native_security`.
  - Dependencies remain acyclic; dev-dependencies never mask runtime cycles.
  - Top-level ghost directories under `crates/` containing zero files are not
    live roots and must not be governed or edited (`sot:root/crate-architecture`).
- **G4.2 Secure-by-default runtime boundaries**:
  - Listeners default to loopback; wide/public listeners require explicit
    `public_listen` opt-in with provisioned or ACME TLS (no plaintext public
    fallback, no dev self-signed public fallback, no dev-token fallback).
  - Admin plane stays plaintext loopback-only with configuration-driven
    operator tokens and RBAC separation of duties.
  - Audit records are appended before enforcement or administrative effects;
    unusable configured security inputs fail closed at startup.
- **G4.3 Collector and adapter contracts**:
  - `humanymous-collector` (Rust WASM, `wasm32-unknown-unknown`) is the
    canonical browser collector; `web/` is the frozen legacy oracle.
  - Server adapters (`.NET`, `nginx`, `Apache`, `Node`, `Python`, `Ruby`, `Go`)
    obey `sot:root/adapter-authority` and `sot:root/adapter-artifact-abi` and
    never claim raw TLS/H2 or full-product qualification they do not observe.
- **G4.4 Verification topology and Docker engine affinity**:
  - Unit tests, native OS pilots (`pilot native`), and Docker clean-room
    product e2e (`pilot docker`, `pilot browser`, `pilot browser-product`) are
    strictly distinct qualification tiers.
  - Local Docker follows **WSL-first, Windows-Desktop-fallback** engine
    affinity (owner decision 2026-12-19, `.agents/rules/96-docker-engine-affinity.md`):
    WSL Docker (`unix:///var/run/docker.sock`, `OSType=linux`) is primary;
    Windows Docker Desktop (`desktop-linux`,
    `npipe:////./pipe/dockerDesktopLinuxEngine`, `OSType=linux`,
    `HUMANYMOUS_DOCKER_DESKTOP_BASELINE`, resolved
    `docker-credential-desktop.exe`) is the explicit fallback only when WSL
    Docker is unavailable or explicitly requested, with no mid-run engine
    switching.
- **G4.5 Legacy Go oracle lifecycle and main promotion**:
  - The frozen Go tree (`981d25c`) remains the differential parity oracle until
    `goal_complete` holds on one exact candidate (`sot:root/milestones`).
  - The 314-row FM11 ledger (`.agents/retirement/legacy-go-row-review.json`)
    closes only through Rust implementation evidence or owner-recorded
    dispositions (closed to `partial: 0`, `missing: 0` per Issue #75 comment
    7388712385 on 2026-12-04).
  - Go retirement, `codex/rust` → `main` merge, and release tagging remain
    owner-approved milestones (IM5/IM6).

## G5. Executable verification matrix

| Governance pillar | Authoritative gate command / CI check |
| --- | --- |
| Specfold graph & links | `spec check --no-local` |
| Agent canon & LF parity | `cargo run --locked --manifest-path skills/agent-maintenance/Cargo.toml -- check .` |
| Workflow auth, pins & LF | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- policy` |
| Human-gated path enforcement | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- merge-gate <base> <head>` |
| Commit identity & trailers | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- commit-trailers <base>..<head>` |
| Public surface & secrets | CI `Public surface`, `Secret scan` (`.github/workflows/surface.yml`) |
| Live GitHub settings drift | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- settings-drift` |
| Docs source-review parity | `cargo run --locked --manifest-path scripts/ci/docs-review/Cargo.toml -- .` |
| Public-surface pages & links | `cargo test --locked --manifest-path docs/tooling/Cargo.toml` |
| Supply-chain advisories | CI `validate / advisories` (`cargo-audit`, `delivery audit-closure`, Trivy) |
| Rust quality & MSRV | `cargo fmt --check`, `cargo clippy --locked -- -D warnings`, `cargo test --locked`, CI `validate / msrv` |
| Native OS qualification | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot native` |
| Docker clean-room product e2e | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot docker\|browser\|browser-product` |
| Shipping readiness | `cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- readiness` |
