# Documentation and public-surface text rules (Agent & Human)

Canon: `.spec/sot/governance.sot.md` (`G3.5`, `G3.6`), `docs/AGENTS.md`, `docs/style-guide.md`.

## Authority split (A0 / A1 / A2)

- **A0 (Agent auto-merge)**: factual sync of `README.md`, `CONTRIBUTING.md`, `docs/**` (excluding `docs/standards/**` and `docs/CNAME`), and `docs/reviews.json` digests once required CI passes.
- **A1 (Human-gated — `needs-human`)**: `docs/standards/**`, `SECURITY.md`, `.spec/sot/governance.sot.md`, `.github/workflows/surface.yml`, and `scripts/ci/human-gated-paths.json`.
- **A2 (Owner-only)**: GitHub repository metadata (`description`, `homepage`, `topics`), `docs/CNAME` / DNS, security advisories, official release announcements, and licensing (`LICENSE`, `NOTICE`) or qualification-claim changes.

## Mandatory public-surface text invariants

- **Active-stack truth**: Describe the active shipping stack (`Rust 1.99.1 / edition 2024`, `0.1.0`). Never leave retired Go build/test commands (`go build`, `go test`, `go.mod`, `cmd/*`, `deployments/compose.yaml`) or stale migration-in-progress copy on public surfaces.
- **Layout preservation**: When rewriting public body copy, keep `docs/_config.yml`, `docs/_sass/`, `docs/_data/`, frontmatter `layout`, and `permalink` untouched unless a layout change is explicitly requested.
- **Diátaxis & limits-first**: One Diátaxis quadrant + stated audience near the top of every `docs/` page; pair every capability with its explicit limit (T4 ceiling, TLS-termination topology, `unqualified_surfaces`, A11y non-blocking).
- **Zero internal leakage or hype**: Never surface internal `SoT-NN` IDs (maintainer derivation index excepted), private `.spec.local/` paths, unexecuted checks as qualification, or marketing hype.
- **Blocked-user parity**: Enforcement docs and blocked-user guidance (`docs/help/`) ship together; false-positive recovery is first-class.
- **Verification**: Run `cargo test --locked --manifest-path docs/tooling/Cargo.toml`, `spec check --no-local`, and verify zero retired Go command hits before opening a PR.
