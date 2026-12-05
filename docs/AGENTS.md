# AGENTS.md — `docs/`

Inherits root `AGENTS.md` and `.spec/sot/governance.sot.md` (`G3.5`, `G3.6a`, `G3.6b`). User-facing documentation only.

## Human-Read vs Agent-Read separation

- **Human-Read (`docs/**` reader pages)**: Write clean, product-first Rust 1.99.1 (`0.1.0`) documentation. Do **not** include retired-stack tombstones ("Go retired", "historical Go", "Rust migration"), raw commit SHAs, GitHub Actions run IDs, internal crate-count churn, internal `SoT-NN` IDs (maintainer derivation index excepted), or `.spec.local/` paths.
- **Agent-Read (`docs/reviews.json`, `.spec/evidence/**`, `.agents/**`)**: Keep raw commit SHAs, SHA-256 digests, CI run IDs, and machine verification ledgers strictly in machine-readable provenance files.
- **Layout preservation**: Keep `_config.yml`, `_sass/`, `_data/`, frontmatter `layout`, and `permalink` intact during content rewrites unless explicitly authorized.
- **Diátaxis & limits-first**: One quadrant + stated audience per page; pair capabilities with explicit limits (T4 ceiling, CDN re-TLS topology, reference vs production, `unqualified_surfaces`).
- **Blocked-user coherence**: Enforcement changes keep blocked-user guidance (`docs/help/`) coherent.

## Authority split (Agent vs Human)

- **Agent (A0)**: factual prose updates in `docs/**` (outside `docs/standards/**` and `docs/CNAME`) and `docs/reviews.json` SHA-256 refreshes.
- **Human-gated (A1, `needs-human`)**: `docs/standards/**` and governance/public-surface policy changes.
- **Owner-only (A2)**: `docs/CNAME`, GitHub repository metadata (`description`, `homepage`, `topics`), security advisories, and qualification-claim changes.

## Skills and verification

Use `docs-from-sot` for derivation work. Style: `docs/style-guide.md`.
Verify with `cargo test --locked --manifest-path docs/tooling/Cargo.toml` and `spec check --no-local`.
