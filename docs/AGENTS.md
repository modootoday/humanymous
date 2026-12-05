# AGENTS.md — `docs/`

Inherits root `AGENTS.md` and `.spec/sot/governance.sot.md` (`G3.5`, `G3.6`). User-facing documentation only.

## Rules

- **Diátaxis**: one quadrant per page (tutorial / how-to / reference / explanation / runbook); declare quadrant + audience near the top.
- **Active-stack truth**: document the active Rust 1.99.1 (edition 2024) codebase (`0.1.0`); never retain retired Go build/test instructions or stale migration-in-progress framing.
- **Layout preservation**: keep `_config.yml`, `_sass/`, `_data/`, frontmatter `layout`, and `permalink` intact during content rewrites unless explicitly authorized.
- **Authority split (Agent vs Human)**:
  - **Agent (A0)**: factual prose updates in `docs/**` (outside `docs/standards/**` and `docs/CNAME`) and `docs/reviews.json` SHA-256 refreshes.
  - **Human-gated (A1, `needs-human`)**: `docs/standards/**` and governance/public-surface policy changes.
  - **Owner-only (A2)**: `docs/CNAME`, GitHub repository metadata (`description`, `homepage`, `topics`), security advisories, and qualification-claim changes.
- **Zero internal leakage**: never surface internal `SoT-NN` IDs on reader-facing pages (maintainer derivation index excepted) or private `.spec.local/` paths.
- **Limits-first**: pair capabilities with explicit limits (T4 ceiling, CDN re-TLS topology, reference vs production, `unqualified_surfaces`).
- **Blocked-user coherence**: enforcement changes keep blocked-user guidance (`docs/help/`) coherent.

## Skills and verification

Use `docs-from-sot` for derivation work. Style: `docs/style-guide.md`.
Verify with `cargo test --locked --manifest-path docs/tooling/Cargo.toml` and `spec check --no-local`.
