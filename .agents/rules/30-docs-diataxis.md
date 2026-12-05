# Documentation and public-surface text rules (Human-Read vs Agent-Read)

Canon: `.spec/sot/governance.sot.md` (`G3.5`, `G3.6a`, `G3.6b`), `docs/AGENTS.md`, `docs/style-guide.md`.

## Two-channel reading governance

### Human-Read Governance (`G3.6a`) — `README.md`, `CONTRIBUTING.md`, `NOTICE`, `docs/**` reader pages
- **Product-first Rust prose**: Describe the active Rust 1.99.1 (edition 2024, `0.1.0`) system directly. Do not include retired-stack tombstones ("Go retired", "legacy Go", "historical Go", "incomplete Rust migration"). Retain third-party notices in `NOTICE` only for code actually present in tree.
- **No raw machine telemetry in prose**: Never put raw commit SHAs, GitHub Actions run IDs, internal package-count churn, internal `SoT-NN` IDs (maintainer derivation index excepted), `.spec.local/` paths, or chronological CI failure logs into human-facing prose.
- **Layout preservation**: Keep `docs/_config.yml`, `docs/_sass/`, `docs/_data/`, frontmatter `layout`, and `permalink` untouched during content updates unless explicitly authorized.
- **Diátaxis & limits-first**: Declare one Diátaxis quadrant + audience near the top of every `docs/` page; pair every capability with its explicit limit (T4 ceiling, TLS-termination topology, `unqualified_surfaces`, A11y non-blocking). Keep blocked-user guidance (`docs/help/`) coherent.

### Agent-Read Governance (`G3.6b`) — `AGENTS.md`, `.agents/**`, `.spec/**`, `docs/reviews.json`, `scripts/ci/*.json`
- **Source-bound machine provenance**: Exact commit SHAs, SHA-256 digests, CI run IDs, `sot:root/*` links, and fail-closed verification commands belong strictly in Agent-Read artifacts — never dumped into Human-Read prose.
- **Deterministic & concise**: Zero marketing filler; verified by `spec check --no-local`, `humanymous-agent-maintenance check .`, `humanymous-delivery`, and `humanymous-docs-review`.

## Authority split (A0 / A1 / A2)

- **A0 (Agent auto-merge)**: factual sync of `README.md`, `CONTRIBUTING.md`, `docs/**` (excluding `docs/standards/**` and `docs/CNAME`), and `docs/reviews.json` digests once required CI passes.
- **A1 (Human-gated — `needs-human`)**: `docs/standards/**`, `SECURITY.md`, `.spec/sot/governance.sot.md`, `.github/workflows/surface.yml`, and `scripts/ci/human-gated-paths.json`.
- **A2 (Owner-only)**: GitHub repository metadata (`description`, `homepage`, `topics`), `docs/CNAME` / DNS, security advisories, official release announcements, and licensing (`LICENSE`, `NOTICE`) or qualification-claim changes.
