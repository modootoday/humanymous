---
layout: doc
title: Public documentation style
permalink: /style-guide.html
reviewed: 2026-12-05
---
# Public documentation style

**Diátaxis quadrant:** Reference. **Audience:** documentation contributors.

Write authored English Markdown with one Diátaxis purpose and a stated audience.
Lead with the limit beside the capability. Distinguish specification,
implementation, test, deployment pilot and release. Do not turn an unexecuted
check into a successful result.

## Human-Read vs Agent-Read separation

Reader pages under `docs/` and root `README.md` / `CONTRIBUTING.md` are
**Human-Read** documents:

- Describe the active Rust 1.99.1 (edition 2024) codebase directly without
  retired-stack tombstones or migration-in-progress framing.
- Omit raw commit SHAs, GitHub Actions run IDs, internal package-count churn,
  internal specification identifiers, and chronological CI failure logs from
  reader prose; keep machine provenance in `docs/reviews.json` and the
  repository's machine provenance ledger (**Agent-Read** artifacts).
- Keep website layouts, theme pins, navigation data, stylesheets, and permalinks
  unchanged during content edits unless a layout change is explicitly authorized.

Use neutral language about visitors. Explain observations and outcomes without
assigning intent. Publish synthetic examples only; omit secrets, private traces,
and personal information.

Name a requirement before using its identifier, define the identifier's scope,
and link to its reader-facing definition. Prefer descriptive names in prose.
Keep internal priority codes and work-tracking labels out of public guidance.

Keep each page's title, stable permalink and review date explicit. Link to a
reader page rather than a private source record. Review links, navigation,
keyboard access, light/dark contrast and narrow screens. Validation tools check
authored content; they must not generate replacement prose.

Automated contributors (agents) may draft factual documentation syncs and review
digest refreshes, while standards drafts, security policy, repository metadata,
custom domains, licensing notices, and qualification claims remain human-gated
or owner-only.
