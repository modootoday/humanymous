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
check into a successful result. Keep public text aligned with the active
Rust 1.99.1 (edition 2024) codebase and remove retired build commands or
migration-in-progress framing.

Keep website layouts, theme pins, navigation data, stylesheets, and permalinks
unchanged during content edits unless a layout change is explicitly authorized.
Automated contributors (agents) may draft factual documentation syncs and review
digest refreshes, while standards drafts, security policy, repository metadata,
custom domains, and qualification claims remain human-gated or owner-only.

Use neutral language about visitors. Explain observations and outcomes without
assigning intent. Publish synthetic examples only; omit secrets, private traces,
personal information and internal specification identifiers.

Name a requirement before using its identifier, define the identifier's scope,
and link to its reader-facing definition. Prefer descriptive names in prose.
Keep internal priority codes and work-tracking labels out of public guidance.

Keep each page's title, stable permalink and review date explicit. Link to a
reader page rather than a private source record. Review links, navigation,
keyboard access, light/dark contrast and narrow screens. Validation tools check
authored content; they must not generate replacement prose.
