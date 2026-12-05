---
layout: doc
title: Review release readiness
permalink: /how-to/cut-a-release.html
reviewed: 2026-12-05
---
# Review release readiness

**Diátaxis quadrant:** How-to. **Audience:** release maintainers.

Before cutting a Rust release (starting from `0.1.0`), verify all shipping
prerequisites. Do not publish an unqualified build or incomplete registry
binding as a completed production release.

Require exact-version locked builds and native pilots, full isolated Docker
evaluation, browser/WASM checks, fresh dependency scans, package-content review
and current documentation evidence. Preserve failures and missing prerequisites.
Check artifact/version identity and scoped trusted publication credentials.

Publishing remains a separate authorized action after qualification. This page
does not grant registry or Pages publication permission. See [status](../reference/production-vs-reference.md).
