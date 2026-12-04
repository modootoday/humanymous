---
id: evidence:root/20261204034200
title: Owner crates.io Wave-1 bootstrap and OIDC Trusted Publisher registration
status: active
created: 2026-12-04T03:42:00Z
updated: 2026-12-04T03:42:00Z
rel:
  depends_on: [sot:root/delivery, sot:root/governance]
---

# Owner crates.io Wave-1 bootstrap and OIDC Trusted Publisher registration

## Summary

On 2026-12-04, the repository owner completed the initial Wave-1 crates.io
ownership bootstrap and GitHub Actions OIDC Trusted Publisher registration
tracked in Issue #62.

## Published Wave-1 crates (v0.1.0, dependency order)

1. `humanymous-platform` (`v0.1.0`)
2. `humanymous-core` (`v0.1.0`)
3. `humanymous-collector` (`v0.1.0`)
4. `humanymous-runtime` (`v0.1.0`)
5. `humanymous-adapter-go` (`v0.1.0`)
6. `humanymous-cli` (`v0.1.0`)
7. `humanymous` (`v0.1.0`)

## OIDC Trusted Publisher binding (all 7 crates)

Each of the seven crates above was configured on crates.io with an identical
GitHub Actions Trusted Publisher:

- **Repository**: `modootoday/humanymous`
- **Workflow**: `release.yml`
- **Environment**: `crates` (protected GitHub Environment with required reviewer
  and `v*` tag deployment policy)

The temporary bootstrap API token used for the initial upload was revoked by
the owner immediately after all seven Trusted Publishers were verified.

## Scope boundary

This receipt verifies `crates_io` ownership, initial bootstrap, and OIDC
Trusted Publisher configuration only. `npm`, `rubygems`, and `pypi` remain
unverified second-wave registries and are unchanged in
`scripts/ci/registry-prerequisites.json`.
