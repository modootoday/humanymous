---
id: evidence:root/20261209095600
title: Owner OIDC Trusted Publisher registration for npm, PyPI, and RubyGems
status: active
created: 2026-12-09T09:56:00Z
updated: 2026-12-09T09:56:00Z
rel:
  depends_on: [sot:root/delivery, sot:root/governance]
---

# Owner OIDC Trusted Publisher registration for npm, PyPI, and RubyGems

## Summary

On 2026-12-09, the repository owner (`myso-kr`) completed the remaining
second-wave external OIDC Trusted Publisher registrations for npm, PyPI, and
RubyGems matching the `v0.1.1` unified identities on `main`.

## Registered Trusted Publishers (GitHub Actions OIDC)

1. **npm (`@modootoday/humanymous`)**
   - Initial bootstrap reservation published as `0.0.1-bootstrap.0` (`--tag bootstrap`, `public`, `Apache-2.0`), with local CLI login session terminated afterward (`npm logout`).
   - Trusted Publisher bound on npmjs (`@modootoday/humanymous` -> Access -> Trusted Publisher):
     - **Repository**: `modootoday/humanymous`
     - **Workflow**: `release.yml`
     - **Environment**: `npm`
   - npm displays `Status: Pending validation` until the first OIDC release publish runs (before `2026-12-11T00:47:00Z`).

2. **PyPI (`humanymous`)**
   - Pending Trusted Publisher registered on `pypi.org` for project `humanymous`:
     - **Repository**: `modootoday/humanymous`
     - **Workflow**: `release.yml`
     - **Environment**: `pypi`

3. **RubyGems (`humanymous`, `owner: 255203`)**
   - Pending Trusted Publisher registered on `rubygems.org` for gem `humanymous`:
     - **Repository**: `modootoday/humanymous`
     - **Workflow**: `release.yml`
     - **Environment**: `rubygems`

## Protected GitHub Environments

GitHub Environments `crates`, `npm`, `pypi`, `rubygems`, and `release` are
configured on `modootoday/humanymous` with required reviewer `myso-kr` and
custom deployment branch/tag policy.

## Scope boundary

This receipt verifies external OIDC Trusted Publisher registration only.
No `v0.1.1` release tag or production package publication has been executed
yet; each release job continues to require tag/version match, same-run
validated artifacts, and owner deployment approval at release time.
