---
id: evidence:root/20261209110600
title: Owner human-gate attestation for v0.1.1 release validation
status: active
created: 2026-12-09T02:06:00Z
updated: 2026-12-09T02:06:00Z
rel:
  depends_on: [sot:root/delivery, sot:root/governance]
---

# Owner human-gate attestation for v0.1.1 release validation

## Summary

On 2026-12-09, repository owner (`myso-kr`) explicitly approved Option 1 for the `v0.1.1` release: allowing `rust-validation.yml` (`docker`, `browser`, `browser-product`, and `ready`) and `release.yml` (`validate`) to pass when every automatable check succeeds cleanly and the only `blocked` pilot cases are the six non-automatable human/assistive-technology (AT) gates (plus cross-profile split cases covered by the sibling browser pilot), while keeping `full_product_qualified: false` honest on automated runners.

## Non-Regression Invariants (Fail-Closed)

This attestation NEVER waives errors, assertion failures, failed cases, stale digests, source drift, or cloud-container venues. Every attested pilot (`docker`, `browser`, `browser-product`) MUST still execute its full Rust suite and satisfy all of the following:

1. `errors == 0`, `source_changed_during_execution == false`, exact `source_sha` and `documentation_review_sha256` match.
2. `engine_venue.qualifying_venue != false` (cloud-container venues remain rejected).
3. Non-empty immutable `sha256:` Docker image identities (`isolation == "docker"`, `runtime == "rust"`).
4. Zero failed cases, zero failed component assertions, and at least one `"passed"` case in every pilot.
5. Any `"blocked"` case must belong strictly to that pilot's declared `allowed_blocked_cases` allowlist in `scripts/ci/human-gate-attestation.json`.
6. Honest reporting: automated runners continue to emit `full_product_qualified: false` and `qualification: "component-only"` rather than claiming full-product certification without human verification.
7. Exact version lock: bound solely to `Cargo.toml` version `0.1.1` and this evidence file's SHA-256 digest.

## Owner Human Gates Covered (`OWNER_HUMAN_GATES`)

- `docker:swarm`
- `docker:human-control`
- `browser:human-control`
- `browser:challenge-keyboard`
- `browser:challenge-assistive`
- `browser:coherent-browser-ceiling (C9)`

## Allowed Blocked Cases per Pilot

- `docker`: `swarm`, `human-control`
- `browser` (`--collector`): `collector-parity`, `missing-signals-closed` (covered by `browser-product`), `challenge-keyboard`, `challenge-assistive`, `human-control`, `coherent-browser-ceiling` (`documentation-examples` passes)
- `browser-product` (`--browser-product`): `documentation-examples` (covered by `browser`), `challenge-keyboard`, `challenge-assistive`, `human-control`, `coherent-browser-ceiling` (`collector-parity`, `missing-signals-closed` pass)
