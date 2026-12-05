---
id: evidence:root/20261204135000
title: Owner human-attested Pass and assistive-technology receipt (attested_complete)
status: active
created: 2026-12-04T13:50:00Z
updated: 2026-12-04T13:50:00Z
rel:
  depends_on: [evidence:root/20261204073300, sot:root/pass-protocol, sot:root/delivery, sot:root/governance]
files:
  - {path: receipt-pass-2026-12-04.json, sha256: 5bba285d9b841262f6dc6fa784d2f2bd83b47c096830637181a74168f538f359, bytes: 2015, store: repo}
---

# Owner human-attested Pass & assistive-technology receipt

This bundle records the owner-signed `humanymous.lab-human-control-receipt/1`
issued interactively via `humanymous-lab-runner human-control-receipt` after
PR #265 (`22eb238dd5dcc4e195aafecad39119d1627b7295`, merged to `codex/rust` at
`dc6b117ecbc202f224475b59034af911d0e95c36`) fixed the Windows Narrator slider
ARIA structure and honest expiry handling in `web/pass.html`.

## Attested summary (`receipt-pass-2026-12-04.json`)

- **Attestation**: `human-attested` (`status: attested_complete`, `automated: false`, `venue: local`)
- **Environment**: Windows 11 24H2, Microsoft Edge 142, Narrator (Windows 11), input methods: `pointer`, `keyboard`, `screen-reader`
- **Source SHA**: `22eb238dd5dcc4e195aafecad39119d1627b7295`
- **Record SHA-256**: `f96ca48316af9b127c7a3ec14bff216c3d62e3a36ee15f6dcd5673fb7b054ea2`
- **Steps (6/6 `passed`)**:
  - `ca-trusted`: `passed`
  - `gate-reached`: `passed`
  - `ordinary-pass` (`human-allow-control`): `passed`
  - `pass-keyboard-only` (`keyboard-challenge`): `passed`
  - `pass-screen-reader` (`assistive-challenge`): `passed`
  - `pass-zero-pointer` (`zero-motor-control`): `passed`

## Honest scope limits (preserved verbatim from receipt)

- `full_product_qualified: false`, `release_ready: false`, `clears_required_unavailable: false`.
- A person's attestation in one environment is not an automated reproducible
  product run or a broad accessibility certification.
