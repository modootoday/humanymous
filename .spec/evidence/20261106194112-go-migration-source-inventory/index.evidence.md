---
id: evidence:root/20261106194112
title: Go migration source inventory
status: active
created: 2026-11-06T19:41:12Z
updated: 2026-12-04T13:56:00Z
rel:
  depends_on: [evidence:root/20261116071500, evidence:root/20261204063600, evidence:root/20261204073300]
files:
  - {path: go-inventory.json, sha256: 07fc276b8c901c598f76e15ca9c7dc96e4f287a8ada04e98c28c278f6b47c3e5, bytes: 267714, store: repo}
---

# Go migration source inventory

## What was measured

Every Go file tracked under `internal/`, `cmd/` and `pkg/` at baseline
`981d25cf71a5a54855d7e2b4359e832a9d5998e5` (314 rows total). Each row records
its baseline file path, SHA-256 digest, Go `Test` names, Rust responsibility
mapping (`rust_paths`), owner-reviewed retirement disposition where applicable,
and canonical parity evidence pointers.

## Closure status (2026-12-04)

All 314 baseline rows are closed against `.agents/retirement/legacy-go-row-review.json`
(owner decision on Issue #75, PR #239) and the Windows Docker Desktop e2e pilot
receipts (`evidence:root/20261204063600`, `evidence:root/20261204073300`):

- `verified_runtime_parity`: 303 rows (mapped to existing `crates/` paths)
- `retired_with_review`: 11 rows (9 `oracle_only`, 2 `not_applicable`)
- `pending`: 0 rows
