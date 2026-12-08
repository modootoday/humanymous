# Work lanes (parallelism catalog)

Machine authority for lane IDs and primary contexts is `lanes.json` (schema1).
The Markdown tables and existing PS/bash allowlists are compatibility projections;
the Rust maintenance drift check must compare all three. Primary paths describe
contexts, not a grant to overwrite another active owner's declared paths. Unknown
or duplicate catalog data fails closed. Legacy labels remain until coordinated
release/reclaim, never an automatic alias around an occupied context.

Chat roles use the L0-L5/X structure in `.spec/sot/structural-development.sot.md`
and the exact23-title THREADS projection. These layer roles do not rename lane IDs
or grant paths. Existing claims and the temporary loans below remain authoritative.
Advance accepted contract -> pure module -> actual provider -> service/host ->
product gates within each cluster; consumer contracts can be prepared in parallel
without claiming unproved provider capability.

## Rust migration bounded contexts (2026-11-07)

These formal lanes supplement legacy lanes above. Existing owners migrate by normal release/claim; never force another owner or alias overlapping paths. Every owner also claims its own named SoT/plan/evidence. Shared Cargo/lock/toolchain remain root-owned. Machine catalog consolidation is assigned to agent-maintenance; legacy script literals are compatibility data only.

| Lane | Exclusive context |
|---|---|
| authority-ipc | crates/authority/** |
| audit-custody | crates/audit/** |
| native-cli | crates/cli/**; operational CLI only, excludes crates/native-cli/** |
| native-windows | scripts/ci/windows-native-runner/**, crates/test-support/**, crates/native-security/** |
| browser-ui | crates/browser/** and crates/native-cli/**; browser scaffold and consumer have one owner |
| product-lab | test/lab/** |
| adapter-hosts | crates/adapter-framework/**, crates/adapter-node/**, crates/adapter-php/**, crates/adapter-python/**, crates/adapter-ruby/**, adapters/node/**, adapters/php/**, adapters/python/**, adapters/ruby/** |
| adapter-nginx | crates/adapter-nginx/**, adapters/nginx/** |
| project-coordination | root registry/coordination metadata, only after agents-meta owner agrees exact files |
| adapter-apache | crates/adapter-apache/**, adapters/apache/** |
| native-abi | crates/native-abi/**, adapters/native/** |
| adapter-go | crates/adapter-go/**, adapters/go/** |
| adapter-dotnet | crates/adapter-dotnet/**, adapters/dotnet/** |
| network-capture | crates/capture/**; existing crates/network/** read-only |
| root-coordination | Root design/allocation/review/roadmap; exact claimed spec/evidence paths only, no integration source writes after transfer |
| cursor-integration | Cursor integration source/common Cargo/lock only after exact owner release and actual provider/session claim; other active claims remain authoritative |

The two collaboration lanes follow `.agents/rules/95-cursor-collaboration.md` and
the accepted roadmap contract. Primary paths are context descriptions, not an
automatic source grant. Session `cursor-integrator` must use its actual registered
model provider; Cursor itself is not a provider identity. No existing claim is
released or moved by adding these lane IDs.

Native-security OS credential provider belongs to native-windows; CLI only selects/validates typed references, runtime consumes shared protected input. No duplicate OS secret reader. Cross-context API changes require explicit owner agreement. Scoring seams stay frozen.

Temporary root-approved compatibility loan: project-coordination is held by
codex/rust-performance-baseline for `.spec/sot/performance-optimization.sot.md`,
`.spec/plan/20261107135643-performance-optimization.plan.md`,
the exact public files `.spec/evidence/20261107135643-performance-optimization/index.evidence.md`
and `.spec/evidence/20261107135643-performance-optimization/baseline.json`, plus
`.spec.local/root/evidence/20261107135643-performance-optimization/**` only.
Root previously handed off exactly three additional files to this same owner:
`crates/integrity/src/request/canonical.rs`,
`crates/integrity/src/request/canonical/tests.rs` and
`crates/integrity/examples/canonical_performance.rs`. That source handoff ended
after the measured R1 receipt; the owner's normal release/reclaim was followed by
an independent read of its actual five-scope document/evidence claim on2026-11-08.
Those three source paths are returned to root and are no longer granted here.
The continuing loan overrides the usual metadata role only for the recorded
session; it grants no source, whole-Integrity, .agents/rules/THREADS, graph or
benchmark path. Source-only build-cache research does not permit workloads during
the root's Browser heavy window; execution requires a separate root allocation. Use
normal exact-owner handover/release; never take over this lane from its owner.

Temporary root-approved audit loan: red-catalog is held by
codex/rust-convention-audit for `.spec/sot/convention-audit.sot.md`,
`.spec/plan/20261107143000-convention-audit.plan.md`, the exact public files
`.spec/evidence/20261107143000-convention-audit/index.evidence.md` and
`.spec/evidence/20261107143000-convention-audit/baseline.json`, plus
`.spec.local/root/evidence/20261107143000-convention-audit/**` only.
The actual claim was re-read after normal owner acquisition. The lane's usual
red-code responsibility is not granted: no product/red code, rules, Pages, graph
or Cargo workload permission follows from this document/evidence loan.
Temporary root-approved report loan: pass is held by codex/rust-report-migration
for exactly these eight paths, independently re-read from the actual claim:

- `crates/attacker/src/report.rs`
- `crates/attacker/src/report/legacy/mod.rs`
- `crates/attacker/src/report/legacy/aggregate.rs`
- `crates/attacker/src/report/legacy/html.rs`
- `crates/attacker/src/report/legacy/tests.rs`
- `crates/attacker/src/bin/humanymous-report.rs`
- `.spec/sot/rust-wargame.sot.md`
- `.spec/plan/20261106222418-rust-wargame-engine-simulation.plan.md`

This is legacy-report migration only. The pass lane name grants no Challenge/Pass
protocol or `crates/challenge/**` ownership; root retains that context and any
separate delegation. No evidence bundle or broader attacker path is included.
Evidence requires a separately named exact grant. The convention audit's
red-catalog loan remains unchanged and disjoint. Normal exact-owner handover and
separate workload allocation still apply; no force or foreign release is allowed.
The future convention-audit/performance Rust-only protocol remains draft.

Execution slots are separate from work lanes: root admits at most six lightweight
owners with distinct existing targets and jobs1/incremental0/offline/locked commands.
No automatic start from a free slot or same-target overlap. Fresh commit<85% and
free physical>20GiB are both required before launch; otherwise defer new work and
reduce subsequent allocations as necessary. Heavy CEF/SDK/Docker/model init/render
profiles remain separately allocated, outside this lightweight ceiling. No CEF/native-heavy/bindgen overlap
and no native Docker/CEF/SDK heavy build alongside another cold compilation
stream. Six lightweight owners are only a ceiling; warm unit/bounded process overlap requires
explicit budget admission. Resume deferred heavy builds only after other cold
streams are terminal and commit<85%/free>20GiB. Preserve caches; no WSL shutdown,
global cache drop, Docker pruning or foreign-process termination for admission.
Root's program-roadmap/delivery canon owns
resource measurements and manifest windows; rule94 defines measured hybrid venue
selection. Supported local process/IPC/fixture checks still need allocation;
Windows Desktop act follows rule96. Required GitHub profiles and final matrix
remain distinct, and the measured2GiB profile is not a universal workload budget.
GPU inference still needs its separate bounded allocation. Lane ownership is not
permission to bypass execution allocations.


A **lane** is a coarse ownership slice. Agents claim one primary lane per session
(optional secondary read-only). Paths are guidance, not a complete ACL.

| Lane | Primary paths | May parallel with | Mutex / caution |
|------|---------------|-------------------|-----------------|
| `detection-core` | `internal/signals`, `internal/scoring`, `internal/network`, `internal/collector`, `internal/detect`, `cmd/wasm`, `cmd/server` (collect path) | `docs`, `agents-meta`, `pass` (if only `internal/pass`) | **Mutex with `gate-edge`** if changing scoring contracts |
| `gate-edge` | `internal/gate`, `internal/audit`, `cmd/gate`, admin/console | `docs`, `agents-meta` | **Mutex with `detection-core`** on shared score/audit APIs |
| `pass` | `internal/pass`, `web/pass.html`, pass handlers under `cmd/server` | `docs`, `agents-meta` | Avoid Pass + detection-core score-band changes together |
| `red-catalog` | `test/redteam`, `test/e2e`, `deployments/bots` | `docs`, `agents-meta` | Coordinate with `e2e-infra` on compose bots image |
| `e2e-infra` | `deployments/compose*`, `scripts/e2e*`, `scripts/assert-*`, `Makefile` e2e targets, `.github/workflows/ci.yml` (detector/Trivy), `codeql.yml` | `docs`, `agents-meta` | Coordinate with `red-catalog` |
| `docs` | `docs/**`, public README sections that are docs-only | most lanes | Mutex with itself; don't rewrite product claims without code lane |
| `agents-meta` | `AGENTS.md`, `.agents/**`, nested `**/AGENTS.md`, vendor adapter trees | most lanes | One writer for agent standard changes |
| `sot-plan` | `sots/**`, `plan/**` (local/private) | `docs` (after SoT accepted) | One writer per SoT file; SoT-38 is single-writer |
| `release` | version tags `v*`, `cliff.toml`, `.github/workflows/release.yml`, skills `cut-release` / `github-actions-ops` (release path) | — | **Exclusive**; coordinate with `git-ops` for the actual tag/push |
| `git-ops` | `.git` index/HEAD/refs, commits, pull/rebase/merge, push, stash, branch switch | none for writes | **Global mutex for git writes**; hold only for the transaction (TTL 30m) |
| `misc` | anything not listed | only if paths declared | Prefer naming a real lane |

## Nested sessions (same provider)

Multiple Claude (or Grok) chats on this repo still share the same `ACTIVE.md`.
Each chat needs its **own claim** (different lanes) or they must be sequential.
