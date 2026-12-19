---
id: sot:root/structural-development
title: Bottom-up development architecture and chat responsibility canon
status: active
created: 2026-11-07T15:10:00Z
updated: 2026-11-08T16:40:00Z
verify: manual
rel:
  depends_on: [sot:root/program-roadmap, sot:root/rust-migration, sot:root/container-test-environments, plan:root/20261107151000, plan:root/20261107150000]
---

# Structural development canon

## L5 product verification honesty (measured 2026-11-08)

L5 Docker product/adversarial qualification is fail-closed and **Docker
clean-room only** (isolated lab topology, owned Compose projects, affinity-
checked engine; host/loopback and Desktop component pilots ≠ product pass).
Authoritative pointers: `sot:root/container-test-environments` clean-room
canon, `deployments/lab/ENVIRONMENTS.md` usage-condition matrix, rule
`60-e2e-docker-only`, and skill `red-blue-validate`. Inventory-only gap matrix
until required cells are `pass_product`:
`.spec.local/root/evidence/20261108163200-cursor-product-completion-matrix/`.
Lower-layer unit/native/adapter/component receipts never establish L5 product
or M3 composed e2e pass. Do not invent green from Compose authorship, scenario
scaffolds, or matrix inventory rows.

## Browser wire privacy correction, version 2

The actual selected browser passed at source f8aec286, while the product run
42429778301 failed the historical Referer-absence assertion (41/43 assertions).
The accepted Collector policy permits an exact owned origin-root Referer or
absence. It never permits a document path, query, fragment or foreign origin.
The version-2 product assertion replaces the incompatible absence-only assertion
with explicit absent, present, root-matched and other counters at both proxies.
All four counters must be unsigned integers; absent plus present must equal the
positive checked fixture request denominator, root plus other must equal present,
and other must be zero. Missing, malformed, overflowing or inconsistent counters
fail closed. The root derives only from the trusted lab browser-origin fixture.
Existing case-insensitive duplicate-header refusal and strict Origin checks stay
in force. No raw Referer values enter receipts. This is a private qualification
contract correction, not a scoring change or Runtime authentication fallback.

The first scoped Windows runner test execution passed all five browser-wire
tests, with41 other tests filtered out. Proxy producer validation, an actual
selected-browser sensitive-document control, reviewed source-pin updates and
the next Docker product run remain required. This source change alone does not
establish network privacy or whole-product qualification.

The Windows runtime-pilot filter selected zero tests (four filtered): the proxy
module is Unix-only. That successful command exit is not producer-test evidence.
An unrestricted spec check also failed on existing local-document layout issues;
retain this failure separately from the scoped public-canon check.

The selected actual runtime browser test now changes the real document history
to /private-document/path?private-query=fixture#private-fragment before bootstrap
and retains that context through all real requests. Explicit successful history
restoration is required at the end; Drop is only best-effort early-failure cleanup.
The selected test identity and request denominator stay unchanged. Its reviewed
DATA pin is6571bytes, SHA-256
abbc8badb89cc4aa879cec85e74cd776a236225df90e47707d86f17ca685d421.
The33 existing diagnostic sites shift by exactly one line after the inserted
fixture setup; new setup/cleanup failures remain unrefined, rather than widening
the safe diagnostic vocabulary. WASM all-target runtime-pilot strict Clippy and
five source-pin parser tests passed locally. The required actual-source gate
must be run by its full snapshot::source_pin selector: an initial shortened
exact selector selected zero tests and is not gate evidence. Actual browser and
Unix producer execution remain pending, including the complete two-proxy result.
The corrected full exact selector subsequently executed one required checkout
gate and passed (45 filtered); the earlier zero-selected invocation is retained
as a failed selection attempt, not added coverage.

Root fast-forwarded only the dedicated browser validation ref from f8aec286 to
3137c905ac4e52b8b345fa2306af9e4ef4d42b48. Run42432665570 was independently
observed queued and then preflight in progress; Lab owns its single terminal
watch and evidence collection. No second dispatch, publication or main push was
performed. This is execution admission, not a passing result.

The private version-3 Tools movement proposal reconciles282 tracked rows against
that exact Git source, including seven changed rows since version2. Every row's
raw worktree Git object equals the corresponding source commit blob. Previous
proposals remain retained. This proves the named source-row snapshot only, not
compiler input closure or completed movement. The CLI owner is assigned actual
Rust source candidates for14 thin composition roots in its owned evidence area;
Root retains all live source movement and shared Cargo integration ownership.

Root materialized only the eight accepted immutable DATA replicas under
crates/apps/humanymous-cli/qualification, with data-provenance.json binding each
destination to source commit3137c905, original path, exact Git blob, SHA-256,
length and Apache-2.0 license. Six Core fixture worktree byte views differed
from their committed blobs. The first preparation stopped at that mismatch
after the two matching CEF/Collector copies; continuation extracted exact Git
blob bytes for the remaining six, preserving every original worktree file.
All eight destination raw Git objects equal their recorded producer blobs.
The provenance explicitly distinguishes these views and forbids automatic
refresh. This DATA-only step adds no source clone, Cargo member or package
publication; consumer rewiring and packaged equality verification remain open.

The existing Rust Delivery role now exposes qualification-data CANONICAL_ROOT
before its legacy checkout discovery, so this new check never falls back to
CWD or CARGO_MANIFEST_DIR. It checks the fixed eight destination/producer pairs,
strict JSON, positive bounded sizes, lowercase digests, reviewed source commit
and license, and compares bounded same-read replica bytes to their recorded hash
and actual producer Git blob. Input components reject symlinks and Windows
reparse points; changed length/mtime or canonical root escape refuses. This is
trusted-checkout drift detection, explicitly not hostile-race or OS authority.
Two scoped units passed (121 other tests filtered), strict Delivery Clippy passed,
and an actual read-only qualification-data invocation verified eight replicas.
The reported provenance SHA-256 is
de66ea4c3f44f793e296c08027e2eeb7155011d4657282edcc20c986324bea87.
No source fixture was rewritten and runtime_qualified remains false. This new
Delivery module must join Root's final Tools movement map before consolidation.

Independent Delivery review found that the initial Git lookup inherited replace
objects and unbounded subprocess capture. Root corrected both producer resolution
and blob reading with --no-replace-objects, GIT_NO_REPLACE_OBJECTS=1 and
GIT_NO_LAZY_FETCH=1; ambient Git directory/object overrides are removed. A private
bounded stdout reader caps object IDs at128bytes and blob bytes at the already
verified replica length, under one30second monotonic deadline. Failure kills and
reaps the direct Git child and joins its reader. Missing original objects refuse
with explicit retained-object admission required: a shallow checkout must fetch
or retain the reviewed original commit separately before using this offline gate.
There is no current-tree or network fallback. Two units and strict Clippy passed
after correction; the actual eight-replica read-only check also passed. Isolated
replacement-ref, missing-object and process-bound negative execution remains a
hosted qualification requirement; schema units do not prove those process cases.

## Isolated Tools implementation assembly

Root assembled an isolated implementation candidate from exact source5f1010d4,
retaining the original archive SHA-256
8b4dd85edde2262c448de51e85030f716871a9090672620f97d8f7c5dcbbf28d.
No shared Cargo or original implementation path was moved. In that candidate,
274 original files moved once,37 Rust files with literal paths were adjusted by their
resolved original targets,14 reviewed composition roots were linked and the13
original manifests were retained outside the candidate. The unified CLI manifest
and workspace metadata now resolve21 members. The first default CLI library/bin
check passed, then the locked Delivery role check passed. The all-target/all-
feature check failed at maintenance integration linkage; after linking actual
private contexts, it exposed ten remaining manifest-concatenated mutable inputs.
Those errors remain assigned to the maintenance reader implementation owner.

A separate locked executable-target check excluding maintenance first failed at
the report import, which still referenced the former attacker library instead of
the linked legacy leaf. Root corrected that import in the isolated candidate;
the subsequent selected executable check passed with warnings. Warnings include
unused exports and unreachable private qualification surfaces; they must be
resolved by narrower real module composition, not blanket allowances. Neither
the failed all-target check nor this warning-bearing pass is strict qualification.
Actual source-preservation, case census, per-role strict checks, extracted-package
and runtime gates remain open before live cutover.

Independent audit also found nonregular DATA inputs were checked only after
open. Root added a regular-file/size check before open while preserving held-file
post-read checks; no hostile-race guarantee follows. Strict Delivery Clippy passed
after this source correction. The Git cleanup wait/join can still outlive the
poll deadline if a descendant retains stdout; hard process-tree containment and
the isolated negative probe remain unresolved and must not be claimed complete.

Root integrated the first maintenance language-reader candidate only into the
isolated Tools assembly. Its executable compiled, initially with nine warnings.
For that private role, unused convenience exports and methods now exist only in
test builds; actual request capture remains in the executable. Explicit error
formatting reads existing diagnostic fields while retaining the original textual
shape. An initial strict check then found a test-only SystemClock import; Root
moved the reference into the test-only helper. The maintenance executable's next
locked strict Clippy check passed. No blanket lint allowance or required test
removal was introduced. Its unit/integration targets still need the ten remaining
external mutable-input rewrites and case reconciliation. The candidate honestly
reports unsupported source identity, so this compile pass does not qualify the
real repository language check or replace the required actual-source evidence.

The wargame owner is assigned concrete Rust candidates that split role composition
into simulation, verification, network execution and legacy report closures while
linking each implementation source once. These candidates remain in that owner's
evidence area; Root retains live and isolated integration custody. Existing field
and symbol preservation, negative authority controls and source test identities
must be reconciled before adoption; warning removal cannot erase functionality.

The isolated default CLI library subsequently executed all15 tests successfully,
with zero failures, ignores or filtered cases. Independent old-path and new-path
list-only invocations each discovered the same15 exact case names; their name
difference count is zero. The1765-file candidate source inventory remained equal
to the preceding strict-check after view. Runtime-service optional cases and real
SCM/service execution are outside this default-library result and remain open.

Root compared external package identities in the original and candidate root
lockfiles:634 name/version/source/checksum tuples on each side, zero differences.
The original lock SHA-256 remains
5d3e1453ab8c3cdba1d22443effc045740e629153784d0c3b4ac62b7231cbf00;
the isolated integrated lock SHA-256 is
bbac0a79c9d82b21f1246fbe2a47b821d9039c8cb293145d5a90b5a1293d64f4.
This comparison does not establish feature/target dependency completeness or
replace advisory coverage of the four retained standalone locks. The shared
root lock has not been replaced by the candidate lock.

The moved Lab runner test compilation first exposed one remaining root-qualified
browser_expectations reference inside shared browser_wire tests. Root replaced
that reference with its actual enclosing-context path in the isolated source.
The subsequent moved-role unit run executed45 passing tests with one ignored
required source gate and no filtered cases. The required gate was then executed
separately by the exact moved namespace
lab_runner::snapshot::source_pin::tests::actual_collector_source_matches_reviewed_pin:
one passed, zero ignored,45 filtered, against the explicit canonical isolated
source root. Locked strict Clippy with the qualification-lab-runner profile and
all targets also passed. Workflow callers must adopt the moved namespace and
role feature during live integration; the old exact selector must not silently
select zero tests. These results remain Windows qualification-tool tests, not
the actual Unix proxy or Docker/browser product execution.

The existing Delivery executable now provides source-pin-result LOG, a bounded
UTF-8 log checker specialized to the exact moved required-test namespace. It
requires exactly one executed case, one successful summary, one passing selected
case line, zero failures/ignores and valid bounded filtered accounting. A Cargo
exit code remains independently mandatory; this parser does not authenticate log
provenance or replace source binding. Two parser units passed (123 filtered),
strict Delivery Clippy passed, an actual moved-gate log was accepted, and a
synthetic successful-empty-selection log was rejected with exit1. The retained
actual log SHA-256 is
67bb1fe1bd4ca7ac18fef72db599d589d7817b419f19cc118bf5f33cdde2c3bf.
Workflow adoption remains assigned to Delivery for the eventual live cutover.

The immutable3137c905 hosted run42432665570 subsequently reached terminal state:
preflight passed; owning Lab assertions49/49 passed, selected browser67inventory/
1selected/66filtered passed, including sensitive-document setup/restoration and
the new B/G Referer partition assertion. Product workflow remains failed because
the owner exits2 for full-product requirements with nine unavailable categories.
The current full-product assessor always refuses full qualification; rerunning
the same49 assertions cannot clear those requirements. The unavailable labels
are currently hardcoded source labels, not canonical machine IDs or proof of
owner admission. Lab is sealing exact source-specific evidence and proposed
requirement routing. No CI-green, full-product or release-ready claim follows.

Delivery also requires a distinct browser-proxy-result LOG guard for the four
exact moved Unix proxy test names; the one-case source-pin guard cannot stand in
for it. The checker shares only its private bounded parsing implementation and
has two fixed caller-owned case sets, not a user-supplied test selector surface.
All four successful case lines and the exact four-pass summary are mandatory;
missing, substituted, duplicate or empty selections refuse. Three parser tests
passed (123 other cases filtered), and strict Delivery Clippy passed. Actual Unix
moved-role output has not yet been produced; synthetic parser tests do not replace
that required hosted run. Workflow candidates must check Cargo exit separately.

Root adopted38 reviewed private role-composition rows only into the isolated
candidate. Simulation, offline ledger verification, real network execution and
legacy report contexts now link their necessary single physical implementations.
The first strict check found an explicit-path child-module lookup for verification
JSON; Root fixed that private path. Strict checks for the replay, report and
verifier executables then passed. Actual discovery found8 replay,11 report and16
verifier compiled cases. Replay8 and verifier16 all passed; report9 pure cases
passed while its two actual native file-publication cases were explicitly filtered
for later hosted qualification. Repeated source cases in separate roles are not
additional independent coverage. The private ignored run ordinal remains validated
as nullable signed integer but is no longer retained in unused record storage;
aggregate/render behavior tests passed, without asserting actual native publication.

Root narrowed isolated feature dependencies to match those implementations:
qualification-attacker activates Core, qualification-wargame-verify additionally
activates Platform testing, and qualification-runtime-pilot carries the actual
Runtime audit/gateway plus process/client dependencies. The pure replay normal/
build Cargo tree reports Runtime native-security only, without audit/gateway;
mandatory base CLI dependencies remain. Locked all-target strict Clippy for the
three-role profile passed after this change. The older feature proposal is not
the final implementation manifest and must be reconciled before live cutover.

A refreshed274-row private transformation view hashes original ZIP bytes and
current destinations:117 preserved,156 transformed requiring semantic review,
one documented network-case split, zero unexplained missing destinations. It
records the one stale populated earlier DATA checker pin and fills eleven
previously unpinned supplemental-source observations from the original archive.
Earlier receipts remain unchanged; source transformation is not byte preservation
or proof of semantic equivalence. The newer tree requires fresh source-bound
qualification and cannot inherit the historical1765-file maintenance receipt.

Audit found the package-level deny did not enforce the accepted forbid policy on
13 other safe compiled roots. Root added explicit forbid(unsafe_code) to the
isolated library, primary binary, ten integration roots and example. The27-target
layout now has26 safe forbid roots and the one native-runner deny root, preserving
its two existing actor allowances. Per-root injected forbidden-unsafe compile
negative controls remain required; source attributes alone do not execute them.

To preserve former portable library unit collection, Root admits the Runtime
qualification support contexts under cfg(any(unix,test)); normal unsupported
Windows Runtime execution remains the original fallback. First discovery exposed
a missing network contract matches import after the split; Root corrected that
private import. The next Windows list-only invocation discovered30 cases,
including former replay/verifier, network accounting and Defender library cases
plus four Runtime-pilot cases. No cases were executed by that invocation. Three
unused actual-provider methods/helpers remain in this Windows test composition;
their scope needs explicit refinement before strict qualification, without
suppressing the retained portable cases or pretending Unix actor execution.

Root merged maintenance candidate02 into the isolated assembly by three-way
comparison with its preserved base, retaining the earlier language and lint
changes. Five replacements merged cleanly; the command usage text conflict was
resolved to include all four explicit request commands. Three real selected-input
reader modules were added. The next locked all-target/all-feature CLI check
passed for the first time (11.12seconds), with warnings still present. This is
compilation only: synthetic parser cases and actual external-source checks remain
distinct, and the reader identity/qualification flags stay false.

Root rewired approved immutable DATA include references in seven Rust files to
the eight package-owned exact replicas. The selected replay/report/verifier/Lab/
CEF executable compilation passed; no SDK producer or replica bytes were changed.
This closes those named external include paths, not every package input reader.

The reviewed two-file Windows scope refinement gates only actual Unix provider
digest/spawn/snapshot-read methods and exclusive imports. Portable types and test
cases remain present, with the non-Unix execution fallback unchanged. Locked
all-target strict Clippy for the Runtime-pilot profile then passed. Root also
forward-ported current Delivery DATA pre-open guards and both finite result
checkers into the isolated assembly; its all-target Delivery profile strict check
passed. Earlier source snapshots and first failures remain historical evidence;
the newer assembly still requires a fresh complete source/case freeze and all
required hosted package/runtime checks before any shared-path cutover.

Root removed the isolated Pages normalized-profile corpus compile embed while
retaining the same actual25-case contract. The existing archive regular-path and
bounded-reader helpers are reused privately; the vectors input requires an
explicit absolute file. The required checkout test is now separately ignored
unless explicitly selected with canonical HUMANYMOUS_QUALIFICATION_SOURCE_ROOT
and reviewed HUMANYMOUS_NORMALIZED_CORPUS_SHA256. Its actual invocation passed
one test (37 filtered), verifying five acceptances,20 rejections and exact corpus
SHA-25663991623d692c135597249e73378c6f9a0228c5d149c617ce1ae4079900625c3.
Pages all-target strict Clippy passed. No public corpus copy or implementation
clone was introduced; the corpus remains canonical under docs and conformance
remains false.

The isolated Lab Docker recipe test likewise uses the existing private16KiB
source reader, a fixed original recipe path and reviewed
HUMANYMOUS_LAB_RECIPE_SHA256, rather than compiling the mutable recipe. Actual
recipe gate execution passed one test (45 filtered) with SHA-256
cc31b25fe0dfe3d05a0d1a289118b6f375a32ce85bc4b37c26d40605edc54615;
Lab all-target strict Clippy passed. This test is also an explicitly required
ignored checkout gate; its previous default-suite pass must not be transferred
to the changed default suite. Existing real recipe assertions remain intact.
Both new gate configurations are assigned to the workflow candidate owner, with
separate Cargo-exit and positive case accounting required before hosted adoption.

Maintenance candidate03 now separates private command readers from the pure
parsers and replaces the package integration's whole-library link with the real
Cargo-selected executable. Its two package cases are still hosted-only; inherited
Command::output buffering and child-lifetime limits remain explicit open work.
During strict compilation Root found that ten relocated owned-file cases had not
yet been declared by the new composition. Their qualification_tests module is now
linked under the accepted namespace. Unused private type reexports and two unused
convenience methods were removed; required test functions were not suppressed.
Actual discovery now joins all76 original library selectors with zero differences,
seven reader units and ten owned-file cases, totaling93 registered cases. Listing
does not execute those cases or qualify the33 original integration obligations.

The isolated CLI subsequently passed all-target/all-feature strict Clippy. A
scoped format check first failed, then formatting changed41 CLI files and zero
files outside that package; the following format check passed. Fresh strict02
execution used actual PID28960 and exited0 against1781 before/after source files
with zero difference records. Private evidence root/20261108020121 registers18
attachments with the actual invocation, native start/terminal observations,
separate logs, source manifests, retained first-format views, case census and
ordered source ZIP chunks. The reconstructed archive SHA-256 is
743a7f718c2833b1b03fdef4dc977dd868ee87e122774bcba92405ca0a7e4457;
all1781 regular archive entries match the final source manifest. The local
evidence check passed with zero errors/warnings. This is the formatted Windows
compile/lint epoch only; no tests ran in that strict invocation, and resolved
compiler/registry/environment closure, unsafe negative controls, per-role normal
feature isolation, extracted packages and actual hosted runtime gates remain open.

After the sealed strict02 epoch, Root corrected five isolated Delivery execution
callers: native pilot, workspace probe/summary, service component, Go product and
mount probe now select the unified CLI manifest/package plus the exact preserved
binary and required qualification feature. Native and Lab executable names,
report semantics, actual result checks and historical receipt identities remain
unchanged. Delivery's all-target strict profile passed after these source edits;
the calls themselves were not executed locally and still require owning hosted
artifact/admission qualification. Native package-ID/source-role migration remains
separately assigned to its owner; changing argv cannot establish that identity.

CEF source observation now includes the unified CLI manifest/source and Runtime
manifest/source required by the new package graph instead of its absent standalone
manifest/lock/source. The root workspace lock remains observed. Local parity
records the preserved thin binary root and its actual implementation separately,
using the unified manifest and workspace lock; older standalone receipts are not
rewritten. The combined CEF/local-parity all-target strict profile passed, without
running CEF, local workflow workloads or native provider operations. These source
views are declared overapproximations, not complete compiler-input attestation.
The earlier sealed snapshot remains immutable and cannot qualify these later
caller changes. The next final freeze must include and validate their actual
source/artifact/role joins, expanded unsafe negatives and hosted execution.

Root adopted the nine exact-preimage Native consumer files from cb9adcd8 only
into the isolated assembly. Source/build observations use workspace-only lock
schema2, required source inputs include the actual CLI composition/implementation,
and service roles use the real cli-service-process/cli-runtime-service-process
targets. Compiler records retain opaque package ID, source path, profile.test,
features and executable digest. Feature checks establish required-feature
inclusion, not equality of the complete build recipe; exact recipe qualification
remains open. External runner-artifact observations grant no actor authority.

The Native-runner all-target strict profile passed. Actual list-only discovery
preserves all61 exact old mapped selectors with zero differences. Eighteen changed
unit cases each executed successfully with one pass and60 filtered; they include
bounded owned-file fixtures as well as in-memory validation, not memory-only work.
Production Packages::load, actor dispatch, process/service/native qualification
were not executed and cannot inherit those passes. Raw per-case logs and the
selector summary are retained; their full source/process closure still needs a
fresh final seal after subsequent edits.

Root additionally corrected the controlled watchdog test artifact prefix to
cli_watchdog_boundary-, preserved its exact test selector and added explicit
rejection of the old watchdog_boundary- spelling. Two existing unit cases passed.
An actual Cargo no-run build produced one cli-watchdog-boundary test artifact,
profile.test=true, filename cli_watchdog_boundary-a3ff4bb7df0d84aa.exe and SHA-256
8c98f09b31cdb672b07e8c7c33cbdcdbe1521e6ef9a99c70e2cc281ebc76cd17.
The watchdog test body was not executed. Source/artifact observations and filename
admission remain distinct from native containment or authenticated launcher proof.

The user accepts bottom-up implementation and explicit ownership of every chat.
This SoT governs development order, layer contracts and title conventions. The
linked bottom-up plan records detailed gates, clusters and preserved constraints.
It does not assert that all depicted modules or production edges are qualified.

## Naming and responsibility

## Explicit maintenance staging in the isolated Tools assembly

Root adopted maintenance candidate04 from commit
0f446953b7e326d647ab8f3dea7379a7c44027f3 into the owned isolated
tools-integration-5f1010d4 assembly. All declared attachment hashes and all six
replacement preimages matched before eight Rust files were adopted. No live
workspace path or manifest was moved by this checkpoint.

The stage-eval command now requires an explicit request and fresh output path.
It consumes finite required source pins, verifies the same captured bytes before
parsing, and validates the prepared artifact before creating output. Repository
and agents-meta owner labels are declarations, not authenticated identities.
Canonical tree completeness, provider/source authentication, runtime qualification
and release authorization remain false. The existing cooperative clock and
CA-LIFETIME-01 limitations remain; this is not a hard process lifetime guarantee.

Scoped maintenance all-target strict Clippy exited zero. Actual test discovery
listed97 cases; only the four new pure selection parser tests were executed:
4 passed,0 failed,0 ignored,93 filtered. The initial mistyped binary selector was
rejected by Cargo and retained separately; the corrected manifest-selected binary
is humanymous-agent-maintenance. Both actual package subprocess cases remain
hosted-only and unexecuted. Their Command::output buffering/wait limitation is
still open. These observations do not transfer the earlier full-source seal.

Raw logs are retained under the owned private core-consolidation evidence root:
tools-maintenance-candidate04-clippy.log,
tools-maintenance-candidate04-list.log (rejected selector),
tools-maintenance-candidate04-list-corrected.log and
tools-maintenance-candidate04-selection.log. A final source-bound evidence seal
and actual hosted staging qualification remain required before live cutover.

### Candidate04 whole-CLI lint and preserved discovery checkpoint

After adoption, Root ran the actual Windows isolated humanymous-cli Clippy with
--locked --offline --all-targets --all-features --jobs1 and -D warnings. It exited
zero with a5.65s Cargo footer. The independently captured regular-file source
views contain1783 files before and after with zero difference records. The
earlier93 maintenance selectors all remain in actual discovery; the97-case view
adds exactly the four package-selection parser tests and removes none. Discovery
is not execution of the remaining93 cases or either hosted package subprocess.

The owned private core-consolidation directory now retains
tools-candidate04-strict-checkpoint/{source-before.json,source-after.json,
stdout.log,stderr.log,receipt.json}. This binds the current local lint observation,
not an external compiler read closure, authenticated source authority, native
runtime proof or final source archive seal. Earlier sealed epochs remain immutable.

Root assigned M11 a source-only finite staging-request materializer using an
explicit frozen canonical root and owner-reviewed path allowlist. Delivery owns
the hosted request/environment handoff review and a concrete safe lifecycle
backend investigation for the existing root-lint candidate. Its current
Unavailable backend does not complete the required negative compilation gates.
The Model owner must repair reviewed pilot child-error handling and preserve
outer-supervisor limitations. These assignments grant no shared source, manifest,
compiler, native runtime or publication authority beyond existing owned paths.

### CLI package contents and the retained coordinator checkout gate

Actual locked/offline Cargo package --list exposed missing CLI description,
README and package-root legal files. Root added the description, explicit README
and project NOTICE in the isolated assembly, and copied LICENSE byte-for-byte
from its frozen source:11353 bytes, SHA256
28153ab6c3197253563f1ae0932a89a758d2d0f9c667d59da2e41c01c9cbfeb1.
The final list exits zero with322 files and empty stderr. This is a file-list
observation, not a built archive, registry resolution or complete dependency
notice audit. The prior1783-file strict checkpoint predates these source changes.

A literal include/path scan first failed on maintenance_git_coord.rs: its
compile-time include reached the external scripts/agents/git-coord.ps1. Root
replaced only that input binding with an explicit required checkout reader. The
same original regression selector and actual owned Git/PowerShell fixture remain.
It is now ignored by default and REQUIRED in hosted qualification, with explicit
canonical HUMANYMOUS_QUALIFICATION_SOURCE_ROOT and reviewed
HUMANYMOUS_GIT_COORD_SHA256. The frozen source script is8781 bytes, SHA256
4244f1010e49a4e8506f579393a285efe4062ca785c7fd9d09cc2d3e356d154a.
Do not recompute this as an approval of an unrelated mutable script.

The reader refuses ancestor symlinks/reparse points and nonregular/oversized
source, caps its captured read at32KiB plus a growth probe, and verifies the
captured bytes before fixture creation. It is a cooperative trusted-checkout
guard, not race-resistant source authority or a hard I/O deadline. Existing
Command::output lifetime limitations remain. Scoped integration-target strict
Clippy exits zero; actual discovery retains the one original case. No test body,
Git mutation or PowerShell child was executed in this checkpoint.

Final lexical review finds116 literal include_str/include_bytes/path attribute
occurrences, all physically inside the CLI package and in Cargo's list. This is
not macro expansion or a transitive compiler read closure. The original failed
scan and corrected results remain separately retained under core-consolidation
tools-cli-package-*; the new target lint/list logs use tools-git-coord-selected-
source-*. Delivery must add the required ignored case and both input variables
to its workflow candidate. Default ignored status cannot count as qualification.

### Offline training domain and actual CLI composition in the isolated assembly

Root accepted the reviewed Model candidate's bounded offline operation as a
domain API, not a promotion or detection-policy change. All five declared
candidate file hashes matched before copying the four implementation/unit files
into the owned isolated assembly. Core training now exposes offline::fit_offline,
reuses the single private SGD implementation, and removes its temporary non-test
deadcode expectation. The SGD module is private to training. Live Core ownership
and sources remain unchanged by this isolated checkpoint.

The CLI adds an explicit offline-training feature and model-train-offline route.
Its default normal/build dependency tree still excludes Core. The command requires
caller-reviewed aggregate data, strict temporal separation and human cohort
support, and writes only a fresh unsigned model and unsigned receipt. It does
not sign, install, promote, activate or modify inference/scoring. Caller review
and source labels are not authenticated human provenance. The fixed limits and
legacy calibration reset remain as reviewed in the Model plan.

Actual Core offline units pass5/0/0 with160 filtered. An actual full Core library
regression passes165/0/0 with zero filtered, including existing owned temporary
file SGD tests; this is not actual CLI/native process validation. New public API
documentation initially emitted61 warnings, which Root repaired without lint
suppression; Core all-target strict Clippy then passes. CLI offline units pass
2/0/0 with one existing case filtered. Its first strict Clippy found the training
error payload unused; Root fixed Display to report the actual underlying error,
and corrected all-target offline-profile strict Clippy passes.

After making SGD private, Root repeated only the affected5 Core and2 CLI units
with source views:1790 regular files before/after, zero difference records.
The exact argv, UTC start/end, terminal exit codes and separate raw outputs are
retained in core-consolidation/tools-offline-integration-checkpoint. Earlier raw
regression and failed/corrected lint logs remain under tools-offline-*.
The existing SGD/record/standardize/evaluate files matched current live hashes
before integration; no second training kernel was introduced.

Actual CLI accepted/refused process pilots, hostile-I/O failure handling,
Go1.26.3 numeric/CPU/FMA parity, promotion lifecycle and Docker product validation
remain unexecuted or unfinished. Root assigned the owner to repair the reviewed
pilot Drop ordering so child custody transfers before fallible diagnostics.
No outer process-tree/time/output supervisor is implied by pure unit success.
Updated full-role feature recipes, source/archive seals and hosted qualification
remain required before the live Tools cutover.

### Explicit materialization and exact coordinator result admission

Root verified all candidate05 attachment hashes and its three exact isolated
preimages, then adopted four Rust files from fa9f3690c46b6280c69ee16244025cafe67d09ad.
prepare-stage-request requires an independently review-pinned finite allowlist,
explicit frozen root, expected source epoch/kind and fresh request destination.
The same strict selection decoder and raw-pin predicate serve materialization
and staging. Only the reviewed root marker or identical root may bind. Changed
source or legal bytes refuse; no discovery, automatic refresh or normalization
is introduced. Materialization completion is not staging, canonical tree closure,
source/provider authentication or runtime qualification.

The isolated Delivery command git-coord-result LOG reuses the bounded result
reader but requires exactly the original coordinator case, one run header and
summary, one passed and zero failed/ignored/measured/filtered. Duplicated cases,
summaries, extra executed cases and successful empty selection refuse. Cargo exit
status and actual source/binary/host binding remain separate required gates.
Delivery was assigned to add the fixed guard after actual hosted Cargo success.

The new retained private evidence record evidence:root/20261108024914 contains
14 registered attachments. All-target/all-feature locked/offline CLI strict
Clippy exits zero with14.15s footer. Eight pure selection/materializer units pass
with93 filtered; four result parser units pass with123 filtered. Actual discovery
lists101 maintenance cases with all97 prior selectors preserved. Source views
contain1791 files before/after, zero differences. Its5080861-byte source ZIP has
SHA25611cdd17d8e0ade45fcfd5acb6f181cef4bd75f176cf997a3846a0ce5b7079de8;
all1791 regular entry hashes/sizes/paths match the recorded source view, without
duplicates or missing regular entries. Two bounded ordered chunks retain it
without changing attachment limits. No remote upload or compiler read closure
claim is made. Earlier seals remain immutable.

Actual request materialization/staging, existing-output/changed-source negatives,
coordinator Git/PowerShell execution and native actor bodies remain unexecuted.
The coordinator's canonical-root equality needs an actual Windows caller control:
plain github.workspace spelling is not assumed to equal Rust canonical output.
The current workflow supplement is not yet an admitted Windows gate. CA-LIFETIME
outer supervision and full migration requirements remain open.

### Coordinator native path spelling and remaining package integration work

Root repaired the isolated coordinator input contract after the1791-file seal.
An explicit absolute root without traversal components is now accepted in either
ordinary or native canonical spelling. Original selected ancestors are inspected
for symlinks/reparse points BEFORE canonicalization. Only then are the root and
fixed scripts/agents/git-coord.ps1 canonicalized and required to retain that exact
root-relative relation. Existing regular-file, captured-length, cap and reviewed
raw SHA checks remain. The original ignored test selector and fixture assertions
are preserved. This changes path spelling handling, not source authentication.

Scoped maintenance-git-coord strict Clippy exits zero with0.33s footer. No actual
test body, Git/PowerShell child or Windows positive/negative path control ran.
The earlier seal is immutable and does not qualify this changed source. Exact
old/new file hashes and raw lint log remain in the private core-consolidation
tools-git-coord-native-spelling-change.json and matching clippy.log. Hostile path
races, blocking I/O and CA-LIFETIME obligations remain open.

Root also assigned existing Native ABI and Browser owners concrete parallel
source-only consolidation candidates:12 contexts into humanymous-adapters and
three into humanymous-browser. Deliverables are real manifest/composition-root
Rust patches with exact preimages and file/test/caller mappings, not additional
research alone. Each owner writes only its already claimed evidence/plan paths;
Root retains shared source/path/Cargo integration. The existing seven exclusive
adapter export roles, unsafe/visibility custody, loader identities and CEF/Meari
direction remain required. These assignments do not claim either consolidation
implemented or authorize compilation, browser/native execution or publication.

### Browser candidate preimage review and offline process target integration

Root compared all49 Browser candidate d340d7a3 preimages with the isolated source:
49 exact hashes, zero missing/drifted files. It was NOT moved or applied because
the candidate retained Rust implementation under native/*/src outside the
accepted src/<context> convention. The Browser owner must supply an explicit
immutable delta with src/native/bootstrap, src/native/desktop and one shared
scheme source, including all resource/include/caller rewiring. The original
candidate and source-only applicability observations remain preserved.

Root separately admitted the latest Model process-pilot source58932ca3878732b4d3c23874cc41b5fc012242f850af051ab94eb7d53905610d
into the isolated CLI as cli-offline-training-process, required feature
offline-training. Its root explicitly forbids unsafe. Both original test IDs
are required ignored hosted gates; no child/model process was executed locally.
The two test bodies declare nine child invocations: two successful candidate
writes, one existing-output collision, and six refusal tuples. Root updated
expected training error diagnostics to the actual accepted Display format.

The first strict lint rejected a collapsible conditional; Root retained that
failure, repaired it without suppression, and scoped strict Clippy then exited
zero. Actual Cargo --no-run built the integration artifact with profile.test=true,
1431040 bytes, SHA256
72119993119af74803b3143d69dae0ff3a0bdf3789aa1cea31e1ebf9ae98c153.
Actual discovery lists the two original selectors; no test body or child was run.
Fresh metadata now has28 CLI targets: the former27 plus this integration target.
The target's source/manifest hashes and opaque package ID are retained in private
core-consolidation/tools-offline-process-target-compile-receipt.json with raw
lint, compiler JSON and list logs. Source pins there are post-command observations,
not a claimed complete before/after compiler input closure.

Delivery must update its supported feature/required ignored gate and future root
inventory to28; old27-root templates and1791-file source seals remain historical.
The actual admitted outer process-tree/time/output/storage supervisor is still
absent. In-process polling and retained child custody cannot replace it. Go/FMA
parity, native execution, fault injection, cleanup qualification, activation and
product validation remain open; compilation is not a process-pilot pass.

### Browser three-to-one isolated source integration and caller defect

Root adopted the corrected Browser34f0af03 candidate in its isolated assembly:
all49 original preimages and47 destination postimages matched. Forty-seven files
moved once into crates/apps/humanymous-browser; the two nested manifests were
preserved outside the assembly. Rust implementation is under src/native with one
physical shared scheme. Only the isolated workspace changes21 to19; live remains29.

LIVE residual (remeasured 2026-11-09T23:15:00Z tip `4c198f30`): the isolated
`crates/apps/humanymous-browser` consolidation is **not** present in the live
tree. Live browser surface remains `crates/browser/**` (present) plus
`scripts/ci/cef-pilot/**`; `crates/apps/` currently holds `humanymous-cli` only.
Package-census target `humanymous-browser` stays a Root/integration structural
open (plan rank U-HUMANUMOUS-BROWSER-PKG). Isolated assembly ≠ live cutover;
BrowserReady remains false.

The first locked default test refused the stale lock. Root retained this failure
and used offline workspace-only lock resolution. All634 external
name/version/source/checksum tuples remain identical. The isolated lock changes
frombbac0a79c9d82b21f1246fbe2a47b821d9039c8cb293145d5a90b5a1293d64f4
to853c5154e80bff2f640c36c95e1772df00ea758a550a036123a70e9e19f03c90.
This is not full feature/compiler closure or registry verification.

Default Browser32 model tests and all-target strict Clippy pass. Scoped formatting
changed10 files; candidate preimage/postimage records remain historical. Root
added package description/README/NOTICE and exact frozen project LICENSE bytes.
Fresh focused default test/lint observations bind1793 before/after regular source
files with zero differences. Raw receipts and views reside in core-consolidation/
browser-default-consolidation-checkpoint; no engine or native process ran.

Actual locked/offline Windows normal/build dependency trees verify four roles:
default activates neither CEF nor Meari; bootstrap activates CEF without Meari;
native-ui activates Meari without CEF; desktop activates both. These are graph
observations, not native build/export/loader/runtime results. Dual-role negative
compilation and real CEF/UI/a11y/distribution gates remain pending.

Root did NOT adopt the seven caller candidates. Actual source contradicted their
documented sequential-build behavior: main repeated the same package without role
features, snapshots required retired manifests, and protocol argv omitted their
native role features. Browser must supply an explicit repaired candidate against
the frozen current Tools callers, with real sequential role build/preservation,
separate receipts/schema handling, supported features and exact case accounting.
Default32 success cannot close CA-BROWSER-ROLE-CALLER-01. CLI contract replicas and
producer/equality provenance must be explicitly reconciled; no stale pin refresh.

### Adapter resource direction acceptance

Root accepted the finite nine-input direction for the adapter candidate:

| Original input | Accepted destination/action |
| --- | --- |
| adapters/apache/pilot-contract.json | Move original once to qualification/apache/pilot-contract.json in the final adapter package; preserve7599e453 producer/blob10fc878d |
| adapters/apache/upstream-lock.json | Move original once to abi/apache/upstream-lock.json; preservec9bd7525 producer/blobd6a1cabf and SDK build-input binding |
| adapters/dotnet/pilot-contract.json | Move original once to qualification/dotnet/pilot-contract.json; preserve50369722 producer/blobf2e26fe2 |
| Existing nginx DATA/provenance | Preserve exact owned qualification/fixtures/nginx bytes and e3e7830/9fece6de provenance; no SDK dependency on CLI |
| Five frozen Core JSON fixtures | Package-owned immutable DATA replicas from exactc67d07c0 Git producer bytes with independent provenance/equality; no implementation copy |

All14 literal consumers and the real build-input reader must be rewired; external
callers must receive an explicit disposition. The live Core worktree's CRLF bytes
were NOT normalized. Root independently joined the five producer blobs to both
the frozen isolated Core source and existing CLI DATA replicas with raw Git object
hashing: all equal. The detailed raw SHA/size receipt is core-consolidation/
adapter-five-core-fixture-producer-review.json. This resolves the canonical byte
choice, not runtime, native host, package or resource closure qualification.
The owner writes candidates only; Root retains actual source/path/Cargo movement.

### Native candidate review and the exact B1 implementation decision

Root verified all five installation/pair candidate02c456e9 file hashes and nine
current Runtime/Platform source preimages against its isolated assembly: zero
differences. The private original-installer proof and held namespace manufacturer
remain uninhabited/Unsupported. No candidate was integrated or native operation
executed. The source review and primary API references are retained in private
core-consolidation/native-b1-root-critique.json.

After independent X review7e341dcb, Root accepts B1 ONLY as a low-level descriptor-
at-create primitive. This is an explicit amendment of the six-only exception
direction, not a statement that a seventh unsafe function is implemented. The
existing six exceptions remain unchanged. The ONE newly allowed private function
is windows_object::create_file::create_native, compiled only on Windows behind a
default-off windows-file-create feature implying windows-object. No root/module
allow, facade reexport, generic provider, signing or process/Job operation is
authorized. The isolated manifest reserves this feature and explicitly updates
its comment; the live source and manifest remain unchanged.

The safe-facing operation may return only a must-use CreatedFile containing the
actual owned File and preallocated locator/creation obligation with private
fields. Retain that owner and borrow its File; do not provide a lone into_file,
Clone, serde, raw constructor, identity/proof conversion or public admitted-O
marker. Actual private Runtime post-validation failures must retain that owner.
No parent/O/provider/original-clock/Ready authority is implied by path+descriptor.
Namespace admission, original-I, genesis and full production provider remain
Unsupported until their separate manufacturers and actual checks exist.

The seventh function's entire unsafe operation allowance is precisely:
CreateFileW with CREATE_NEW, desired0xc0020000, share0, borrowed valid pinned
windows-permissions native descriptor, noninheritable SECURITY_ATTRIBUTES,
FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT and null template; then one
OwnedHandle::from_raw_handle adoption of that exact successful owned handle,
followed by safe File::from. Capture the API-specific invalid-handle error
immediately. Precompute bounded locator/UTF16/attributes/obligation allocations
before creation; no fallible allocation, logging or unwrap gap may lose a
successfully created owner. No existing-open/truncate/retry/repair/delete/close
fallback or additional native unsafe operation is allowed.

The locator grammar must reject unsupported namespace/device/UNC/ADS/traversal,
embedded NUL and reserved/ambiguous component forms before mutation, without
unjustifiably banning legitimate Unicode. Descriptor allocation provenance and
lifetime must match pinned native storage, never an unrelated wrapper layout.
Absolute CreateFileW is not handle-relative; leaf reparse handling does not prove
ancestor identity. Independent namespace/parent/descriptor/provider policy and
original outer budget belong to the real caller. Peer denial under share0 alone
must not become an ACL proof. The Microsoft CreateFileW/security contracts and
Rust OwnedHandle ownership contract support these API distinctions; the missing
parent authority is also directly visible in the proposed signature.

Native is authorized to author this exact candidate in its already owned evidence
paths only, after this decision is committed. Root retains actual Platform/Cargo
integration; compilation and real NTFS/native fixtures require later allocation.
Required gates include default/feature absence and exact unsafe negative controls,
collision byte/owner preservation, same-held descriptor/type/reparse/ID and
noninheritance, retained post-create refusal, expired caller budget and no fake
namespace admission. Blocking native close/I/O and outer lifetime/storage controls
remain open. B2 process-tree supervisor operations remain UNAPPROVED and require
their own exact proposal/review; B1 is not a blanket unsafe exemption.

Primary references: [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew),
[file security](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights),
and [OwnedHandle](https://doc.rust-lang.org/std/os/windows/io/struct.OwnedHandle.html).

### CEF caller repair adoption and remaining compiler-artifact binding

Root verified and adopted all seven d08dc778 exact current caller preimages and
postimages into the isolated CLI. Supported CEF-pilot all-target strict Clippy
passes. Three new exact regressions each pass1/0/0 with16 filtered: two pure safe-
diagnostic cases and one synthetic owned byte-file copy case. Root replaced the
new copy test's silent recursive Drop cleanup with explicit removal of only its
three owned files and directory, asserted before successful return. No real DLL,
SDK, browser or process was executed. Exact selected runs bind1793 before/after
source files with zero differences in core-consolidation/
cef-caller-three-regressions-checkpoint.

The source now builds/preserves roles sequentially and exposes separate v2 role
receipts. CA-BROWSER-ROLE-CALLER-01 nevertheless remains OPEN: retain_role still
derives the library path from target_directory/debug rather than joining the
actual selected compiler-artifact and build-finished ledger. Successful Cargo
exit plus hash equality cannot qualify a guessed/stale output path. Browser must
bind exact opaque package ID, same-source manifest/library source/crate types,
role features/profile, actual filename and unique successful artifact before
preservation. Contract producer/equality refresh and external v1 consumer migration
also remain pending. The old immutable candidates/seals are not retroactively
qualified by these new observations.

### B1 isolated implementation and CEF artifact-selector component evidence

The scoped component summary is [[evidence:root/20261108034133]]. It preserves
the distinction between actual isolated source and the unchanged live graph.
Root admitted the exact3acfa668 CEF delta after seven preimage/postimage checks;
its supported all-target strict lint passes. Actual compiler-artifact filenames,
opaque metadata identities and exact role features now feed immediate verified
preservation instead of a guessed global debug path. Cached fresh=true Browser
artifacts remain explicitly unsupported by this profile. Four new pure metadata/
artifact/privacy cases and the retained synthetic byte-copy case each pass1/0/0
with20 filtered, bound to1793 before/after files with zero differences. Real native
role build-to-DLL, PE/load, contract producer/replica and v2 consumer gates remain
open; the component source repair is not whole CEF qualification.

Root then integrated B1 candidate04110973 after all six Platform preimages and
three candidate file hashes matched. No live Platform edit occurred. The existing
six function-local unsafe scopes remain unchanged; the only new scope is the
already accepted create_file::create_native with its exact two operations. The
safe owner retains File plus creation obligation and exposes borrowing only.
The first feature-enabled strict lint rejected err().expect on a standard File
result; Root retained it and changed only that fixture expression to expect_err.
Corrected all-target windows-file-create strict lint passes with0.25s footer.

The two actual locator grammar tests pass with8 filtered; they perform no native
creation. Four native fixtures remain required ignored/unrun. Root added a positive
no-run external borrow API example alongside the private/no-escape compile-fail
examples, and conditional default/query-only absence examples. Fresh source-bound
documentation matrix: default one module-absence negative; queries one retained
pure wire-API positive plus two negatives (one new creation absence, one retained
observation privacy); creation one positive no-run plus two compile-fail examples.
No example invokes a native query. The matrix binds1795 before/after source files
with zero differences. Exact unsafe insertion/linkage controls, actual NTFS/DACL/
share/collision/retention/original-budget and provider/Ready qualification remain
separate unpassed gates, not implied by Rustdoc success.

### B2 and bounded qualification capture review direction, not acceptance

Root reviewed plan20261108043000 and X review902abd95. B2's proposed minimum is
now a fixed admitted Windows x64 Rust console helper with explicit DETACHED_PROCESS,
initialized startup fields and no inherited stdio; bInheritHandles=false alone
did not specify console attachment. The ten proposed native scopes remain
UNAPPROVED. Before any source authorization they need stable aligned attribute
storage AND a stable Job-handle array through deletion, exact initialization/
cleanup states, bounded mutable argv/environment/cwd, immediate independent
process/thread adoption and retained same-Job failure ownership. Real console-
attached/redirected-parent and Job/nesting/owner-loss fixtures remain required.
Broker/SCM/WMI trees and original InvocationOwner manufacture are not supplied.

B2-P's fixed-helper direction is defensible for qualification only: the parent
owns the original Job/deadlines and admits the exact helper artifact; safe Rust
helper capture owns actual Cargo/reader handles and bounded output before writes.
Success needs real child exit/joins plus independent parent helper signal/Job0.
Killed/panicked helpers cannot attest joined Rust workers or a successful run.
Reports remain DATA and cannot mint Runtime completion or NativeProof. No unlimited
raw tee, post-hoc byte-cap claim or Cargo target/temp storage bound inferred from
memory buffers/time limits is accepted. Actual outer supervision/storage control
and the full capture implementation remain absent; no B2/B2-P grant follows.

Root assigned Delivery a separate LOCAL COMPILER OBSERVATION source candidate for
actual B1 baseline/remove-allow/safe-sibling compiler diagnostics on an explicit
owned disposable source copy. It must reuse real diagnostic/capture machinery,
retain source mutation/restoration and raw terminal evidence, and keep hosted/
tree/runtime/full-gate claims false. Such bounded local compiler-unit observations
are not a substitute for final hosted unsafe/linkage/lifetime gates. No execution
or shared source/Cargo grant was delegated to Delivery.

### Pending adapter qualification interfaces

Root supplied the private Python WSGI controller's owning artifact expectation:
same-source workspace metadata for humanymous-adapters at its accepted manifest,
test target python_wsgi_server/src tests/python/wsgi_server.rs, test/bin kind,
profile.test=true and one actual executable. Its explicit no-default-features
qualification-python-host closure must be verified in real merged metadata, not
guessed from opaque URI text or trusted as a NativeProof. Module/Authority copies
need their own joins; this test-target expectation does not qualify them.

The header source-binding migration may prepare a v2 profile candidate changing
ONLY schema, profile identity and the relocated owningVerifier path. All compiler,
image,4600-byte header/hash, AST, budget, success and security pins stay unchanged;
old v1 bytes/history remain preserved. Root/Delivery must admit the actual v2
consumer/path/provenance transition, and a pinned hosted cbindgen run must prove
unchanged R3 header bytes. Candidate metadata direction does not refresh active
Root profile bytes, authorize dispatch or establish header/dynamic ABI qualification.

### Public package family redesign: accepted baseline v0

The user requests a small public family anchored by humanymous,
humanymous-core and humanymous-cli, with no permanently private implementation
packages. This supersedes treating every current adapter/domain crate as a
required final package. Internal modules and fields still need restricted Rust
visibility; public package status never makes every implementation API public.

The user explicitly confirmed this eight-public-package baseline on 2026-11-08
with "기준 설계 확정". The design approval gate is satisfied. Root now coordinates
package/path consolidation and subsequent branch synchronization through the
slice controls below; approval does not authorize concurrent uncoordinated moves.
The earlier fast-forward of codex/rust to9586f7e4 and its CI remain historical
source-bound observations. Main integration still requires the final migration
gates; publication remains unauthorized.

The initial workspace census found41 packages, all then publish=false,
22 binary targets and10 cdylib-bearing packages. These are not41 deployed
products. The current facade's declared normal/build local dependency closure,
including optional/target declarations, spans15 packages. A facade re-export
cannot make unpublished path-only dependencies registry-ready. Do not solve this
by flipping41 publish flags. Publication remains separately unauthorized.

The accepted baseline is EIGHT intentionally public packages. Six is a
more aggressive alternative with greater native/WASM/SDK feature coupling; three
would erase useful safety and platform boundaries. Neither a smaller count nor
faster builds is established without the required measurements and role audit.

| Target package | Current package responsibilities absorbed | Current count |
| --- | --- | --- |
| humanymous | Curated SDK facade and supported build-profile API | 1 |
| humanymous-core | signals, behavior, model, scoring, integrity, challenge, watermark as contextual modules | 7 |
| humanymous-runtime | runtime, authority, audit, capture, network, safe native-security policy | 6 |
| humanymous-platform | approved windows-object-bridge and reusable process/test support, with explicit testing capability | 2 |
| humanymous-collector | Browser/WASM collection and its target-specific dependency graph | 1 |
| humanymous-adapters | Apache safe/native, .NET safe/export, framework, Go, nginx, Node, Python, Ruby, native-abi safe/export | 12 |
| humanymous-cli | CLI/native-cli, attacker/defender, maintenance, Delivery, Pages, lab modules; standalone CEF pilot, Windows native runner, docs review and local parity qualification tools | 13 |
| humanymous-browser | Browser model, CEF bootstrap and desktop roles | 3 |

The complete maintained-package mapping covers45 initial packages:41 workspace members plus four standalone tools. Every survivor needs a deliberate public
API or application/distribution purpose and registry-compatible dependency plan;
there are no hidden permanent helper packages. Temporary publication-disabled
flags remain release guards during design/verification. A necessary additional
public loader/ABI package requires an explained design amendment, not an ad-hoc
private crate or weakened unsafe policy.

Accepted context parents are crates/sdk for facade/core/runtime,
crates/integrations for platform/collector/adapters, and crates/apps for CLI/browser.
Every manifest-bearing leaf directory matches its branded package name. Within
each package use src/<context>/... with standard Cargo targets. This is the
project convention, not a Cargo-mandated directory naming rule. Rust identifiers,
installed executable names, host init/export symbols and staged artifacts remain
separate contracts: humanymous-cli may install the humanymous command.

#### Required acceptance conditions

1. Keep core safe and browser-independent; preserve its forbid(unsafe_code)
   boundary. Preserve the approved platform/export unsafe scopes explicitly.
   Do not broaden exceptions or move unsafe code into core for a count target.
2. Audit every pub(crate) constructor/custody field during merging. Convert to
   private or context-restricted access so newly sibling modules cannot mint
   authority, native proof, handles, Ready or ownership from caller data.
   Public testing features are consumer-selectable build options, never trusted
   capabilities; no testing feature may enable a proof/readiness bypass.
3. One Cargo package has one library target. Adapters and browser helper library
   roles therefore need exact separate build profiles/target directories,
   symbols, staging and loader proof. No universal all-features host product is
   admitted. If role compatibility fails, amend the public package split first.
4. Preserve WASM versus native/Tokio/SDK dependency separation, directed package
   dependencies and one owning implementation. No source copies or path includes
   reaching outside a published package substitute for consolidation.
5. Curate the public API. Current whole-leaf facade exports include lab probe,
   scenario and qualification machinery; do not automatically turn all such
   internals into permanent SDK compatibility commitments.
6. Public release graphs must model Cargo's normal/build/optional/target and
   development-edge publication rules accurately. Versionless dev edges and
   versioned dev edges differ; an over-broad current graph check is a research
   finding, not authority to bypass release verification.
7. Browser's pinned Git-only upstream dependencies need an actual public registry
   fallback or explicitly accepted public distribution strategy. No registry
   availability or namespace ownership is inferred from source visibility.
8. Fewer Cargo packages do not mean all service roles become one process or all
   fixture binaries become installed products. Preserve role identity, witness
   independence, artifact allowlists, exact native symbols and signed bindings.
   Explicitly declare installation targets and required features; keep fixture
   and pilot targets outside the default installed command set.

#### Migration and chat control after confirmation

##### Core slice preparation and atomic boundary

Execution checkpoint: the seven context source trees have now moved into the
accepted core destination. The initial phrase "no relocation" below describes
the preserved preparation snapshot, not current implementation status. Workspace
membership is35 after replacing seven packages with one. Exact scoped evidence
is [[evidence:root/20261107202053]]:162 tests pass, strict Clippy and collector
WASM checking pass, and six same-crate forbidden accesses fail as intended with a
successful control. Core and consumer source integration is committed at
c67d07c0114bd04793410f82f7182de7bfa6df2c. Affected consumer/workspace and clean
package qualification remain pending; none of these scoped results establishes
full migration qualification.

The first slice absorbs signals, behavior, model, scoring, integrity, challenge
and watermark into crates/sdk/humanymous-core/src/<context>. The initial
read-only inventory found142 files across those seven package trees; this is
not a source-closure or test count. No relocation has occurred at this checkpoint.
Model and watermark owners must return exact dirty-path/hash and live-lease
handoffs before their trees are frozen. Root owns the remaining shared engine
integration and requests any newly discovered ownership seam before edits.

The initial tracked-file map is retained privately at
.spec.local/root/evidence/20261108054000-core-consolidation/file-map.before.json
(SHA256 3db1499f1205d69fee9c1172e50e5b109a3160355e5b2371569f966d49997824).
It records133 source/test relocation candidates and seven manifests to merge.
Two entries need explicit treatment: the integrity canonical-performance example
must remain an opt-in example target with a context-specific name, and the
watermark integration note must become historical handoff documentation rather
than an implementation module. Re-capture the final frozen map after owner
handoffs; this preparation map alone does not establish source stability.

The core slice must update both ordinary imports and Serde deserialize_with
path strings. Existing crate:: paths must become context-correct paths rather
than accidentally binding another context's root modules. Restrict each former
pub(crate) helper to its owning context where cross-context access is unnecessary;
preserve pub(super) boundaries. Review scoring rule helpers and watermark frame
budget/candidate helpers explicitly. No scoring predicate or numerical policy
change is part of the migration.

Move each frozen test corpus with its owning context. Preserve relative Unicode
table and fixture includes; redesign the signals registry test's manifest-relative
lookup against the new package root. Keep integration targets uniquely named by
context and preserve frozen oracle bytes. Update downstream consumers directly
to humanymous_core::<context>; do not retain seven compatibility helper packages
or source-copy shims. The atomic checkpoint includes workspace/lock consumers,
CI selectors, package/source inventory assumptions and current public docs.

Admission requires source inventories before and after relocation, an explicit
old-to-new file map, unchanged fixture digests, scoped unit/integration and
visibility-negative tests, all affected consumer type checks and strict lint,
and clean extracted-package consumer verification. Record unavailable Cross-OS
or actual product gates as pending. One local passing target cannot qualify the
whole relocated workspace or replace native/browser/Docker qualification.

Root owns the common workspace/lock/toolchain, final41-to8 path/module/API matrix
and atomic commits. Current domain owners retain responsibility for their source
and tests inside the destination modules; a new package is not a shared writer
lane. Freeze an exact path/hash handoff before Root moves a group. Pause writers
only on that group, return or explicitly retain its live target/process leases,
and never relocate an active compiler/CEF/Docker/preview input tree.

##### Platform slice accepted implementation map

Execution checkpoint: the two contexts have moved to the destination below and
the graph resolves34 members. [[evidence:root/20261107205600]] records41 pure
testing cases,162 core revalidation cases, explicit feature/API/compiler-negative
checks and successful default-library package verification. Source integration
is not yet the full consumer, Cross-OS or native/product qualification gate.

The next lower-layer slice absorbs test-support and windows-object-bridge into
crates/integrations/humanymous-platform. Its two contextual API modules are
testing and windows_object, without root-level forwarding exports. Default
features are empty. The testing feature enables optional serde/serde_json and
the testing module; windows-object enables optional Windows dependencies only
on Windows, exposing the bridge only under both the feature and OS cfg. Neither
feature implies the other or establishes native/provider authority.

Keep the package unsafe lint at deny and the testing module at forbid. Preserve
exactly the six existing function-local bridge exceptions inside windows_object;
no new wrapper, unsafe operation, root allow or workspace-lint weakening is
authorized by consolidation. Observation fields remain private to the bridge,
including against the newly sibling testing module. Preserve process Worker
visibility inside testing::process and one owning child/cancellation state.

Core consumes platform/testing only as a development dependency. Existing tool
consumers that normally depend on test-support explicitly select testing in the
same dependency category; do not silently convert tools into production proof
providers. Native-security remains a safe runtime context and selects platform's
Windows feature only in its Windows-target normal dependency. Update exact
harness names/selectors, fixture grants, source custody readers, examples,
manifests, locks and consumers atomically. No wildcard admission or permanent
old-name dependency alias substitutes for the new interface.

Do not begin graph/path movement while the allocated native source-guard run
uses these inputs. Freeze exact hashes and return its target/process lease first.
Preserve every old source receipt. Validate default feature dependency absence,
testing-only and Windows-only roles, legitimate imports plus sibling-forgery
compiler negatives, and target-appropriate consumers on the new graph.

The workspace-member milestones are41 initially,35 after core,34 after platform,
29 after runtime,21 after tools,10 after adapters and8 after browser. Relocating
the facade and collector changes paths without reducing this count. These are
planned structural counts, not functional completion or performance claims.

The complete maintained-package totals in the original sequence are45 initially,39 after core,38 after platform,33 after runtime,21 after tools,10 after adapters and8 after browser. Four standalone packages under scripts/ci/{cef-pilot,windows-native-runner,docs-review,local-parity} retain isolated workspaces in the live tree. All four join the CLI qualification responsibility at the tools stage; they are not permanent private helpers. The historical post-Platform census was39 Cargo manifests: one virtual root,34 main-workspace members and four standalone packages. After Runtime integration, the live census is34 manifests: one virtual root,29 workspace members and four standalone tools. The later isolated Tools-plus-Browser assembly has19 members; that prototype is not the live graph. Historical workspace-only counts remain valid within their original scope.

Cargo package IDs are opaque join keys. The observed new core/platform IDs end
in #0.1.0 because their leaf directory matches their package name, while older
paths produced a name/version fragment. Never infer package ownership from
substring or suffix grammar. Native helper/role accounting must resolve the
artifact's exact package_id through the same-source metadata workspace-member
map, checking expected package name, manifest role, target and kind. Registry or
unrelated path packages with the same name cannot obtain a helper waiver. The
first platform checkpoint exposed this consumer defect; its local boundary
tests do not qualify native harness accounting until the correction is validated.

Move safe engine first, then runtime/platform contracts, developer tools, adapters
by qualified role, and browser last. Each slice updates imports, manifests,
fixtures, locks, CLI/workflow selectors, source inventories, packaging recipes,
licenses and public docs together. Preserve original historical evidence. Run
scoped unit/type/visibility/negative-feature tests, clean extracted-package
consumer checks, Cross-OS and actual native/browser/Docker gates as applicable.
Benchmark clean/incremental duration and memory rather than infer improvement.

Only after design confirmation does Root consolidate/synchronize work branches
under the Git mutex. In-flight validation sources stay immutable; each new
candidate gets an explicit source and its own receipt. No broad force-push,
foreign uncommitted staging, or premature main merge is part of this draft.

Primary comparisons: [Meari workspace at1482b746](https://github.com/modootoday/meari/blob/1482b746ebc0d867f25d17d01c48c12df888ca6c/Cargo.toml)
and [Specfold workspace at5333fd17](https://github.com/modootoday/specfold/blob/5333fd17d77b5f22992fce8da1a04729bcacd910/Cargo.toml).
Meari has13 members including demo/xtask publication exclusions; Specfold has2
packages and deliberately distinct directory/package/command identities. Their
useful naming patterns do not override the user's no-private-package decision.
See [Cargo publication dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#local-paths-in-published-crates),
[Cargo targets](https://doc.rust-lang.org/cargo/reference/cargo-targets.html#library)
and [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html#feature-unification).

### Interim adapter package taxonomy

The following table governs the current incremental naming transition only.
Upon confirmation of the public family redesign above, its many separate adapter
package targets are superseded by the accepted package/module matrix. It must
not be interpreted as a second competing final architecture.

In response to the user's naming clarification, root accepts category-first
`humanymous-adapter-<context>` as the target Rust package convention. The current
suffix-style packages are valid Cargo names, but do not express this project's
chosen family grouping. This is a migration decision, NOT a claim that the live
workspace has already been renamed.

The user's subsequent clarification fixes the PUBLIC consumer identity as
humanymous across languages. The adapter-prefixed names below are INTERNAL
implementation packages; they are not separate public imports/products.
The public Rust facade and host/package/artifact contracts are governed by
[[sot:root/adapter-artifact-abi]]. Existing host-specific names are transitional
until that coordinated migration, not permanent compatibility exceptions.

| Current package | Target package |
| --- | --- |
| humanymous-apache-adapter | humanymous-adapter-apache |
| humanymous-apache-native | humanymous-adapter-apache-native |
| humanymous-dotnet-adapter | humanymous-adapter-dotnet |
| humanymous-dotnet-adapter-export | humanymous-adapter-dotnet-export |
| humanymous-framework-adapter | humanymous-adapter-framework |
| humanymous-go-adapter | humanymous-adapter-go |
| humanymous-nginx-adapter | humanymous-adapter-nginx |
| humanymous-node-adapter | humanymous-adapter-node |
| humanymous-python-adapter | humanymous-adapter-python |
| humanymous-ruby-adapter | humanymous-adapter-ruby |

Default Rust library identifiers follow Cargo's hyphen-to-underscore conversion,
for example `humanymous_adapter_node`. Explicit host-facing library/module/ABI
names such as Python/Ruby imports or native DLL/module names require a separate
mapped contract; renaming the Cargo package alone must not silently break them.
Shared native ABI/security providers retain their own bounded-context identity;
they are not renamed as host adapters merely because adapters consume them.

Root coordinates one source/graph migration after active source-bound runs settle:
package/dependency keys, Rust imports, root and standalone locks, commands/workflow
policy, artifact/package recipes, current docs and owner path claims must agree.
Context-grouped crate paths are assessed with that change; no directory move or
foreign write permission follows from this naming decision alone. Every actual
crate retains Cargo.toml and standard src/tests layout. Existing evidence commands,
raw payloads, hashes and original source identities remain historical facts.

Owners continue current names until the coordinated migration; independent partial
renames would break shared resolution. Verify the new graph, selected adapter
units/build/lints and affected real host artifact imports before promoting it.
No alias, publication, OIDC binding or scoring/security change is inferred.

Cargo specifies name syntax and inferred target names, not the position of the
word adapter: [manifest name](https://doc.rust-lang.org/cargo/reference/manifest.html#the-name-field)
and [library targets](https://doc.rust-lang.org/cargo/reference/cargo-targets.html#library).

### Chat responsibility titles

Every project chat uses exactly `Humanymous · {L0|L1|L2|L3|L4|L5|X} · {English responsibility}`.
X denotes cross-cutting integration/governance/measurement, not a runtime layer.
A title identifies the primary role; modules may span adjacent layers. Stable chat
IDs, existing path claims and source permissions survive title changes. Titles
are not filesystem write grants. No new crate or source reorganization is implied.

| Layer | Responsibility and promotion gate |
| --- | --- |
| L0 | Accepted schemas, invariants, source compatibility and provider/consumer contracts |
| L1 | Pure functions and bounded state: scoped units, negatives, fmt/check/strict Clippy |
| L2 | Actual OS/file/process/socket/FFI provider tests, resource ownership and failure evidence |
| L3 | Authenticated application services, recovery/session/ACK/lifecycle composition and narrow real integration |
| L4 | Host adapters, CLI and browser consumers: actual supported host or GUI pilots |
| L5 | Docker clean-room product/adversarial, cross-OS/artifact and public documentation qualification; ENVIRONMENTS × clean-room matrix must reach `pass_product`; host/loopback and Desktop component pilots ≠ product pass |
| X | Shared graph, independent review, performance and Rust developer tooling across all layers |

## Exact23-chat registry

| Canonical app title | Stable chat ID | Exclusive responsibility |
| --- | --- | --- |
| Humanymous · X · Integration and Shared Core | 01a1b25e-8e4c-7a70-b7b7-f51a66c58514 | Own shared Cargo/lock/toolchain, signals/Integrity/Pass and frozen scoring seams; coordinate layer gates and final main integration. |
| Humanymous · L2 · Native Security and Process Ownership | 01a1b30d-439d-7030-8e38-789bc0b70f6a | Complete typed binding, bounded Windows bridge and one shared capture/direct-pipe owner; actual native boundary tests before higher consumers. |
| Humanymous · L2 · Audit Storage and Recovery | 01a1b35f-d1a1-7553-a0ed-65d09b9042a7 | Own canonical/Merkle/frame kernels, actual WAL/source/FD/capacity proof and typed recovery; no premature production authority. |
| Humanymous · L3 · Authority and Authenticated IPC | 01a1b30d-454e-7a50-9ab1-48358dbd0ff1 | Own peer authentication, approval/replay/expiry and IPC; consume native/audit primitives and fix encoded-secret ownership. |
| Humanymous · L3 · Runtime Gate and Service Lifecycle | 01a1b35f-cf83-74f2-aad1-34b3aee60cda | Compose qualified services, session/RIT/ACK/audit-before-effect, temporal observation owners and Pass handler; no duplicate scoring. |
| Humanymous · L4 · CLI and Service Host | 01a1b2f5-e927-7a03-9d47-9d1084d14c53 | Consume shared native ownership; actual watchdog, installation and service pilots. Do not fork process primitives. |
| Humanymous · L4 · Meari and CEF Browser | 01a1b35f-d3e9-7042-91a4-10c910a15515 | Pure navigation/tab/controller state first, CEF boundary next, then real navigation/keyboard/IME/AT pilots and bounded cleanup. |
| Humanymous · L5 · Product Isolation and Docker E2E | 01a1b30d-4736-7281-a54f-5cb3a5fa4fe4 | Own strict typed safe outcomes, Compose topology and actual product e2e; lower boundary tests before full composition. |
| Humanymous · L5 · CI and Distribution Validation | 01a1b2da-7d8a-73f2-9bb2-78bde5ae33f9 | Own scoped runners, delivery helper, actual package/image contents and OIDC environment; no publication or release tags. |
| Humanymous · L4 · Node Python Ruby Adapters | 01a1b2da-d1e9-7a22-9052-9a90a8cba54f | One shared framework consumer contract, then actual Node/Python/Ruby ABI/server/GC/GVL pilots using qualified lower providers. |
| Humanymous · L4 · nginx Adapter | 01a1b2f5-ea98-7023-b7af-ad527b820084 | Own nginx source/contract and actual supported host tuple, preserving exact proof and missing profiles. |
| Humanymous · L4 · Apache Adapter | 01a1b4e3-b0f1-7320-81a8-13e89d1d0dff | Own Apache native adapter and three-MPM integration; requalify affected lower contracts and cleanup. |
| Humanymous · L4 · Go HTTP Adapter | 01a1b4e3-b4a2-7690-9057-24b06d04b652 | Rust-owned Go-origin HTTP compatibility; retain bounded Go8 and finish approved framework tuples, no new Go core. |
| Humanymous · L4 · ASP.NET Core Adapter | 01a1b4e3-b687-7822-88c3-20d053f7d8fd | Consume shared native/ABI/Authority contracts then actual Kestrel/GC/AOT/package; exactly three approved C# glue files. |
| Humanymous · L2 · Native ABI and C Cpp Interop | 01a1b4e3-b2b7-71d3-bf3b-66a851cb7cf4 | Pure ABI handles/buffers first, export/header/compiler/dynamic-load/allocator boundary proof next; keep unsafe exception narrow. |
| Humanymous · L2 · Network Observation and TLS HTTP2 | 01a1b4e3-b852-7d21-90d9-4f00bebb5420 | Pure MAD/rate/correlation/traffic modules then actual capture epochs; no fake fleet readiness or runtime lifecycle duplication. |
| Humanymous · L1 · Watermark and Resource Codecs | 01a1b63c-3b93-7371-b055-9fc2cec587b8 | Pure bounded payload/codecs and standards validation first, then real carrier/file/HTTP/product pilots. |
| Humanymous · L1 · Model Training and Calibration Kernels | 01a1b63c-d8c7-76c1-bc35-baf9d6cfe88c | Pure bounded record/RNG/kernel/evaluation first, actual file/process lab next; no production activation or frozen-threshold changes. |
| Humanymous · L5 · Wargame and Report Validation | 01a1b2f5-ec55-7c91-863d-f539c70417be | Pure legacy report/renderer/CLI, strict catalog contracts then actual generic26 evaluation; preserve unsupported denominators. |
| Humanymous · X · Performance and Build Optimization | 01a1b645-0e76-75b0-b509-fd8e7719fc51 | Measure the touched layer, bound preparation overhead and research cache policy; no production source writes without an exact handoff. |
| Humanymous · X · Conventions and Architecture Audit | 01a1b645-0bdc-7a53-b759-57c1eb998336 | Independent risk-prioritized layer/contract audit, batch nonblocking review, no duplicate source edits or fabricated qualification. |
| Humanymous · X · Developer Tooling and Bounded Preparation | 01a1b34e-f9e9-77d3-b883-0cc4d76763a4 | Own Rust tooling, bounded selected-input preparation, claims/title/role registry and concise rules; preserve global Git mutex and existing compatibility mode. |
| Humanymous · L5 · Pages and Public Draft v0 | 01a1b2da-2656-7a23-a60b-08a681b23117 | Consume actual source-bound layer receipts, publish maturity limits, batch render/AT checks at public-input milestones. |

All23 app rename operations succeeded, and a fresh live inventory matched all23
exact titles with zero mismatches. The JSON operation/observation proof is attached
to evidence:root/20261106194410 as bottom-up-chat-roles.json. M11 owns the projection into THREADS/LANES and
concise rules; root owns this architecture and shared graph. The projection must
replace stale read-only-only descriptions for implemented watermark/model/network
slices while preserving actual path claims, temporary loans and unqualified gates.

## Applied dependency structure

The following is an implementation/consumption relationship diagram, not a
literal complete Cargo dependency graph or proof of completion. Solid arrows
mean lower-provider to upper-consumer; dashed arrows mean governance/evidence.
Independent columns proceed in parallel, with incremental vertical integration.

```mermaid
flowchart BT
  subgraph L0["L0 · Accepted contracts"]
    Contract["Schemas · invariants · typed ownership · finite limits"]
  end
  subgraph L1["L1 · Pure modules and unit evidence"]
    Core["Shared core: signals · Integrity · Pass · frozen Engine"]
    Model["Model kernels"]
    Watermark["Resource codecs"]
    History["MAD · rate · correlation · traffic state"]
    ABIValue["ABI handles and buffers"]
    UIState["Browser controller and navigation state"]
  end
  subgraph L2["L2 · Actual boundary providers"]
    Native["Native security · process and pipe ownership"]
    Audit["Audit WAL · native inspection · recovery inputs"]
    Capture["TLS/H2 capture and connection epoch"]
    ABI["Native ABI exports"]
    CEF["CEF host boundary"]
  end
  subgraph L3["L3 · Service composition"]
    Authority["Authority · authenticated IPC"]
    Runtime["Runtime Gate · sessions · audit-before-effect"]
  end
  subgraph L4["L4 · Host consumers"]
    Framework["Node · Python · Ruby"]
    Servers["nginx · Apache"]
    Go["Go-origin HTTP adapter"]
    Dotnet["ASP.NET Core"]
    CLI["CLI · service host"]
    Browser["Meari · CEF browser"]
  end
  subgraph L5["L5 · Product qualification and delivery"]
    Lab["Compose isolation · real product e2e"]
    Wargame["Adversarial catalog · report validation"]
    Delivery["Cross-OS CI · native tar/image/package contents"]
    Pages["Pages · public Draft v0"]
  end
  subgraph X["X · Cross-cutting owners"]
    Root["Integration · shared Cargo/lock/toolchain"]
    Quality["Conventions · architecture audit"]
    Performance["Performance · bounded preparation"]
    Tooling["Rust tooling · ownership and coordination"]
  end
  Contract --> Core & Model & Watermark & History & ABIValue & UIState
  Model --> Core
  Core --> Audit & Capture & Authority & Runtime
  History --> Capture & Runtime
  ABIValue --> ABI
  UIState --> CEF
  Native --> Audit & Authority & CLI & Dotnet
  Audit --> Authority & Runtime
  Capture --> Runtime
  Authority --> Runtime & Framework & Servers & Dotnet
  ABI --> Dotnet & Framework
  Runtime --> Go & CLI
  CEF --> Browser
  Framework & Servers & Go & Dotnet & CLI & Browser --> Lab
  Lab --> Wargame & Delivery
  Delivery --> Pages
  Root -. graph and integration .-> Contract
  Quality -. independent review .-> Authority
  Performance -. scoped measurement .-> Core
  Tooling -. claims and execution leases .-> Native
  Wargame -. source-bound evidence .-> Pages
```

Watermark/model real resource and file/process integration require their own L2
pilots before application adoption. Browser-to-protected-product traffic and
external witness/secret stores require the separate owning actual contracts;
no missing production capability is filled by an arrow in this diagram.

## Promotion and operating rules

1. Define acceptance contracts before code, then implement and verify bottom-up
   within a cluster. Do not wait for every unrelated low-level package globally.
2. Unit evidence cannot promote a mock, another OS, native ownership or full
   product. Consumers may prepare code/tests against a frozen typed API while
   actual production admission stays closed until provider gates pass.
3. Preserve first failures and source/target/features/test denominators. A routine
   reversible own-scope correction is not a request for new human approval.
4. Run fmt first and bounded relevant preparation. Separate source-lane ownership,
   compiler-target lease and readonly proof recording; return targets at terminal.
5. Keep one source writer per claimed path, one owner for shared security
   primitives and serial attributed Git operations. Root alone changes the common
   graph; M11 alone updates its registry projection.
6. Rust remains the implementation language, with exactly the existing approved
   C# and unsafe exceptions. Detection freeze, fail-closed, a11y and defense-only
   constraints and the full final main integration gate remain in force.

Research supports bottom-up incremental integration, narrow actual boundary tests
and a testing pyramid, without a fixed unit/integration/e2e percentage. References
and measured preparation bottlenecks are in the linked plans. Mandatory product
and real native tests are retained, not replaced with more unit counts.

## Continuous responsibility rotation

On 2026-11-08 (Asia/Seoul), the developer tooling chat retained its coordination
obligations and accepted bounded selected-input preparation implementation. Its
previous title was `Humanymous · X · Developer Tooling and Coordination`; the new
title in the responsibility table was applied and independently verified in the
live inventory. Other owners' incomplete gates remain assigned, rather than
being treated as exhausted merely because their last chat turn ended.

Root monitors source checkpoints, terminal execution receipts and remaining
acceptance gates across all project chats. An idle chat, a completed assistant
turn or an exhausted local task is not proof that its responsibility is complete.

Each owner reports a compact handover when its current slice reaches a terminal
state: exact source commit, implemented scope, executed and missing gates, live
process handles, retained resource reservations, remaining dependencies and owned
paths. Preserve failed and deferred gates in the original responsibility record.

Root then selects the lowest ready unmet dependency in an independent cluster.
Prefer an actual implementation or boundary-validation task that unlocks blocked
consumers; avoid inventing documentation or repeated audit work merely to keep a
chat active. A blocked upper-layer owner may take a disjoint lower-layer slice,
but cannot overwrite its provider or silently assume provider ownership.

A reassignment records the old responsibility disposition, successor or retained
follow-up owner, new acceptance criteria, exact paths, dependency contracts and
resource limits. The old writer releases or explicitly narrows its claim before
the new writer claims paths. Running processes and target leases require explicit
handover or terminal cleanup; chat rotation never authorizes foreign termination.
Shared Cargo, lockfile, toolchain and security decisions remain root-owned.

After the new responsibility is accepted and its ownership is established, root
updates the live title using `Humanymous · {L0|L1|L2|L3|L4|L5|X} · {English responsibility}`.
M11 updates the canonical responsibility registry with the same chat ID and
retains dated role history, contracts and source-bound evidence. Root verifies
the live title against the registry. Renaming is neither a write grant nor a
completion claim. No rename is needed when the next slice retains the same role.

Repeat this cycle after meaningful source/test milestones and terminal failures,
using bounded progress snapshots rather than constant polling. Concurrency follows
actual compiler/process/resource admission, not the number of active chat turns.
If no independent task is ready, retain an explicit dependency wait instead of
creating duplicate work. Full migration completion still requires the original
integration, product, documentation and post-main verification gates.

## Adaptive lightweight validation concurrency

The user requested higher concurrency on 2026-11-08 (Asia/Seoul). Root measured
32 logical processors, CPU samples15/13/23 percent,32.69 GiB physical available
of63.34 GiB, commit82 percent and no live Cargo/rustc process. The previous
four-owner lightweight ceiling is superseded by SIX independent admitted owners.
This is an initial measured increase, not permission for unbounded builds.

Each owner uses an exclusive existing target, one Cargo build job and disabled
incremental compilation for the declared comparison/validation profile. Selected
test harnesses use one test worker where appropriate; explicit concurrency tests
retain their required internal scheduling. Source preparation and evidence work
do not retain compiler reservations after terminal commands.

### Physical target admission and explicit warm handoff

An allocation must name the resolved absolute Cargo target directory, immutable
source/workspace, provider/session and a create-new ownership lease marker before
the first compiler starts. A logical label, board claim or root grant alone is not
physical exclusivity. Different owners require different physical target paths;
warm reuse requires the previous owner's actual terminal process observations
and explicit lease return. A conflicting marker refuses admission; never remove
or release another owner's marker or kill its process.

On 2026-11-07, root allocated both Browser and Native the physical directory
C:/workspaces/humanymous/target/validation-native without a filesystem lease.
Native's first Cargo log records a build-directory lock wait during Browser's
window. Cargo locking is not a substitute for the ownership contract, nor proof
of corruption. Preserve observed command exits and source hashes, but classify
the Native transaction NOT_QUALIFIED_COLLIDED; its two actual fault cases had not
started. The original transaction deadline is not renewed. Root allocated a
separate R2 transaction at target/native-outer-faults-62f47765-r2 with fresh outputs,
an actual ownership marker and separately recorded original deadlines. R2 cannot
rewrite the failed admission or establish provenance for R1 artifacts.

Potential or confirmed overlap requires exact paths, process/session timelines
and preserved logs. Source equality alone does not prove target/cache isolation.
Record unknowns, stop new conflicting starts and qualify fresh isolated outputs
before making artifact-provenance claims. Do not infer ownership from process
names or use this rule to stop unrelated projects.

Before launch, require physical available greater than20 GiB and commit below85
percent. At or beyond either limit, admit no additional compiler and let existing
bounded commands finish; never kill another owner's process. Root measures actual
processes, memory and CPU before increasing the ceiling again. A slow preparation
phase is not evidence that compilation itself consumes the CPU budget.

CEF/SDK builds, model initialization, Docker product tests and rendering containers
remain separately scheduled heavyweight work. Six lightweight grants do not
authorize them, shared target writes, new cache directories, dependency fetching,
publication or extra hosted runs. Git writes remain globally serialized.

## CPU placement and supplementary Windows validation

The user explicitly accepts supplementary actual Windows tests on this terminal.
Local bounded process, pipe, filesystem and IPC component tests may complement
standard-runner qualification. Native capture parents precede CLI watchdog
consumers; each uses exact source, a separate bounded outer supervisor, owned
cleanup, one controlled case at a time and the existing memory admission guard.
This does not grant accounts, SCM installation, privilege elevation or production
provider authority. Final Cross-OS and product requirements remain unchanged.

Observed Intel Core i9-14900K topology is24 cores/32 logical processors. Sampled
Cargo/Clippy processes all exposed affinity maskFFFFFFFF, permitting all32 logical
processors; the observed busy logical CPUs therefore do not establish an affinity
restriction. Logical CPU numbering alone does not identify physical siblings or
performance/efficiency classes. Single-threaded compiler/test sections cannot be
made parallel merely by migrating or pinning their threads.

Keep scheduler-default affinity for current owners. Performance may design a
same-source jobs1/jobs2 or task-local affinity comparison, with actual topology,
duration, CPU and memory observations, before any wider rollout. Existing six
pipeline admission and one-job defaults remain until a measured profile change is
accepted. Never change another owner's running process affinity or the system
power policy to make utilization graphs appear uniform.

Primary references: [Cargo build jobs](https://doc.rust-lang.org/cargo/reference/config.html#buildjobs)
and [Windows process affinity](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setprocessaffinitymask).

## Local environment policy (WSL-first, Windows fallback — owner decision 2026-12-19)

The 2026-12-19 owner decision supersedes the historical Windows-first
distribution-stop policy below. Local development and container execution now
follow a **WSL-first, Windows-fallback** model:

- **Primary**: WSL Linux environment and WSL Docker Engine
  (`unix:///var/run/docker.sock`, `OSType=linux`), with Rust 1.99.1 +
  `wasm32-unknown-unknown`.
- **Fallback**: Native Windows development and Windows Docker Desktop
  (`docker.exe --context desktop-linux`,
  `npipe:////./pipe/dockerDesktopLinuxEngine`) when WSL or WSL Docker is
  unavailable or when Windows-specific OS boundary checks (DACL, named pipes,
  SCM, MSVC/P/Invoke) are required.
- Both surfaces retain separate targets, caches, and engine-affinity receipts
  per `.agents/rules/96-docker-engine-affinity.md`.

### Historical note: earlier Windows-first local environment (superseded 2026-12-19)

The user requests native Windows development and stopping the unused WSL
distribution runtime to recover resources, not uninstalling WSL or deleting data.
All current REA-Ubuntu owners released compiler/SDK/hash-read handles before root
terminated that distribution. No new WSL launch is admitted by default. The
docker-desktop distribution remains running because the observed desktop-linux
daemon uses kernel6.18.33.2-microsoft-standard-WSL2; distro termination does not
prove all virtualization memory has been released.

Verified native inventory: Rust1.99.1 MSVC plus wasm32 target, CPython3.12.10 with
Python.h and python312.lib, Node24.16.0, Ruby3.3.12 mingw-ucrt, VS2022 Build Tools,
bundled CMake3.31.6-msvc6, Ninja1.12.1 and Docker client/server29.9.2. Root added
the three existing verified CMake/Ninja/Docker binary directories to user PATH and
checked their commands. winget1.29.380 is available; redundant standalone packages
were not installed over the existing VS tools. Existing sessions may need explicit
paths or environment refresh. Ruby's MinGW/UCRT versus Rust MSVC compatibility
remains an unqualified native SDK tuple, not solved by a PATH change.

Use native Windows for supported local Rust/component tests, and the Windows
Docker CLI with explicit desktop-linux context for eligible Linux user-space
container tests. Container profiles require pinned inputs and bounded resources.
Linux native filesystem/kernel/provider tests, Windows OS boundaries, macOS and
actual GUI/AT requirements retain their specific native/hosted gates. A Linux
container does not establish all GitHub runner, kernel or Cross-OS equivalence.
Docker backend switching, WSL feature removal, cache deletion and foreign daemon
termination are not part of this environment setup.

## GPU acceleration policy draft v0

The user requests GPU opportunity analysis and broader compatibility. This section
defines selection and qualification requirements; it does not claim an implemented
compute abstraction, admitted dependency, qualified backend or measured speedup.
Existing CPU experiments retain their original inputs, backend and deadlines.

| Workload | Selection priority | Admission condition |
| --- | --- | --- |
| Native UI rendering | Qualified hardware GPU preferred; visible CPU/software fallback | Actual window presentation, input, accessibility, resize and device-loss pilot |
| Local LLM and offline/batched model work | CPU reference; optional GPU after qualification | Model fit, transfer/queue overhead, matched quality and end-to-end crossover |
| Small per-request model inference and scoring | CPU default | GPU batching remains experimental until numerical and decision-boundary parity and latency gates pass |
| Authentication, cryptography, policy, audit and I/O | CPU default | No speculative secret transfer or security offload |
| Cargo, rustc, linking, documentation and ordinary unit tests | CPU | GPU kernel compilation does not establish acceleration of ordinary Rust compilation |

Presentation, computation and execution venue are separate interfaces. Proposed
logical interfaces are `PresentationBackend`, `ComputeBackend` and
`ExecutionVenue`; these names are design vocabulary, not exported API. Capability
discovery reports hardware versus software adapter, backend, driver/runtime,
precision, limits and memory observations. It never creates NativeProof, trusted
identity, human-presence evidence or a changed detection verdict.

Selection policy distinguishes `cpu`, `auto` and `require-gpu`. CPU is mandatory
as the portable reference. Auto chooses only a qualified workload/backend tuple
and records the choice and reason. Require-GPU rejects unavailable or unqualified
hardware rather than silently executing on CPU. Fallback must occur at a known
safe effect boundary: completion or cancellation is established, ownership and
in-flight resources are retained until settlement, and side effects are not
executed twice. Missing security prerequisites still fail closed. Device loss,
timeouts, cancellation and memory exhaustion require explicit terminal outcomes;
enqueue success is not execution success. UI frames must not wait indefinitely.
An expired request deadline does not establish that submitted device work has
settled. Retain an explicit uncertain owner and its memory/concurrency permits
until observed completion or qualified teardown. Require-GPU rejects CPU and
no-op adapters; virtual or unknown adapter backing needs positive qualification.
Fallback, retry and device recreation retain the same logical job and the
minimum original wall/monotonic deadline; never restart its budget. Bind
submission and device epochs and permit at most one result commit. Dropping a
future or requesting cancellation is not device cancellation. Refuse late output
without releasing unsettled custody.

Uploads require a closed approved data schema and finite staging, device-memory
and log budgets. Keys, unseal material, credentials and control state are excluded.
Host zeroization, buffer destruction and device loss do not prove erasure from
VRAM or driver-managed copies. Shared CPU authority remains the final parser,
scorer, policy decision and enforcer. GPU model output is advisory until a
separately accepted parity contract; tolerance, invalid output, missing output or
expiry must never alter frozen decisions or become ALLOW. Cover race and failure
negatives in pure contracts before actual backend pilots.

Candidate portable graphics/compute families include wgpu with DX12, Vulkan,
Metal and browser WebGPU. OS, architecture, adapter, driver and runtime versions
are independent qualification dimensions. CUDA and vendor-specific runtimes are
optional extensions, not the Cross-OS baseline. Browser WebGPU eligibility is
separate from native backend eligibility. Software adapters and compile-only jobs
must never be labelled actual GPU execution. See the upstream
[wgpu backend documentation](https://wgpu.rs/doc/wgpu/struct.Backends.html).

Rust 1.99.1 and the existing authored-language constraints remain binding. No
nightly toolchain, dependency/pin change, authored shader-language exception,
driver/SDK installation or new unsafe implementation is admitted by this draft.
Upstream kernels and shaders must be identified as external components with their
version and license. Experimental Rust GPU offload has a separate toolchain
qualification boundary; see the
[rustc offload guide](https://rustc-dev-guide.rust-lang.org/offload/usage.html).

Qualification proceeds bottom-up: source/version compatibility matrix; pure
selection, rejection and lifecycle unit contracts; actual per-backend pilot;
matched end-to-end performance, precision and failure recovery; then optional CI
and product integration. Compare optimized CPU controls against transfer,
initialization, queueing and presentation costs, including cold and warm runs.
Record CPU RAM, discrete VRAM and unified-memory residency separately. Record
unified-memory capacity once: separate accounting ledgers must not double-count
the same physical pool. Admission needs fresh joint host/device observations;
unknown telemetry is not spare capacity. Invalidate crossover qualification when
driver, model, input shape, precision, residency or concurrency changes. Check the
exact feature and transitive SDK tuple, not only the package Rust version.
Record
exact model/input/source/runtime/device tuples, quality tolerances and scoring
boundary outcomes. Frozen weights, thresholds, predicates, verdict bands and
accessibility constraints remain unchanged.

Performance owns crossover synthesis; Browser owns presentation; Model owns
numerical inference/training contracts; local evaluation owns matched LLM trials;
Native owns capability/resource lifetime boundaries; Delivery owns CPU-only and
optional actual-GPU CI classification; independent audit reviews safety and
evidence. Root owns shared policy, dependency admission and integration. Each
owner records findings and unqualified gaps in its existing SoT and evidence
lane before proposing implementation. GPU jobs require separate resource
admission; spare CPU capacity does not reserve VRAM or authorize paid runners.


## Runtime fixture ownership at the consolidation boundary

The runtime slice moves owned authority, audit, capture and network fixture trees
into context-qualified tests/fixtures directories of humanymous-runtime. Rewrite
both relative includes and manifest-relative test paths to these destinations.
Gateway may reuse the authority fixture inside that same package. Preserve every
fixture's frozen bytes and provenance; do not regenerate or normalize an oracle.

Two current cross-package inputs require explicit data-only replicas inside the
runtime package: core's tests/scoring/fixtures/frozen/human-chrome-allow.json for
authority decision tests, and collector's pilot/fixture.json for gateway browser
contract tests. Their producer files remain authoritative. Record original source
commit, path, Git blob, copied-byte digest, destination and applicable license in
a context-qualified fixture provenance manifest. The atomic slice must verify
replica equality, and subsequent producer updates require an explicit coordinated
fixture update with parity review. Do not add public SDK fixture APIs, another
helper package, build-time network access or outside-package path includes.
This is a test-data replication exception, not permission to duplicate source.

A clean extracted package must contain all compile-time fixture inputs for its
selected tests and examples. Verify package inventory and extracted compilation
independently of normal workspace success. Test targets with duplicate former
names need unique context-qualified targets and exact CARGO_BIN_EXE updates;
process tests retain actual executable identity and helper-role restrictions.
A new package ID must never grant every binary its siblings' native privileges.
## CLI qualification executable lint isolation

Root accepts preserving the four existing standalone qualification executable
names as explicit CLI package binary targets during the tools consolidation.
Disable automatic binary discovery; each qualification target requires its own
explicit non-default qualification feature. Release commands select production
binary names and production features explicitly, never all-features by default.
Package identity alone cannot satisfy a native helper or qualification role.

The workspace unsafe_code=forbid rule remains unchanged. For this one package,
a local lint table may use unsafe_code=deny, missing_docs=warn and Clippy all=warn
instead of inherited workspace lints. This is an explicit lint-isolation
exception for the existing Windows native-runner actor implementation only.
Every production library/binary crate root and every other safe qualification
binary root must declare forbid(unsafe_code). The isolated native-runner binary
uses deny and retains only the two existing approved Windows actor module allows
(actor.rs and actor/scm.rs). No other unsafe implementation or allow site is
admitted. Shared safe contexts remain forbidden; do not move actor code into the
platform testing context or link it into a production CLI root.

The atomic tools slice requires an exact target/feature/native-role matrix,
production and qualification compile controls, forbidden-unsafe negative probes,
release inventory exclusions and source checks for the exact two allow sites.
Preserve self-reexecution dispatch, executable identity, root-directory discovery,
original source-bound parity workload and isolated-lock advisory coverage through
explicit rewiring. This decision is not proof of executable isolation or release
qualification; those tests must pass on the consolidated implementation.
The tools lint matrix covers every compiled crate root, including integration
tests, examples, benches and any build script, not only the production and four
qualification binaries. Safe roots declare forbid explicitly. Review generated
or macro-expanded unsafe effects under the same boundary. Counting two allow
attributes alone is insufficient: inventory the existing actor source and unsafe
operations before and after relocation. Require byte identity except reviewed
mechanical rewiring, and reject unreviewed module/path/include/macro linkage into
an allowed subtree. Any semantic unsafe delta requires a separate decision.

Verify the final release archive/binary inventory and transitive production
feature graph. Required-features is an admission prerequisite, not an assertion
that all-features cannot compile a qualification binary. Exact native-role joins
include target name, kind, source path, features, profile and executable identity;
a matching package name/manifest alone must reject sibling executables. Preserve
negative sibling-role tests through the consolidated package identity change.
## Runtime context feature and target admission

The consolidated runtime exposes context features gateway, authority, audit,
capture, network and native-security. Default enables gateway, preserving the
former runtime application role. Gateway requires authority/audit/capture/network;
authority requires audit/network/native-security; audit requires native-security;
capture requires network. A dependency on a former smaller context selects only
its required context using default-features=false. CLI's always-needed native
security context must not implicitly activate gateway; runtime-service explicitly
activates gateway/authority and its existing optional service dependencies.
This preserves module/role admission, not a claim of minimum transitive compile
cost: external dependency optionalization requires separate measured review.

All four existing process names are explicit context-owned binary targets with
required owning-context features. Every integration target is explicit and
requires its context; capture additionally requires hosted-pilot. Disable auto
binary/test discovery. Gateway/Audit/Authority use context-prefixed hyphen aliases;
Capture/Network use the accepted underscore aliases. Native role admission must
join the exact target, kind, source path, features and executable identity after
this package merge; the shared package ID alone cannot qualify a role.
## Tools operational resource ownership

CLI qualification owns operational test contracts and immutable compiler profiles;
they are not adapter runtime authority or an SDK fixture API. During the atomic
tools slice move each original resource below into the same CLI package as its
readers. Do not duplicate the canonical contract or read an ambient replacement.

| Current original | CLI package-relative destination |
| --- | --- |
| skills/agent-maintenance/qualification-contract.json | qualification/maintenance/qualification-contract.json |
| adapters/node/host-pilot-contract.json | qualification/adapters/node/host-pilot-contract.json |
| adapters/go/pilot-contract.json | qualification/adapters/go/pilot-contract.json |
| adapters/nginx/pilot-contract.json | qualification/adapters/nginx/pilot-contract.json |
| adapters/native/header-proof-profile.json | qualification/adapters/native/header-proof-profile.json |
| test/lab/runner/go-public-receipts.json | qualification/lab/go-public-receipts.json |
| test/lab/runner/public-receipts.json | qualification/lab/public-receipts.json |
| test/lab/runner/safe-diagnostics.json | qualification/lab/safe-diagnostics.json |
| test/lab/runner/browser-outcome-contract.json | qualification/lab/browser-outcome-contract.json |
| test/lab/runner/mount-probe-contract.json | qualification/lab/mount-probe-contract.json |

Freeze exact original bytes, Git objects, hashes and all reader/source-pin paths
before movement. The Header R3 profile stays compile-time embedded from its owned
package path with the same bytes and digest; do not replace it with an ambient
filesystem reader, self-reported profile or relaxed compiler/job/proof contract.
Any profile-content change needs a separately versioned reviewed qualification.
Update current operational callers atomically and preserve historical evidence
paths/digests. This table is the known Delivery census, not a complete tools input
closure. Audit every remaining tool's includes and manifest-relative inputs.

Existing maintained project registries, agent rules and external deployment
recipes remain owned in their original contexts. Test parsers use small synthetic
owned schema fixtures; actual repository verification uses bounded explicit
repository/source-bound readers, failing closed on missing or changed inputs.
Do not embed copies of mutable chat registries in a published application.
Frozen Core/Collector test-data replicas need explicit canonical producer
commit/path/blob/hash/license provenance and coordinated equality checks, as in
the Runtime exception; implementation source copies remain forbidden.
Collector pilot source pins need a reviewed owned digest plus actual source
binding, never a blind ambient-source fallback or an implementation copy.

Prefer private qualification contexts inside their explicit binary crate roots.
Do not expose tool libraries through the production CLI library merely to avoid
rewiring old crate imports. Existing library modules can become owning private
binary contexts with restricted helpers, without permanent helper packages.
The full safe-root and approved actor unsafe inventory still applies to each
binary, test, example and generated boundary. Tools are not frozen or moved by
this ownership decision; owners must complete exact maps before Root relocation.
## Accepted tools target naming decisions

Root accepts the existing15 binary names and qualification-* feature spellings
in plan:root/20261107224511, with qualification features default off. Keep
humanymous at src/main.rs. Other composition roots use standard
src/bin/<role>/main.rs; implementation trees use src/qualification/<role>/mod.rs,
while non-Rust resources remain package-relative qualification/*. The native
planner uses native-planner. Default release inventory contains only humanymous;
humanymous-native requires a separately selected native-planner artifact. Every
qualification and service fixture binary is excluded from production releases.
This is a source/feature decision, not release execution or publication approval.

Shared attacker/defender implementation has one canonical physical tree at
src/qualification/lab_support/{attacker,defender}/mod.rs. Relevant binary roots may
link those same in-package files without copying implementations or exporting
them from the production library. Per-binary minimal module linkage, lint and
capability visibility require review before the tools freeze. Public modules in
a binary crate are not a production library API, but their helper visibility and
role reachability still must not expand native authority or approved unsafe.

Former external integration tests that only inspect private tool algorithms may
move into their owning binary's test modules. Black-box executable tests remain
integration targets with real CARGO_BIN_EXE bindings. Review and version the
maintenance qualification profile accordingly: map every old target and test name
to an exact new owner/selector, preserve the complete expected case set and all
required executable boundaries, and reject missing, duplicate or unknown names.
Do not include a former library root in each integration target and multiply all
cfg(test) cases, add a public fixture API, or lower counts to hide the split.
No target/source movement is authorized until this final identity map is frozen.
## Accepted Runtime dependency isolation slice

Root accepts the reviewed Runtime dependency activation matrix in
sot:root/performance-optimization at abad5c83. Preserve context implications,
Gateway default, pilot modifiers, exact versions/subfeatures and OS predicates.
Optionalize context-owned normal dependencies and remove the observed unused
normal Platform edge; Platform testing and existing fixture dependencies remain
development-only. No module, constructor, scoring or authority change is admitted.

Qualification requires isolated normal-only library/consumer checks and
normal/build feature trees for all12 closed context sets, both pilot modifiers,
exact public feature-key inventory and absent-API negatives for disabled contexts.
Run dev/all-target checks separately so unification cannot hide a missing normal
edge. Compare external version/source/checksum identities and retain failures.
Unix execution and matched cold/warm performance measurements remain separate;
reduced dependency closure is not evidence of measured speedup.
## Accepted maintenance identity reconciliation

Root accepts the Delivery daf541 proposal as reconciled by CLI7b5edfad and
Delivery99ec7b80 and independently reviewed at d00ba197. Preserve every one of
the33 original qualification profile0.1 case identities:23 remain integration
cases and10 move into the owning maintenance binary. The latter exercise real
owned-filesystem/provider behavior and must never be classified as pure no-I/O
tests. The final Tools target map has27 compiled roots:1 library,15 binaries,
10 integration targets and1 example. Two former maintenance integration roots
become private binary modules; do not preserve empty targets or duplicate cases.

Profile0.2 must bind the exact old-to-new target, source, selector, feature and
execution boundary for all33 cases. Existing stage-eval black-box assertions and
real CARGO_BIN_EXE boundaries remain. These33 cases do not include every legacy
library unit test: the complete per-role unit inventory and canonical source
mapping are separately required. Design reconciliation closes only the recorded
identity mismatch, not the complete Tools input freeze or any actual execution.

The remaining expanded reader census must distinguish already accepted ownership
from unresolved dispositions. Collector implementation source must not be copied
into the CLI package. Its diagnostic source contract needs an owned digest/data
profile plus bounded actual-source verification tied to the same checkout/build;
missing or changed source cannot produce a refined diagnostic. Exact caller and
snapshot-binding design remains pending owner review before implementation.

## Accepted additional Tools input dispositions

CEF desktop contract canon remains browser-owned at its existing path. Root
accepts exactly one immutable CLI DATA replica at
qualification/browser/cef/pilot-contract.json with adjacent explicit provenance.
Producer9251376f99dba1fbe36af4bb2908ed5e39dd6047, blob
4a134d4f7b613c4bd182c95a3062b2677028d1fc,3098 bytes, SHA256
eac4fab4466ae524a84dc3f33ffe70e6ab7537025bba9e7d94a93f052aa8f85a
are independently verified. Apply the license, reader and equality/source-custody
gates in the accepted Tools13 CEF section of plan:root/20261107072500. This
is DATA only; no CEF source, template, readiness or native proof is copied.

Root adopts the mutable-reader design in plan:root/20261107051013 at244f5427.
Actual verification requires an explicit root and finite source-bound manifest;
live claims are separately bounded observations, never commit-frozen writer
authority. Hash the exact parsed bytes; preserve explicit absence policies,
tighter caps, path/identity/race checks and shared deadlines. Missing, changed
or unsupported required inputs refuse qualification. No ambient CWD, manifest
ancestor or vendor fallback; synthetic parser fixtures remain non-authoritative.
Reuse existing selected-input readers where semantics match instead of adding
a generalized framework. Reader ceilings authorize no arbitrary recursive scan.
No input ownership decision alone freezes or moves the complete Tools slice.

## Accepted offline SGD implementation allocation

Root accepts the bounded offline SGD successor in
plan:root/20261107140000, subject to its exact reviewed amendments: fully
specified inactive-ReLU fixture, full input/holdout prevalidation and in-memory
evaluation before create-new candidate output, explicit retained partial-I/O
failure, changed-statistics/calibration warm-copy semantics, inherited bounded
but infallible allocation caveats, and unqualified cross-language exact parity
until a pinned actual oracle observes target/FMA/build behavior. No silent
tolerance, optimizer reinterpretation, activation or detection change is admitted.

Source responsibility is explicitly loaned to the model owner for only
crates/sdk/humanymous-core/src/model/training/mod.rs, sgd.rs and sgd/*. Root
removed those paths from its broad Core claim through its own normal lane
release/reclaim; the first same-owner update refusal is not a completed handoff.
The owner must establish its exact actual lane before writing. Implement the real
private kernel, meaningful numeric regressions and actual-file offline pilot
source without new dependencies, public facade, inference, scoring or GPU edits.
Compilation and pilot execution require a later source-bound slot after the
Performance lease returns. Coding allocation is not tested SGD or whole ML closure.

## Expanded Tools ownership table acceptance

Root reviewed the35-row Delivery input decision proposal (25 literal input rows
plus10 manifest-concatenation sites,34 distinct paths). These are lexical review
rows, not a complete compiler read closure. The accepted dispositions are:

| Rows | Accepted disposition |
| --- | --- |
| L01,L02,L18,C01-C10 | Keep original agent/skill/script canon; bounded explicit source readers and required actual repository checks, with synthetic units separately identified |
| L03-L06 | Move the original operational contracts to the previously accepted qualification/adapters paths |
| L07 | Keep browser canon; exact CEF DATA replica at qualification/browser/cef/pilot-contract.json, superseding the proposal's fixtures/cef-desktop destination |
| L08 | One pinned Collector DATA replica at qualification/fixtures/collector/pilot.json with producer provenance and equality |
| L10-L15 | One pinned replica per frozen Core scoring dataset under qualification/fixtures/core/scoring; preserve original filenames, producer bytes, license and equality checks |
| L09 | Reviewed data-only pin at qualification/pins/collector-runtime-pilot-source.json plus actual selected-source binding; no Collector implementation copy |
| L16,L17 | Keep Docker recipe and public standards corpus canonical; explicit bounded readers preserve actual recipe/corpus verification, including25 corpus cases/5accept/20reject |
| L19-L21,L23,L25 | Move each original shared Lab Rust file once into src/qualification/lab_support with its basename; all private roles link the same physical source |
| L22,L24 | Move original browser-wire-contract.json and go-configuration.json to qualification/lab with unchanged bytes and atomic reader/config/source-pin updates |

The Collector source-binding design at d49c19bc is accepted only as modest trusted-
checkout drift detection: a private selected record from the same freeze bytes,
explicit frozen root and Compose context association, bounded16KiB source read,
exact digest/UTF-8/line checks and revalidation before refinement. Missing/drifted
required source refuses the actual checkout gate; synthetic package-only parser
tests cannot replace it. Snapshot's public path alone and retained JSON are not
authenticated authority. No native custody, hostile-race, compiler-read or nofollow
proof is inferred. Keep source_prefix_authenticated false and all existing
Origin/policy/assertion/diagnostic field contracts unchanged.

These decisions complete the named ownership direction, not the13-context source,
role, feature and test freeze. Exact current pins/callers and full main/bin/unit
inventories must be reconciled before Root's atomic move. No independent source,
resource, manifest or branch movement is authorized by this table.

## Tools composition-root reconciliation before movement

Root's first279-row file proposal maps old binary main files directly to new
src/bin/<role>/main.rs paths. The separate unit-role map expects private context
prefixes such as native_runner::actor. Those two mappings are not yet one
implementation contract. Do not treat source/hash coverage as resolution of this
namespace difference or freeze/move from the first proposal alone.

For every nonprimary role, the new standard binary root must compose its owning
private qualification implementation, preserving real main return/exit behavior.
Bin-only implementation contexts use qualification role modules; contexts that
already own a former library need distinct command modules. Attacker, legacy
report and verifier command contexts have distinct prefixes. Keep shared Lab
source single-owned and all private role/unsafe/test boundaries explicit. The
CLI owner must reconcile exact old implementation path, new implementation path,
new binary composition root and every test selector before Root applies movement.
No public SDK forwarding API or duplicate implementation is authorized.

## Temporary offline SGD reachability lint exception

Root accepts only the reviewed non-test cfg_attr expectation of dead_code on the
private model::training::sgd module while its real offline composition caller is
not implemented. Tests do not receive this expectation. Remove it and verify
actual reachability when that caller is integrated; do not add fake calls, public
exports or broader suppressions. This temporary source allowance does not prove
production integration, actual learning, file cleanup or numerical parity.
