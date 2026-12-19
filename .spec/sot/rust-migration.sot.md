---
id: sot:root/rust-migration
title: Rust migration conventions
status: active
created: 2026-11-06T19:40:11Z
updated: 2026-11-07T04:56:14Z
verify:
  - cargo fmt --all -- --check
  - cargo clippy --workspace --all-targets -- -D warnings
  - cargo test --workspace --locked
rel:
  governs: [Cargo.toml, crates/**, AGENTS.md, spec.toml]
---

# Rust migration conventions

## Measured hybrid validation policy

The user's local-execution and same-workflow requests supersede the historical
blanket hosted-only restriction. Actual evidence:root/20261107092034 compares
Windows Desktop act and GitHub using workflow control d610ab4d, workload 8132117,
one pinned Linux image, Rust 1.99.1, jobs1/incremental0, CPU quota4 and memory2GiB
without additional swap. Both venues pass all six records. Initial local build
takes100.332s versus157.570s hosted; actual runtime process17.536s versus31.047s;
initial collector40.546s versus35.410s. Repeats use an already exercised target.
These are scoped observations, not identical hardware or a general speed claim.

| Validation surface | Default responsibility | Evidence boundary |
|---|---|---|
| Native Windows | Fast compiler/unit/ordinary-user process and supported local integration | Required native tools and feature/target builds must pass; no implicit service/account mutations |
| WSL native Rust & Docker | Primary local Linux compiler/linker, Unix component validation, and primary local Docker engine (`unix:///var/run/docker.sock`) | Keep native Linux and Windows targets/caches separate; bind and retain observed WSL server ID per rule 96 |
| Local `act` (WSL primary / Desktop fallback) | Selected pre-push suites via the same workflow YAML/container as GitHub | Explicit engine affinity (`wsl-act-linux` primary, `windows-act-desktop-linux` fallback) and local provenance; no genuine hosted claim from emulated variables |
| GitHub standard runners | Unavailable OS/architecture tuples, protected service profiles, true workflow/event/permission behavior, explicitly hosted contracts and final integration | Required failures/unknowns remain explicit; local results do not fabricate those receipts |

Preflight toolchain, CMake/Ninja/native SDKs, Docker credential helpers and exact
package/features/target/profile before expensive work. Library-unit success does
not prove executable, build-script, link or non-default feature compatibility.
Preserve separate caches by OS/architecture/toolchain/lock/features/profile; never
cache skipped test outcomes as execution. Actual source-specific tests still run.
Local-edit profile measurements and CI-profile measurements remain distinct.

Use four explicitly allocated local pipelines with exclusive target directories
and resource admission/backoff. Serialize heavy CEF/native SDK builds. The2GiB
container is the measured Linux parity profile only, not a universal SDK/model
budget. The comparison quiet window ended after both runs; ordinary allocated
work resumes. Docker Desktop affinity and cleanup scope below remain mandatory.

Four slots are a ceiling, not permission to overlap cold compilation with a
heavy native Docker/CEF/SDK build. The actual Apache Desktop attempt concurrent
with initial Linux targets reached88.2594% host commit; its verified owned build
was terminated, coordinator cleanup and separate ledger cleanup succeeded, and
all45 scenarios remained NOT_RUN. Schedule the next heavy build only after other
cold compilation streams are terminal and normal admission passes. Reuse valid
build caches; never reclaim capacity by killing foreign processes, shutting down
shared WSL, dropping global caches or pruning without explicit authorization.
Warm bounded tests still need explicit allocation and admission. Physical free
memory does not supersede the host commit guard.

## Production observer bootstrap topology decision

The initial production profile has three roles and two persistent identities:
the authorized transient provisioner, a long-lived observer that is also the
bootstrap broker/receiver, and the independent service host. A separate broker
delegating to another observer is outside this initial profile. A broker ACK
cannot be reclassified as observer provisioning or external attestation.

Management policy must pin the actual authenticated observer native principal,
process instance and epoch, never the installer's short-lived PID. The observer
owns its channel and witness lifetime through final audit flush before explicit
stop/cancel/join/reap. Service lifetime remains independently owned. No existing
CLI command or typed pipe helper is assumed to implement this process topology.
CLI must add an explicit Rust observer lifecycle after the Authority contract is
accepted. Missing observer/witness continues to fail closed.

This decision selects topology only. Authority owns the exact versioned channel
contract; native-security independently reviews noncircular protected trust
provisioning, both native identities, process-reuse/epoch binding, one-use
freshness, bounded I/O/deadline/acknowledgement and recovery/cleanup. Their exact
contract and implementation gates remain pending; this decision is not runtime
qualification and changes no detection policy.

Subsequent root review approves the initial Windows launcher architecture as two
independently SCM-owned own-process roles with distinct service principals. It
also accepts irreversible observer-loss readiness/admission revocation and
bounded drain/final-flush semantics with separate failed/unknown outcomes. This
does not implement either service or approve the unresolved native grant issuer,
process-instance proof, cross-principal ACL or activation API. An observer-status
credential grants no stop mutation: service-lifecycle authorization remains
separate and witness availability must persist through actual final service
flush. No universal 24-hour lease default or renewal policy is accepted.

R1 architecture review selects signed public, instance-targeted authorization
instead of the initial shared-secret Hello, under a new explicit protocol/domain
version with no fallback. The later service observer credential remains secret.
Windows gains a distinct TransportPrepared design phase: SCM_RUNNING permits
native process discovery while application readiness, ingress, unseal and writer
activation remain false. The startup watchdog and native stop handler stay armed;
no existing public-Ready receipt can stand in for this preparation state.

The Windows architecture additionally permits a third, finite one-shot publisher
service P, separate from persistent service S and observer O. The initial
installer/controller I is not silently the stable publisher principal. Protected
installation ownership and original native SCM configuration must bind the
publisher principal, loaded artifact and original public key; a grant cannot
establish its own trust root or reset an existing issuer. Service dependencies
must not form a cycle while P waits for S/O acknowledgement. Actual unattended
service-key availability across restart/reboot remains a qualification gate;
interactive installer credentials and machine-wide secret fallback do not prove
it. This is architecture direction only, not approval to mutate local SCM,
create accounts or ship the unresolved issuer/channel implementation.
These are design choices, not R1 qualification or channel implementation approval.
Actual cross-principal primary-token/process-handle access, protected issuer and
installation ownership, process-wide single claim, clock/deadline composition,
loaded-artifact binding and atomic release/revocation remain required. Transient
publisher credentials do not imply unattended restart/republication support;
that lifecycle needs an explicit verified provider. Linux/macOS provider work and
genuine hosted native probes remain open; local SCM/account mutation is not
authorized by this decision.

## Narrow test dependency integration

The Windows Pages reparse fixture uses the already locked junction2.1.0 crate
without default features, replacing a symlink fixture that needs unavailable
privilege. Python's hosted test controller reuses the existing workspace
humanymous-test-support dev dependency. The root lock update adds only these two
package dependency edges; it upgrades no external version. Actual locked target
resolution is required: metadata --no-deps alone does not prove lock coherence.

Runtime's actual TLS/H1 fixture additionally reuses the already locked
rcgen0.14.10 dev dependency with default features disabled and crypto/ring
enabled, matching Capture's existing profile. This adds one Runtime dependency
edge only; it upgrades no package and grants no production certificate authority
or R1 bootstrap capability. New fixture source requires its own actual proof.

## Local Docker engine identity and cleanup

The 2026-12-19 owner decision supersedes the earlier 2026-11-07
Windows-Desktop-only rule and establishes **WSL Docker as the primary local
container engine, with Windows Docker Desktop (`desktop-linux`) as the explicit
fallback**:

- **Primary (`local-wsl-docker`)**: use the WSL Linux Docker engine on
  `unix:///var/run/docker.sock` (`OSType=linux`), invoked directly via `docker`
  inside WSL or via `wsl.exe` from Windows (`HUMANYMOUS_WSL_DISTRO` optional).
  Set `HUMANYMOUS_DOCKER_ENGINE=wsl` to forbid fallback and fail closed if WSL
  Docker is unavailable.
- **Fallback (`local-windows-desktop-fallback`)**: when WSL Docker is
  unavailable (or when `HUMANYMOUS_DOCKER_ENGINE=windows-desktop` is set),
  invoke `C:/Program Files/Docker/Docker/resources/bin/docker.exe` explicitly
  with `--context desktop-linux`, prepending that bundle directory to the child
  process PATH so `docker-credential-desktop.exe` and CLI plugins resolve
  without editing global PATH or credential stores. The expected Desktop
  endpoint is `npipe:////./pipe/dockerDesktopLinuxEngine` and container OS is
  `linux`.

Before build, run or cleanup, inspect the selected engine's endpoint, server
ID, server version and OS type and retain the observed server ID in private
execution evidence. IDs are observed bindings, not universal hardcoded
constants: an unexpected change mid-run or before cleanup requires resolving
the engine identity before mutating resources. Never switch between WSL Docker
and Windows Docker Desktop mid-run or merge their images, caches or timings as
one environment.

Docker-SDK clients such as `act` must receive an explicit `DOCKER_HOST`
matching the selected engine (`unix:///var/run/docker.sock` for WSL primary,
`npipe:////./pipe/dockerDesktopLinuxEngine` for Windows Desktop fallback);
Docker CLI context selection alone does not establish their engine affinity.
Record local-act provenance and do not accept emulated GitHub environment
variables as genuine hosted evidence. Real hosted Linux jobs use their own
runner engine and must retain their distinct execution context.

Historically (2026-11-07), the investigation found different servers: Windows
Desktop 29.9.2 and standalone WSL Docker 29.1.3. Earlier WSL act/image
preparation therefore belongs to that separate engine and is not a Desktop
benchmark. User-authorized image prune removed only images not referenced by
any running or stopped container: Desktop 49 to one image, reported 20.55 GB
reclaimed; WSL seven to one image, reported 1.704 GB reclaimed. Both containers
remained. Volumes and build caches were not pruned. These are Docker-reported
logical reclaim figures, not proof of Windows VHD compaction or identical host
filesystem free-space growth.

Future cleanup must name its scope. Image cleanup uses `image prune --all` only
when authorized; system prune, volume prune, builder prune and container
removal are separate operations. Never broaden an image-cleanup request to
those scopes. The cross-tool operational rule is
`.agents/rules/96-docker-engine-affinity.md`.

## Thirty-six-member hosted-candidate integration

Candidate a26d1c3 was pushed and produced run42354873001, which terminated at
workflow startup with zero jobs/tests: the reusable policy requested actions:read
above the caller's permission ceiling. Minimal fix8132117 grants only read access
on validation call jobs and adds a caller-ceiling regression. New exact-source
run42355168729 started successfully; policy48tests/pins/static checks passed and
native Ubuntu/Docker jobs began. Other jobs and full-product results remain
pending. No package publication or source-substituting rerun was performed.

Review also found a root-owned fixture omission in8132117: browser-product reads
test_selection but the committed collector fixture lacked that field. The next
source checkpoint adds exact selected test/1selected/66filtered declarations and
a pure cross-file contract assertion (1passed plus scoped Clippy). It does not
execute the browser test. Do not cancel the running813candidate or retrospectively
attribute unobserved failures to this known omission; preserve its actual first
failure and run the corrected fixture on a subsequent immutable candidate.

The root workspace now explicitly includes the owned capture producer and the
pointer-free native ABI export crate. Their manifests and Rust sources are
tracked before the shared graph is published. The shared lock includes approved
CLI service features, lab Go-adapter consumption, Pages ureq, shared strict JSON,
optional Python/Ruby native dependencies and bounded credential-provider inputs.
The separate native runner lock is resolved against the same shared native APIs.
Locked offline metadata succeeds for both workspaces; it is dependency-graph
evidence, not a build, advisory scan or runtime qualification.

Working-tree checks have measured capture21pure, export6pure, Pages26lib+1bin
and scoped Clippy, followed by owner-measured ABI16+6+3 and authority13pure
plus test-target compilation. Owner source changes and earlier lint/type failures
remain separately recorded. Actual TLS/H2, dynamic loading, IPC/service/ACL,
adapter and complete product tests still require the immutable hosted candidate.
Next source-bound execution must not wait for unrelated future adapter expansion.

## Explicit managed host exception: ASP.NET Core

The user explicitly approved exactly three minimal authored C# source files for
the .NET adapter: ABI binding, ASP.NET middleware and the actual host pilot.
The adapter owner records their exact paths and enforces this bounded inventory.
This exception does not move security scoring, cryptography, policy, credential
minting, request validation or capture authority out of the shared Rust owners.
No extra executable sources hidden in templates are authorized. All authored
documentation and comments remain English. Project/package XML is configuration.
Kestrel/JIT/NativeAOT/GC and actual package installation remain required hosted
qualification; pure Rust tests and HTTP-origin compatibility do not replace them.
The Rust ABI exception remains limited to the separately accepted pointer-free
no_mangle export wrapper; raw pointers, unsafe blocks and dynamic loading need
their own reviewed decision. Public package publication is still not authorized.

## Build-cache research and opt-in local edit profile

Two user-requested read-only research agents reviewed Cargo/rustc/sccache/GitHub
primary documentation against this workspace. No speedup is inferred from a
cache being enabled. Cargo build tuples include OS/arch/target, rustc, lock,
profile, features, rustflags and native linker/tool/ABI inputs. Preserve fixed
target directories, serialize dependency-manifest changes in root integration
windows and measure wall time plus compiler-artifact fresh/compiled counts.
Cargo timings HTML is private diagnostic evidence, not a stable JSON interface.
Sources: https://doc.rust-lang.org/cargo/reference/build-cache.html and
https://doc.rust-lang.org/cargo/reference/external-tools.html and
https://doc.rust-lang.org/cargo/reference/timings.html .

Cargo.toml adds only an opt-in local-edit profile (inherits dev, line-tables-only
debug, incremental=true); CI/default/release settings are unchanged. Explicit
CARGO_INCREMENTAL=0 overrides the profile, so the measured invocation uses1.
The native ABI safe core's first profile build took Cargo2.37s. An intervening
owner source change invalidated the initial warm attempt, which is excluded.
Three subsequent top-level-source-hash-stable no-run builds took317/301/239ms external wall
time; latest15pure tests passed in this profile. This proves profile execution
and warm reuse, not improvement over default, clean-cold or edited-source A/B.
Recorded evidence is private local-edit-stable-warm.json and initial attempts.
That snapshot covers top-level src files only, not nested test modules or the
complete dependency/toolchain graph; it is not an immutable full-unit receipt.
Do not cargo-clean active targets or change production panic/LTO/codegen settings
without measurements. Source: https://doc.rust-lang.org/cargo/reference/profiles.html .

### Debug-info profile (owner direction 2026-11-17)

Cargo.toml sets `[profile.dev] debug = "line-tables-only"`,
`[profile.dev.package."*"] debug = false` and
`[profile.test] debug = "line-tables-only"`. Workspace crates keep line tables,
so panic messages and backtraces still name file and line. Dependencies carry
no debug info. Release, the local-edit profile's other settings and the CI
crate-archive cache policy are unchanged.

| Measurement (design session, 4-core Linux) | Before | After |
| --- | ---: | ---: |
| `target` after `cargo test --workspace --no-run` | 5.91 GB | 2.14 GB |
| Build wall time, same command | 88 s | 64 s |
| `cargo test --workspace` | — | 1,778 passed, 11 failed |

A recheck in a 4-core Linux cloud container on 2026-11-17, with the settings
applied, a cold `target` and a warm registry, finished
`cargo test --workspace --locked --no-run` in 110 s with `target` at 3.55 GB.
Of that, `target/debug/deps` was 2.0 GB, close to the figure above, and
`target/debug/incremental` was 1.4 GB, because incremental compilation was
on. No before-change baseline was taken in that container because disk was
short, so it is not an A/B and does not replace the design-session figures.
`CARGO_INCREMENTAL=0`, which several CI workflows set, leaves out that directory.

The 11 failures are the same as before the change: 10 cli tests that refuse to
run as root by design and 1 `git_coord` test that needs `pwsh`. Debuggers lose
variable and type information for dependencies; set `debug = true` in a local,
uncommitted override when that is needed. Actions cache and per-PC cache
figures are surveyed separately and are not recorded here.

sccache/alternate linkers remain candidates, not installed defaults. Rust sccache
requires incremental disabled and cannot cache final linker invocations for
binary/dynamic/proc-macro crates. Two modes must be compared separately, with
bounded cache size/peak memory: incremental local-edit versus nonincremental
local shared library cache. No authored foreign scripts/glue are introduced.
Source: https://github.com/mozilla/sccache/blob/main/docs/Rust.md .

GitHub cache REST readback found max_cache_size_gb10, retention7days and usage
99,674,146bytes/3entries. Official billing defines a separate10GiB per-repository
cache allowance, distinct from artifact/Packages storage. CI owner is assigned a
narrow public crates.io archive-only pilot: no wholeCargoHome/target/index/private
git/spec/credentials; <=1GiB archive input; quota<=10 verified before save, else
no-cache fallback; trusted branch push saves and PR restore-only. Pin restore/save
actions separately. Existing remote-cache-off policy changes only for this
explicit exception; no cap/billing setting is raised. Cache hits never replace
source/test/hash qualification and actual hosted benefit remains not_run.
Sources: https://docs.github.com/en/billing/concepts/product-billing/github-actions
and https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching .

## Shared language integration checkpoint 5b9b85c

Subsequent workspace integration explicitly adds Apache, .NET, Go Gate
compatibility and native ABI safe-core contexts (34members). Apache and .NET
normalized producer profiles bind provisioned identity/mode and reject invented
raw/peer/capture fields, reusing the shared integrity/authority/framework chain.
Root's locked pure batch measured Apache6/authority11/.NET7/framework6/Go2/
integrity22/nativeABI14 passed (68 total, no failed/ignored/filtered). Initial
.NET ambiguous-empty assertion failed compilation; its owner fixed it. Initial
strict Clippy found nested-if warnings in .NET and Apache; owners corrected them.
Later runtime streaming WIP produced dependency dead-code warnings; full strict
Clippy closure is pending final wired source rather than suppressed warnings.
Native-security's new safe Windows credential reader graph compiled; secret::
pure3 passed with10filtered, without accessing any actual credential store.

The integration owner accepts a separate minimal Rust ABI export wrapper with
only the unsafe(no_mangle) export attribute exception, pointer-free by-value
integer/initialized fixed-size structs. Core remains unsafe-forbid; unsafe
blocks/functions/raw pointers and authored foreign glue are not authorized by
this decision. Native-abi owner records exact checks/panic/poison/thread/symbol
limits and implements the wrapper separately. Actual ABI/hosted validation stays
required. No C/C++/.NET integration is declared complete by safe-core unit passes.

The thirty-member workspace includes framework/Python/Ruby. Provisioned Python
ASGI/WSGI and Ruby Rack profiles reuse the integrity parser, bind exact identity
and normalized mode, and reject fabricated raw/peer/capture fields without scoring
changes. Root measured locked authority10/framework6/integrity22 pure passes and
lib Clippy; Pages22 locked pure tests and lib Clippy passed after resolving the
concurrent tokio signal-feature lock delta. Native extensions/host ABI/product
qualification remain unverified. Program-roadmap and private evidence record
commands, working hashes, initial failures and raw-console-not-recovered limits.

## Actual-runtime browser pilot follow-through

Collector's non-default runtime-pilot test consumes one fixture.json scope/route
contract and typed WebDriver configuration. A real Fetch/report/ACK sequence is
paired with separately measured browser/gate namespace isolation, origin bypass
denial, no egress and external witness checks owned by the Rust lab. Actual
headless observations are not rewritten into a benign/human report. Required
fresh collector capability stays422/noACK. Scoped WASM all-target Clippy passed;
new actual runtime/browser execution is not_run. The existing component profile
and its66browser results are separate, not proof of this new product profile.
Common Tokio declaration reuses1.54.1 and the lab's existing shared test-support;
the temporary manifest/lock coordination failures are retained in the owner plans.

## Bounded Fetch transport checkpoint

Commit667e98f adds the Rust BrowserSession Fetch owner, final Request URL/header/body
binding, complete bounded response ACK verification, one deadline, and explicit
abort/Drop cleanup. Native50 and isolated Docker Firefox66 passed, including
bootstrap cancellation/timeout; scoped WASM Clippy and formatting passed.
The earlier PIDcap256 run failed with thread-creation EAGAIN and is retained;
PIDcap1024 completed with the same artifact and isolation. These are component
results only. Positive real-runtime bootstrap/ACK, fresh collector provenance,
cookie/stream profiles and full product acceptance remain required. Detailed
contract and lineage: sot:root/client-collector and plan:root/20261107055000.

## Client session and consumption ACK

The actual Rust collector Session state parses exact provisioned bootstrap,
uses the shared browser request codec and seed(key,lastcounter), reserves only
one flight, and advances only on authenticated consumed-counter acknowledgement.
Rollback/expiry/invalid ACK/ambiguity close and zeroize the owned key epoch.
The shared ACK domain is browser0.1/ack, request token plus actual status, then
existing compute_token(seed(key,n),text,n,bucket), with exact bounded inputs and
constant-time verification. Runtime owner accepted this contract; ACK means
counter progress only, never ALLOW/body/collector attestation. Native collector26,
integrity20+legacyparity3 and actualFirefox58 pass; ACK vector independently
matches .NET SHA256/HMAC. Actual Fetch/complete-body cancellation and runtime
wire/session/fresh collector join remain mandatory unfinished integration.

## Explicit console-preview acquisition

BrowserCollector.probe_cdp_json ports Error.stack/console.debug and prototype
Proxy ownKeys/console.groupEnd using Rust-authored managed callbacks and empty
synthetic objects. It is explicit, cached once per epoch and disabled after stop.
Attempted/unsupported/failed remain separate. After explicitly requesting these
observations, an incomplete attempt rejects snapshot rather than silently using
negative flags. No universal current-Chrome/CDP/human/code-attestation claim.
Native19/actualDockerFirefox51/strictWASMClippy pass in the mounted-WASM component
scope. Bootstrap/distribution/session/transport and full product e2e remain pending.

## Explicit forwarding hook receipt

BrowserCollector.enable_guard_hooks explicitly opts into global eval/Function
Proxy replacement and its direct-eval lexical compatibility delta. Default
construction does not replace globals. JS-owned managed closures preserve
retained proxy calls after stop/drop. Counter observation forwards opaque caller
arguments without authoring/storing script source. Current references alone are
restored, external replacements and descriptor changes preserved. One active
owner per realm in this WASM module avoids stale nested restoration. Actual
Firefox47/0/0 and strictWASMClippy pass, including partial rollback, identical
throw/return/receiver/newTarget, reentrancy and failed restoration. Default guard
remains partial; explicit hook coverage can report measured dynamic coverage,
never human/code attestation or qualified collector/session/transport readiness.

## Owned observer implementation receipt

Collector's shared guard Epoch now receives actual MutationObserver script-node
events, with bounded acquisition, queued-record drain, frozen stop/drop and inert
callback retention on disconnect failure. Current native19/actualFirefox40 and
WASM strictClippy pass; eval/Function coverage stays absent and reported=false.
Browser execution mounted the source-built WASM read-only into an existing
pinned container image; fresh image build and full product e2e remain separate.

## Provisioned adapter validation integration

Browser request binding0.1 is a separate domain, not native RIT compatibility
or collector/capture qualification. Pure shared integrity codec emits literal
humanymous.browser/0.1 followed by newline, then14 fields each decimal UTF8 byte
length, colon, exact value, newline: installation,tenant,origin_identity,revision,
authority,session,method,target,counter,bucket,deadline,content_type,
application_authorization,lowercase SHA256 of raw body. Counters are1..2^53-1;
bucket/deadline0..2^53-1. Identity128, authority1024, canonical32byte base64url
session43, origin-form ASCII target8192, content-type1024, authorization8192,
body1048576 bytes maximum. Header boundary trims only ASCII space/tab, rejects
remaining control/nonASCII, preserves internal spaces. Final Request bytes and
headers must be signed; redirects/retries/streams require separate contracts.
Runtime owns freshness, one-inflight/replay/epoch/deadline, Origin/FetchMetadata,
cookie-free opt-in and required producer qualification. Existing token primitive
signs canonical bytes plus big-endian counter/bucket, explicitly repeated domain
binding. Initial auth-only profile does not claim cookie-bearing compatibility;
route-scoped cookie prepare/identity binding remains required follow-up.

Shared integrity exposes parse_for with exact provisioned identity/version and
read-only observation getters. Legacy parse remains Node-only. Protocol0.1
schema/body/framing/provenance and null capture/stream restrictions stay fixed;
nginx-specific observations require explicit provisioned AdapterProfile::Nginx:
identity humanymous.nginx/0.1.0-experimental.1, nginx-raw or nginx-normalized,
always null connection ID/capture/stream. Normalized mode also requires null
peer and rawHeaderOrder=false. Raw mode means parsed ordered HTTP headers only,
not raw TLS/H2 or independently authenticated original client provenance.
Generic parse_for preserves its prior Node observation vocabulary; callers
must use parse_with_profile for the new known profile. Local integrity12unit+3legacy parity,
authority3unit and strict Clippy passed. The source-bound receipt is
adapter-provisioned-results.json in evidence:root/20261106235519.

Guard baseline capture now feeds partial measured fields into BrowserCollector
snapshots, sharing the pure Epoch rather than duplicating counters/lifecycle.
Native19 and actual isolated Firefox34 pass; native-toString text is transient
and bounded before copying. No eval replacement/Function hook/MutationObserver
is installed, so reported=false and frozen scoring consumes no new guard signals.
Guard stop is attempted alongside passive cleanup and freezes only on success.

Native CLI862883c is integrated as workspace member20: package
humanymous-native-cli, binary humanymous-native, init subcommand. Reuse existing
serde/serde_json/junction versions; publish=false and Rust1.99.1 remain. The owned
source/manifest hashes match evidence:root/20261107042614; root independently ran
locked11unit+6actual-process tests and Clippy. Windows explicit no-clobber JSON
publication and all-framework dryrun planning do not implement or qualify SDK
adapters. Other-OS writes, multi-file Rust scaffolding, doctor/verify and SDK/ABI
consumers remain later work. No generated foreign glue or installer hooks.

Browser1a7de24 adds a borderless Rust SVG/Meari shell and native resize/cursor
handling, plus accepted opt-in native SDK design. Final core18/native11 and
explicit rejection case1/flags4 are source-scoped; native96DPI gestures/readbacks
belong to the separate prior GUI source manifest. Later max-edge/DPI/capture fixes
are unit/build-only. Planned native SDK crates are not workspace packages yet;
that slice retained19; the later native CLI raises this to20. No sandbox,
navigation, Chrome parity, SDK ABI or full AT claim.

The guard migration starts with a pure bounded epoch/state API and four native
tests. It accepts event kinds/baseline counts only, refuses precision overflow,
requires hook coverage and freezes on stop. It installs no runtime hooks and does
not qualify browser guard.reported or session transport. The injector direct-eval
compatibility finding and browser acceptance gates are in sot:root/client-collector.

The collector adds an explicit Rust asynchronous first-party environment probe
with shared Environment wire type, owned DOM/timers/abort and bounded privacy
metadata. Its standalone measured API does not qualify snapshot/session transport.
Evidence: evidence:root/20261106235519/environment-collector-results.json.
Its subsequent asynchronous prerequisite shares one timer owner and distinguishes
fulfilled undefined, rejection and timeout; no duplicated per-probe timeout logic.
Advanced field collection now implements collectAdvanced through an explicit
Rust async API; native13 and actual isolated Firefox30 pass. Shared timer and
WebGL acquisition prevent duplicate implementations while preserving each old
probe's fallback scope. Guard, fingerprint-ID/ICE producers, distribution and
qualified snapshot/session transport remain required; bounded API tests are not
whole-runtime parity. Advanced capability absence is never a new hard rule.

## Collector implementation delta c3389b6

The root workspace now includes humanymous-collector, the seventeenth package.
Its pure17signal L1-L3 evaluator shares canonical constructors/registry and its
wasm32 browser boundary is authored Rust with pinned generated binding tools.
Native6 and actual isolated Docker Firefox3 tests pass in the recorded manifest.
The partial report does not complete L4/environment/guard/advanced/session/RIT
or full browser/product parity. See sot:root/client-collector and
evidence:root/20261106235519/collector-results.json. Detection freeze is unchanged.

Subsequent native integration registers humanymous-cef-bootstrap and
humanymous-cef-desktop, bringing root membership to19. The Windows native FFI
boundary retains local reviewed unsafe allowances under deny; shared core keeps
forbid. All publish flags remain false. Non-Windows empty native crates do not
establish cross-platform browser implementation. The independently locked Rust
scripts/ci/cef-pilot tool explicitly validates provisioned negative cases and
never substitutes them for GUI/human/AT or full sandbox evidence.

## Rule

### Accepted Windows opened-object bridge exception

Root accepts the B/B2 implementation boundary in
[[plan:root/20261107140021]] after independent Authority source review of its
v0.3 proposal. This is an explicit authored-Rust unsafe exception, not a change
to workspace unsafe_code=forbid or an actual platform qualification.

The unpublished proposed humanymous-windows-object-bridge package owns only
six private wrappers: GetFileType; GetFileInformationByHandleEx for FileIdInfo
and FileAttributeTagInfo; GetVolumeInformationByHandleW;
GetFinalPathNameByHandleW; and CreateDirectoryW. Its manifest must use local
unsafe_code=deny, copied applicable workspace lint policy, and scoped allowances
only on those audited wrappers. No process/token/Job FFI, raw-handle public API,
descriptor ownership conversion, manual native layout or workspace lint override
is authorized. Root alone registers manifests, features and lock changes after
the implementation handoff; source authorization does not add the package yet.

Each query borrows the same live File, uses generated initialized aligned POD
outputs with checked sizes, and interprets outputs only on success. UTF16 buffers
are owned, bounded including the terminator and retried finitely; successful final
path length must be nonzero and below capacity with NUL at that length. Native
errors are captured immediately using io::Error::last_os_error. The directory
wrapper borrows the pinned windows-permissions0.2.4 native descriptor allocation
through its opaque reference for one synchronous CreateDirectoryW call; it never
reinterprets a guessed typed descriptor or transfers allocation ownership.

Native-security retains the same opened objects, protected ancestors, exact
role/ACL/provider policy and created-path obligations. A wire identity claim is
forgeable metadata, never authority. ACL-at-creation and the reviewed writer /
transitional-reader / final-reader sequence must preserve custody without closing
all pins. Directory creation returns an obligation before later fallible caller
validation; failure must retain it, with no silent ACL repair. The supported
trusted-controller/local-provider premise excludes malicious administrators and
drivers explicitly; path queries do not prove a process section or hosted origin.

Bounded buffers and call counts do not guarantee bounded syscall wall time.
Actual Windows sharing, identity, ACL-at-create, substitution, retained-failure,
account/Job and consumer tests remain separately allocated gates. The production
producer-identity path stays Unsupported until its complete caller contract and
actual source-bound evidence qualify it. Detection policy and verdicts stay frozen.

The initial bridge source handoff is now registered as the40th root workspace
package with a Windows-only native-security dependency. Its only direct external
dependencies are existing pinned windows-sys0.61.2 and windows-permissions0.2.4;
no external package version changed. Offline depth-one graph resolution and
locked/offline workspace metadata passed. This registration is source-only:
the three bridge unit tests, Windows compilation/strict Clippy and actual native
object/ACL creation tests have not run on this candidate. Empty non-Windows
compilation would not qualify Windows behavior.

Native custody and WAL now share one crate-private storage::ExclusiveFile owner
using standard File locking and explicit unlock-on-Drop. There is no production
clone/unlock handle API. fs4 is removed from the root and runtime-pilot locks;
same-inode and successor-exclusivity regressions cover the common mechanism.
Unix authority denial-helper execution is checked explicitly and its Clippy
issue is repaired without ignored-test or permissions exceptions.

The passive browser behavior port extends humanymous-collector with one bounded
pure Recorder and owned passive WASM listeners. Existing JS reducers are unchanged
cfg(test)-only differential oracles in the component lab, not new authored code
or product glue. Retire them only with validated replacement golden evidence at
the final foreign-source gate. No scoring/a11y policy changes or full-runtime
qualification follow from this component result.

Port the complete product to a Cargo workspace on `codex/rust`. Preserve observable
behavior, scoring weights, hard-rule predicates, verdict bands, signal IDs and
wire formats. The Go implementation remains the differential oracle until each
context is proven equivalent. A Rust wrapper around Go is not completion.

### Structure and naming

Current program status and follow-through are canonical in
[[sot:root/program-roadmap]]. The latest Rust-authored-code requirement includes
new application UI/adapters/tests and the disposition of existing executable
foreign-language scripts, including script strings embedded in Rust. Do not
classify those as Rust merely by container file extension. Existing non-Rust
prototypes remain explicit migration debt until reconciled.

The laboratory-browser UI uses user-selected Meari. The user subsequently
authorized core MSRV and pinned toolchain 1.99.1 as well. Keep desktop dependency
and integration boundaries explicit without retaining an obsolete 1.88 baseline.
Chromium/CEF is an external native engine dependency, not a Rust implementation.

- Each crate has one bounded-context responsibility, a kebab-case package name,
  `Cargo.toml`, `src/lib.rs` or `src/main.rs`, and a small public API.
- Use standard Rust snake_case modules/functions/variables, PascalCase types and
  traits, and SCREAMING_SNAKE_CASE constants. Public APIs have rustdoc contracts.
- Group files by domain context and responsibility. Do not copy the flat Gate
  catalog into a directory of unrelated Rust files or make a catch-all utility
  module. Use request, credentials, administration and configuration submodules.
- Composition roots only wire services. Detection owns verdict computation;
  enforcement consumes it and never duplicates scoring.
- Do not duplicate features, create parallel implementations inside Rust, or
  fragment cohesive code into forwarding-only modules. Each responsibility has
  one owning implementation and one contract; all consumers reuse it. Extract
  shared code when repeated semantics justify it, within the context that owns
  those semantics. File/crate boundaries need a responsibility or dependency reason.
  Standard lib.rs/mod.rs namespace facades are allowed; redundant forwarding
  functions and artificial modules without a boundary responsibility are not.
- Keep pure transforms separate from I/O, clocks and randomness. Inject these
  dependencies at boundaries. Avoid unsafe code unless separately justified.
- Unit tests are mandatory for every implemented responsibility and negative
  boundary. Put unit tests beside the implementation, integration tests under
  crate `tests/`, fixtures under a context-specific fixture directory.

### Non-negotiable parity

1. Preserve all existing scoring fixtures and regression cases, including Core
   versus Gate premises. Add differential boundary tests; six freeze goldens alone
   do not establish full-engine parity. Never regenerate expectations to hide drift.
2. Capture raw ClientHello, ordered HTTP headers, HTTP/2 SETTINGS and priorities
   before frameworks normalize them. Prove raw-socket rejection/forwarding parity.
3. Preserve HMAC domain separation, UTF-8 canonicalization, big-endian integers,
   base64url padding rules, constant-time comparisons and credential expiry/binding.
4. Audit canonicalization must preserve NFC, byte lengths, sorted collections,
   decimal formatting and empty fields. Existing WALs and proofs must still verify.
   The baseline Go 1.26.3 selects x/text normalization Unicode 15.0.0; x/text's
   alternate Unicode 17 table is selected only by Go 1.27+. Pin the baseline
   behavior, including stream-safe CGJ insertion, rather than using an arbitrary
   newer normalizer. Normalization-version compatibility needs explicit vectors.
   Valid Merkle roots/proofs stay byte-identical. Invalid proof framing may be
   hardened fail-closed: reject extra inclusion-path nodes and malformed hash
   widths, including fabricated roots for structurally impossible paths.
   Audit duplicate signal IDs retain the Go 1.26 sort.Slice permutation; a
   stable Rust sort is not historical hash parity. The narrow Rust compatibility
   implementation retains the upstream BSD notice. Array rule/verdict bytes
   preserve their source behavior instead of applying extra normalization.
   Witness hardening rejects a replayed older head even if previously observed,
   a changed Merkle root at the same size, missing/malformed roots, wrong node
   or invalid writer signature. Restore authenticates the prior witness signature;
   deployment still needs independently durable latest-head/anti-rollback state.
5. Missing required signals, replay, invalid signatures/settings and storage
   outages must retain fail-closed behavior. Erasure, kill switch and permanent
   bans retain dual control. Never gate Pass on motor richness or speed.
6. Rust WASM must preserve browser exports and collector behavior; update its
   loader and remove Go runtime dependency only after real-browser comparison.
7. Preserve T4 ceiling and defense-only lab isolation. Measured catalog results
   must never become claims of universal bot detection.

### Records and documentation

All new specifications, decisions, execution records and evidence covers belong
to Specfold documents. `.spec/` stores reviewable canon; `.spec.local/` stores
private working notes and raw local evidence and is gitignored. Do not copy keys,
tokens or personal data into either tier. Historical SoT references remain
provenance; unavailable `sots/` contents must not be invented or claimed imported.

Rebuild public docs as authored Markdown using pinned
`remote_theme: modootoday/jekyll-theme-modootoday@<reviewed tag or commit>` and
standard GitHub Pages configuration. Do not generate documentation content using
the legacy docsgen scripts. Migrate existing design tokens to the theme's supported
token overrides. Validate source and built site with the theme checker. GitHub
Actions must enforce documentation freshness before releases and build/test across
Linux, macOS and Windows. Design and implement crates.io Trusted Publishing through
OIDC, preserving least-privilege job permissions and protected release environments.
No long-lived crates.io token is a substitute for the requested OIDC release path.
All authored project documentation and source comments must be written in English.
This applies to public docs, internal SoTs/plans/change notes, authored evidence
summaries and private working notes, skills, README files and code doc comments.
Keep immutable original evidence, third-party quotations and intentional
multilingual test data intact; these are source data, not authored explanatory
prose. Preserve literal identifiers, paths, hashes and recorded results during
translation. Conversation language does not change the project language policy.
Documentation must describe verified shipped behavior.

### Completion and integration

Audit all final Rust runtime/build/test dependencies, Node, Ruby/theme and
container bases against current vulnerability databases. Resolve reported
CVE/advisory findings with maintained fixed versions and rerun the relevant
tests/scans. A required scan that did not run is not a clean result. Record
advisory IDs, affected paths, fixed versions, database time and residuals in
Specfold evidence. Prefer vetted maintained crypto over custom cryptography;
any replacement implementation requires its own normative contract and tests.

This session targets the new Rust branch, not maintenance of the old Go product.
Keep Go source/dependency manifests frozen as the migration oracle; its baseline
vulnerability findings are provenance, not a Go patch backlog. Remove Go from
final shipped build/deployment paths as Rust replacements pass their gates.

Every Go source and test responsibility must be mapped to implemented Rust code
and evidence. All binaries, WASM, Docker images, Compose, CI/release paths and
public adapters must ship Rust. Pilot/restart/replay/failure tests and the complete
Docker attack, Gate, Pass and swarm suite are mandatory; host runners do not count.
Run formatting, Clippy with warnings denied, workspace tests and WASM builds.

Only after all gates pass, acquire the git mutex, fetch shared main, integrate it
into the migration, rerun gates, merge to shared main without force and publish.
Delete the completed migration branch locally/remotely after confirming main
contains it. Do not delete unrelated contributors' branches. No partial migration
may be called complete or merged as the final Rust replacement.

Before that final merge, remove the Go product sources, obsolete Go build/WASM
runtime paths, migration-only Go generators, retired documentation generators,
unused legacy assets/configuration and stale CI/deployment references. Retain
required frozen fixtures and provenance in their canonical Rust/Specfold homes.
Optimize .gitignore, Docker build contexts and Cargo package include surfaces:
private .spec.local evidence, caches, local credentials, generated outputs and
the defense lab must not leak into public runtime/package artifacts. Verify the
cleaned final tree through the complete gates before merging; cleanup is not an
untested post-merge action, and published Git history is not rewritten.

## Integration adapters and agent surfaces

The expanded Cross-OS/Cross-Platform/Cross-Lang development scope, architecture,
target-family catalog and conformance gates are canonical in
[[sot:root/adapter-ecosystem]]. Adapters must satisfy that contract in addition
to the migration invariants below.

Include systematic Rust attacker/defender wargame simulation crates and an
extensible bypass regression catalog. Targets are restricted to this project's
isolated deployment; third-party probing is prohibited. Keep attacker artifacts
out of public defender runtime images and normal installation. Record attack
attempts, errors, skips, verdicts and human control outcomes without excluding
failures from denominators or calling CHALLENGE an ALLOW. Docker full-lab pilots
must demonstrate reproducible attack-to-enforcement evidence. Wargame expansion
does not authorize changes to frozen scoring weights, predicates or verdict bands.

Deliver a Rust humanymous CLI for supported operating systems and server
environments. Include doctor diagnostics and install --dry-run planning before
installation: dry-run must not modify files, services, privileges or network
configuration, and actual install must report exact managed changes and support
safe repeat execution. Validate native OS detection, prerequisite failures,
configuration conflicts, local-only management binding, rollback/error handling
and generated service configuration through unit tests and real OS pilots.
Ship CLI artifacts through the same verified cross-OS release pipeline.

The engine uses one stable combination implementation for scoring and traces,
following the existing Go trace path's first-seen group/layer ordering. Frozen
finite policy values, caps, weights, verdict bands and promotion predicates are
unchanged. Non-finite numeric policy/contributions return a typed error; callers
must fail closed rather than manufacture an ALLOW verdict from invalid arithmetic.
This input-validity boundary does not authorize scoring-policy changes.

The final Rust delivery includes a Node/Bun adapter package supporting Express
and Hono, published to npm through GitHub Actions trusted OIDC publishing, and
an nginx plugin adapter. Adapters activate the shared security and management
capabilities without duplicating the Rust policy engine. Management access must
be local-only by default; forwarded client headers cannot establish local trust.
Verify header validation, security-layer insertion, route reservation/collision,
streaming and existing application behavior in unit, pilot and Docker e2e tests.
Document capability and transport boundaries honestly rather than claiming all
features are automatically available through middleware alone.

Before final cutover, consolidate development instructions into AGENTS.md and
.agents/{rules,skills,agents}, rewriting them for the Rust development workflow.
Remove obsolete .gemini, .codex, .claude, .grok, .cache and .agent-rules trees
after preserving necessary evidence under .spec/.spec.local. Stop generating
vendor mirrors. User-facing Agent Skills belong in root skills/, each in its
own context directory with a standards-compliant SKILL.md and only necessary
supporting resources; keep them separate from developer-only .agents/skills.

All final skills require measured evaluation and improvement with modoo.today
skills' modootoday/skill-factory/codex-plugin-eval. Retain paired with/without
results, activation evidence, case-level graders and review of failures under
.spec.local, with a canonical acceptance summary in .spec. A successful syntax
check or ungraded/null result is not performance acceptance. Install the complete
skill-factory package because the evaluator imports shared resources; use its
Linux isolation requirements and bounded authenticated evaluation configuration.

## Why

The user requested complete Rust refactoring with mandatory modularity, tests,
Specfold canon and a fresh documentation site. Existing AGENTS hard constraints
remain binding. Source analysis found 26 internal contexts and 804 Go test
functions. Gate, network capture and audit continuity dominate migration risk.

The design panel and adversarial review identified the parity requirements above
as ship blockers. SRE requires real deployment/restart evidence; privacy requires
audit/erasure continuity; evaluator requires honest measured claims. No new
scoring policy is authorized by a language refactor.

## Verification

- `spec check` validates the canonical document graph.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo test --workspace --locked` validate Rust slices.
- `go test ./...` preserves the oracle until cutover.
- `bash scripts/e2e-docker.sh` is the mandatory full-lab authority after Rust wiring.
- Module inventory and execution records track remaining work explicitly.

## Audit storage recovery boundary

JSONL recovery is bounded per frame including its newline. Fully framed corrupt
records are fatal. Only an incomplete final frame of the terminal segment may
be discarded, with truncation synced before success. Recovery reports loss and
never constitutes hash/HMAC/checkpoint verification. The caller must own the
writer lock and a service-controlled directory; symlink rejection alone does
not establish safety against concurrent hostile directory replacement.

The native WAL holds a cooperative OS lock for its lifetime; mutation requires
exclusive Rust access. Each append must write all framing bytes and sync before
success. Any disk error poisons the writer until restart. Segment indices are
contiguous and bounded to the ten-digit filename domain. Missing checkpoints
are explicitly distinct from independent anchoring. Native permissions and
cross-process/power-loss validation remain deployment gates.

Startup authentication must reuse the audit verifier and require expected node,
nonempty HMAC key and trusted writer key from installation state. A required
witness implies nonzero witnessed checkpoint coverage. Checkpoints must strictly
grow and include Merkle commitments. An independently retained trusted head must
be present exactly before restoring chain state. Empty history is valid only for
an explicitly authorized first installation without an existing trusted head.
No local verification can prove preservation of an externally unanchored tail.

Durable Log must authenticate recovered state before append, persist records
before advancing the chain, and persist due checkpoints before reporting
success. Any disk failure poisons the writer. Emit-and-act releases its closure
only after these boundaries; a durable record followed by checkpoint failure is
an ambiguous logical operation requiring explicit recovery, never blind retry.
UUIDv7 uses OS entropy and fails closed if entropy is unavailable. Local writer
signatures are not independent witness anchoring.

Configured witness co-signing must fail closed: no writer-only fallback after
refusal. Restore must verify persisted witness signatures and must not reset an
already-known witness head to empty/older local storage. Reference in-process
co-signing is separate from actual independent authority and durable antirollback
state; checkpoint cadence limits independent anchor coverage explicitly.

Audit lifecycle classification preserves cumulative inclusive retention windows;
no tier label claims physical archival or erasure. Liveness requires an observer
outside the watched process, expected-node provisioning and authenticated/replay-
checked receipts before state transition. The state registry does not authenticate
messages. Invalid cadence, duplicate registration or observer-clock regression
must not reset deadlines or return a false healthy indication.

Proof export must distinguish unsigned current/prefix roots from exact persisted
signed checkpoints. Verification reuses the shared Merkle implementation and
requires separately trusted writer/witness keys. A required witness must anchor
the first durable record immediately before periodic cadence begins, preserving
strict recovery after an early restart without relaxing witness coverage.

Sealed key compatibility preserves the frozen scrypt/AES256-GCM format while
rejecting malformed key widths, noncanonical envelope encodings and ordinary
empty-passphrase operation. Any authentication/parse failure must return an
error, never mint replacement identity or silently empty a linkage vault.
Compatibility import, physical durable storage and dual-control erasure are
separate gates. Owned-buffer zeroization is not proof of backup/OS erasure.

Per-subject linkage vault restore must reject duplicate keys, invalid widths,
key/tombstone conflicts and dangling reverse handles. Shredded subjects cannot
be reminted. Derivation and key destruction serialize on one state lock. KDF
failure never falls back to a cheaper algorithm. Exposing erasure requires a
verified dual-control permit and durable persistence of the resulting snapshot;
a test-only permit does not constitute an operational approval workflow.

### Native runtime process Docker pilot

Integration checkpoint (2026-11-07): the next local candidate registers 38
workspace members, including Apache native and the .NET export facade. Its
lockfile incorporates the approved runtime capture/challenge/rustls edges,
desktop test-support edge and .NET dependencies. Offline resolution attempted
an unrelated lazy_static downgrade; the existing version and checksum were
preserved. Locked no-dependency metadata succeeds; this is graph inventory,
not compilation or native qualification. The exact 8132117 hosted candidate
does not include these changes. Its Ubuntu actor stopped after 15 of 88
harnesses; Node product pilots remain required, and unknown ignored tests must
not be relabeled as helpers. Docker wargame evaluation remains failed with
19 errors, seven unsupported cases and no evaluated cases.

The subsequent isolated Python validation graph window adds only existing
audit/native-security/signals development dependencies. A selected offline
Cargo update resolves zero external package changes and preserves all locked
versions; locked inventory metadata succeeds. The separate Waitress 3.0.2
fixture is a hash-pinned upstream test dependency, not authored Python product
implementation or evidence of an executed WSGI integration. Local packaging
checks and actual hosted HTTP qualification remain separate gates.

The lab runtime-process profile executes the real humanymous-runtime binary with
private piped startup/readiness, actual durable audit storage and an owned
loopback origin inside one network-none non-root container. Its Rust pilot
reuses runtime canonicalization and integrity signing, never copies a detector.
Positive fixtures are client assertions, not human/browser qualification.
Measure origin effects for valid requests and zero extra effects for replay,
body mutation, missing session/report, reserved routes, unsupported capture and
ambiguous framing. Check credential stripping, duplicate Set-Cookie preservation,
authenticated audit recovery and session invalidation after process restart.
Report unsupported collector/TLS/H2 and independent origin isolation explicitly;
this bounded pilot does not complete full Core/Gate/browser/AT e2e.

## Shared Go-compatible JSON string sink

The root-owned signals wire encoder adds quote_json_go_to over std::io::Write.
The existing String API delegates to this same encoder. It preserves JSON control
escapes, UTF-8, Go HTML escaping and U+2028/U+2029 bytes, emits bounded character
chunks and propagates sink failure without claiming that partial output is valid.
Audit may reuse it for counting/replay/signing encoders after the exact candidate
is verified; this changes no signature format, policy, score or dependency edge.

The two new tests compare all valid Unicode scalar values against the prior serde_json-plus-replacements encoder and inject a partial-write failure. They actually passed within the six-test signals wire selector in the post-Pages allocated batch against source56a2acdb and Auditc26a5b53 plus its explicit usize annotation. Combined signals/Audit all-target check and strict Clippy passed; four selected harnesses passed26 unique tests with125 captured inputs unchanged. Audit checkpoint parity covered180 frozen Go signature vectors. Initial Audit E0689 failure is retained separately. Raw evidence is in .spec.local/root/evidence/20261107115851-audit-key-custody-frame-checkpoint-validation-raw. This does not qualify the full workspace, operational bounded-memory or whole Audit S1/S2/S3 behavior.
## Bootstrap test ownership dependency integration

The Windows-only bootstrap dev-dependencies now reuse workspace
humanymous-test-support and serde_json. The lock change adds exactly these two
existing package edges without package additions or version upgrades. ManagedChild
owns direct-child wait/reap in rejection tests; closed JSON observations preserve
unknown outcomes when execution evidence is missing. This graph decision does
not qualify the pending bootstrap test refactor or a CEF runtime run.
Actual offline Windows cargo tree resolution and a subsequent locked resolution
both succeeded. The earlier immutable 77ca7d9f workspace all-target build exited
zero in 643.964 seconds with 2427 source files unchanged; it predates these edges
and is not evidence for the new test source or GUI/product e2e.

## Managed pilot context byte commitment dependency

The .NET adapter's test-only hosted harness may depend directly on the existing
workspace sha2 primitive to hash the bounded context bytes read through a retained
native guard. This adds one dev-dependency/lock edge to sha2 0.10.9, no package
version changes and no production dependency. Use standard lower-case hex output;
no new hash algorithm or unrelated integrity adapter forwarding API is introduced.
Content equality is not producer identity or Ready. The native producer-identity
gate remains mandatory and Unsupported must stop before any Host command.
Actual offline graph resolution and subsequent locked offline resolution passed.
Future consumer code and actual hosted process behavior require separate proof.

## Resource watermark initial context registration

Root accepts the source-reconstructed watermark contract anchored to14 baseline
Go files; original SoT-08 remains NOT_FOUND, never claimed recovered. The cohesive
humanymous-watermark context becomes workspace member39. Initial frozen source
contains exact legacy-v1 HMAC/carrier and bounded volatile ledger/reservations,
not resource codecs, authenticated HTTP trace or product qualification. No scoring
or automated ban change is introduced. Existing hmac0.12.1/sha20.10.9/subtle2.6.1/
zeroize1.9.1 are reused without external package/version changes. Typed secret
ownership does not claim erasure of upstream transient crypto state. New issuance
rejects invalid identifiers/ID0, IDs never wrap or reuse, explicit TTL/monotonic
clock/capacity/poison/cancellation rules remain mandatory. Lookup is unverified
operator metadata until separate MAC/authentication/audit integration.
All10 frozen package files match the owner handoff hashes. Actual offline tree
and subsequent locked workspace tree resolved39 members;16 authored tests are
NOT_RUN. Codec dependencies, resource semantics, native/HTTP/browser/Docker V2-V5
remain separate required gates. Legacy Go removal is not authorized by registration.

## Distribution notice claim scope correction

Root public THIRD_PARTY_LICENSES.md and NOTICE preserve the historical Go module
inventory and project copyright/license text, while explicitly distinguishing
current Rust candidates. Remove unverified assertions that every Rust archive or
image contains those root documents or that a summary table alone satisfies all
third-party notices. The copied Go Audit sort notice remains LICENSE-Go.txt; its
exact source-bound archive/image inclusion is a separate delivery correction.
Known-notice inventory is partial and no complete Rust distribution compliance
or actual image/archive verification is asserted by this prose-only correction.
