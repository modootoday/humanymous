# Local Docker environment — the detector vs the bots

**Environment matrix (all assumed usage stacks):** see
[`lab/ENVIRONMENTS.md`](lab/ENVIRONMENTS.md) — per-adapter homes under
`adapters/<name>/`, lab scenarios under `lab/scenarios/`, project prefix
`humanymous-*` (never reuse `humanymous-pages-preview`). Compose authorship is
not Rust product e2e success.

A complete humanymous stack in containers, defined as **modular compose fragments**.
The detection stack (Core engine + reverse-proxy Gate + a demo origin) runs long and
is viewable from the host; the bots (the automation catalog) run on demand and are
**network-sandboxed**.

Running everything in containers — rather than all on one loopback host, as the
project originally did — is what finally exercises the **network layer** of
detection: the engine can recognize a container-network address and can notice
one browser fingerprint appearing across three real subnets. Neither condition
can be exercised faithfully when every participant uses `127.0.0.1`.

## Layout (golang-standards)

```
build/                      # Dockerfiles (+ per-file .dockerignore overrides)
  core.Dockerfile           #   cmd/server  (also the public demo image)
  gate.Dockerfile       #   cmd/gate
  bots.Dockerfile           #   Playwright + Go attack binaries
configs/dev.env             # dev-only env (admin tokens, targets) — env_file'd
deployments/
  compose.yaml              # top-level; `include:`s the fragments
  compose/networks.yaml     #   web + lab-a/b/c (SRP: topology)
  compose/defenders.yaml    #   core + origin + Gate
  compose/bots.yaml         #   attack / conformance / swarm
  k8s/                      #   Kubernetes manifests for the published Gate image
  systemd/                  #   systemd unit to run the Gate binary on a host
  origin/                   # nginx shop the Gate protects
  bots/                     # bots orchestration scripts
  artifacts/                # run outputs land here
```

## Topology

```
  host :8443 (core)   host :8444/:8445 (gate)
        │                         │
  ┌─── web (bridge, host-visible) ────────────────────────┐
  │  core   gate ──proxies──▶ origin                 │
  └────────────────────────────────────────────────────────┘
  ┌─ lab-a 172.30 ────┐ ┌─ lab-b 172.31 ────┐ ┌─ lab-c 172.32 ────┐
  │ (internal: no      │ │ internet route)   │ │                   │
  │  bots / bot-swarm-a│ │  bot-swarm-b      │ │  bot-swarm-c      │
  └──────────▲─────────┘ └────────▲──────────┘ └────────▲──────────┘
             └── all attack core / gate, which join every subnet
```

**Safety by construction:** the `lab-*` networks are `internal: true` (no route
off-box) and the bots containers attach to *only* a lab network — so the automation
can physically reach nothing but the detector. The mandate ("local target only") is
enforced by the network, not by convention.

## Quick start

```bash
# from repo root — Make targets wrap compose (where `make` is available):
make up             # build + start the detection stack (core :8443/demo, gate :8444, admin :8445)
make attack         # run the bots (automation catalog) vs the engine (47 profiles)
make e2e-assert     # assert the last attack artifact (expected blocks, no baseline denial)
make swarm          # multi-subnet correlation swarm (proxy_rotation across 3 subnets)
make gate-e2e       # Gate proxy-layer conformance (34 checks)
make e2e            # full Docker e2e suite (attack + assert + gate-e2e + swarm + overlays)
make e2e-quick      # Docker e2e without swarm/overlays (faster iteration)
make down           # tear everything down

# or the one-shot script (same authority as CI):
bash scripts/e2e-docker.sh

# or drive compose directly from deployments/ (cross-platform; no make needed):
docker compose up -d --build core origin gate
docker compose run --rm bots
docker compose --profile swarm up --abort-on-container-exit bot-swarm-a bot-swarm-b bot-swarm-c
docker compose run --rm gate-e2e
docker compose down -v
```

> **E2E policy:** completion authority for end-to-end detection/Gate validation is **Docker only**. Host `node test/e2e/runner.mjs` against a loopback binary is for profile authoring, not for claiming the suite passed.

The authoritative Linux runner prints every Docker command directly, marks every
phase `START`/`PASS`/`FAIL`, emits a heartbeat every 30 seconds, and applies a hard
timeout to each phase. Output is also mirrored to
`.agent-runs/e2e/<run-id>/e2e.log`; the machine-readable current phase is in the
adjacent `status.json`.

Follow the newest run from another terminal without waiting for its command to
return:

```bash
sh scripts/e2e-watch.sh
```

Use `sh scripts/e2e-watch.sh --once` (or PowerShell `-Once`) for a non-blocking
status snapshot.

On a Docker Desktop workstation, `pwsh -File scripts/e2e-watch.ps1` follows the
same log. `scripts/e2e-docker.ps1` is a troubleshooting convenience only; it is
not completion authority and intentionally does not claim the Linux overlay gate.
GitHub Actions uploads `.agent-runs/e2e/` on failure as well as success.

Admin console: `https://localhost:8445/__hmn/admin/console` — dev token
`operator:e2e-operator-token` (from `configs/dev.env`). Certs are self-signed;
accept the browser warning.

Core and Gate console logs are JSON Lines in the Docker lab, with Docker's local
driver capped at three 10 MiB files per service. To accumulate readable plain
text and JSONL on the host at the same time:

```bash
mkdir -p deployments/artifacts/logs
# Linux only: the distroless daemons run as uid/gid 65532.
sudo chown 65532:65532 deployments/artifacts/logs
docker compose -f deployments/compose.yaml \
  -f deployments/compose/logging-files.yaml \
  up -d --build core origin gate
```

Inspect `deployments/artifacts/logs/core.log`, `core.jsonl`, `gate.log`, and
`gate.jsonl`. These are best-effort operational diagnostics, not the
tamper-evident audit stream. Rotate them externally and never put them on the
audit, keystore, or settings storage volume.

Validate both accumulated formats after startup:

```bash
node scripts/assert-operational-logs.mjs
```

## Published images (pull-only production path)

The `compose.yaml` above is the **local-build lab**: it builds images from source
(`build/*.Dockerfile`) and wires the Core engine, Gate, a demo origin, and the bots
together for Red/Blue work. The release workflow publishes one image to GitHub
Container Registry (Apache-2.0, multi-arch `linux/amd64` + `linux/arm64`,
cosign-signed):

| Image | What it is |
|---|---|
| `ghcr.io/modootoday/humanymous-runtime:latest` | The Rust runtime gateway, built from `build/rust/runtime-candidate.Dockerfile`. A candidate component: full product qualification is false. |

`:latest` tracks the newest release. The legacy Go `humanymous-gate` and
`humanymous-core` images are no longer published from this branch.

`compose.release.yaml` is the **pull-only** counterpart to the lab file: it references
`ghcr.io/modootoday/humanymous-runtime:${HMN_VERSION:-latest}` with **no `build:` and no
secrets**, and runs the runtime hardened (scratch image, non-root, read-only rootfs,
dropped capabilities) with a durable audit WAL and sealed custody on a named volume.
The Rust runtime is **not** a drop-in replacement for the Go Gate edge: it takes no
arguments and reads one private JSON configuration document on standard input, it
listens and reaches the origin on loopback only, and it has no TLS, ACME, admin plane,
health endpoint or SIGTERM drain. You supply the TLS front proxy (`edge`), and the
runtime shares its network namespace:

```bash
cp .env.example .env                                   # HMN_EDGE_IMAGE, HMN_ORIGIN_NET
cp humanymous-runtime.example.json runtime.json && chmod 0600 runtime.json
docker compose -f compose.release.yaml up -d
# Or pipe configuration explicitly on stdin:
# docker compose -f compose.release.yaml run --rm -T runtime < runtime.json
```

The image ships an empty `/var/lib/humanymous` owned by uid/gid 65532 with mode 0700,
so Docker gives a new `hmn-data` volume that owner and mode on first mount. Provision
sealed audit custody (`keys/keys.sealed`) once before the first start using the
shipped CLI command (passphrase on stdin only, never argv or env):

```bash
printf '%s\n' "$PASSPHRASE" | humanymous custody-init --directory /var/lib/humanymous/keys
```

The command refuses existing, pending, symlinked, or permission-widened custody and
prints only `{"created":true,"writer_public_key":"<64-hex>"}`. The full Go flag
mapping and remaining gaps are in [`k8s/README.md`](k8s/README.md#go-flag-mapping).

Beyond Compose, two more ways to run the same runtime ship here: **[`k8s/`](k8s/)**:
Deployment/Service/PVC/Secret manifests (hardened, edge placeholder sidecar, unattended
startup via the `0400` Secret mount at `/run/secrets/humanymous_runtime_config`), and
**[`systemd/`](systemd/)**: a `humanymous-runtime.service` unit that feeds the
configuration with `StandardInput=file:`. A Rust test
(`crates/sdk/humanymous-runtime/tests/gateway/deployment_manifests.rs`) validates the
shared example configuration with the runtime's own `Configuration` type and checks
that these manifests name the Rust runtime, not the Go Gate.

## Verified result

- **Attack run**: all 45 bot profiles blocked (DENY/CHALLENGE) out of the
  47-profile catalog (45 bots + 1 detection-ceiling + 1 baseline); the baseline
  (a Playwright/CDP session, not a physical human) is not denied. Reference-
  measured on the maintainers' hardware, n=1 — not a guarantee.
- **Swarm**: `l5.ip.datacenter_asn` on first contact, then
  `l5.correlation.proxy_rotation` once the shared fingerprint spans the three
  subnets (risk 59 → 75.4, DENY).
- **Gate conformance**: 34/34.

## Notes

- **Headful profiles** (human, nodriver, xvfb_headful, ai_agent, anti-detect) run
  under `xvfb-run`; headless profiles ignore it.
- **The Detection Observatory is loopback-only by design** and fail-closes on any
  non-loopback bind, so it is not containerized. Run it locally:
  `HMN_PLAYGROUND=1 make run` → https://localhost:8443/playground.
- **Windows**: put `C:\Program Files\Docker\Docker\resources\bin` on `PATH`, or
  `docker build` can't find `docker-credential-desktop`.
