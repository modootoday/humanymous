# Docker engine affinity and cleanup scope

## Local engine priority (owner decision 2026-12-19)

Local Docker work follows a strict **WSL-first, Windows-Desktop-fallback**
engine priority (superseding the earlier 2026-11-07 Windows-Desktop-only local
policy):

1. **Primary — Local WSL Linux Docker engine (`local-wsl-docker`)**:
   - Inside WSL (Linux): invoke `docker` against the local Linux daemon socket
     (`unix:///var/run/docker.sock`) with `OSType=linux`.
   - From a Windows host: prefer the WSL Docker engine via `wsl.exe` (targeting
     `HUMANYMOUS_WSL_DISTRO` when set, otherwise the default WSL distribution)
     against `unix:///var/run/docker.sock` with `OSType=linux`.
   - Do not change the user's default Docker context.
   - Before build, run or cleanup, preflight and record the venue
     (`local-wsl-docker`), WSL distribution (when invoked from Windows),
     client/server versions, endpoint (`unix:///var/run/docker.sock`), server
     engine ID and `OSType=linux`. If `HUMANYMOUS_DOCKER_WSL_BASELINE` is
     supplied, verify the observed engine strictly against that baseline. Keep
     the observed server ID constant throughout the run and cleanup; an
     unexpected change stops the operation before mutation.
   - Setting `HUMANYMOUS_DOCKER_ENGINE=wsl` disables fallback and fails closed
     when WSL Docker is unavailable.

2. **Fallback — Local Windows Docker Desktop Linux engine (`local-windows-desktop-fallback`)**:
   - Used only when the primary WSL Docker engine is unavailable (or when
     explicitly selected via `HUMANYMOUS_DOCKER_ENGINE=windows-desktop`).
   - Never fall back mid-run or switch engines between build, run and cleanup:
     the engine selected at preflight stays bound for the entire operation.
   - Invoke the resolved Windows `docker.exe` with explicit
     `--context desktop-linux` for each direct Docker CLI operation. If it is
     absent from PATH, resolve
     `C:/Program Files/Docker/Docker/resources/bin/docker.exe`. If neither WSL
     Docker nor Windows Docker Desktop is available, stop and report the
     missing prerequisite.
   - Prepend `C:/Program Files/Docker/Docker/resources/bin` to that child's
     PATH while preserving existing entries so companion executables such as
     `docker-credential-desktop.exe` and CLI plugins resolve. Do not edit
     global PATH, credential-store settings or credential contents to bypass a
     missing helper.
   - Require the `desktop-linux` endpoint
     `npipe:////./pipe/dockerDesktopLinuxEngine`, `OSType=linux`, an
     independently observed Desktop baseline
     (`HUMANYMOUS_DOCKER_DESKTOP_BASELINE`) when required by the runner, and
     the same engine ID throughout the operation.

Successful engine `info` is insufficient toolchain preflight: it may not invoke
the credential helper that an image pull needs. Preserve any initial pull
failure privately with command/exit provenance and secret-safe output; do not
print helper credential responses or treat a later corrected run as the
original attempt.

WSL Docker and Windows Docker Desktop are **distinct engines**: never merge
their images, caches, timings or receipts as one environment, and always record
which venue (`local-wsl-docker` vs `local-windows-desktop-fallback`) executed.
Historically (2026-11-07), Root observed Windows Docker Desktop 29.9.2 on
`desktop-linux` and a WSL-native 29.1.3 engine on a Unix endpoint with a
different engine ID; those remain historical observations, not required future
versions or proof of current health.

## WSL, act and hosted runners

Local `act` and Docker-SDK clients follow the same **WSL-first, Windows-Desktop-fallback**
policy:

- Primary (WSL): bind `DOCKER_HOST=unix:///var/run/docker.sock` inside WSL
  (`wsl-act-linux`) and verify the server ID queried through that connection
  matches the preflighted WSL engine ID.
- Fallback (Windows Desktop): when WSL Docker is unavailable or Desktop is
  explicitly selected, supply `DOCKER_HOST=npipe:////./pipe/dockerDesktopLinuxEngine`
  (`windows-act-desktop-linux`) to the child process and verify the queried
  engine ID against the Windows Docker Desktop preflight.
- Never assume an SDK client honors the Docker CLI context; if actual client
  affinity cannot be established, do not start the workload or claim parity.

Genuine hosted Linux runners use their own allocated Docker engine. Record their
endpoint, engine ID, versions, image digest and actual runner provenance
separately. Local WSL, local Windows Desktop fallback, local `act` and
GitHub-hosted results remain distinct. Never spoof GitHub environment variables
to bypass hosted-only guards or label a local execution as hosted evidence.

## Cloud containers

A cloud session's Linux container may run its own Docker daemon. Record that
venue as a cloud container, with its endpoint, engine ID and versions, apart from
local Windows, WSL, `act` and GitHub-hosted results. It is not a GitHub-hosted
runner and never stands in for one. Rule 97 covers coordination there.

The lab accepts this venue only when it is named explicitly (owner decision
#152-1): `--venue cloud-container --engine-id ID` on the lab `run` and
`engine-preflight` and standalone `cleanup`, or on `humanymous-delivery pilot
docker`; `product-e2e` is cloud-container only and binds the same way. Each
flag is given at most once. Observe the engine
ID first (`docker --host unix:///var/run/docker.sock info --format '{{.ID}}'`)
and pass it; never let a tool infer the venue from the selected daemon. Every
command uses that explicit Unix socket, and the run stops before mutation when
the observed ID differs or when `DOCKER_CONTEXT`, a Desktop proxy or baseline,
or another `DOCKER_HOST` is set. The receipt records the venue, the bound and
observed engine IDs and `authenticated_provenance: false`. The venue never
makes `full_product_qualified` true; hosted CI stays the qualifying venue. The
canon is `.spec/sot/container-test-environments.sot.md`.

## Image cleanup authorization

Run `image prune -a` only after an explicit user request for that image cleanup,
against the verified intended engine. Image-cleanup authorization does not cover
container removal, volume removal, build-cache pruning or `system prune`.
Preserve containers, volumes and build cache unless separately authorized. Do
not remove containers to make images eligible for pruning or add broader cleanup
flags. Record the exact engine and cleanup scope before and after the operation.

Engine affinity is a prerequisite, not an execution allocation. Existing quiet
windows, lane ownership, resource budgets and product-e2e gates still apply.
