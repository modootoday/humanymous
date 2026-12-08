# Humanymous usage-environment Compose matrix

Thin index only. Each environment keeps its own directory + `compose.yaml`
(or includes an existing canonical file). Writing Compose is **not** product e2e
success (`test/AGENTS.md`, rule `60-e2e-docker-only`, SoT
`container-test-environments`).

## Conventions followed

| Rule | Where |
| --- | --- |
| Per-adapter Compose home | `adapters/nginx/compose.yaml` (+ README pilot commands); S6 packet `nginx-compose-pilot` |
| Lab layout | `.spec/sot/container-test-environments.sot.md` → `deployments/lab/` + `topology/`, `authority/`, `clients/`, `adapters/`, `scenarios/`, `providers/` |
| Oracle e2e modular include | `deployments/compose.yaml` → `deployments/compose/*.yaml` |
| Docker-only product gate | `test/AGENTS.md`, `.agents/rules/60-e2e-docker-only.md` |
| Engine affinity | `.agents/rules/96-docker-engine-affinity.md` — Windows Desktop `desktop-linux` |
| Defense-only / internal nets | Lab `internal: true`; no third-party probing |
| A11y | No motor-gated challenge environments invented here |

**Project prefix:** always `humanymous-<family>-*` (e.g. `humanymous-lab-go-product`,
`humanymous-nginx-native`). Never reuse `humanymous-pages-preview`.

## Adapter component homes (`adapters/<name>/`)

9-adapter Clean-Room Compose quick reference (`network_mode: none`, `user: "65532:65532"`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `full_product_qualified: "false"`):

| Environment | Compose | Project prefix | Profile / Service | Ports | Healthcheck | Product gate fed |
| --- | --- | --- | --- | --- | --- | --- |
| nginx native module (`1.30.6` / `1.26.3` LTS) | `adapters/nginx/compose.yaml` | `humanymous-nginx-native` | (default) `native-pilot`; `lts` `native-pilot-lts` | none (`network_mode: none`) | process exit / pilot report | adapter-conformance; **not** rust-product-lab |
| apache HTTPD module (`2.4.70`) | `adapters/apache/compose.yaml` | `humanymous-apache-native` | (default) `native-pilot` | none | process exit / pilot report | adapter-conformance |
| node / Bun host (`22`/`24` & `1.3.14`) | `adapters/node/compose.yaml` | `humanymous-node-pilot` | (default) `host-pilot`; `cleanroom` `cleanroom` | none | process exit / host_process | rust-authority-node-ipc + cleanroom component |
| go fixture & cleanroom (`1.24`/`1.26.10`) | `adapters/go/compose.yaml` | `humanymous-go-fixture` | `fixture-export` `fixture-export`; `cleanroom` `cleanroom` | none | export / cleanroom exit | input to go-product lab + cgo cleanroom |
| python WSGI/ASGI (`3.12`/`3.13`) | `adapters/python/compose.yaml` | `humanymous-python-pilot` | (default) `host-pilot`, `host-pilot-py313` | none | process exit / cleanroom pilot | cleanroom adapter component (Wheel + Waitress/Uvicorn) |
| ruby Rack/Sinatra (`3.3`/`3.4`) | `adapters/ruby/compose.yaml` | `humanymous-ruby-pilot` | (default) `host-pilot`, `host-pilot-ruby34` | none | process exit / cleanroom pilot | cleanroom adapter component (Gem + Rack/Sinatra) |
| dotnet host (`8.0`/`10.0.403` JIT+AOT) | `adapters/dotnet/compose.yaml` | `humanymous-dotnet-pilot` | `host-pilot` `host-pilot` | none | process exit / cleanroom pilot | Linux cleanroom component; Windows tuples separate |
| php PSR-7/PSR-15 (`8.3`/`8.4`) | `adapters/php/compose.yaml` | `humanymous-php-pilot` | (default) `host-pilot`, `host-pilot-php84` | none | process exit / cleanroom pilot | cleanroom adapter component (Composer + PSR-15) |
| native ABI (`C11` & `C++17`) | `adapters/native/compose.yaml` | `humanymous-native-abi` | `abi-pilot` `abi-pilot` | none | process exit / abi-pilot JSON | cleanroom C11/C++17 ABI component |

Lab mirrors (include only): `deployments/lab/adapters/<name>/`.

### Verified multi-version clean-room matrix (Docker `desktop-linux`, isolated component pilots)

Executed under `docker --context desktop-linux` with `--network none --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true` against real `humanymous-authority` / `humanymous-runtime` with fail-closed missing-authority enforcement (`full_product_qualified=false`; never substitutes for full-product Docker e2e):

| Adapter | Runtime Versions | Verified Image & Digest | Verified Result |
| --- | --- | --- | --- |
| `nginx` | Nginx `1.30.6` (`gcc 12.2.0`), Nginx `1.26.3` LTS (`gcc 12.2.0`) | `humanymous/nginx-native:cleanroom-1.30.6` (`sha256:26568c16716af19280b250dd7b3c5fd2bfa94c355e0f4f8425653ad2e73dfa50`), `humanymous/nginx-native:cleanroom-1.26.3` (`sha256:6b225153bbceb33ef1fcf32c48e0105d60c870686a0b95d612a6c2ff186ec50b`) | **PASS 35/35** each (`0 failed, 0 ignored`): `production_profile_status=409`, `connect=400`/`405` (`origin_delta=0`), concurrency `allowed=16`/`rejected=16`, WAL restart+reload |
| `apache` | Apache HTTPD `2.4.70` (`APR 1.7.6`, `APR-UTIL 1.6.6`, `PCRE 10.42`) | `humanymous-apache-native:cleanroom-2.4.70` (`sha256:aa7d5aeec60278cb9721009d30757714337b357c86417c8923b7cbe310af564d`) | **PASS 45/45** (`0 failed, 0 not_run`): `event` 15/15 + `worker` 15/15 + `prefork` 15/15, `cleanupObserved=true` |
| `native` | `gcc 12.2.0` / `clang 14.0.6` (`C11`, `C++17`), `cbindgen 0.29.4` | `humanymous-native-abi-pilot:cleanroom` (`sha256:574a909b4cb790c7529a9aff1a0159f5390b2fe876ea61a3561847f86ec95f50`) | **PASS (`status=passed`)**: `gcc-c11` 6/6, `clang-c11` 6/6, `g++-cpp17` 8/8 (`bounds_verified=true`), `clang++-cpp17` 8/8 (`bounds_verified=true`), `a11y_preserved=true` |
| `node` | Node `v22.23.5`, Node `v24.22.2`, Bun `1.3.14` | `humanymous-node-cleanroom:local` (`sha256:8465b2a4a5f781881fea582acb6a437c6bb245604f54eda4c11d1cc8e0def5a8`) | **PASS 5/5**: CJS+ESM `.node` load, Express+Hono across all 3 runtimes (`ALLOW 201`/`CHALLENGE 409`/`DENY 403`, missing authority `503`, `originEffects=0`, SSE/HEAD/204/304) |
| `dotnet` | `.NET 8.0.34` (`8.0.428` JIT), `.NET 10.0.14` (`10.0.403` JIT + NativeAOT `dynamic_code=false`) | `humanymous-dotnet-cleanroom:local` (`sha256:50f7202a5a67d73424878614c8b01f595f7d379f84da531cc318867e9fca476a`) | **PASS 3/3 targets**: `generic_abi` 1/1, Kestrel `Authority` (`ALLOW 200`/`CHALLENGE 503`/`DENY 403`/`HEAD`/`204`/`304`/`/stream`), missing authority `503` |
| `go` | `go1.24.13`, `go1.26.10` (`linux/amd64`) | `humanymous-go-cleanroom:local` (`sha256:48527ab5dcb6e6712e247bd3b7fd5dc003e3f96a62a0d9f5fcd4d03b1923b3d1`) | **PASS 2/2 toolchains**: `go-abi-demo` 5/5 (`a11y_preserved=true`), cgo `dlopen`, `humanymous-authority` (`409`/`503`), `humanymous-runtime` Gate (`ALLOW`/`CHALLENGE`/`DENY`/`fail_closed_replay`) |
| `python` | `Python 3.12.16`, `Python 3.13.18` | `humanymous-python-pilot:py312` (`sha256:cab79a124053a5886c3023998f9d187de10a2d655e0d78f869d2f807a64b5a29`), `humanymous-python-pilot:py313` (`sha256:5664ed684b65dfbf6df674badc366ca89b54760da8ed7ebecb6cf2d720013e0e`) | **PASS 5/5 each**: PyO3 wheel+sdist clean install, Waitress WSGI (Flask+Django) & Uvicorn ASGI (Starlette+FastAPI) verdicts & fail-closed `503` |
| `ruby` | `ruby 3.3.14`, `ruby 3.4.13` (`x86_64-linux`) | `humanymous-ruby-pilot:ruby33` (`sha256:a6e0e749ccbb7cd034c8d79a6f7e64576e134d4dc15b2dd37315da11075c8eef`), `humanymous-ruby-pilot:ruby34` (`sha256:6659997b7c6e0c84f8e5c3076502c82f0ac21537e470ef86bb271b775ea35ef6`) | **PASS 4/4 each**: RubyGems `.gem` clean install, `Rack::Lint` + `Sinatra::Base` over WEBrick/Rackup verdicts & fail-closed `503` |
| `php` | `PHP 8.3.37`, `PHP 8.4.28` (`cli`) | `humanymous-php-pilot:php83` (`sha256:60b4a5daf37bf81a7d4e9442394e3da2d343c7d9bc3b866898a0d50c1bcbdafa`), `humanymous-php-pilot:php84` (`sha256:85ad54b0eadbc71289bc7038c9be2e1d13e9f6ab4807571e9f2d200f6eba06a7`) | **PASS (`2/2 + 1/1` each)**: `php -l` + `composer validate --strict`, PSR-7/PSR-15 `HumanymousMiddleware` verdicts & fail-closed `503` |

## Lab scenario compositions (`deployments/lab/scenarios/`)

| Environment | Compose | Project prefix | Profile(s) | Ports | Healthcheck | Product gate fed |
| --- | --- | --- | --- | --- | --- | --- |
| topology fixture | `scenarios/topology-fixture/` → `compose.yaml` | `humanymous-lab-topology-fixture` | `controls` | none published | fixture health CMD | topology-fixture only |
| rust controls / pilots | `scenarios/rust-controls/` | `humanymous-lab-rust-controls` | `controls` | none | lab-runner fixture health | rust-product-lab prep |
| authority + Node IPC | `scenarios/authority-node-ipc/` | `humanymous-lab-authority-node` | `authority` | none (`network_mode: none`) | container exit | rust-authority-node-ipc |
| go Gate 8-case | `scenarios/go-product/` | `humanymous-lab-go-product` | `go-product` | internal bridges only | lab-runner / case ledger | go bounded product (**not** full e2e alone) |
| browser B product | `scenarios/browser-product/` | `humanymous-lab-browser-product` | `browser-product` | internal | lab-runner browser drivers | browser product (when allocated) |
| collector WASM component | `scenarios/collector-component/` | `humanymous-lab-collector` | `collector` | none | component run | collector component |
| custody | `scenarios/custody/` | `humanymous-lab-custody` | (file-defined) | none | file-defined | audit/custody component |
| runtime | `scenarios/runtime/` | `humanymous-lab-runtime` | (file-defined) | none | file-defined | runtime component |
| witness overlay | `scenarios/witness/` | `humanymous-lab-witness` | (file-defined) | none | file-defined | witness composition |
| oracle detector-vs-bots | `scenarios/oracle-detector-bots/` → `deployments/compose.yaml` | `humanymous-oracle-*` | `swarm` etc. | host `:8443`/`:8444`/`:8445` | make e2e / scripts | **Go oracle** e2e (not Rust full-product) |
| pages/docs preview | `scenarios/pages-docs-preview/README.md` only | **do not** use `humanymous-pages-preview` | — | — | — | docs/Pages; not product Gate |
| human tester (by hand) | `compose.human-test.yaml` (runbook `docs/how-to/run-human-test-lab.md`) | `humanymous-human-test` | default; `tunnel` | host `127.0.0.1:8443` only (Gate namespace, lab CA) | Gate/origin exec health | human-attested (`local` / `provider-fronted`); **never** rust-product-lab or full product |

Existing single-file overlays retained (also listed above via scenarios):
`compose.yaml`, `compose.rust*.yaml`, `compose.authority.yaml`,
`compose.collector.yaml`, `compose.custody.yaml`, `compose.runtime.yaml`.

## OS / arch notes

| Surface | Notes |
| --- | --- |
| Local Windows lab | Docker Desktop Linux engine only (`desktop-linux` / npipe); rule 96 |
| Adapter native modules | Linux amd64 component images (nginx/apache Dockerfiles) |
| .NET | Windows host pilots primary in contract; Linux Compose is scaffold |
| Cloudflare Containers / Tunnel | SoT profiles exist; **not** native Compose import targets here |
| Pages preview | Separate tooling process/container; avoid name collision |

## How to validate (config only)

From repo root, after Desktop affinity preflight:

```text
docker.exe --context desktop-linux compose -p humanymous-lab-<id> -f <compose> --env-file <.env> config
```

Full `up` / red-blue product e2e requires separate Root allocation and is out of
scope for Compose authorship alone.
