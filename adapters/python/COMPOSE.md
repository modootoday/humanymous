# Python adapter Compose home

Source-bound clean-room pilots for CPython 3.12 (`host-pilot`) and CPython 3.13
(`host-pilot-py313`) running under `network_mode: none` with `read_only: true`.
Builds the production PyO3 wheel and sdist, verifies clean wheel install and
`AdapterProfile` compatibility, and exercises Waitress (WSGI) and Uvicorn (ASGI)
against real `humanymous-authority` (`ALLOW`/`CHALLENGE`/`DENY`/fail-closed).

```bash
docker compose -p humanymous-python-pilot -f adapters/python/compose.yaml config
docker compose -p humanymous-python-pilot -f adapters/python/compose.yaml build host-pilot host-pilot-py313
docker compose -p humanymous-python-pilot -f adapters/python/compose.yaml run --rm host-pilot
docker compose -p humanymous-python-pilot -f adapters/python/compose.yaml run --rm host-pilot-py313
```
