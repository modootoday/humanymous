# Ruby adapter Compose home

Source-bound clean-room pilots for CRuby 3.3 (`host-pilot`) and CRuby 3.4
(`host-pilot-ruby34`) running under `network_mode: none` with `read_only: true`.
Builds the production Magnus `.so` and `.gem` archive via `RubyGems::Package`,
verifies clean gem installation and `AdapterProfile` compatibility, and
exercises Rack (`Rack::Lint`) and Sinatra (`Sinatra::Base`) against real
`humanymous-authority` (`ALLOW`/`CHALLENGE`/`DENY`/fail-closed).

```bash
docker compose -p humanymous-ruby-pilot -f adapters/ruby/compose.yaml config
docker compose -p humanymous-ruby-pilot -f adapters/ruby/compose.yaml build host-pilot host-pilot-ruby34
docker compose -p humanymous-ruby-pilot -f adapters/ruby/compose.yaml run --rm host-pilot
docker compose -p humanymous-ruby-pilot -f adapters/ruby/compose.yaml run --rm host-pilot-ruby34
```
