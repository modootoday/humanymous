# PHP adapter Compose home

Source-bound clean-room pilots for PHP 8.3 (`host-pilot`) and PHP 8.4
(`host-pilot-php84`) running under `network_mode: none` with `read_only: true`.
Validates `composer.json` and `php -l`, installs `humanymous/psr-middleware` +
`nyholm/psr7` in an isolated Composer project, and exercises `HumanymousMiddleware`
+ `humanymous-adapter-php-pilot` against real `humanymous-authority`
(`ALLOW`/`CHALLENGE`/`DENY`/fail-closed).

```bash
docker compose -p humanymous-php-pilot -f adapters/php/compose.yaml config
docker compose -p humanymous-php-pilot -f adapters/php/compose.yaml build host-pilot host-pilot-php84
docker compose -p humanymous-php-pilot -f adapters/php/compose.yaml run --rm host-pilot
docker compose -p humanymous-php-pilot -f adapters/php/compose.yaml run --rm host-pilot-php84
```
