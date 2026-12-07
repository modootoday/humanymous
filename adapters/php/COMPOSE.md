# PHP adapter Compose home

Scaffold only. Component pilots execute `crates/adapter-php` unit and
authority integration tests until a source-bound PHP-FPM/SAPI Docker image is
owned and allocated.

```bash
docker compose -p humanymous-php-pilot -f adapters/php/compose.yaml --profile host-pilot config
```
