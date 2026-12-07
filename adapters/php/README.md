# Experimental PHP PSR-7/PSR-15 adapter

Thin PSR-15 middleware (`adapters/php/src/HumanymousMiddleware.php`) delegating
request admission and enforcement to the safe Rust `humanymous-adapter-php`
core (`crates/adapter-php`) and `humanymous-adapter-php-pilot` local authority
bridge (`humanymous-runtime` `authority`).

## Boundaries and honest capabilities

- **Normalized observations only**: PHP SAPI / PSR-7 loses original header
  order/casing (`headerMode: php-psr-normalized`, `rawHeaderOrder: false`).
  Original client TLS and HTTP/2 frames are unavailable (`rawTls: false`,
  `originalH2: false`).
- **Fail-closed enforcement**: Unlisted or reserved `/_humanymous/*` routes,
  `CONNECT` / `Upgrade` requests, `Transfer-Encoding` framing ambiguity,
  oversized bodies (`> maxBody`), or unreachable/expired authority all fail
  closed (`503`/`403`/`400`) without invoking the PSR-15 `$handler`.
- **Verdict mapping**:
  - `ALLOW` -> invokes `$handler->handle($request)` once with verified body bytes.
  - `CHALLENGE` -> returns `409` JSON `{"error":"challenge_unavailable"}` (`no-store`).
  - `DENY` -> returns `403` JSON `{"error":"deny"}` (`no-store`).
  - `ERROR` / bridge failure -> returns `503` JSON `{"error":"authority_unavailable"}` (`no-store`).
- **Qualification state**: Rust unit and live local `humanymous-authority`
  integration tests only; no PHP-FPM/Laravel/Symfony hosted tuple or full
  Docker product e2e is claimed here (`releaseQualifiedTuples: []`).
