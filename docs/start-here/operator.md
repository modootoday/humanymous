---
layout: doc
title: Operator guide
permalink: /start-here/operator.html
reviewed: 2026-12-05
---
# Operator guide

**Diátaxis quadrant:** How-to. **Audience:** service operators.

The Rust `0.1.0` reference build has not completed full production deployment
qualification. Do not expose an unqualified reference build to public traffic
without running the isolated Docker validation suite and your own lab pilots.

All local evaluation, defense checks, key initialization, runtime serving, and
OS service management run through the single **`humanymous`** binary.

## Step-by-step installation in front of an existing server

1. **Verify TLS and network topology.** Identify every TLS terminator between
   browsers and your origin. A CDN or L7 load balancer that terminates and
   re-encrypts TLS replaces the browser's transport fingerprint with its own;
   prefer L4 pass-through or direct TLS termination at Gate. Configure the
   origin to reject direct bypass traffic that skips Gate. See
   [deployment boundaries](../reference/supported-topologies.md).

2. **Build the single `humanymous` binary (or container image).**

   ```console
   cargo build --release --locked -p humanymous-cli --bin humanymous
   ```

   For container hosting, `build/rust/runtime-candidate.Dockerfile` builds the
   same single binary with `ENTRYPOINT ["/usr/local/bin/humanymous", "serve", "--stdin"]`.

3. **Run local smoke checks and defense-control evaluation.** Start the
   loopback demo and console (`/_humanymous/admin/console`), then evaluate an
   owned `SiteObservation` snapshot against the 7 defense pillars:

   ```console
   humanymous demo --print-dev-tokens
   humanymous check schema
   humanymous check --input site-observation.json
   ```

4. **Initialize sealed audit key custody.** Create `keys.sealed` once inside an
   owner-only directory (`0700` on Unix or owner-only ACL on Windows); pass the
   passphrase on stdin:

   ```console
   humanymous keys init --directory /var/lib/humanymous/keys
   ```

   Optionally prepare an IP reputation snapshot:

   ```console
   humanymous ip-intel update --output /var/lib/humanymous/ip-intel.json
   ```

5. **Author a bounded runtime configuration (`0600`).** Start from
   `deployments/humanymous-runtime.example.json` and configure `listen`,
   `origin`, `scope`, `routes`, `audit`, and `tls`. Keep the administrative
   listener (`/_humanymous/admin/*`) strictly local and authenticated, and assign
   separate Operator and Approver identities for dual control. Read the
   [command and configuration contract](../reference/cli-config-policy.md) and
   [origin-credential exception](../reference/gate-origin-contract.md#experimental-loopback-runtime-exception).

6. **Start the runtime or register a signed OS service.**
   - Direct or container hosting (private stdin configuration pipe):

     ```console
     humanymous serve --stdin < /etc/humanymous/runtime.json
     ```

   - Signed OS service lifecycle (inspect plan first, then activate):

     ```console
     humanymous service plan --manifest release.json --signature HEX_SIGNATURE --trust-key HEX_TRUST_KEY --artifact humanymous --destination /opt/humanymous
     humanymous service install --manifest release.json --signature HEX_SIGNATURE --trust-key HEX_TRUST_KEY --artifact humanymous --destination /opt/humanymous --activate
     humanymous service status --destination /opt/humanymous --trust-key HEX_TRUST_KEY
     ```

7. **Run supervised audit services and isolated Docker validation.** Use
   `humanymous audit witness` and `humanymous audit retain` for durable
   checkpoint verification, and run the authoritative isolated Docker suite
   before promoting out of monitor mode:

   ```console
   cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot docker
   cargo run --locked --manifest-path scripts/ci/delivery/Cargo.toml -- pilot browser
   ```

## Pre-rollout evidence checklist

Before admitting real traffic, require startup, restart, audit replay,
storage-outage, unauthorized-management, and origin-bypass pilots against the
exact artifact and topology. Record the configuration revision, rollback owner,
and human accessibility attestation. Continue with
[incident preparation](../runbooks/incident-runbooks.md) and
[installation requirements](../reference/install-requirements.md).
