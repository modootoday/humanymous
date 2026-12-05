---
layout: doc
title: Operator guide
permalink: /start-here/operator.html
reviewed: 2026-12-05
---
# Operator guide

**Diátaxis quadrant:** How-to. **Audience:** service operators.

The Rust `0.1.0` runtime has not completed full production deployment qualification.
Do not expose an unqualified reference build to public traffic based on these
preparation notes.

An experimental loopback HTTP runtime, sealed audit startup, and the unified
`humanymous` CLI (`demo`, `check`, `init`, `serve`, `authority`, `audit`,
`service`, `artifact`, `keys`, `ip-intel`) now exist. They are bounded
components, not an activated full Gate service. Start locally with
[the unified CLI quickstart](../tutorials/quickstart-monitor-mode.md), then read
the [configuration profile](../reference/cli-config-policy.md) and
[origin-credential exception](../reference/gate-origin-contract.md#experimental-loopback-runtime-exception)
before choosing a fixture application.

Prepare a dedicated lab with an origin that rejects direct bypass, a local
management channel, scoped service identities and bounded storage. Document
certificate ownership, audit retention, recovery contacts and rollback authority.
Local management still requires authentication; forwarded headers do not prove
that an administrative caller is local.

Before deployment, require startup, restart, audit replay, storage-outage,
unauthorized-management and origin-bypass pilots against the actual artifact.
Record the exact configuration revision and tested topology. An incomplete or
skipped required case blocks qualification.

Use the [incident preparation guide](../runbooks/incident-runbooks.md) and
[requirements](../reference/install-requirements.md) to prepare the evidence.
