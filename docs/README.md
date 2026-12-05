---
layout: doc
title: humanymous documentation
description: Scope, limits and implementation status of the humanymous reference project.
permalink: /
reviewed: 2026-12-05
---

# humanymous documentation

**Diátaxis quadrant:** Explanation. **Audience:** evaluators and prospective adopters.

humanymous explores how to raise the cost of automation using observations,
request integrity, accessible challenges and accountable enforcement. It is an
Apache-2.0 **Rust (1.99.1, edition 2024)** reference project (`0.1.0`). A coherent
real browser operating at a person's pace can remain indistinguishable from
legitimate use; no universal human or bot identification claim is made.

**The `main` branch ships the pure Rust workspace (`0.1.0`).** All local
evaluation, website defense checks, native integration planning, runtime
serving, and operational administration run through the single **`humanymous`**
CLI (`crates/cli`), backed by the unified **`humanymous`** Rust library facade
(`crates/humanymous`), WebAssembly browser collector, and native/framework
adapters. Full deployment combinations remain subject to explicit release
qualification; source builds and component pilots are for an owned lab and do
not constitute a production installation. See
[implementation status](reference/production-vs-reference.md) before evaluating
or deploying any artifact.

## Choose a starting point

| Audience / task | Start here |
| --- | --- |
| Try the unified CLI locally (5 min) | [Quickstart tutorial](tutorials/quickstart-monitor-mode.md) |
| Install in front of an existing server | [Operator guide](start-here/operator.md) |
| Integrate into an application under development | [Integrator guide](start-here/integrator.md) |
| Assess claims and limits | [Evaluator guide](start-here/evaluator.md) |
| Contribute implementation evidence | [Developer guide](start-here/developer.md) |
| Review personal-data handling | [Data-protection guide](start-here/compliance-dpo.md) |
| Recover from a challenge | [Visitor help](help/why-am-i-seeing-this.md) |

For a safe executable starting point, follow the
[unified CLI quickstart](tutorials/quickstart-monitor-mode.md) (`humanymous demo`,
`humanymous check`, and `humanymous init`).

## Research and review

The [automation evidence Draft v0](standards/draft-v0/index.md) proposes an
interoperability model for observations and request-bound decisions. It is an
independent project draft, with incomplete wire details and no external adoption,
submission or conformance claim.

Tests and demonstrations apply only to an owned, isolated deployment. Published
results need their setup, failures, skipped cases and human controls. A successful
documentation build says nothing about runtime detection performance.
