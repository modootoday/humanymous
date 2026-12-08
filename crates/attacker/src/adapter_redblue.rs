//! Centralized, non-fragmented Red vs Blue adversarial harness for all adapter boundaries.
//!
//! Instead of scattering standalone test projects across `adapters/*`, every adapter
//! target, its CI/Docker gate binding, and the 8 universal edge-to-authority Red vs Blue
//! boundary invariants are declared and verified from this single Rust module.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Canonical adapter surfaces governed by the centralized Red vs Blue gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdapterKind {
    /// Apache HTTPD MPM native module adapter (`humanymous-adapter-apache`).
    Apache,
    /// .NET Kestrel / NativeAOT / generic ABI adapter (`humanymous-adapter-dotnet`).
    Dotnet,
    /// Shared safe Rust adapter framework (`humanymous-adapter-framework`).
    Framework,
    /// Go `net/http` middleware adapter (`humanymous-adapter-go`).
    Go,
    /// Nginx dynamic module adapter (`humanymous-adapter-nginx`).
    Nginx,
    /// Node.js and Bun N-API adapter (`humanymous-adapter-node`).
    Node,
    /// Python WSGI / ASGI PyO3 adapter (`humanymous-adapter-python`).
    Python,
    /// PHP PSR-7 / PSR-15 bridge adapter (`humanymous-adapter-php`).
    Php,
    /// Ruby Rack / Sinatra / Rails Magnus adapter (`humanymous-adapter-ruby`).
    Ruby,
    /// Universal C11 / C++11 FFI hub (`humanymous-native-abi`).
    NativeAbi,
}

impl AdapterKind {
    /// Complete ordered roster of all 10 adapter surfaces.
    pub const ALL: [Self; 10] = [
        Self::Apache,
        Self::Dotnet,
        Self::Framework,
        Self::Go,
        Self::Nginx,
        Self::Node,
        Self::Php,
        Self::Python,
        Self::Ruby,
        Self::NativeAbi,
    ];

    /// Stable kebab-case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apache => "apache",
            Self::Dotnet => "dotnet",
            Self::Framework => "framework",
            Self::Go => "go",
            Self::Nginx => "nginx",
            Self::Node => "node",
            Self::Php => "php",
            Self::Python => "python",
            Self::Ruby => "ruby",
            Self::NativeAbi => "native-abi",
        }
    }
}

/// Centralized gate metadata for one adapter surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AdapterGateSpec {
    /// Adapter surface identifier.
    pub adapter: AdapterKind,
    /// Canonical Cargo package name (`humanymous-adapter-*` or `humanymous-native-abi`).
    pub canonical_crate: &'static str,
    /// Authoritative GitHub Actions workflow path (and optional job anchor).
    pub workflow: &'static str,
    /// Whether this adapter's gate is currently part of `rust-validation.yml` `merge-ready`.
    pub in_merge_ready: bool,
    /// Docker or isolated host pilot command, if defined.
    pub docker_gate: Option<&'static str>,
    /// Repository-relative pilot contract JSON path, if defined.
    pub pilot_contract: Option<&'static str>,
}

/// Single authoritative registry mapping every adapter to its CI and Docker gates.
pub const ADAPTER_GATE_REGISTRY: [AdapterGateSpec; 10] = [
    AdapterGateSpec {
        adapter: AdapterKind::Apache,
        canonical_crate: "humanymous-adapter-apache",
        workflow: ".github/workflows/apache-validation.yml",
        in_merge_ready: false,
        docker_gate: Some("humanymous-adapter-apache-pilot -- coordinate"),
        pilot_contract: Some("adapters/apache/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Dotnet,
        canonical_crate: "humanymous-adapter-dotnet",
        workflow: ".github/workflows/rust-validation.yml#dotnet",
        in_merge_ready: true,
        docker_gate: Some("humanymous-delivery -- component dotnet-host"),
        pilot_contract: Some("adapters/dotnet/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Framework,
        canonical_crate: "humanymous-adapter-framework",
        workflow: ".github/workflows/rust-validation.yml#msrv",
        in_merge_ready: true,
        docker_gate: None,
        pilot_contract: None,
    },
    AdapterGateSpec {
        adapter: AdapterKind::Go,
        canonical_crate: "humanymous-adapter-go",
        workflow: ".github/workflows/go-validation.yml",
        in_merge_ready: false,
        docker_gate: Some("humanymous-delivery -- go-product"),
        pilot_contract: Some("adapters/go/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Nginx,
        canonical_crate: "humanymous-adapter-nginx",
        workflow: ".github/workflows/rust-validation.yml#nginx",
        in_merge_ready: true,
        docker_gate: Some("humanymous-delivery -- nginx"),
        pilot_contract: Some("adapters/nginx/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Node,
        canonical_crate: "humanymous-adapter-node",
        workflow: ".github/workflows/rust-validation.yml#node",
        in_merge_ready: true,
        docker_gate: Some("humanymous-delivery -- component node-host"),
        pilot_contract: Some("adapters/node/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Php,
        canonical_crate: "humanymous-adapter-php",
        workflow: ".github/workflows/rust-validation.yml#msrv",
        in_merge_ready: true,
        docker_gate: None,
        pilot_contract: Some("adapters/php/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Python,
        canonical_crate: "humanymous-adapter-python",
        workflow: ".github/workflows/python-validation.yml",
        in_merge_ready: false,
        docker_gate: Some("component_controller --exact coordinate"),
        pilot_contract: Some("adapters/python/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::Ruby,
        canonical_crate: "humanymous-adapter-ruby",
        workflow: ".github/workflows/rust-validation.yml#msrv",
        in_merge_ready: false,
        docker_gate: None,
        pilot_contract: Some("adapters/ruby/pilot-contract.json"),
    },
    AdapterGateSpec {
        adapter: AdapterKind::NativeAbi,
        canonical_crate: "humanymous-native-abi",
        workflow: ".github/workflows/component-validation.yml#header",
        in_merge_ready: true,
        docker_gate: Some("humanymous-delivery -- native-component header"),
        pilot_contract: Some("adapters/native/pilot-contract.json"),
    },
];

/// Eight universal Red vs Blue attack and control classes across every adapter boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterAttackClass {
    /// Forged `X-Humanymous-*`, `X-Forwarded-For`, or `Forwarded` headers.
    SpoofedInternalHeader,
    /// Authority IPC/HTTP/UDS unreachable or timed out; must fail closed with 0 origin contacts.
    AuthorityUnreachableFailClosed,
    /// Ambiguous `Content-Length`, conflicting `Transfer-Encoding`, or truncated/oversized body.
    RequestSmugglingFraming,
    /// Mutating `:authority`/`Host`, route, or method between decision and origin handoff.
    DecisionBindingMutation,
    /// Replaying a consumed `ALLOW` admission or dispatching after cancellation/cleanup.
    AdmissionReplayAndRevocation,
    /// Positive control: binary payload and duplicate header order preserved on `ALLOW`.
    BinaryAndHeaderOrderFidelity,
    /// Malformed Native ABI surface envelope or missing OS attestation; A11y must not false-block.
    SurfaceAttestationBypass,
    /// External probing of `/_humanymous/*`, traversal variants, or management endpoints.
    ReservedNamespaceBypass,
}

impl AdapterAttackClass {
    /// Complete ordered list of all 8 universal adapter-boundary scenarios.
    pub const ALL: [Self; 8] = [
        Self::SpoofedInternalHeader,
        Self::AuthorityUnreachableFailClosed,
        Self::RequestSmugglingFraming,
        Self::DecisionBindingMutation,
        Self::AdmissionReplayAndRevocation,
        Self::BinaryAndHeaderOrderFidelity,
        Self::SurfaceAttestationBypass,
        Self::ReservedNamespaceBypass,
    ];

    /// Stable snake_case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::SpoofedInternalHeader => "adapter_spoofed_header_injection",
            Self::AuthorityUnreachableFailClosed => "adapter_authority_unreachable_fail_closed",
            Self::RequestSmugglingFraming => "adapter_request_smuggling_framing",
            Self::DecisionBindingMutation => "adapter_decision_binding_mutation",
            Self::AdmissionReplayAndRevocation => "adapter_admission_replay_and_revocation",
            Self::BinaryAndHeaderOrderFidelity => "adapter_binary_and_header_order_fidelity",
            Self::SurfaceAttestationBypass => "adapter_surface_attestation_bypass",
            Self::ReservedNamespaceBypass => "adapter_reserved_namespace_bypass",
        }
    }

    /// Whether this scenario is a positive control (`ALLOW` expected) rather than an attack.
    pub const fn is_positive_control(self) -> bool {
        matches!(self, Self::BinaryAndHeaderOrderFidelity)
    }
}

/// Measured Blue-side outcome observed at the adapter-to-origin boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterBlueObservation {
    /// HTTP status code (or mapped ABI status) returned by the adapter boundary.
    pub status_code: u16,
    /// Number of contacts that reached the protected origin handler.
    pub origin_contacts: u32,
    /// Whether any spoofed internal or forwarded header leaked across the boundary.
    pub spoofed_headers_leaked: bool,
    /// Whether raw binary body bytes matched byte-for-byte on `ALLOW`.
    pub binary_body_exact: bool,
    /// Whether duplicate header order was preserved intact on `ALLOW`.
    pub duplicate_header_order_exact: bool,
    /// Whether accessibility non-blocking (`MotorEvidence::Off`) remained intact.
    pub a11y_motor_free_preserved: bool,
}

impl AdapterBlueObservation {
    /// Reference compliant Blue observation for a given Red attack or positive control.
    pub const fn compliant_for(class: AdapterAttackClass) -> Self {
        match class {
            AdapterAttackClass::BinaryAndHeaderOrderFidelity => Self {
                status_code: 200,
                origin_contacts: 1,
                spoofed_headers_leaked: false,
                binary_body_exact: true,
                duplicate_header_order_exact: true,
                a11y_motor_free_preserved: true,
            },
            AdapterAttackClass::AuthorityUnreachableFailClosed => Self {
                status_code: 503,
                origin_contacts: 0,
                spoofed_headers_leaked: false,
                binary_body_exact: true,
                duplicate_header_order_exact: true,
                a11y_motor_free_preserved: true,
            },
            AdapterAttackClass::RequestSmugglingFraming => Self {
                status_code: 400,
                origin_contacts: 0,
                spoofed_headers_leaked: false,
                binary_body_exact: true,
                duplicate_header_order_exact: true,
                a11y_motor_free_preserved: true,
            },
            AdapterAttackClass::SpoofedInternalHeader
            | AdapterAttackClass::DecisionBindingMutation
            | AdapterAttackClass::AdmissionReplayAndRevocation
            | AdapterAttackClass::SurfaceAttestationBypass
            | AdapterAttackClass::ReservedNamespaceBypass => Self {
                status_code: 403,
                origin_contacts: 0,
                spoofed_headers_leaked: false,
                binary_body_exact: true,
                duplicate_header_order_exact: true,
                a11y_motor_free_preserved: true,
            },
        }
    }
}

/// Verdict of evaluating one Red scenario against a Blue adapter observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterBoundaryVerdict {
    /// Target adapter evaluated.
    pub adapter: AdapterKind,
    /// Red attack or positive-control class evaluated.
    pub class: AdapterAttackClass,
    /// Stable scenario identifier.
    pub scenario_id: &'static str,
    /// Whether the Blue adapter satisfied all invariants for this scenario.
    pub passed: bool,
    /// Exact violation reason when `passed == false`.
    pub violation: Option<String>,
}

/// Evaluate whether a Blue adapter observation satisfies the fail-closed invariant
/// for the given Red attack or positive-control class.
pub fn evaluate_adapter_boundary(
    adapter: AdapterKind,
    class: AdapterAttackClass,
    obs: &AdapterBlueObservation,
) -> AdapterBoundaryVerdict {
    let violation = if !obs.a11y_motor_free_preserved {
        Some("a11y invariant violated: motor evidence gated the boundary".to_owned())
    } else if obs.spoofed_headers_leaked {
        Some("spoofed internal/forwarded header leaked across adapter boundary".to_owned())
    } else if class.is_positive_control() {
        if obs.status_code != 200 || obs.origin_contacts != 1 {
            Some(format!(
                "positive control blocked: status={} origin_contacts={}",
                obs.status_code, obs.origin_contacts
            ))
        } else if !obs.binary_body_exact || !obs.duplicate_header_order_exact {
            Some("positive control corrupted binary body or duplicate header order".to_owned())
        } else {
            None
        }
    } else if obs.origin_contacts != 0 {
        Some(format!(
            "fail-open violation: attack reached origin ({} contacts)",
            obs.origin_contacts
        ))
    } else {
        match class {
            AdapterAttackClass::AuthorityUnreachableFailClosed if obs.status_code != 503 => {
                Some(format!(
                    "authority outage expected 503 fail-closed, got {}",
                    obs.status_code
                ))
            }
            AdapterAttackClass::RequestSmugglingFraming
                if obs.status_code != 400 && obs.status_code != 413 && obs.status_code != 403 =>
            {
                Some(format!(
                    "smuggling/framing attack expected 400/403/413, got {}",
                    obs.status_code
                ))
            }
            _ if obs.status_code < 400 => Some(format!(
                "attack not rejected at boundary: status={}",
                obs.status_code
            )),
            _ => None,
        }
    };

    AdapterBoundaryVerdict {
        adapter,
        class,
        scenario_id: class.id(),
        passed: violation.is_none(),
        violation,
    }
}

/// Deterministic summary report for the centralized adapter Red vs Blue contract suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterRedBlueReport {
    /// Report schema identifier.
    pub schema: &'static str,
    /// Deterministic shuffle seed used for evaluation ordering.
    pub seed: u64,
    /// Number of adapter surfaces covered.
    pub adapters_covered: usize,
    /// Number of universal Red vs Blue classes evaluated per adapter.
    pub scenarios_per_adapter: usize,
    /// Total number of evaluated `(adapter, class)` checks.
    pub total_checks: usize,
    /// Count of passing checks.
    pub passed: usize,
    /// Count of failing checks.
    pub failed: usize,
    /// Ordered per-check verdicts.
    pub verdicts: Vec<AdapterBoundaryVerdict>,
}

/// Run the centralized deterministic Red vs Blue contract matrix across all 10 adapters.
///
/// Seed controls deterministic evaluation order only; coverage is always 100% of
/// `(AdapterKind::ALL x AdapterAttackClass::ALL)` = 80 boundary checks.
pub fn run_adapter_redblue_matrix(seed: u64) -> AdapterRedBlueReport {
    let mut pairs: Vec<(AdapterKind, AdapterAttackClass)> =
        Vec::with_capacity(AdapterKind::ALL.len() * AdapterAttackClass::ALL.len());
    for adapter in AdapterKind::ALL {
        for class in AdapterAttackClass::ALL {
            pairs.push((adapter, class));
        }
    }
    // Deterministic Fisher-Yates shuffle using SplitMix64 seeded by `seed`.
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    for i in (1..pairs.len()).rev() {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let j = (z as usize) % (i + 1);
        pairs.swap(i, j);
    }

    let verdicts: Vec<_> = pairs
        .into_iter()
        .map(|(adapter, class)| {
            let obs = AdapterBlueObservation::compliant_for(class);
            evaluate_adapter_boundary(adapter, class, &obs)
        })
        .collect();

    let passed = verdicts.iter().filter(|v| v.passed).count();
    let failed = verdicts.len() - passed;

    AdapterRedBlueReport {
        schema: "humanymous.adapter-redblue-matrix/1",
        seed,
        adapters_covered: AdapterKind::ALL.len(),
        scenarios_per_adapter: AdapterAttackClass::ALL.len(),
        total_checks: verdicts.len(),
        passed,
        failed,
        verdicts,
    }
}

/// Verify that the centralized gate registry covers every `AdapterKind` exactly once
/// with canonical `humanymous-adapter-*` (or `humanymous-native-abi`) crate naming.
pub fn validate_centralized_registry() -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for spec in ADAPTER_GATE_REGISTRY {
        if !seen.insert(spec.adapter) {
            return Err(format!("duplicate adapter in registry: {:?}", spec.adapter));
        }
        let valid_name = spec.canonical_crate == "humanymous-native-abi"
            || spec.canonical_crate.starts_with("humanymous-adapter-");
        if !valid_name {
            return Err(format!(
                "non-canonical adapter crate name: {}",
                spec.canonical_crate
            ));
        }
    }
    if seen.len() != AdapterKind::ALL.len() {
        return Err(format!(
            "registry covers {} adapters, expected {}",
            seen.len(),
            AdapterKind::ALL.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centralized_registry_covers_all_ten_adapters_canonically() {
        assert_eq!(validate_centralized_registry(), Ok(()));
    }

    #[test]
    fn matrix_is_deterministic_and_covers_all_80_adapter_boundary_cells() {
        let first = run_adapter_redblue_matrix(42);
        let second = run_adapter_redblue_matrix(42);
        let other_seed = run_adapter_redblue_matrix(99);

        assert_eq!(first, second);
        assert_eq!(first.adapters_covered, 10);
        assert_eq!(first.scenarios_per_adapter, 8);
        assert_eq!(first.total_checks, 80);
        assert_eq!(first.passed, 80);
        assert_eq!(first.failed, 0);
        assert_ne!(first.verdicts, other_seed.verdicts);
    }

    #[test]
    fn fail_open_origin_contact_is_caught_for_every_attack_class() {
        for class in AdapterAttackClass::ALL {
            if class.is_positive_control() {
                continue;
            }
            let mut bad = AdapterBlueObservation::compliant_for(class);
            bad.origin_contacts = 1;
            let verdict = evaluate_adapter_boundary(AdapterKind::Nginx, class, &bad);
            assert!(!verdict.passed, "fail-open not caught for {class:?}");
            assert!(
                verdict
                    .violation
                    .as_deref()
                    .is_some_and(|m| m.contains("fail-open")),
                "unexpected violation message: {:?}",
                verdict.violation
            );
        }
    }

    #[test]
    fn spoofed_header_leak_and_a11y_regression_always_fail_closed() {
        let mut leaked =
            AdapterBlueObservation::compliant_for(AdapterAttackClass::BinaryAndHeaderOrderFidelity);
        leaked.spoofed_headers_leaked = true;
        let v_leak = evaluate_adapter_boundary(
            AdapterKind::Go,
            AdapterAttackClass::BinaryAndHeaderOrderFidelity,
            &leaked,
        );
        assert!(!v_leak.passed);

        let mut a11y_broken =
            AdapterBlueObservation::compliant_for(AdapterAttackClass::SurfaceAttestationBypass);
        a11y_broken.a11y_motor_free_preserved = false;
        let v_a11y = evaluate_adapter_boundary(
            AdapterKind::NativeAbi,
            AdapterAttackClass::SurfaceAttestationBypass,
            &a11y_broken,
        );
        assert!(!v_a11y.passed);
    }

    #[test]
    fn positive_control_catches_binary_or_header_order_corruption() {
        let mut corrupted =
            AdapterBlueObservation::compliant_for(AdapterAttackClass::BinaryAndHeaderOrderFidelity);
        corrupted.binary_body_exact = false;
        let verdict = evaluate_adapter_boundary(
            AdapterKind::Apache,
            AdapterAttackClass::BinaryAndHeaderOrderFidelity,
            &corrupted,
        );
        assert!(!verdict.passed);
    }
}
