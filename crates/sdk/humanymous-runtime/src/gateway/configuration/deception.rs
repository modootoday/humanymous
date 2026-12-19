//! Opt-in conditional deception configuration (`sot:root/conditional-deception`).
//!
//! Absent (or `mode: "off"`), no decoy route is intercepted and no tarpit
//! delay runs. Present, startup validation refuses reserved-path collisions,
//! application-route collisions, oversized decoy inventories, and unbounded
//! tarpit budgets fail closed.
use super::Route;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum decoy routes permitted in a single gateway configuration.
pub const MAX_DECOY_ROUTES: usize = 32;
/// Maximum byte length of one decoy route path.
pub const MAX_DECOY_PATH_LEN: usize = 128;
/// Maximum bounded tarpit delay in milliseconds (anti-Slowloris cap).
pub const MAX_TARPIT_DELAY_MS: u64 = 2_000;
/// Default bounded tarpit delay in milliseconds.
pub const DEFAULT_TARPIT_DELAY_MS: u64 = 250;
/// Maximum concurrent tarpit permits (anti-Slowloris cap).
pub const MAX_CONCURRENT_TARPITS: usize = 64;
/// Default concurrent tarpit permits.
pub const DEFAULT_CONCURRENT_TARPITS: usize = 8;

/// Enforcement mode of the conditional deception layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeceptionMode {
    /// Disabled; decoy routes fall through to normal route inventory handling.
    #[default]
    Off,
    /// Audit decoy hits (`enforcement.tarpit`, `deception_shadow`) and reply
    /// 404 immediately without touching the origin or delaying.
    Shadow,
    /// Audit decoy hits (`enforcement.tarpit`, `tarpit`) and apply a bounded
    /// tarpit delay while a concurrency permit is available; fail closed to an
    /// immediate 404 (`tarpit_saturated`) when permits are exhausted.
    Tarpit,
}

/// `deception` section of the private startup configuration document.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deception {
    /// Operating mode (`off`, `shadow`, `tarpit`). Defaults to `shadow`.
    #[serde(default = "default_mode")]
    pub mode: DeceptionMode,
    /// Exact unescaped decoy paths (e.g. `["/.env", "/wp-login.php"]`).
    #[serde(default)]
    pub decoy_routes: Vec<String>,
    /// Bounded tarpit delay in milliseconds (`0..=2000`).
    #[serde(default = "default_tarpit_delay_ms")]
    pub tarpit_delay_ms: u64,
    /// Bounded concurrent tarpit permits (`1..=64`).
    #[serde(default = "default_max_concurrent_tarpits")]
    pub max_concurrent_tarpits: usize,
}

fn default_mode() -> DeceptionMode {
    DeceptionMode::Shadow
}

fn default_tarpit_delay_ms() -> u64 {
    DEFAULT_TARPIT_DELAY_MS
}

fn default_max_concurrent_tarpits() -> usize {
    DEFAULT_CONCURRENT_TARPITS
}

fn valid_decoy_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_DECOY_PATH_LEN
        && path.starts_with('/')
        && path.len() > 1
        && !path.contains('?')
        && !path.contains('#')
        && !path.contains("..")
        && path.bytes().all(|b| (33..127).contains(&b))
        && !crate::authority::configuration::reserved(path)
}

impl Deception {
    /// Fail-closed validation of decoy routes and tarpit bounds against the
    /// configured application route inventory.
    pub fn valid(&self, routes: &[Route]) -> bool {
        if self.tarpit_delay_ms > MAX_TARPIT_DELAY_MS
            || self.max_concurrent_tarpits == 0
            || self.max_concurrent_tarpits > MAX_CONCURRENT_TARPITS
            || self.decoy_routes.len() > MAX_DECOY_ROUTES
        {
            return false;
        }
        if self.mode != DeceptionMode::Off && self.decoy_routes.is_empty() {
            return false;
        }
        let mut seen = BTreeSet::new();
        for decoy in &self.decoy_routes {
            if !valid_decoy_path(decoy)
                || !seen.insert(decoy.as_str())
                || routes.iter().any(|r| r.path == *decoy)
            {
                return false;
            }
        }
        true
    }

    /// Non-secret readiness view; omits exact decoy paths so readiness probes
    /// cannot be used to enumerate operator traps.
    pub fn readiness(&self) -> serde_json::Value {
        serde_json::json!({
            "mode": self.mode,
            "decoy_route_count": self.decoy_routes.len(),
            "tarpit_delay_ms": self.tarpit_delay_ms,
            "max_concurrent_tarpits": self.max_concurrent_tarpits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::configuration::Required;
    use crate::gateway::configuration::{ResponseProfile, RitProfile};
    use serde_json::json;

    fn sample_routes() -> Vec<Route> {
        vec![Route {
            method: "POST".into(),
            path: "/effect".into(),
            required: Required {
                raw_tls: false,
                original_h2: false,
                raw_header_order: true,
                rit: true,
                collector: false,
            },
            rit_profile: RitProfile::NativeFull,
            response_profile: ResponseProfile::Buffered,
            preset: None,
        }]
    }

    #[test]
    fn valid_shadow_and_tarpit_configs_pass_and_omit_paths_from_readiness() {
        let cfg: Deception = serde_json::from_value(json!({
            "mode": "tarpit",
            "decoy_routes": ["/.env", "/wp-login.php"],
            "tarpit_delay_ms": 500,
            "max_concurrent_tarpits": 4
        }))
        .unwrap();
        assert!(cfg.valid(&sample_routes()));
        let readiness = cfg.readiness();
        assert_eq!(readiness["mode"], "tarpit");
        assert_eq!(readiness["decoy_route_count"], 2);
        assert!(readiness.to_string().find(".env").is_none());
    }

    #[test]
    fn rejects_collisions_reserved_paths_and_unbounded_tarpit_budgets() {
        let routes = sample_routes();
        for bad in [
            json!({"mode": "shadow", "decoy_routes": []}),
            json!({"mode": "shadow", "decoy_routes": ["/effect"]}),
            json!({"mode": "shadow", "decoy_routes": ["/_humanymous/healthz"]}),
            json!({"mode": "shadow", "decoy_routes": ["/_humanymous/pass/new"]}),
            json!({"mode": "shadow", "decoy_routes": ["/"]}),
            json!({"mode": "shadow", "decoy_routes": ["no-leading-slash"]}),
            json!({"mode": "shadow", "decoy_routes": ["/a?b=1"]}),
            json!({"mode": "shadow", "decoy_routes": ["/a/../b"]}),
            json!({"mode": "shadow", "decoy_routes": ["/.env", "/.env"]}),
            json!({"mode": "tarpit", "decoy_routes": ["/.env"], "tarpit_delay_ms": 2001}),
            json!({"mode": "tarpit", "decoy_routes": ["/.env"], "max_concurrent_tarpits": 0}),
            json!({"mode": "tarpit", "decoy_routes": ["/.env"], "max_concurrent_tarpits": 65}),
        ] {
            let cfg: Deception = serde_json::from_value(bad.clone()).unwrap();
            assert!(!cfg.valid(&routes), "must reject {bad}");
        }
        assert!(serde_json::from_value::<Deception>(json!({"unknown": 1})).is_err());
    }
}
