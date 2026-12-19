//! Conditional deception runtime and accessibility-isolated decoy builder
//! (`sot:root/conditional-deception`).
//!
//! Defense-only boundary:
//! - Matches operator-configured decoy routes before `route_inventory` without
//!   ever modifying frozen core scoring weights or emitting automatic `DENY`.
//! - Bounds tarpit concurrency with RAII atomic permits so saturation fails
//!   closed with an immediate `404` (anti-Slowloris).
//! - Generates accessibility-isolated hidden HTML decoy markup verified to
//!   emit zero spoken phrases in `@guidepup/virtual-screen-reader`.
use crate::gateway::configuration::deception::{Deception, DeceptionMode};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Fixed JSON body returned for decoy route hits (indistinguishable 404).
pub const DECOY_NOT_FOUND_BODY: &[u8] = b"{\"status\":\"not_found\"}";

/// RAII concurrency permit for one active bounded tarpit response.
#[derive(Debug)]
pub struct TarpitPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for TarpitPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Outcome of evaluating a request path against the deception layer.
#[derive(Debug)]
pub enum DeceptionOutcome {
    /// Shadow hit: audit `deception_shadow`, answer 404 immediately.
    Shadow,
    /// Tarpit hit with acquired concurrency permit: audit `tarpit`, sleep up
    /// to `delay` (bounded by request deadline & shutdown), then answer 404.
    Tarpit {
        /// Bounded sleep duration.
        delay: Duration,
        /// Permit held while delaying; decrements on drop.
        permit: TarpitPermit,
    },
    /// Tarpit hit while permit cap is saturated: audit `tarpit_saturated`,
    /// fail closed to an immediate 404 without sleeping.
    TarpitSaturated,
}

/// Non-secret counters snapshot for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeceptionCounters {
    /// Total decoy route hits observed.
    pub hits_total: u64,
    /// Total hits that acquired a tarpit permit.
    pub tarpits_applied_total: u64,
    /// Total hits dropped to immediate 404 due to permit saturation.
    pub tarpits_saturated_total: u64,
    /// Currently active tarpit permits.
    pub active_tarpits: usize,
}

/// Runtime state of the opt-in conditional deception layer.
pub struct DeceptionRuntime {
    mode: DeceptionMode,
    decoy_routes: BTreeSet<String>,
    tarpit_delay: Duration,
    max_concurrent_tarpits: usize,
    active_tarpits: Arc<AtomicUsize>,
    hits_total: AtomicU64,
    tarpits_applied_total: AtomicU64,
    tarpits_saturated_total: AtomicU64,
}

impl DeceptionRuntime {
    /// Construct from a validated [`Deception`] configuration.
    pub fn new(config: &Deception) -> Self {
        Self {
            mode: config.mode,
            decoy_routes: config.decoy_routes.iter().cloned().collect(),
            tarpit_delay: Duration::from_millis(config.tarpit_delay_ms),
            max_concurrent_tarpits: config.max_concurrent_tarpits,
            active_tarpits: Arc::new(AtomicUsize::new(0)),
            hits_total: AtomicU64::new(0),
            tarpits_applied_total: AtomicU64::new(0),
            tarpits_saturated_total: AtomicU64::new(0),
        }
    }

    /// Evaluate an exact request path (without query string). Returns `None`
    /// when deception is off or the path is not a configured decoy route.
    pub fn evaluate(&self, path: &str) -> Option<DeceptionOutcome> {
        if self.mode == DeceptionMode::Off || !self.decoy_routes.contains(path) {
            return None;
        }
        self.hits_total.fetch_add(1, Ordering::Relaxed);
        match self.mode {
            DeceptionMode::Off => None,
            DeceptionMode::Shadow => Some(DeceptionOutcome::Shadow),
            DeceptionMode::Tarpit => match self.try_acquire_permit() {
                Some(permit) => {
                    self.tarpits_applied_total.fetch_add(1, Ordering::Relaxed);
                    Some(DeceptionOutcome::Tarpit {
                        delay: self.tarpit_delay,
                        permit,
                    })
                }
                None => {
                    self.tarpits_saturated_total.fetch_add(1, Ordering::Relaxed);
                    Some(DeceptionOutcome::TarpitSaturated)
                }
            },
        }
    }

    fn try_acquire_permit(&self) -> Option<TarpitPermit> {
        let mut current = self.active_tarpits.load(Ordering::Acquire);
        loop {
            if current >= self.max_concurrent_tarpits {
                return None;
            }
            match self.active_tarpits.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(TarpitPermit {
                        active: Arc::clone(&self.active_tarpits),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Current counter snapshot.
    pub fn counters(&self) -> DeceptionCounters {
        DeceptionCounters {
            hits_total: self.hits_total.load(Ordering::Relaxed),
            tarpits_applied_total: self.tarpits_applied_total.load(Ordering::Relaxed),
            tarpits_saturated_total: self.tarpits_saturated_total.load(Ordering::Relaxed),
            active_tarpits: self.active_tarpits.load(Ordering::Acquire),
        }
    }
}

/// Build an accessibility- and autofill-isolated conditional HTML decoy
/// snippet (`sot:root/conditional-deception`, AX-01 / AX-04).
///
/// The emitted container uses `aria-hidden="true"`, `hidden`,
/// `style="display:none!important"`, `tabindex="-1"`,
/// `autocomplete="new-password"`, `readonly`, and `rel="nofollow noindex"` so
/// screen readers, keyboard navigation, and browser autofill ignore it
/// completely. Rejects unsafe attribute inputs fail closed.
pub fn decoy_field_snippet(field_name: &str, decoy_href: &str) -> Result<String, &'static str> {
    if field_name.is_empty()
        || field_name.len() > 64
        || !field_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("invalid decoy field name");
    }
    if decoy_href.len() < 2
        || decoy_href.len() > 128
        || !decoy_href.starts_with('/')
        || decoy_href.contains("..")
        || !decoy_href
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
    {
        return Err("invalid decoy href");
    }
    Ok(format!(
        "<div aria-hidden=\"true\" hidden style=\"display:none!important\"><a href=\"{decoy_href}\" tabindex=\"-1\" rel=\"nofollow noindex\" aria-hidden=\"true\"></a><input type=\"text\" name=\"{field_name}\" tabindex=\"-1\" autocomplete=\"new-password\" aria-hidden=\"true\" readonly></div>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: DeceptionMode, max_concurrent_tarpits: usize) -> Deception {
        Deception {
            mode,
            decoy_routes: vec!["/.env".into(), "/wp-login.php".into()],
            tarpit_delay_ms: 150,
            max_concurrent_tarpits,
        }
    }

    #[test]
    fn shadow_mode_matches_only_configured_decoys() {
        let rt = DeceptionRuntime::new(&cfg(DeceptionMode::Shadow, 4));
        assert!(rt.evaluate("/normal").is_none());
        assert!(matches!(
            rt.evaluate("/.env"),
            Some(DeceptionOutcome::Shadow)
        ));
        let c = rt.counters();
        assert_eq!(c.hits_total, 1);
        assert_eq!(c.tarpits_applied_total, 0);
        assert_eq!(c.active_tarpits, 0);
    }

    #[test]
    fn tarpit_permits_bound_concurrency_and_release_on_drop() {
        let rt = DeceptionRuntime::new(&cfg(DeceptionMode::Tarpit, 2));
        let p1 = match rt.evaluate("/.env") {
            Some(DeceptionOutcome::Tarpit { delay, permit }) => {
                assert_eq!(delay, Duration::from_millis(150));
                permit
            }
            other => panic!("expected first permit, got {other:?}"),
        };
        let p2 = match rt.evaluate("/wp-login.php") {
            Some(DeceptionOutcome::Tarpit { permit, .. }) => permit,
            other => panic!("expected second permit, got {other:?}"),
        };
        assert_eq!(rt.counters().active_tarpits, 2);
        // Third concurrent hit saturates fail-closed.
        assert!(matches!(
            rt.evaluate("/.env"),
            Some(DeceptionOutcome::TarpitSaturated)
        ));
        assert_eq!(rt.counters().tarpits_saturated_total, 1);
        drop(p1);
        assert_eq!(rt.counters().active_tarpits, 1);
        // Permit freed -> next hit succeeds.
        assert!(matches!(
            rt.evaluate("/.env"),
            Some(DeceptionOutcome::Tarpit { .. })
        ));
        drop(p2);
        assert_eq!(rt.counters().active_tarpits, 0);
    }

    #[test]
    fn decoy_field_snippet_isolates_a11y_and_rejects_unsafe_inputs() {
        let html = decoy_field_snippet("hp_company_site", "/.well-known/decoy-trap").unwrap();
        assert!(html.contains("aria-hidden=\"true\""));
        assert!(html.contains("hidden"));
        assert!(html.contains("tabindex=\"-1\""));
        assert!(html.contains("autocomplete=\"new-password\""));
        assert!(html.contains("readonly"));
        assert!(html.contains("rel=\"nofollow noindex\""));

        assert!(decoy_field_snippet("", "/trap").is_err());
        assert!(decoy_field_snippet("bad\"name", "/trap").is_err());
        assert!(decoy_field_snippet("ok_name", "https://evil.test/x").is_err());
        assert!(decoy_field_snippet("ok_name", "/a/../b").is_err());
        assert!(decoy_field_snippet("ok_name", "/a\"b").is_err());
    }
}
