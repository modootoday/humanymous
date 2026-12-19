//! Conditional deception tests (`sot:root/conditional-deception`): decoy route
//! interception before `route_inventory`, shadow vs bounded tarpit audit
//! records (`EVENT_ENF_TARPIT`), anti-Slowloris permit saturation fail-closed,
//! and route-collision configuration refusal.
use super::*;
use crate::audit::record::events::EVENT_ENF_TARPIT;

const NOW_MS: u64 = 10_000;

fn records(audit: &Audit, event: &str) -> Vec<Record> {
    audit
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.event_type == event)
        .cloned()
        .collect()
}

fn deception_config(mode: &str, max_concurrent_tarpits: usize) -> Configuration {
    let mut cfg = config();
    cfg.deception = Some(
        serde_json::from_value(json!({
            "mode": mode,
            "decoy_routes": ["/.env", "/wp-login.php"],
            "tarpit_delay_ms": 100,
            "max_concurrent_tarpits": max_concurrent_tarpits
        }))
        .unwrap(),
    );
    cfg
}

#[test]
fn shadow_deception_audits_event_and_returns_404_without_touching_origin() {
    let audit = Audit::default();
    let cfg = deception_config("shadow", 2);
    let mut app = Application::new(cfg, Default::default(), Box::new(audit.clone())).unwrap();

    let req = request("GET", "/.env", Vec::new());
    let decision = app.decide(&req, || Ok(NOW_MS)).unwrap();
    let Decision::Local(404, body) = decision else {
        panic!("expected 404 local response for decoy hit");
    };
    assert_eq!(body, b"{\"status\":\"not_found\"}");
    assert!(app.take_pending_tarpit().is_none());

    let tarpit_recs = records(&audit, EVENT_ENF_TARPIT);
    assert_eq!(tarpit_recs.len(), 1);
    assert_eq!(tarpit_recs[0].route_class, "deception");
    assert_eq!(tarpit_recs[0].enforcement_mode, "shadow");
    assert_eq!(tarpit_recs[0].enforcement_action, "deception_shadow");
    assert_eq!(tarpit_recs[0].verdict, "ALLOW");

    let counters = app.deception_counters().unwrap();
    assert_eq!(counters.hits_total, 1);
    assert_eq!(counters.tarpits_applied_total, 0);
}

#[test]
fn tarpit_deception_bounds_concurrency_and_fails_closed_on_saturation() {
    let audit = Audit::default();
    let cfg = deception_config("tarpit", 1);
    let mut app = Application::new(cfg, Default::default(), Box::new(audit.clone())).unwrap();

    // First hit acquires the sole permit.
    let req = request("GET", "/wp-login.php?probe=1", Vec::new());
    let first = app.decide(&req, || Ok(NOW_MS)).unwrap();
    assert!(matches!(first, Decision::Local(404, _)));
    let permit = app.take_pending_tarpit();
    assert!(permit.is_some());
    assert_eq!(app.deception_counters().unwrap().active_tarpits, 1);

    // Second concurrent hit saturates fail-closed with immediate 404 (no sleep).
    let second = app.decide(&req, || Ok(NOW_MS)).unwrap();
    assert!(matches!(second, Decision::Local(404, _)));
    assert!(app.take_pending_tarpit().is_none());

    let tarpit_recs = records(&audit, EVENT_ENF_TARPIT);
    assert_eq!(tarpit_recs.len(), 2);
    assert_eq!(tarpit_recs[0].enforcement_action, "tarpit");
    assert_eq!(tarpit_recs[1].enforcement_action, "tarpit_saturated");
    assert_eq!(tarpit_recs[1].enforcement_mode, "enforce");

    // Releasing the permit restores capacity.
    drop(permit);
    assert_eq!(app.deception_counters().unwrap().active_tarpits, 0);
    let third = app.decide(&req, || Ok(NOW_MS)).unwrap();
    assert!(matches!(third, Decision::Local(404, _)));
    assert!(app.take_pending_tarpit().is_some());
}

#[test]
fn deception_refuses_collision_with_application_routes() {
    let mut cfg = config();
    cfg.deception = Some(
        serde_json::from_value(json!({
            "mode": "shadow",
            "decoy_routes": ["/effect"]
        }))
        .unwrap(),
    );
    assert!(cfg.validate().is_err());
}
