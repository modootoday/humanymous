//! Lock-free SRE gateway telemetry counters and gauges shared between the
//! request path (`Application`) and the admin Prometheus exposition
//! (`AdminPlane::with_telemetry`).
//!
//! Only non-secret aggregate counters and timestamps are stored here — never
//! client IPs, session tokens, cookies, or request payloads.
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of aggregate SRE telemetry for Prometheus rendering or tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    /// Total scored `ALLOW` decisions.
    pub decisions_allow: u64,
    /// Total scored `CHALLENGE` decisions.
    pub decisions_challenge: u64,
    /// Total scored `DENY` decisions.
    pub decisions_deny: u64,
    /// Total `CHALLENGE` decisions recovered via verified Pass step-up proof.
    pub challenge_recovered: u64,
    /// Cumulative decision evaluation latency in milliseconds.
    pub decision_latency_ms_sum: u64,
    /// Total timed decision evaluations.
    pub decision_latency_ms_count: u64,
    /// Conditional deception hits handled in shadow mode.
    pub deception_shadow: u64,
    /// Conditional deception hits delayed with a tarpit permit.
    pub deception_tarpit: u64,
    /// Conditional deception hits dropped to immediate 404 due to saturation.
    pub deception_saturated: u64,
    /// Active listener TLS leaf certificate `not_after` Unix seconds (0 if unset).
    pub tls_cert_not_after_unix: u64,
    /// Active IP intelligence snapshot generation Unix seconds (0 if unset).
    pub ip_intel_snapshot_unix: u64,
}

/// Shared lock-free SRE telemetry state.
#[derive(Debug, Default)]
pub struct GatewayTelemetry {
    decisions_allow: AtomicU64,
    decisions_challenge: AtomicU64,
    decisions_deny: AtomicU64,
    challenge_recovered: AtomicU64,
    decision_latency_ms_sum: AtomicU64,
    decision_latency_ms_count: AtomicU64,
    deception_shadow: AtomicU64,
    deception_tarpit: AtomicU64,
    deception_saturated: AtomicU64,
    tls_cert_not_after_unix: AtomicU64,
    ip_intel_snapshot_unix: AtomicU64,
}

impl GatewayTelemetry {
    /// Record one scored request decision and its bounded latency in ms.
    pub fn record_decision(&self, verdict: &str, recovered: bool, latency_ms: u64) {
        match verdict {
            "ALLOW" => {
                self.decisions_allow.fetch_add(1, Ordering::Relaxed);
            }
            "CHALLENGE" => {
                self.decisions_challenge.fetch_add(1, Ordering::Relaxed);
            }
            "DENY" => {
                self.decisions_deny.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if recovered {
            self.challenge_recovered.fetch_add(1, Ordering::Relaxed);
        }
        self.decision_latency_ms_sum
            .fetch_add(latency_ms, Ordering::Relaxed);
        self.decision_latency_ms_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record one conditional deception outcome (`shadow`, `tarpit`, `saturated`).
    pub fn record_deception(&self, action: &str) {
        match action {
            "deception_shadow" | "shadow" => {
                self.deception_shadow.fetch_add(1, Ordering::Relaxed);
            }
            "tarpit" => {
                self.deception_tarpit.fetch_add(1, Ordering::Relaxed);
            }
            "tarpit_saturated" | "saturated" => {
                self.deception_saturated.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Record the active TLS leaf certificate expiry timestamp (Unix seconds).
    pub fn set_tls_cert_not_after_unix(&self, unix_seconds: u64) {
        self.tls_cert_not_after_unix
            .store(unix_seconds, Ordering::Relaxed);
    }

    /// Record the active IP intelligence snapshot timestamp (Unix seconds).
    pub fn set_ip_intel_snapshot_unix(&self, unix_seconds: u64) {
        self.ip_intel_snapshot_unix
            .store(unix_seconds, Ordering::Relaxed);
    }

    /// Capture a point-in-time snapshot of all telemetry counters and gauges.
    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            decisions_allow: self.decisions_allow.load(Ordering::Relaxed),
            decisions_challenge: self.decisions_challenge.load(Ordering::Relaxed),
            decisions_deny: self.decisions_deny.load(Ordering::Relaxed),
            challenge_recovered: self.challenge_recovered.load(Ordering::Relaxed),
            decision_latency_ms_sum: self.decision_latency_ms_sum.load(Ordering::Relaxed),
            decision_latency_ms_count: self.decision_latency_ms_count.load(Ordering::Relaxed),
            deception_shadow: self.deception_shadow.load(Ordering::Relaxed),
            deception_tarpit: self.deception_tarpit.load(Ordering::Relaxed),
            deception_saturated: self.deception_saturated.load(Ordering::Relaxed),
            tls_cert_not_after_unix: self.tls_cert_not_after_unix.load(Ordering::Relaxed),
            ip_intel_snapshot_unix: self.ip_intel_snapshot_unix.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_decisions_deception_and_gauges_atomically() {
        let t = GatewayTelemetry::default();
        t.record_decision("ALLOW", false, 3);
        t.record_decision("CHALLENGE", true, 7);
        t.record_decision("DENY", false, 2);
        t.record_deception("deception_shadow");
        t.record_deception("tarpit");
        t.record_deception("tarpit_saturated");
        t.set_tls_cert_not_after_unix(1_900_000_000);
        t.set_ip_intel_snapshot_unix(1_800_000_000);

        assert_eq!(
            t.snapshot(),
            TelemetrySnapshot {
                decisions_allow: 1,
                decisions_challenge: 1,
                decisions_deny: 1,
                challenge_recovered: 1,
                decision_latency_ms_sum: 12,
                decision_latency_ms_count: 3,
                deception_shadow: 1,
                deception_tarpit: 1,
                deception_saturated: 1,
                tls_cert_not_after_unix: 1_900_000_000,
                ip_intel_snapshot_unix: 1_800_000_000,
            }
        );
    }
}
