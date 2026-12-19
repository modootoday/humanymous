//! Admin `metrics` route of legacy internal/gate/admin.go (`adminMetrics`,
//! settings_runtime.go `prometheusLabel`) at baseline 981d25c, owner decision
//! #5 (issue #75 comment 7017558784): Go's Prometheus names, HELP and TYPE
//! text, label sets and order, served on the admin listener only.
//!
//! Pinned against `tests/fixtures/gateway/admin-metrics-go-golden.json`, a
//! capture of `adminMetrics` from the oracle (go1.26.0, offline module cache)
//! for a fresh settings server and after one applied overlay.
//!
//! Kept from Go: the `text/plain; version=0.0.4; charset=utf-8` content type;
//! any role may read it (Go `adminAnyRole`); uptime as whole seconds
//! (`%.0f`); `hmn_gate_audit_projection_dropped_total` is 0 because no
//! projection sink exists (Go's unwired getter); `killswitch` and `monitor`
//! from the live kill-switch flag and the boot global monitor;
//! `settings_overlay_active`, the oldest pending settings approval age, the
//! four apply outcomes and store errors; `config_version` with the version as
//! a `prometheusLabel`-escaped label.
//!
//! The four audit-chain families are emitted, in Go's order, only when a
//! chain is attached (`AdminPlane::with_chain`): `audit_records_total` and
//! `audit_checkpoints_total` read the shared log at scrape time;
//! `audit_integrity_ok` and `audit_witnessed` come from the cache that
//! `AdminPlane::refresh_integrity_metrics` fills off the request path, and
//! read 0 until it runs, as Go's do. An unreadable checkpoint list answers
//! 503 rather than a partial exposition (fail closed, as the chain routes).
//!
//! Families not emitted, each recorded in the ledger:
//! - the four audit-chain families without a chain: a value without the
//!   chain would be invented.
//! - the four `operational_log_*` families: the binary's operational logger
//!   is not shared with the admin plane; Go's unwired defaults (zeros,
//!   healthy) would claim a health that is not measured.
//! - `goroutines`, `heap_alloc_bytes`, `sys_bytes`: Go runtime figures with
//!   no Rust counterpart.
//!
//! Without a policy attached `killswitch` and `monitor` are 0 and
//! `config_version` is omitted; without settings the settings families are 0.
//! The route only reads; it changes no score, threshold or signal.
use super::{AdminPlane, Clock, Response, audit_unavailable};
use std::fmt::Write as _;

/// Go's metrics content type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Go `prometheusLabel`: escape backslash, newline and double quote.
pub fn label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

fn family(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
}

fn single(out: &mut String, name: &str, help: &str, kind: &str, value: impl std::fmt::Display) {
    family(out, name, help, kind);
    let _ = writeln!(out, "{name} {value}");
}

impl AdminPlane {
    pub(super) fn metrics_view(&self, clock: Clock) -> Response {
        let chain = match self.chain.as_ref().map(super::chain::Chain::gauges) {
            None => None,
            Some(Ok(gauges)) => Some(gauges),
            Some(Err(_)) => return audit_unavailable(),
        };
        let mut out = String::new();
        single(
            &mut out,
            "hmn_gate_uptime_seconds",
            "Seconds since this gate process started.",
            "gauge",
            format_args!("{:.0}", clock.monotonic.as_secs_f64()),
        );
        if let Some(gauges) = &chain {
            single(
                &mut out,
                "hmn_gate_audit_records_total",
                "Records sealed into this node's audit chain.",
                "counter",
                gauges.records,
            );
            single(
                &mut out,
                "hmn_gate_audit_checkpoints_total",
                "Signed Tree Heads written.",
                "counter",
                gauges.checkpoints,
            );
        }
        let bans = self.store().list(clock.monotonic).len();
        single(
            &mut out,
            "hmn_gate_bans_active",
            "Currently active IP/fingerprint bans.",
            "gauge",
            bans,
        );
        single(
            &mut out,
            "hmn_gate_audit_projection_dropped_total",
            "Audit records dropped by Tier-1/2 projection sinks (the WAL remains the durability authority).",
            "counter",
            0,
        );
        if let Some(gauges) = &chain {
            single(
                &mut out,
                "hmn_gate_audit_integrity_ok",
                "Audit chain verifies end-to-end (1) or a mismatch was found (0).",
                "gauge",
                u8::from(gauges.integrity_ok),
            );
            single(
                &mut out,
                "hmn_gate_audit_witnessed",
                "The latest checkpoints carry a valid independent-witness co-signature (1) or not (0).",
                "gauge",
                u8::from(gauges.witnessed),
            );
        }
        let (kill, monitor) = self
            .policy
            .as_ref()
            .map_or((false, false), |policy| policy.switches());
        single(
            &mut out,
            "hmn_gate_killswitch",
            "Kill switch engaged (1) or not (0).",
            "gauge",
            u8::from(kill),
        );
        single(
            &mut out,
            "hmn_gate_monitor",
            "Effective global monitor mode (1) or enforcing (0).",
            "gauge",
            u8::from(monitor),
        );
        let overlay = self
            .settings
            .as_ref()
            .is_some_and(|settings| settings.active().is_some());
        single(
            &mut out,
            "hmn_gate_settings_overlay_active",
            "Runtime Settings overlay active (1) or empty/freeze defaults (0).",
            "gauge",
            u8::from(overlay),
        );
        single(
            &mut out,
            "hmn_gate_settings_overlay_pending_age_seconds",
            "Age in seconds of the oldest pending Settings approval (0 when none).",
            "gauge",
            format_args!(
                "{:.0}",
                self.settings_pending_age(clock.monotonic).as_secs_f64()
            ),
        );
        let stats = self.settings_stats().unwrap_or_default();
        family(
            &mut out,
            "hmn_gate_settings_apply_total",
            "Settings apply outcomes.",
            "counter",
        );
        for (result, count) in [
            ("applied", stats.applied),
            ("rolled_back", stats.rolled_back),
            ("rejected", stats.rejected),
            ("error", stats.errors),
        ] {
            let _ = writeln!(
                out,
                "hmn_gate_settings_apply_total{{result=\"{result}\"}} {count}"
            );
        }
        single(
            &mut out,
            "hmn_gate_settings_store_errors_total",
            "Settings store load or persistence errors.",
            "counter",
            stats.store_errors,
        );
        if let Some(policy) = &self.policy {
            family(
                &mut out,
                "hmn_gate_config_version",
                "Effective signed Settings configuration version.",
                "gauge",
            );
            let _ = writeln!(
                out,
                "hmn_gate_config_version{{version=\"{}\"}} 1",
                label(&policy.version())
            );
        }
        if let Some(logger) = &self.operational_log {
            let write_errors: u64 = logger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stats()
                .iter()
                .map(|sink| sink.write_errors)
                .fold(0u64, u64::saturating_add);
            single(
                &mut out,
                "hmn_gate_operational_log_queue_depth",
                "Operational diagnostic records currently waiting for a sink.",
                "gauge",
                0,
            );
            family(
                &mut out,
                "hmn_gate_operational_log_dropped_total",
                "Best-effort operational diagnostic records dropped before a sink.",
                "counter",
            );
            for level in ["debug", "info", "warn", "error"] {
                for reason in ["queue_full", "closed"] {
                    let _ = writeln!(
                        out,
                        "hmn_gate_operational_log_dropped_total{{reason=\"{reason}\",level=\"{level}\"}} 0"
                    );
                }
            }
            single(
                &mut out,
                "hmn_gate_operational_log_write_errors_total",
                "Operational diagnostic sink write, flush, or close failures.",
                "counter",
                write_errors,
            );
            single(
                &mut out,
                "hmn_gate_operational_log_sink_healthy",
                "Whether every configured operational diagnostic sink has avoided a write error.",
                "gauge",
                u8::from(write_errors == 0),
            );
        }
        if let Some(telemetry) = &self.telemetry {
            let snap = telemetry.snapshot();
            family(
                &mut out,
                "hmn_gate_decisions_total",
                "Scored request decisions by verdict.",
                "counter",
            );
            for (verdict, count) in [
                ("ALLOW", snap.decisions_allow),
                ("CHALLENGE", snap.decisions_challenge),
                ("DENY", snap.decisions_deny),
            ] {
                let _ = writeln!(
                    out,
                    "hmn_gate_decisions_total{{verdict=\"{verdict}\"}} {count}"
                );
            }
            single(
                &mut out,
                "hmn_gate_challenge_recovered_total",
                "CHALLENGE verdicts recovered via a verified gateway Pass step-up proof.",
                "counter",
                snap.challenge_recovered,
            );
            single(
                &mut out,
                "hmn_gate_decision_latency_ms_sum",
                "Cumulative decision evaluation latency in milliseconds.",
                "counter",
                snap.decision_latency_ms_sum,
            );
            single(
                &mut out,
                "hmn_gate_decision_latency_ms_count",
                "Total timed decision evaluations.",
                "counter",
                snap.decision_latency_ms_count,
            );
            family(
                &mut out,
                "hmn_gate_deception_hits_total",
                "Conditional deception decoy route hits by action.",
                "counter",
            );
            for (action, count) in [
                ("shadow", snap.deception_shadow),
                ("tarpit", snap.deception_tarpit),
                ("saturated", snap.deception_saturated),
            ] {
                let _ = writeln!(
                    out,
                    "hmn_gate_deception_hits_total{{action=\"{action}\"}} {count}"
                );
            }
            if snap.tls_cert_not_after_unix > 0 {
                single(
                    &mut out,
                    "hmn_gate_tls_cert_not_after_seconds",
                    "Unix timestamp when the active listener TLS certificate expires.",
                    "gauge",
                    snap.tls_cert_not_after_unix,
                );
            }
            if snap.ip_intel_snapshot_unix > 0 {
                single(
                    &mut out,
                    "hmn_gate_ip_intel_snapshot_age_seconds",
                    "Age in seconds of the active IP intelligence snapshot.",
                    "gauge",
                    clock.unix.saturating_sub(snap.ip_intel_snapshot_unix),
                );
            }
        }
        Response {
            status: 200,
            content_type: CONTENT_TYPE,
            body: out.into_bytes(),
        }
    }
}

#[cfg(test)]
mod tests;
