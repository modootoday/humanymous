//! Offline human and assistive-technology false-positive benchmark harness.
//!
//! Governed by `sot:root/a11y-offline-benchmark`. Replays public mouse,
//! keystroke, atypical-motor (Parkinson's), and zero-motor sessions strictly
//! offline through the production behavioral reducer
//! ([`humanymous_collector::behavior::Recorder`]) and the sole frozen scoring
//! authority ([`crate::evaluate`]).
//!
//! Every report emitted by this module carries `evidence_class =
//! "offline-benchmark"` and `scope = "component-only"`. Offline benchmarks
//! never replace real-human assistive-technology attestation.

pub mod parsers;
pub mod sources;

use crate::evaluate;
use humanymous_core::{
    behavior::features::{extract, has_key, has_pointer},
    scoring::engine::ScoringError,
    signals::{
        observation::{Signal, Source, Verdict},
        report::{BehaviorSummary, SessionReport},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// Schema version for offline accessibility benchmark reports.
pub const REPORT_SCHEMA: &str = "humanymous.a11y-offline-benchmark/1";
/// Mandatory honesty label for every report emitted by this module.
pub const EVIDENCE_CLASS: &str = "offline-benchmark";
/// Mandatory claim scope ceiling; never `full_product_qualified` or `release_ready`.
pub const CLAIM_SCOPE: &str = "component-only";

const CLEAN_BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0";

/// Accessibility and baseline evaluation cohort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkCohort {
    /// Typical human pointer trajectories (e.g. Balabit, SapiMouse).
    Pointer,
    /// Keyboard-only human interaction without pointer motion.
    Keyboard,
    /// Real atypical-motor / tremor / bradykinesia human sessions (e.g. Parkinson's).
    AtypicalMotor,
    /// Zero-motor assistive sessions (screen reader, switch control, voice).
    ZeroMotor,
    /// Synthetic bot sanity baseline confirming the frozen scorer remains active.
    BotSynthetic,
}

impl BenchmarkCohort {
    /// Stable wire identifier for this cohort.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pointer => "pointer",
            Self::Keyboard => "keyboard",
            Self::AtypicalMotor => "atypical_motor",
            Self::ZeroMotor => "zero_motor",
            Self::BotSynthetic => "bot_synthetic",
        }
    }

    /// True for all human cohorts (pointer, keyboard, atypical motor, zero motor).
    pub const fn is_human(self) -> bool {
        !matches!(self, Self::BotSynthetic)
    }
}

fn core_cohort_name(behavior: &BehaviorSummary) -> &'static str {
    if has_pointer(behavior) {
        "pointer"
    } else if has_key(behavior) {
        "keyboard"
    } else {
        "default"
    }
}

/// Frozen-engine evaluation outcome for one replayed behavioral session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleOutcome {
    /// Stable identifier of the replayed session or participant row.
    pub sample_id: String,
    /// Dataset or fixture identifier.
    pub source: String,
    /// Assigned benchmark cohort.
    pub cohort: BenchmarkCohort,
    /// Core cohort classification (`pointer`, `keyboard`, or `default`).
    pub core_cohort: String,
    /// Frozen engine verdict (`ALLOW`, `CHALLENGE`, or `DENY`).
    pub verdict: String,
    /// Frozen engine numeric risk score.
    pub risk_score: f64,
    /// Hard rule fired by the frozen engine, if any.
    pub hard_rule_fired: String,
    /// All `l4.*` behavioral contribution IDs that fired with positive score.
    pub fired_l4_signals: Vec<String>,
    /// Observed mouse sample count in the reduced summary.
    pub mouse_samples: i64,
    /// Observed keystroke count in the reduced summary.
    pub keystrokes: i64,
    /// Reduced observation window duration in seconds.
    pub duration_s: f64,
    /// Whether every element of the frozen 27-dimensional feature vector is finite.
    pub feature_vector_finite: bool,
}

/// Aggregate verdict and risk distribution for one cohort.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CohortSummary {
    /// Number of evaluated sessions in this cohort.
    pub samples: usize,
    /// Sessions scored `ALLOW`.
    pub allow: usize,
    /// Sessions scored `CHALLENGE`.
    pub challenge: usize,
    /// Sessions scored `DENY`.
    pub deny: usize,
    /// Fraction of sessions scored `CHALLENGE` or `DENY`.
    pub challenge_or_deny_rate: f64,
    /// Fraction of sessions scored `DENY`.
    pub deny_rate: f64,
    /// Mean frozen risk score across the cohort.
    pub mean_risk_score: f64,
    /// Maximum frozen risk score across the cohort.
    pub max_risk_score: f64,
    /// Frequency of each fired `l4.*` signal ID in this cohort.
    pub signal_counts: BTreeMap<String, usize>,
}

/// Top-level offline accessibility benchmark report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    /// Report schema identifier.
    pub schema: String,
    /// Honesty label: always `"offline-benchmark"`.
    pub evidence_class: String,
    /// Claim ceiling: always `"component-only"`.
    pub scope: String,
    /// Datasets or fixtures included in this run.
    pub datasets_evaluated: Vec<String>,
    /// Total sessions replayed across all cohorts.
    pub total_samples: usize,
    /// Per-cohort aggregate summaries keyed by stable cohort name.
    pub cohorts: BTreeMap<String, CohortSummary>,
}

/// Build the clean-browser L4 isolation envelope defined in `sot:root/a11y-offline-benchmark`.
///
/// Includes a single clean `Verdict::Ok` WASM client signal (`l1.navigator.webdriver`)
/// so real zero-motor browser sessions are distinguished from no-JS HTTP parrots (`HR-18`).
pub fn clean_browser_report(behavior: BehaviorSummary) -> SessionReport {
    let mut report = SessionReport::default();
    report.client.user_agent = CLEAN_BROWSER_UA.to_owned();
    report.network.sec_fetch_present = true;
    report.client.signals = Some(vec![Signal::new(
        "l1.navigator.webdriver",
        json!(false),
        Verdict::Ok,
        1.0,
        Source::Wasm,
        "",
    )]);
    report.client.behavior = behavior;
    report
}

/// Replay one [`BehaviorSummary`] through the sole frozen scoring authority.
pub fn evaluate_behavior(
    sample_id: impl Into<String>,
    source: impl Into<String>,
    cohort: BenchmarkCohort,
    behavior: BehaviorSummary,
) -> Result<SampleOutcome, ScoringError> {
    let core_cohort = core_cohort_name(&behavior).to_owned();
    let feature_vector_finite = extract(&behavior).iter().all(|v| v.is_finite());
    let mouse_samples = behavior.mouse.samples;
    let keystrokes = behavior.key.keystrokes;
    let duration_s = behavior.duration_s;

    let evaluation = evaluate(clean_browser_report(behavior))?;
    let mut fired_l4_signals: Vec<String> = evaluation
        .trace
        .contributions
        .iter()
        .filter(|c| c.id.starts_with("l4."))
        .map(|c| c.id.clone())
        .collect();
    fired_l4_signals.sort();
    fired_l4_signals.dedup();

    Ok(SampleOutcome {
        sample_id: sample_id.into(),
        source: source.into(),
        cohort,
        core_cohort,
        verdict: evaluation.result.verdict,
        risk_score: evaluation.result.risk_score,
        hard_rule_fired: evaluation.result.hard_rule_fired,
        fired_l4_signals,
        mouse_samples,
        keystrokes,
        duration_s,
        feature_vector_finite,
    })
}

/// Aggregate individual [`SampleOutcome`] rows into a [`BenchmarkReport`].
pub fn summarize(datasets_evaluated: Vec<String>, outcomes: &[SampleOutcome]) -> BenchmarkReport {
    let mut grouped: BTreeMap<String, Vec<&SampleOutcome>> = BTreeMap::new();
    for outcome in outcomes {
        grouped
            .entry(outcome.cohort.as_str().to_owned())
            .or_default()
            .push(outcome);
    }

    let mut cohorts = BTreeMap::new();
    for (name, rows) in grouped {
        let samples = rows.len();
        let mut allow = 0usize;
        let mut challenge = 0usize;
        let mut deny = 0usize;
        let mut sum_risk = 0.0_f64;
        let mut max_risk = 0.0_f64;
        let mut signal_counts = BTreeMap::new();

        for row in rows {
            match row.verdict.as_str() {
                "ALLOW" => allow += 1,
                "CHALLENGE" => challenge += 1,
                "DENY" => deny += 1,
                _ => {}
            }
            sum_risk += row.risk_score;
            if row.risk_score > max_risk {
                max_risk = row.risk_score;
            }
            for sig in &row.fired_l4_signals {
                *signal_counts.entry(sig.clone()).or_insert(0) += 1;
            }
        }

        let denom = samples.max(1) as f64;
        cohorts.insert(
            name,
            CohortSummary {
                samples,
                allow,
                challenge,
                deny,
                challenge_or_deny_rate: (challenge + deny) as f64 / denom,
                deny_rate: deny as f64 / denom,
                mean_risk_score: sum_risk / denom,
                max_risk_score: max_risk,
                signal_counts,
            },
        );
    }

    BenchmarkReport {
        schema: REPORT_SCHEMA.to_owned(),
        evidence_class: EVIDENCE_CLASS.to_owned(),
        scope: CLAIM_SCOPE.to_owned(),
        datasets_evaluated,
        total_samples: outcomes.len(),
        cohorts,
    }
}
