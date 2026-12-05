//! Typed input observations and deterministic diagnostic report schemas.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Authorization context for evaluating a target website observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetScope {
    /// Pure offline analysis of a captured HTTP/TLS/DOM snapshot.
    OfflineSnapshot,
    /// Local loopback (`127.0.0.1`, `::1`, `localhost`) or isolated Docker lab target.
    LoopbackOrLab,
    /// Owner-authorized self-audit with an explicit ownership proof token or ticket.
    AuthorizedSelfAudit {
        /// Non-empty owner authorization reference (e.g. `/.well-known/humanymous-verify` or ticket ID).
        authorization_ref: String,
    },
}

/// Passive HTTP/TLS/DOM/Pass observation captured for one target website.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteObservation {
    /// Target origin or URL (e.g. `https://example.com` or `http://127.0.0.1:8080`).
    pub target_url: String,
    /// Authorization context governing this diagnostic evaluation.
    pub scope: TargetScope,
    /// Negotiated TLS version (e.g. `"TLSv1.3"`, `"TLSv1.2"`, or `None` for plaintext).
    pub tls_version: Option<String>,
    /// Negotiated ALPN protocol (e.g. `"h2"`, `"h3"`, `"http/1.1"`).
    pub alpn: Option<String>,
    /// Primary HTTP response status code observed on the protected endpoint.
    pub status_code: u16,
    /// Case-insensitive HTTP response headers (`name -> value`).
    pub response_headers: BTreeMap<String, String>,
    /// Raw `Set-Cookie` header values observed on the response.
    pub set_cookies: Vec<String>,
    /// Whether `humanymous` native collector/pass paths (`/_humanymous/*`) were observed.
    pub has_humanymous_endpoints: bool,
    /// Whether an equivalent third-party bot-management challenge or telemetry layer was observed.
    pub has_equivalent_bot_defense: bool,
    /// Whether a client integrity collector (WASM or hardened JS) was observed.
    pub has_client_collector: bool,
    /// Whether Subresource Integrity (`integrity=`) or strict script hash/nonce CSP protects the collector.
    pub collector_integrity_bound: bool,
    /// Whether a step-up challenge (Pass / PoW / signed nonce) was observed for suspicious traffic.
    pub has_step_up_challenge: bool,
    /// Whether malformed or missing-signal requests were rejected fail-closed (`400`/`403`/`429`/`503`).
    pub fail_closed_on_missing_signals: bool,
    /// Whether the challenge surface preserves accessibility (`MotorEvidence::Off`, keyboard/screen-reader usable).
    pub a11y_accessible_challenge: Option<bool>,
}

impl SiteObservation {
    /// Return a sample `SiteObservation` illustrating a fully hardened `humanymous` deployment.
    pub fn sample_hardened() -> Self {
        let mut headers = BTreeMap::new();
        headers.insert(
            "strict-transport-security".to_owned(),
            "max-age=63072000; includeSubDomains; preload".to_owned(),
        );
        headers.insert(
            "content-security-policy".to_owned(),
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'none'"
                .to_owned(),
        );
        headers.insert("cache-control".to_owned(), "no-store".to_owned());
        headers.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
        headers.insert(
            "referrer-policy".to_owned(),
            "strict-origin-when-cross-origin".to_owned(),
        );
        headers.insert("retry-after".to_owned(), "30".to_owned());
        Self {
            target_url: "https://127.0.0.1:8443".to_owned(),
            scope: TargetScope::LoopbackOrLab,
            tls_version: Some("TLSv1.3".to_owned()),
            alpn: Some("h2".to_owned()),
            status_code: 200,
            response_headers: headers,
            set_cookies: vec![
                "hmn_vt=signed.token; Path=/; HttpOnly; Secure; SameSite=Lax".to_owned(),
            ],
            has_humanymous_endpoints: true,
            has_equivalent_bot_defense: false,
            has_client_collector: true,
            collector_integrity_bound: true,
            has_step_up_challenge: true,
            fail_closed_on_missing_signals: true,
            a11y_accessible_challenge: Some(true),
        }
    }
}

/// Seven measurable automation-defense pillars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PillarId {
    /// TLS version, HSTS, and H2/H3 protocol integrity.
    TransportIntegrity,
    /// Humanymous or equivalent bot-defense edge challenge & signed cookie enforcement.
    ChallengeEnforcement,
    /// Client WASM/JS collector presence paired with CSP/SRI integrity.
    ClientCollector,
    /// Step-up Pass/PoW, `no-store` anti-replay caching, and rate-limit signaling.
    StepUpAndReplay,
    /// Security header hygiene and absence of leaked internal verdict/debug headers.
    HeaderHygiene,
    /// Fail-closed missing-signal rejection and origin server fingerprint isolation.
    FailClosedIsolation,
    /// Accessibility non-blocking (`MotorEvidence::Off` / screen-reader compatibility).
    A11yNonBlocking,
}

/// Score breakdown for a single defense pillar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PillarScore {
    /// Pillar identifier.
    pub pillar: PillarId,
    /// Earned points for this pillar.
    pub earned: u8,
    /// Maximum possible points for this pillar.
    pub max: u8,
    /// Concise summary of observed posture for this pillar.
    pub summary: String,
}

/// Severity level of an individual diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Partial gap that lowers automation cost.
    Warning,
    /// High-impact missing defense or fail-open risk.
    Critical,
}

/// Actionable diagnostic finding produced by `humanymous-doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Pillar associated with this finding.
    pub pillar: PillarId,
    /// Severity level.
    pub severity: Severity,
    /// Machine-readable finding code.
    pub code: &'static str,
    /// Human-readable diagnostic explanation.
    pub message: String,
    /// Concrete remediation step.
    pub remediation: String,
}

/// Classification of the target website's observed automation protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionKind {
    /// Direct `humanymous` deployment with strong multi-layer defense posture.
    HumanymousNative,
    /// Non-humanymous stack achieving comparable multi-layer defense posture.
    HumanymousEquivalent,
    /// Some defense signals exist, but critical automation-cost layers are missing.
    PartialProtection,
    /// No meaningful automation-cost defense observed.
    Unprotected,
}

/// Overall letter grade mapped deterministically from the 0..=100 total score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostureGrade {
    /// 85..=100 points.
    A,
    /// 70..=84 points.
    B,
    /// 50..=69 points.
    C,
    /// 30..=49 points.
    D,
    /// 0..=29 points.
    F,
}

/// Deterministic diagnostic output produced by `humanymous-doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Report schema identifier.
    pub schema: &'static str,
    /// Evaluated target URL.
    pub target_url: String,
    /// Authorization scope under which the evaluation ran.
    pub scope: TargetScope,
    /// Observed protection classification.
    pub protection: ProtectionKind,
    /// Overall letter grade.
    pub grade: PostureGrade,
    /// Total earned score (`0..=100`).
    pub score: u8,
    /// Maximum possible score (`100`).
    pub max_score: u8,
    /// Explicit acknowledgement that T4 (coherent real browser + human pace) remains a ceiling.
    pub t4_ceiling_acknowledged: bool,
    /// Per-pillar score breakdown.
    pub pillars: Vec<PillarScore>,
    /// Actionable findings ordered by pillar.
    pub findings: Vec<Finding>,
}
