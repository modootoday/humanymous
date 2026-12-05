//! Deterministic 7-pillar website defense posture evaluation engine.
use super::model::{
    DoctorReport, Finding, PillarId, PillarScore, PostureGrade, ProtectionKind, Severity,
    SiteObservation,
};
use super::scope::validate_scope;
use std::collections::BTreeMap;

/// Evaluate a `SiteObservation` against all 7 `humanymous`-equivalent defense pillars.
///
/// Fails closed if `target_url` or `scope` violates defense-only authorization boundaries.
pub fn evaluate(obs: &SiteObservation) -> Result<DoctorReport, String> {
    validate_scope(obs)?;

    let headers: BTreeMap<String, String> = obs
        .response_headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();

    let mut findings = Vec::new();
    let pillars = vec![
        eval_transport(obs, &headers, &mut findings),
        eval_challenge(obs, &headers, &mut findings),
        eval_collector(obs, &headers, &mut findings),
        eval_step_up(obs, &headers, &mut findings),
        eval_header_hygiene(&headers, &mut findings),
        eval_fail_closed(obs, &headers, &mut findings),
        eval_a11y(obs, &mut findings),
    ];

    let score: u8 = pillars.iter().map(|p| p.earned).sum();
    let max_score: u8 = pillars.iter().map(|p| p.max).sum();
    let grade = match score {
        85..=100 => PostureGrade::A,
        70..=84 => PostureGrade::B,
        50..=69 => PostureGrade::C,
        30..=49 => PostureGrade::D,
        _ => PostureGrade::F,
    };

    let protection = if obs.has_humanymous_endpoints && score >= 70 {
        ProtectionKind::HumanymousNative
    } else if (obs.has_equivalent_bot_defense || obs.has_client_collector) && score >= 70 {
        ProtectionKind::HumanymousEquivalent
    } else if score >= 35
        || obs.has_humanymous_endpoints
        || obs.has_equivalent_bot_defense
        || obs.has_client_collector
    {
        ProtectionKind::PartialProtection
    } else {
        ProtectionKind::Unprotected
    };

    Ok(DoctorReport {
        schema: "humanymous.doctor.report/1",
        target_url: obs.target_url.clone(),
        scope: obs.scope.clone(),
        protection,
        grade,
        score,
        max_score,
        t4_ceiling_acknowledged: true,
        pillars,
        findings,
    })
}

fn eval_transport(
    obs: &SiteObservation,
    headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    match obs.tls_version.as_deref() {
        Some("TLSv1.3") => earned += 7,
        Some("TLSv1.2") => earned += 5,
        _ => findings.push(Finding {
            pillar: PillarId::TransportIntegrity,
            severity: Severity::Critical,
            code: "TLS_ABSENT_OR_LEGACY",
            message: "TLS 1.2/1.3 was not observed on the target endpoint".to_owned(),
            remediation: "Terminate TLS 1.3 (or 1.2+) at the edge gateway before serving traffic."
                .to_owned(),
        }),
    }

    if headers
        .get("strict-transport-security")
        .is_some_and(|v| v.to_ascii_lowercase().contains("max-age="))
    {
        earned += 4;
    } else {
        findings.push(Finding {
            pillar: PillarId::TransportIntegrity,
            severity: Severity::Warning,
            code: "HSTS_MISSING",
            message: "Strict-Transport-Security header is absent".to_owned(),
            remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains."
                .to_owned(),
        });
    }

    match obs.alpn.as_deref() {
        Some("h2") | Some("h3") => earned += 4,
        _ => findings.push(Finding {
            pillar: PillarId::TransportIntegrity,
            severity: Severity::Info,
            code: "MODERN_ALPN_ABSENT",
            message: "HTTP/2 or HTTP/3 ALPN negotiation was not observed".to_owned(),
            remediation:
                "Enable HTTP/2 (ALPN h2) so frame/SETTINGS/priority fingerprinting stays available."
                    .to_owned(),
        }),
    }

    PillarScore {
        pillar: PillarId::TransportIntegrity,
        earned,
        max: 15,
        summary: format!(
            "tls={} alpn={}",
            obs.tls_version.as_deref().unwrap_or("none"),
            obs.alpn.as_deref().unwrap_or("none")
        ),
    }
}

fn eval_challenge(
    obs: &SiteObservation,
    _headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    if obs.has_humanymous_endpoints || obs.has_equivalent_bot_defense {
        earned += 12;
    } else {
        findings.push(Finding {
            pillar: PillarId::ChallengeEnforcement,
            severity: Severity::Critical,
            code: "NO_EDGE_BOT_DEFENSE",
            message: "Neither humanymous endpoints (/_humanymous/*) nor an equivalent bot-defense layer were detected".to_owned(),
            remediation: "Deploy humanymous Gate or an equivalent edge challenge/verdict layer in front of origin.".to_owned(),
        });
    }

    let has_hardened_cookie = obs.set_cookies.iter().any(|cookie| {
        let lower = cookie.to_ascii_lowercase();
        lower.contains("httponly") && lower.contains("secure") && lower.contains("samesite=")
    });
    if has_hardened_cookie {
        earned += 8;
    } else {
        findings.push(Finding {
            pillar: PillarId::ChallengeEnforcement,
            severity: Severity::Warning,
            code: "HARDENED_VERDICT_COOKIE_MISSING",
            message: "No HttpOnly + Secure + SameSite verdict/session cookie observed".to_owned(),
            remediation:
                "Bind signed verdict cookies with HttpOnly; Secure; SameSite=Lax (or Strict)."
                    .to_owned(),
        });
    }

    PillarScore {
        pillar: PillarId::ChallengeEnforcement,
        earned,
        max: 20,
        summary: format!(
            "humanymous={} equivalent={} hardened_cookie={}",
            obs.has_humanymous_endpoints, obs.has_equivalent_bot_defense, has_hardened_cookie
        ),
    }
}

fn eval_collector(
    obs: &SiteObservation,
    headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    if obs.has_client_collector {
        earned += 9;
    } else {
        findings.push(Finding {
            pillar: PillarId::ClientCollector,
            severity: Severity::Warning,
            code: "CLIENT_COLLECTOR_MISSING",
            message: "No client integrity collector (WASM or telemetry script) observed".to_owned(),
            remediation: "Serve the humanymous WASM collector (/_humanymous/collect) or equivalent client attestation.".to_owned(),
        });
    }

    let has_csp = headers.contains_key("content-security-policy");
    if obs.collector_integrity_bound && has_csp {
        earned += 6;
    } else if has_csp || obs.collector_integrity_bound {
        earned += 3;
        findings.push(Finding {
            pillar: PillarId::ClientCollector,
            severity: Severity::Info,
            code: "COLLECTOR_INTEGRITY_PARTIAL",
            message: "Client collector lacks either Content-Security-Policy or SRI/nonce binding"
                .to_owned(),
            remediation:
                "Pair the collector with a strict Content-Security-Policy and SRI/hash binding."
                    .to_owned(),
        });
    } else {
        findings.push(Finding {
            pillar: PillarId::ClientCollector,
            severity: Severity::Warning,
            code: "CSP_AND_INTEGRITY_MISSING",
            message: "Content-Security-Policy and collector integrity binding are both absent"
                .to_owned(),
            remediation:
                "Add Content-Security-Policy and bind collector scripts/WASM with integrity checks."
                    .to_owned(),
        });
    }

    PillarScore {
        pillar: PillarId::ClientCollector,
        earned,
        max: 15,
        summary: format!(
            "collector={} integrity_bound={} csp={}",
            obs.has_client_collector, obs.collector_integrity_bound, has_csp
        ),
    }
}

fn eval_step_up(
    obs: &SiteObservation,
    headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    if obs.has_step_up_challenge {
        earned += 9;
    } else {
        findings.push(Finding {
            pillar: PillarId::StepUpAndReplay,
            severity: Severity::Warning,
            code: "STEP_UP_CHALLENGE_MISSING",
            message: "No Pass / PoW step-up challenge mechanism observed".to_owned(),
            remediation: "Enable humanymous Pass (SoT-36) or an equivalent session-bound PoW step-up challenge.".to_owned(),
        });
    }

    let no_store = headers
        .get("cache-control")
        .is_some_and(|v| v.to_ascii_lowercase().contains("no-store"));
    if no_store {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::StepUpAndReplay,
            severity: Severity::Warning,
            code: "CHALLENGE_CACHE_NO_STORE_MISSING",
            message: "Cache-Control: no-store was not observed on challenge/protected responses"
                .to_owned(),
            remediation: "Set Cache-Control: no-store on challenge and verdict-issuing responses to prevent replay caching.".to_owned(),
        });
    }

    let has_rate_signal = headers.contains_key("retry-after")
        || headers.contains_key("x-ratelimit-limit")
        || headers.contains_key("ratelimit-limit");
    if has_rate_signal {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::StepUpAndReplay,
            severity: Severity::Info,
            code: "RATE_LIMIT_SIGNAL_ABSENT",
            message: "No rate-limit or Retry-After signaling header observed".to_owned(),
            remediation: "Expose Retry-After or RateLimit headers on throttled/challenge paths."
                .to_owned(),
        });
    }

    PillarScore {
        pillar: PillarId::StepUpAndReplay,
        earned,
        max: 15,
        summary: format!(
            "step_up={} no_store={} rate_signal={}",
            obs.has_step_up_challenge, no_store, has_rate_signal
        ),
    }
}

fn eval_header_hygiene(
    headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    let leaked_internal = headers.keys().any(|k| {
        k.starts_with("x-humanymous-internal")
            || k == "x-humanymous-score"
            || k == "x-humanymous-debug"
    });
    if !leaked_internal {
        earned += 6;
    } else {
        findings.push(Finding {
            pillar: PillarId::HeaderHygiene,
            severity: Severity::Critical,
            code: "INTERNAL_VERDICT_HEADER_LEAKED",
            message: "Internal verdict/score/debug header leaked in external HTTP response"
                .to_owned(),
            remediation: "Strip all internal X-Humanymous-* diagnostic headers at the edge adapter before returning responses.".to_owned(),
        });
    }

    if headers
        .get("x-content-type-options")
        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"))
    {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::HeaderHygiene,
            severity: Severity::Info,
            code: "NOSNIFF_MISSING",
            message: "X-Content-Type-Options: nosniff is missing".to_owned(),
            remediation: "Set X-Content-Type-Options: nosniff.".to_owned(),
        });
    }

    let has_frame_guard = headers.contains_key("x-frame-options")
        || headers
            .get("content-security-policy")
            .is_some_and(|v| v.to_ascii_lowercase().contains("frame-ancestors"));
    if has_frame_guard {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::HeaderHygiene,
            severity: Severity::Warning,
            code: "FRAME_PROTECTION_MISSING",
            message: "Neither X-Frame-Options nor CSP frame-ancestors was observed".to_owned(),
            remediation: "Set CSP frame-ancestors 'none' (or 'self') to prevent clickjacking of Pass challenges.".to_owned(),
        });
    }

    if headers.contains_key("referrer-policy") {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::HeaderHygiene,
            severity: Severity::Info,
            code: "REFERRER_POLICY_MISSING",
            message: "Referrer-Policy header is missing".to_owned(),
            remediation: "Set Referrer-Policy: strict-origin-when-cross-origin.".to_owned(),
        });
    }

    PillarScore {
        pillar: PillarId::HeaderHygiene,
        earned,
        max: 15,
        summary: format!(
            "leaked_internal={} frame_guard={}",
            leaked_internal, has_frame_guard
        ),
    }
}

fn eval_fail_closed(
    obs: &SiteObservation,
    headers: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) -> PillarScore {
    let mut earned = 0u8;
    if obs.fail_closed_on_missing_signals {
        earned += 7;
    } else {
        findings.push(Finding {
            pillar: PillarId::FailClosedIsolation,
            severity: Severity::Critical,
            code: "FAIL_OPEN_MISSING_SIGNALS",
            message: "Endpoint did not fail closed when required integrity signals were absent"
                .to_owned(),
            remediation: "Configure edge adapter/authority to fail closed (403/503) with zero origin contacts on missing signals.".to_owned(),
        });
    }

    let leaks_origin = headers.contains_key("x-powered-by")
        || headers
            .get("server")
            .is_some_and(|v| v.contains('/') && v.len() > 8);
    if !leaks_origin {
        earned += 3;
    } else {
        findings.push(Finding {
            pillar: PillarId::FailClosedIsolation,
            severity: Severity::Info,
            code: "ORIGIN_BANNER_EXPOSED",
            message: "Origin server version banner (Server/X-Powered-By) is exposed".to_owned(),
            remediation: "Suppress versioned Server and X-Powered-By banners at the edge proxy."
                .to_owned(),
        });
    }

    PillarScore {
        pillar: PillarId::FailClosedIsolation,
        earned,
        max: 10,
        summary: format!(
            "fail_closed={} origin_banner_exposed={}",
            obs.fail_closed_on_missing_signals, leaks_origin
        ),
    }
}

fn eval_a11y(obs: &SiteObservation, findings: &mut Vec<Finding>) -> PillarScore {
    match obs.a11y_accessible_challenge {
        Some(true) => PillarScore {
            pillar: PillarId::A11yNonBlocking,
            earned: 10,
            max: 10,
            summary: "a11y_accessible=true (MotorEvidence::Off preserved)".to_owned(),
        },
        Some(false) => {
            findings.push(Finding {
                pillar: PillarId::A11yNonBlocking,
                severity: Severity::Critical,
                code: "A11Y_MOTOR_GATED_CHALLENGE",
                message: "Challenge surface blocks assistive technology or requires motor richness"
                    .to_owned(),
                remediation: "Adopt MotorEvidence::Off and keyboard/screen-reader accessible challenge paths (SoT-36).".to_owned(),
            });
            PillarScore {
                pillar: PillarId::A11yNonBlocking,
                earned: 0,
                max: 10,
                summary: "a11y_accessible=false".to_owned(),
            }
        }
        None => {
            findings.push(Finding {
                pillar: PillarId::A11yNonBlocking,
                severity: Severity::Info,
                code: "A11Y_UNVERIFIED",
                message: "Challenge accessibility was not verified in this observation".to_owned(),
                remediation:
                    "Verify keyboard and screen-reader completion with MotorEvidence::Off."
                        .to_owned(),
            });
            PillarScore {
                pillar: PillarId::A11yNonBlocking,
                earned: 5,
                max: 10,
                summary: "a11y_accessible=unverified".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::model::TargetScope;

    #[test]
    fn hardened_humanymous_site_scores_grade_a_native() {
        let obs = SiteObservation::sample_hardened();
        let report = evaluate(&obs).expect("hardened sample should evaluate");
        assert_eq!(report.score, 100);
        assert_eq!(report.max_score, 100);
        assert_eq!(report.grade, PostureGrade::A);
        assert_eq!(report.protection, ProtectionKind::HumanymousNative);
        assert!(report.t4_ceiling_acknowledged);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn equivalent_non_humanymous_site_scores_humanymous_equivalent() {
        let mut obs = SiteObservation::sample_hardened();
        obs.target_url = "https://protected.example".to_owned();
        obs.scope = TargetScope::OfflineSnapshot;
        obs.has_humanymous_endpoints = false;
        obs.has_equivalent_bot_defense = true;

        let report = evaluate(&obs).expect("equivalent site should evaluate");
        assert_eq!(report.grade, PostureGrade::A);
        assert_eq!(report.protection, ProtectionKind::HumanymousEquivalent);
    }

    #[test]
    fn unprotected_plaintext_site_scores_grade_f_unprotected() {
        let obs = SiteObservation {
            target_url: "http://127.0.0.1:8080".to_owned(),
            scope: TargetScope::LoopbackOrLab,
            tls_version: None,
            alpn: Some("http/1.1".to_owned()),
            status_code: 200,
            response_headers: BTreeMap::from([(
                "x-powered-by".to_owned(),
                "Express/4.19".to_owned(),
            )]),
            set_cookies: vec![],
            has_humanymous_endpoints: false,
            has_equivalent_bot_defense: false,
            has_client_collector: false,
            collector_integrity_bound: false,
            has_step_up_challenge: false,
            fail_closed_on_missing_signals: false,
            a11y_accessible_challenge: Some(false),
        };
        let report = evaluate(&obs).expect("unprotected sample should evaluate");
        assert_eq!(report.grade, PostureGrade::F);
        assert_eq!(report.protection, ProtectionKind::Unprotected);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "NO_EDGE_BOT_DEFENSE")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "A11Y_MOTOR_GATED_CHALLENGE")
        );
    }

    #[test]
    fn leaked_internal_header_emits_critical_finding() {
        let mut obs = SiteObservation::sample_hardened();
        obs.response_headers
            .insert("X-Humanymous-Score".to_owned(), "0.91".to_owned());
        let report = evaluate(&obs).expect("should evaluate");
        assert!(report.findings.iter().any(
            |f| f.code == "INTERNAL_VERDICT_HEADER_LEAKED" && f.severity == Severity::Critical
        ));
    }
}
