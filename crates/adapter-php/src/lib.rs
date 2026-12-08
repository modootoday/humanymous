//! Safe Rust core for the experimental PHP PSR-7/PSR-15 adapter.
//!
//! No PHP runtime or zval pointer crosses this boundary; all verdicts and
//! durable audit records stay in the shared `humanymous-runtime` authority.
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::STANDARD};
use humanymous_adapter_framework::{
    Admission, Configuration, Error, Observation, Pending, body_length, internal_header,
};
use humanymous_core::integrity::adapter::AdapterProfile;
use humanymous_runtime::authority::client::Verdict;
use serde::{Deserialize, Serialize};

/// Static capability descriptor matching `adapters/php/capabilities.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Provisioned producer identifier.
    pub adapter: &'static str,
    /// Exact protocol producer version.
    pub version: &'static str,
    /// Authority configuration selector (`"php-psr"`).
    pub profile: &'static str,
    /// Wire header provenance mode (`"php-psr-normalized"`).
    pub header_mode: &'static str,
    /// Original client TLS capture availability (always `false` under PHP SAPI/PSR-7).
    pub raw_tls: bool,
    /// Original client HTTP/2 frame order availability.
    pub original_h2: bool,
    /// Original raw header casing/order availability.
    pub raw_header_order: bool,
    /// Complete bounded request-body verification.
    pub complete_body: bool,
    /// Unbounded streaming request support.
    pub streaming_request: bool,
    /// WebSocket / CONNECT upgrade support.
    pub upgrade: bool,
    /// Interactive browser challenge recovery support.
    pub challenge_recovery: bool,
    /// Qualified release tuples (empty until full hosted/product gates pass).
    pub release_qualified_tuples: Vec<String>,
}

/// Return the static honest capability descriptor for `humanymous-adapter-php`.
pub fn capabilities() -> Capabilities {
    Capabilities {
        schema: "humanymous.php-capabilities/1",
        adapter: "humanymous.php",
        version: "0.1.0-experimental.1",
        profile: "php-psr",
        header_mode: "php-psr-normalized",
        raw_tls: false,
        original_h2: false,
        raw_header_order: false,
        complete_body: true,
        streaming_request: false,
        upgrade: false,
        challenge_recovery: false,
        release_qualified_tuples: Vec::new(),
    }
}

/// Normalized PSR-7 request payload received from the thin PHP middleware bridge.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PsrRequestInput {
    /// Uppercase HTTP method.
    pub method: String,
    /// Exact origin-form request target including query string.
    pub target: String,
    /// Observed Host / authority value.
    pub authority: String,
    /// Normalized header pairs from PSR-7 `ServerRequestInterface::getHeaders()`.
    pub headers: Vec<[String; 2]>,
    /// Base64-encoded complete bounded request body bytes.
    pub body_base64: String,
    /// Optional explicit decimal `Content-Length` header observed by host.
    #[serde(default)]
    pub content_length: Option<String>,
    /// Whether the PHP client connection/stream aborted before handoff.
    #[serde(default)]
    pub aborted: bool,
    /// Whether an upgrade or `CONNECT` request was observed.
    #[serde(default)]
    pub upgrade: bool,
}

/// Fail-closed verdict returned to the PHP PSR-15 middleware.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DecisionOutcome {
    /// Frozen authority verdict (`"ALLOW"`, `"CHALLENGE"`, `"DENY"`, or `"ERROR"`).
    pub verdict: String,
    /// Bounded HTTP status to emit if `allow_origin` is `false` (`200` on `ALLOW`).
    pub status: u16,
    /// `true` only after authenticated `ALLOW`, liveness, and single-use consumption.
    pub allow_origin: bool,
    /// Static non-sensitive reason code.
    pub reason: String,
}

impl DecisionOutcome {
    fn fail(status: u16, reason: &'static str) -> Self {
        Self {
            verdict: "ERROR".into(),
            status,
            allow_origin: false,
            reason: reason.into(),
        }
    }
}

fn validate_and_decode(
    config: &Configuration,
    input: &PsrRequestInput,
) -> Result<(Observation, Vec<u8>), DecisionOutcome> {
    if input.aborted {
        return Err(DecisionOutcome::fail(503, "client_aborted"));
    }
    if input.upgrade || input.method == "CONNECT" {
        return Err(DecisionOutcome::fail(400, "unsupported_request_mode"));
    }
    if !config.permits_target(&input.target) {
        return Err(DecisionOutcome::fail(403, "route_unavailable"));
    }
    let has_upgrade_header = input
        .headers
        .iter()
        .any(|[name, _]| name.eq_ignore_ascii_case("upgrade"));
    let has_transfer_encoding = input
        .headers
        .iter()
        .any(|[name, _]| name.eq_ignore_ascii_case("transfer-encoding"));
    if has_upgrade_header || has_transfer_encoding {
        return Err(DecisionOutcome::fail(400, "unsupported_framing"));
    }
    let declared = match input.content_length.as_deref() {
        Some(raw) => Some(body_length(raw, config.max_body).map_err(|err| {
            if err.0 == "body exceeds limit" {
                DecisionOutcome::fail(413, "body_exceeds_limit")
            } else {
                DecisionOutcome::fail(400, "invalid_content_length")
            }
        })?),
        None => None,
    };
    let body = STANDARD
        .decode(input.body_base64.as_bytes())
        .map_err(|_| DecisionOutcome::fail(400, "invalid_body_encoding"))?;
    if body.len() > config.max_body {
        return Err(DecisionOutcome::fail(413, "body_exceeds_limit"));
    }
    if declared.is_some_and(|expected| expected != body.len()) {
        return Err(DecisionOutcome::fail(400, "body_length_mismatch"));
    }
    let observation = Observation {
        method: input.method.clone(),
        target: input.target.clone(),
        authority: input.authority.clone(),
        headers: input.headers.clone(),
        peer: None,
        connection: None,
        raw: false,
    };
    Ok((observation, body))
}

/// Evaluate one complete bounded PSR-7 request against the local `humanymous-authority`.
///
/// Always fails closed (`allow_origin: false`) when admission is exhausted, the
/// route/framing is invalid, or the authority is unreachable/expired/untrusted.
pub async fn evaluate(config: &Configuration, input: &PsrRequestInput) -> DecisionOutcome {
    let Ok(_admission) = Admission::acquire() else {
        return DecisionOutcome::fail(503, "adapter_capacity_unavailable");
    };
    let Ok(pending) = Pending::new(config) else {
        return DecisionOutcome::fail(503, "clock_unavailable");
    };
    let (observation, body) = match validate_and_decode(config, input) {
        Ok(valid) => valid,
        Err(rejected) => return rejected,
    };
    let bound = match pending
        .decide(config, &observation, &body, AdapterProfile::PhpPsr)
        .await
    {
        Ok(response) => response,
        Err(Error(_)) => return DecisionOutcome::fail(503, "authority_unavailable"),
    };
    if input.aborted || input.upgrade {
        return DecisionOutcome::fail(503, "client_aborted");
    }
    let expires = bound.expires();
    let Ok(verdict) = bound.consume() else {
        return DecisionOutcome::fail(503, "authority_expired");
    };
    if pending.check_handoff(expires).is_err() {
        return DecisionOutcome::fail(503, "authority_expired");
    }
    match verdict {
        Verdict::Allow => DecisionOutcome {
            verdict: "ALLOW".into(),
            status: 200,
            allow_origin: true,
            reason: "allow".into(),
        },
        Verdict::Challenge => DecisionOutcome {
            verdict: "CHALLENGE".into(),
            status: 409,
            allow_origin: false,
            reason: "challenge_unavailable".into(),
        },
        Verdict::Deny => DecisionOutcome {
            verdict: "DENY".into(),
            status: 403,
            allow_origin: false,
            reason: "deny".into(),
        },
    }
}

/// Parse strict configuration + request JSON and evaluate via [`evaluate`].
pub async fn evaluate_json(config_json: &str, request_json: &str) -> DecisionOutcome {
    let Ok(config) = Configuration::parse(config_json) else {
        return DecisionOutcome::fail(503, "invalid_configuration");
    };
    let Ok(input) = serde_json::from_str::<PsrRequestInput>(request_json) else {
        return DecisionOutcome::fail(400, "invalid_request");
    };
    evaluate(&config, &input).await
}

/// Sanitize headers for inspection/testing, stripping internal trust headers.
pub fn sanitize_headers(headers: &[[String; 2]]) -> Vec<[String; 2]> {
    headers
        .iter()
        .filter(|[name, _]| !internal_header(name))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_config_json() -> String {
        let endpoint = if cfg!(windows) {
            r"\\.\pipe\humanymous-php-unit-unavailable"
        } else {
            "/tmp/humanymous-php-unit-unavailable.sock"
        };
        json!({
            "installation": "php-unit",
            "tenant": "t",
            "origin": "o",
            "revision": "r",
            "endpoint": endpoint,
            "credential": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "server": {"kind": "unix", "uid": 0},
            "routes": ["/api"],
            "timeoutMs": 200,
            "maxBody": 16
        })
        .to_string()
    }

    fn sample_request(body: &[u8]) -> PsrRequestInput {
        PsrRequestInput {
            method: "POST".into(),
            target: "/api?x=1".into(),
            authority: "example.test".into(),
            headers: vec![
                ["Host".into(), "example.test".into()],
                ["Content-Length".into(), body.len().to_string()],
            ],
            body_base64: STANDARD.encode(body),
            content_length: Some(body.len().to_string()),
            aborted: false,
            upgrade: false,
        }
    }

    #[test]
    fn capabilities_remain_honest_and_unqualified() {
        let caps = capabilities();
        assert_eq!(caps.adapter, "humanymous.php");
        assert_eq!(caps.profile, "php-psr");
        assert_eq!(caps.header_mode, "php-psr-normalized");
        assert!(!caps.raw_tls);
        assert!(!caps.original_h2);
        assert!(!caps.raw_header_order);
        assert!(caps.complete_body);
        assert!(!caps.streaming_request);
        assert!(!caps.upgrade);
        assert!(!caps.challenge_recovery);
        assert!(caps.release_qualified_tuples.is_empty());
    }

    #[tokio::test]
    async fn missing_authority_and_invalid_inputs_fail_closed() {
        let cfg = Configuration::parse(&sample_config_json()).unwrap();
        let outcome = evaluate(&cfg, &sample_request(&[0, 255])).await;
        assert!(!outcome.allow_origin);
        assert_eq!(outcome.verdict, "ERROR");
        assert_eq!(outcome.status, 503);

        let invalid_cfg = evaluate_json("{bad", "{}").await;
        assert!(!invalid_cfg.allow_origin);
        assert_eq!(invalid_cfg.status, 503);

        let unknown_field = evaluate_json(
            &sample_config_json(),
            &json!({
                "method": "GET",
                "target": "/api",
                "authority": "example.test",
                "headers": [],
                "bodyBase64": "",
                "extra": true
            })
            .to_string(),
        )
        .await;
        assert!(!unknown_field.allow_origin);
        assert_eq!(unknown_field.status, 400);
    }

    #[tokio::test]
    async fn reserved_routes_upgrades_and_oversized_or_mismatched_bodies_reject() {
        let cfg = Configuration::parse(&sample_config_json()).unwrap();

        let mut reserved = sample_request(b"");
        reserved.target = "/_humanymous/admin".into();
        let out = evaluate(&cfg, &reserved).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 403);

        let mut upgrade = sample_request(b"");
        upgrade.upgrade = true;
        let out = evaluate(&cfg, &upgrade).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 400);

        let mut connect = sample_request(b"");
        connect.method = "CONNECT".into();
        let out = evaluate(&cfg, &connect).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 400);

        let oversized = sample_request(&[b'a'; 17]);
        let out = evaluate(&cfg, &oversized).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 413);

        let mut mismatch = sample_request(b"abc");
        mismatch.content_length = Some("4".into());
        let out = evaluate(&cfg, &mismatch).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 400);

        let mut aborted = sample_request(b"abc");
        aborted.aborted = true;
        let out = evaluate(&cfg, &aborted).await;
        assert!(!out.allow_origin);
        assert_eq!(out.status, 503);
    }

    #[test]
    fn internal_trust_headers_are_stripped() {
        let cleaned = sanitize_headers(&[
            ["Host".into(), "example.test".into()],
            ["X-Humanymous-Allow".into(), "1".into()],
            ["X-Forwarded-For".into(), "1.2.3.4".into()],
            ["Forwarded".into(), "for=1.2.3.4".into()],
            ["Accept-Language".into(), "en-US".into()],
        ]);
        assert_eq!(
            cleaned,
            vec![
                ["Host".to_string(), "example.test".to_string()],
                ["Accept-Language".to_string(), "en-US".to_string()],
            ]
        );
    }
}
