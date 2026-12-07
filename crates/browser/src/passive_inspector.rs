//! Pure passive humanymous Research Inspector evaluation (UI-44 / UI-45).
//! Strictly passive observation only: zero active external probing, zero
//! raw cookie/body/credential retention, and zero duplicate scoring weights.
use std::collections::BTreeMap;
use url::{Host, Url};

const MAX_THIRD_PARTY_HOSTS: usize = 12;
const MAX_DEFENSES: usize = 8;
/// Maximum recognized bot-defense cookie entries retained per page (names + flags only).
pub const MAX_DEFENSE_COOKIES: usize = 16;
/// Maximum bounded security timeline entries retained per page (UI-45).
pub const MAX_SECURITY_TIMELINE: usize = 24;
/// Maximum top score contributors retained from `/api/report/{sid}`.
pub const MAX_CONTRIBUTORS: usize = 8;
/// Maximum L6 cross-checks retained from `/api/report/{sid}`.
pub const MAX_CROSSCHECKS: usize = 12;
const MAX_JSON_BYTES: usize = 128 * 1024;
const MAX_JSON_DEPTH: usize = 32;

/// Visual tone for Inspector status pills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillTone {
    /// Check passed or defense present.
    Ok,
    /// Partial posture or missing recommended header.
    Warn,
    /// Critical finding, header leak, or failure.
    Bad,
    /// Not applicable, not integrated, or not observable passively.
    Off,
}

impl PillTone {
    /// CSS class pairing with `management_styles()` pill styles.
    pub fn class_name(self) -> &'static str {
        match self {
            Self::Ok => "pill pill-ok",
            Self::Warn => "pill pill-warn",
            Self::Bad => "pill pill-bad",
            Self::Off => "pill pill-off",
        }
    }
}

/// Sanitized metadata for a recognized bot-defense or session cookie (RSRCH-12: value discarded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedCookieMeta {
    /// Recognized cookie name only (never value).
    pub name: String,
    /// Whether `HttpOnly` attribute was present.
    pub http_only: bool,
    /// Whether `Secure` attribute was present.
    pub secure: bool,
    /// Normalized `SameSite` attribute value (`Strict`, `Lax`, `None`), if present.
    pub same_site: Option<String>,
}

/// Classification of a passively observed security or navigation event (UI-45).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityEventKind {
    /// Main-frame HTTP redirect hop.
    RedirectHop,
    /// Challenge or rate-limit HTTP response (`403`, `429`, `503`).
    ChallengeResponse,
    /// Host policy blocked a navigation, subresource, download, or popup.
    HostBlock,
    /// Passive collector or beacon request observed.
    CollectorBeacon,
}

impl SecurityEventKind {
    /// Short stable label for UI pills and sanitized JSON export.
    pub fn label(self) -> &'static str {
        match self {
            Self::RedirectHop => "REDIRECT",
            Self::ChallengeResponse => "CHALLENGE",
            Self::HostBlock => "BLOCKED",
            Self::CollectorBeacon => "BEACON",
        }
    }

    /// Lowercase machine identifier for sanitized JSON export.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RedirectHop => "redirect_hop",
            Self::ChallengeResponse => "challenge_response",
            Self::HostBlock => "host_block",
            Self::CollectorBeacon => "collector_beacon",
        }
    }
}

/// One bounded, sanitized security timeline entry (no query strings, bodies, or tokens).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Monotonic per-tab sequence number (1-based).
    pub seq: u32,
    /// Event category.
    pub kind: SecurityEventKind,
    /// HTTP status code if applicable.
    pub status: Option<i32>,
    /// Sanitized host + path summary (query, fragment, and credentials stripped).
    pub target: String,
    /// Concise event detail.
    pub detail: String,
}

/// One server-reported top score contributor from `scoring.topContributors` (BRW-07).
#[derive(Clone, Debug, PartialEq)]
pub struct ServerContributor {
    /// Signal identifier (e.g. `l1.navigator.webdriver`).
    pub id: String,
    /// Server-computed contribution score.
    pub score: f64,
}

/// One server-reported L6 cross-check from `crosschecks` (BRW-07).
#[derive(Clone, Debug, PartialEq)]
pub struct ServerCrosscheck {
    /// Cross-check identifier.
    pub id: String,
    /// Claimed property/cohort.
    pub claim: String,
    /// Observed value/cohort.
    pub observed: String,
    /// Whether claim and observed signals were consistent.
    pub consistent: bool,
    /// Server-computed cross-check score contribution.
    pub score: f64,
}

/// Per-layer signal/check counts across L1..L7 reported by loopback Core.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerCoverage {
    /// Counts indexed by layer `0..7` corresponding to `L1`..`L7`.
    pub counts: [usize; 7],
}

/// Lifecycle stage of a loopback `humanymous demo` server session join.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoopbackSessionStage {
    /// Listening loopback demo detected, no `hsid` session cookie observed yet.
    #[default]
    AwaitingSession,
    /// Loopback `hsid` observed; awaiting `/api/report/{sid}` payload.
    SessionIssued,
    /// Client/network signals recorded; final scoring verdict still pending.
    Collecting,
    /// Full L7 scoring verdict joined from `/api/report/{sid}`.
    Scored,
}

impl LoopbackSessionStage {
    /// Short display/export label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingSession => "awaiting_session",
            Self::SessionIssued => "session_issued",
            Self::Collecting => "collecting",
            Self::Scored => "scored",
        }
    }
}

/// Passive security header and signal flags observed from main-frame response headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderHygieneObservation {
    /// Observed `Strict-Transport-Security` value, if any.
    pub hsts: Option<String>,
    /// Whether an enforcing `Content-Security-Policy` header was seen.
    pub csp: bool,
    /// Whether `Content-Security-Policy-Report-Only` was seen.
    pub csp_report_only: bool,
    /// Whether `X-Frame-Options` or CSP `frame-ancestors` was seen.
    pub xfo_or_frame_ancestors: bool,
    /// Whether `X-Content-Type-Options: nosniff` was seen.
    pub nosniff: bool,
    /// Observed `Referrer-Policy` header value, if any.
    pub referrer_policy: Option<String>,
    /// Whether COOP or COEP header was seen.
    pub coop_or_coep: bool,
    /// Observed `Accept-CH` header value, if any.
    pub accept_ch: Option<String>,
    /// Observed `Critical-CH` header value, if any.
    pub critical_ch: Option<String>,
    /// Whether `Vary` contains `Sec-CH-UA*`.
    pub vary_sec_ch_ua: bool,
    /// Observed `Permissions-Policy` header value, if any.
    pub permissions_policy: Option<String>,
    /// Observed `Cross-Origin-Resource-Policy` header value, if any.
    pub corp: Option<String>,
    /// Observed `CF-Ray` header value, if any.
    pub cf_ray: Option<String>,
    /// Observed `X-DataDome` header value, if any.
    pub x_datadome: Option<String>,
    /// Observed `X-PX` header value, if any.
    pub x_px: Option<String>,
    /// Observed `Server-Timing` header value, if any.
    pub server_timing: Option<String>,
    /// Whether `Cache-Control: no-store` was seen.
    pub cache_no_store: bool,
    /// Whether rate-limit / `Retry-After` signaling header was seen.
    pub rate_limit_signal: bool,
    /// Whether internal verdict/score/debug headers leaked into response.
    pub leaked_internal_headers: bool,
    /// Whether an `HttpOnly; Secure; SameSite=` cookie was observed.
    pub has_hardened_cookie: bool,
    /// Sanitized metadata (name + security flags ONLY) for recognized defense cookies.
    pub defense_cookies: Vec<ObservedCookieMeta>,
    /// Passive `X-Humanymous-Protocol` header value.
    pub humanymous_protocol: Option<String>,
    /// Passive `X-Humanymous-Verdict` header value.
    pub humanymous_verdict: Option<String>,
    /// Passive `X-Humanymous-Request-Id` header value.
    pub humanymous_request_id: Option<String>,
    /// Passive `X-Humanymous-Policy` header value.
    pub humanymous_policy: Option<String>,
    /// Third-party edge challenge response hint (e.g. `cf-mitigated`).
    pub edge_challenge_hint: Option<String>,
}

/// Server-plane receipt or non-integrated boundary joined into the `Server` tab.
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)] // Inline fields preserve the struct-variant API; one instance per tab.
pub enum ServerJoinObservation {
    /// External non-integrated site or internal local route without server receipt.
    NotIntegrated {
        /// Loopback demo Core base URL.
        demo_core_url: String,
        /// Whether loopback demo Core health probe responded.
        demo_core_reachable: bool,
        /// Status text from loopback demo Core health probe.
        demo_core_status: String,
        /// Loopback demo AdminPlane base URL.
        demo_admin_url: String,
        /// Whether loopback demo AdminPlane probe responded.
        demo_admin_reachable: bool,
        /// Status text from loopback demo AdminPlane probe.
        demo_admin_status: String,
    },
    /// Origin exposed explicit `X-Humanymous-*` response headers.
    HeaderReceipt {
        /// Observed protocol header.
        protocol: Option<String>,
        /// Observed header verdict, if exposed.
        verdict: Option<String>,
        /// Observed request receipt ID.
        request_id: Option<String>,
        /// Observed policy version.
        policy: Option<String>,
        /// Loopback demo status summary.
        demo_summary: String,
    },
    /// Joined report from configured loopback `humanymous demo` Core `/api/report/{sid}`.
    LoopbackDemo {
        /// Loopback demo Core URL.
        core_url: String,
        /// Loopback demo Core health status line.
        core_status: String,
        /// Loopback demo AdminPlane URL.
        admin_url: String,
        /// Loopback demo AdminPlane health status line.
        admin_status: String,
        /// Masked `hsid` identifier for display only.
        session_masked: Option<String>,
        /// Server scoring verdict (`ALLOW`/`CHALLENGE`/`DENY`).
        verdict: Option<String>,
        /// Server scoring risk score.
        risk_score: Option<f64>,
        /// Fired hard rule name, if any.
        hard_rule_fired: Option<String>,
        /// Policy version reported by server.
        policy_version: Option<String>,
        /// Count of client signals recorded for this session.
        client_signals: usize,
        /// Count of network signals recorded for this session.
        network_signals: usize,
        /// Top scoring contributors reported by `scoring.topContributors`.
        top_contributors: Vec<ServerContributor>,
        /// L6 consistency cross-checks reported by `crosschecks`.
        crosschecks: Vec<ServerCrosscheck>,
        /// Observed signal/check counts across `L1`..`L7`.
        layer_coverage: LayerCoverage,
        /// Lifecycle stage of this loopback report join.
        session_stage: LoopbackSessionStage,
    },
}

impl Default for ServerJoinObservation {
    fn default() -> Self {
        Self::NotIntegrated {
            demo_core_url: "http://127.0.0.1:8080".to_owned(),
            demo_core_reachable: false,
            demo_core_status: "not checked".to_owned(),
            demo_admin_url: "http://127.0.0.1:8445".to_owned(),
            demo_admin_reachable: false,
            demo_admin_status: "not checked".to_owned(),
        }
    }
}

/// Bounded in-memory per-tab observations collected passively by the CEF host.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PageObservationInput {
    /// Current target URL.
    pub url: String,
    /// Current origin string.
    pub origin: String,
    /// True if URL is an app-owned or admitted internal route.
    pub is_internal: bool,
    /// True if scheme is `https`.
    pub is_https: bool,
    /// True if scheme is loopback `http` for local dev.
    pub is_loopback_http: bool,
    /// Whether `NavigationEntry` reports a secure connection.
    pub ssl_secure: Option<bool>,
    /// Whether `NavigationEntry` reports zero certificate errors.
    pub cert_valid: Option<bool>,
    /// Last HTTP response status code on main frame.
    pub http_status: Option<i32>,
    /// True while navigation/page load is active.
    pub loading: bool,
    /// Host browse notice or block reason.
    pub browse_notice: Option<String>,
    /// Sanitized document `<title>`.
    pub page_title: String,
    /// Number of main-frame redirects seen for current navigation.
    pub redirect_hops: u16,
    /// Main-frame security response header observations.
    pub headers: HeaderHygieneObservation,
    /// Count of same-origin subresource requests.
    pub first_party_subresources: u32,
    /// Count of cross-origin subresource requests.
    pub third_party_subresources: u32,
    /// Bounded list of observed third-party hostnames.
    pub third_party_hosts: Vec<String>,
    /// Bounded list of passively identified bot-defense mechanisms.
    pub detected_defenses: Vec<String>,
    /// True if `/_humanymous/*` or demo endpoints/headers were observed.
    pub has_humanymous_endpoints: bool,
    /// True if collector/WASM or demo collector script was observed.
    pub has_client_collector: bool,
    /// True if equivalent third-party bot defense was observed.
    pub has_equivalent_defense: bool,
    /// Count of blocked subresource requests.
    pub blocked_requests: u32,
    /// Count of blocked top-level/tab navigations.
    pub blocked_navigations: u32,
    /// Count of blocked downloads.
    pub blocked_downloads: u32,
    /// Count of blocked popups.
    pub blocked_popups: u32,
    /// Short summary of most recent host block.
    pub last_blocked: Option<String>,
    /// Count of observed renderer sandbox probes.
    pub sandbox_probes: usize,
    /// True when renderer sandbox probe confirmed `ERROR_ACCESS_DENIED`.
    pub sandbox_access_denied: bool,
    /// Bounded per-tab security timeline (max 24 entries; sanitized targets only).
    pub security_timeline: Vec<SecurityEvent>,
    /// Total security timeline events observed for this navigation (including evicted).
    pub timeline_total: u32,
    /// Count of older security timeline events evicted past `MAX_SECURITY_TIMELINE`.
    pub timeline_dropped: u32,
    /// True when the passive CEF resource observer is active for this tab (`RSRCH-10`).
    pub observer_active: bool,
    /// True if a DevTools process-info observer was attached during session startup (`RSRCH-10`).
    pub devtools_process_observer: bool,
    /// Joined server observation state.
    pub server_join: ServerJoinObservation,
}

impl PageObservationInput {
    /// Clear page-scoped observations at the start of a new top-level navigation.
    /// Process-level sandbox attestation (`sandbox_probes`, `sandbox_access_denied`)
    /// and host observer flags (`observer_active`, `devtools_process_observer`) persist.
    pub fn reset_for_navigation(
        &mut self,
        url: &str,
        origin: &str,
        is_internal: bool,
        is_https: bool,
        is_loopback_http: bool,
    ) {
        self.url = url.to_owned();
        self.origin = origin.to_owned();
        self.is_internal = is_internal;
        self.is_https = is_https;
        self.is_loopback_http = is_loopback_http;
        self.ssl_secure = None;
        self.cert_valid = None;
        self.http_status = None;
        self.redirect_hops = 0;
        self.headers = HeaderHygieneObservation::default();
        self.first_party_subresources = 0;
        self.third_party_subresources = 0;
        self.third_party_hosts.clear();
        self.detected_defenses.clear();
        self.has_humanymous_endpoints = false;
        self.has_client_collector = false;
        self.has_equivalent_defense = false;
        self.blocked_requests = 0;
        self.blocked_navigations = 0;
        self.blocked_downloads = 0;
        self.blocked_popups = 0;
        self.last_blocked = None;
        self.security_timeline.clear();
        self.timeline_total = 0;
        self.timeline_dropped = 0;
        self.server_join = ServerJoinObservation::default();
    }

    /// Record one allowed subresource request URL and passively classify first/third-party and defense hints.
    pub fn record_subresource(&mut self, resource_url: &str) {
        self.record_subresource_with_method(resource_url, "GET");
    }

    /// Record one allowed subresource request with its HTTP method and log collector/beacon POSTs.
    pub fn record_subresource_with_method(&mut self, resource_url: &str, method: &str) {
        let Ok(parsed) = Url::parse(resource_url) else {
            return;
        };
        let resource_origin = parsed.origin().ascii_serialization();
        let host = parsed.host_str().map(str::to_ascii_lowercase);

        if resource_origin == self.origin {
            self.first_party_subresources = self.first_party_subresources.saturating_add(1);
        } else {
            self.third_party_subresources = self.third_party_subresources.saturating_add(1);
            if let Some(host_str) = host.as_deref()
                && self.third_party_hosts.len() < MAX_THIRD_PARTY_HOSTS
                && !self.third_party_hosts.iter().any(|h| h == host_str)
            {
                self.third_party_hosts.push(host_str.to_owned());
            }
        }

        let lower_url = resource_url.to_ascii_lowercase();
        let path = parsed.path().to_ascii_lowercase();
        let mut is_collector_or_beacon = false;
        if path.starts_with("/_humanymous/")
            || path == "/api/collect"
            || path == "/api/session"
            || path == "/static/js/demo.js"
            || path == "/static/js/loader.js"
            || path == "/static/detector.js"
            || path == "/static/detector.wasm"
            || lower_url.contains("humanymous-collector")
            || path.ends_with("collector.wasm")
        {
            self.has_humanymous_endpoints = true;
            if path.contains("collect")
                || path.ends_with("demo.js")
                || path.ends_with("loader.js")
                || path.ends_with("detector.js")
                || lower_url.contains("collector")
                || path.ends_with(".wasm")
            {
                self.has_client_collector = true;
                is_collector_or_beacon = true;
            }
            self.push_defense("humanymous-collector");
        } else if path.contains("beacon")
            || path.contains("telemetry")
            || path.ends_with("/collect")
        {
            is_collector_or_beacon = true;
        }

        if let Some(host_str) = host.as_deref() {
            if host_matches_domain(host_str, "challenges.cloudflare.com") {
                self.has_equivalent_defense = true;
                self.push_defense("Cloudflare Turnstile");
                is_collector_or_beacon = true;
            } else if host_matches_domain(host_str, "hcaptcha.com") {
                self.has_equivalent_defense = true;
                self.push_defense("hCaptcha");
            } else if (host_matches_domain(host_str, "google.com")
                || host_matches_domain(host_str, "gstatic.com"))
                && path.contains("/recaptcha")
            {
                self.has_equivalent_defense = true;
                self.push_defense("reCAPTCHA");
            } else if host_matches_domain(host_str, "arkoselabs.com")
                || host_matches_domain(host_str, "funcaptcha.com")
            {
                self.has_equivalent_defense = true;
                self.push_defense("Arkose Labs");
            } else if host_matches_domain(host_str, "datadome.co") {
                self.has_equivalent_defense = true;
                self.push_defense("DataDome");
                is_collector_or_beacon = true;
            } else if host_matches_domain(host_str, "perimeterx.net")
                || host_matches_domain(host_str, "px-cdn.net")
            {
                self.has_equivalent_defense = true;
                self.push_defense("PerimeterX");
                is_collector_or_beacon = true;
            }
        }

        if method.eq_ignore_ascii_case("POST") && is_collector_or_beacon {
            self.push_security_event(
                SecurityEventKind::CollectorBeacon,
                None,
                resource_url,
                "POST collector/beacon",
            );
        }
    }

    /// Record one `Set-Cookie` header into sanitized cookie metadata (value discarded immediately).
    pub fn record_defense_cookie(&mut self, raw_set_cookie: &str) {
        self.record_parsed_cookie(
            cookie_is_hardened(raw_set_cookie),
            parse_bot_defense_cookie_meta(raw_set_cookie),
        );
    }

    /// Record pre-parsed sanitized cookie flags and metadata (never takes a raw cookie value).
    pub fn record_parsed_cookie(&mut self, hardened: bool, meta: Option<ObservedCookieMeta>) {
        if hardened {
            self.headers.has_hardened_cookie = true;
        }
        let Some(meta) = meta else {
            return;
        };
        let lower_name = meta.name.to_ascii_lowercase();
        match lower_name.as_str() {
            "__cf_bm" | "cf_clearance" => {
                self.has_equivalent_defense = true;
                self.push_defense("Cloudflare");
            }
            "datadome" => {
                self.has_equivalent_defense = true;
                self.push_defense("DataDome");
            }
            "_abck" | "bm_sz" | "ak_bmsc" => {
                self.has_equivalent_defense = true;
                self.push_defense("Akamai Bot Manager");
            }
            _ if lower_name.starts_with("_px") => {
                self.has_equivalent_defense = true;
                self.push_defense("PerimeterX");
            }
            "hsid" => {
                self.push_defense("humanymous-session");
            }
            _ => {}
        }

        if let Some(existing) = self
            .headers
            .defense_cookies
            .iter_mut()
            .find(|c| c.name.eq_ignore_ascii_case(&meta.name))
        {
            *existing = meta;
        } else if self.headers.defense_cookies.len() < MAX_DEFENSE_COOKIES {
            self.headers.defense_cookies.push(meta);
        }
    }

    /// Append one sanitized entry to the bounded (`MAX_SECURITY_TIMELINE = 24`) security timeline.
    pub fn push_security_event(
        &mut self,
        kind: SecurityEventKind,
        status: Option<i32>,
        raw_target: &str,
        detail: &str,
    ) {
        self.timeline_total = self.timeline_total.saturating_add(1);
        if self.security_timeline.len() >= MAX_SECURITY_TIMELINE {
            self.security_timeline.remove(0);
            self.timeline_dropped = self.timeline_dropped.saturating_add(1);
        }
        self.security_timeline.push(SecurityEvent {
            seq: self.timeline_total,
            kind,
            status,
            target: sanitize_event_target(raw_target),
            detail: truncate_sanitized_detail(detail, 96),
        });
    }

    /// Record a bounded distinct passive defense label for `Page exposure`.
    pub fn push_defense(&mut self, label: &str) {
        if self.detected_defenses.len() < MAX_DEFENSES
            && !self.detected_defenses.iter().any(|d| d == label)
        {
            self.detected_defenses.push(label.to_owned());
        }
    }
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Inspect `Set-Cookie` attributes for HttpOnly + Secure + SameSite without retaining cookie values.
pub fn cookie_is_hardened(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("httponly") && lower.contains("secure") && lower.contains("samesite=")
}

fn is_recognized_bot_defense_cookie(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "hsid" | "__cf_bm" | "cf_clearance" | "datadome" | "_abck" | "bm_sz" | "ak_bmsc"
    ) || (lower_name.starts_with("_px")
        && lower_name.len() <= 32
        && lower_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

/// Parse a raw `Set-Cookie` header into sanitized cookie name + security flags ONLY.
/// Discards the cookie value immediately on parse (`RSRCH-12`).
pub fn parse_bot_defense_cookie_meta(raw_set_cookie: &str) -> Option<ObservedCookieMeta> {
    let mut parts = raw_set_cookie.split(';');
    let first_pair = parts.next()?.trim();
    let (raw_name, _discarded_value) = first_pair.split_once('=')?;
    let name = raw_name.trim();
    if name.is_empty() || name.len() > 64 {
        return None;
    }
    let lower_name = name.to_ascii_lowercase();
    if !is_recognized_bot_defense_cookie(&lower_name) {
        return None;
    }

    let mut http_only = false;
    let mut secure = false;
    let mut same_site = None;
    for attr in parts {
        let trimmed = attr.trim();
        let lower_attr = trimmed.to_ascii_lowercase();
        if lower_attr == "httponly" {
            http_only = true;
        } else if lower_attr == "secure" {
            secure = true;
        } else if let Some(val) = lower_attr.strip_prefix("samesite=") {
            let normalized = match val.trim() {
                "strict" => "Strict",
                "lax" => "Lax",
                "none" => "None",
                _ => continue,
            };
            same_site = Some(normalized.to_owned());
        }
    }

    Some(ObservedCookieMeta {
        name: name.to_owned(),
        http_only,
        secure,
        same_site,
    })
}

/// Return true if a `Vary` header value mentions any `Sec-CH-UA*` client hint token.
pub fn vary_contains_sec_ch_ua(raw_vary: &str) -> bool {
    raw_vary
        .split(',')
        .any(|token| token.trim().to_ascii_lowercase().starts_with("sec-ch-ua"))
}

/// Strip query strings, fragments, and embedded credentials from a URL for safe timeline storage (`RSRCH-12`).
pub fn sanitize_event_target(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return "unknown".to_owned();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        let host = parsed.host_str().unwrap_or("");
        let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = parsed.path();
        let bounded_path: String = if path.len() > 64 {
            format!("{}...", path.chars().take(61).collect::<String>())
        } else {
            path.to_owned()
        };
        return if host.is_empty() {
            format!("{}://{bounded_path}", parsed.scheme())
        } else {
            format!("{}://{host}{port}{bounded_path}", parsed.scheme())
        };
    }
    let without_query_or_frag = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    let without_creds = if let Some((scheme, rest)) = without_query_or_frag.split_once("://") {
        let stripped_host = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
        format!("{scheme}://{stripped_host}")
    } else {
        without_query_or_frag.to_owned()
    };
    if without_creds.len() > 80 {
        format!("{}...", without_creds.chars().take(77).collect::<String>())
    } else {
        without_creds
    }
}

/// Sanitize an origin string so query/fragment/userinfo are never exported (`RSRCH-12`).
pub fn sanitize_origin(raw_origin: &str) -> String {
    let trimmed = raw_origin.trim();
    if trimmed.is_empty() {
        return "humanymous://newtab".to_owned();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        return match parsed.scheme() {
            "http" | "https" => parsed.origin().ascii_serialization(),
            scheme => format!("{scheme}://{}", parsed.host_str().unwrap_or("")),
        };
    }
    sanitize_event_target(trimmed)
}

fn truncate_sanitized_detail(raw: &str, max_chars: usize) -> String {
    let clean = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    if clean.chars().count() <= max_chars {
        clean.to_owned()
    } else {
        format!(
            "{}...",
            clean
                .chars()
                .take(max_chars.saturating_sub(3))
                .collect::<String>()
        )
    }
}

/// Parsed fields from loopback Core `GET /api/report/{sid}` matching
/// `crates/sdk/humanymous-core/src/signals/report/{scoring.rs,session.rs}`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoopbackReportData {
    /// Server scoring verdict (`ALLOW`, `CHALLENGE`, `DENY`).
    pub verdict: Option<String>,
    /// Server scoring risk score (`0..100`).
    pub risk_score: Option<f64>,
    /// Fired hard rule name, if any.
    pub hard_rule_fired: Option<String>,
    /// Policy version string.
    pub policy_version: Option<String>,
    /// Count of client signals (`client.signals`).
    pub client_signals: usize,
    /// Count of network signals (`network.signals`).
    pub network_signals: usize,
    /// Top scoring contributors (`scoring.topContributors`).
    pub top_contributors: Vec<ServerContributor>,
    /// L6 cross-checks (`crosschecks`).
    pub crosschecks: Vec<ServerCrosscheck>,
    /// Signal/check counts across `L1`..`L7`.
    pub layer_coverage: LayerCoverage,
    /// Lifecycle stage derived from report completeness.
    pub session_stage: LoopbackSessionStage,
}

#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Obj(map) => map.get(key),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Num(n) => Some(*n),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Arr(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonVal> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Some(JsonVal::Null)
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Some(JsonVal::Bool(true))
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Some(JsonVal::Bool(false))
            }
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonVal::Num),
            _ => None,
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let hex = std::str::from_utf8(slice).ok()?;
        let val = u16::from_str_radix(hex, 16).ok()?;
        self.pos += 4;
        Some(val)
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                out.push(char::from_u32(cp)?);
                                continue;
                            }
                            return None;
                        }
                        out.push(char::from_u32(u32::from(code))?);
                    }
                    _ => return None,
                }
            } else if b < 0x20 {
                return None;
            } else {
                let start = self.pos;
                while let Some(&next) = self.bytes.get(self.pos) {
                    if next == b'"' || next == b'\\' || next < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).ok()?);
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<f64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut has_digit = false;
        while let Some(b'0'..=b'9') = self.peek() {
            has_digit = true;
            self.pos += 1;
        }
        if !has_digit {
            return None;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let mut frac_digits = false;
            while let Some(b'0'..=b'9') = self.peek() {
                frac_digits = true;
                self.pos += 1;
            }
            if !frac_digits {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while let Some(b'0'..=b'9') = self.peek() {
                exp_digits = true;
                self.pos += 1;
            }
            if !exp_digits {
                return None;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        slice.parse::<f64>().ok().filter(|n| n.is_finite())
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonVal::Arr(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonVal> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek()? {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(map));
                }
                _ => return None,
            }
        }
    }
}

fn layer_index_from_signal(sig: &JsonVal) -> Option<usize> {
    if let Some(layer) = sig.get("layer").and_then(JsonVal::as_str) {
        match layer.trim() {
            "L1" => return Some(0),
            "L2" => return Some(1),
            "L3" => return Some(2),
            "L4" => return Some(3),
            "L5" => return Some(4),
            "L6" => return Some(5),
            "L7" => return Some(6),
            _ => {}
        }
    }
    if let Some(id) = sig.get("id").and_then(JsonVal::as_str) {
        let lower = id.to_ascii_lowercase();
        for (idx, prefix) in ["l1.", "l2.", "l3.", "l4.", "l5.", "l6.", "l7."]
            .iter()
            .enumerate()
        {
            if lower.starts_with(prefix) {
                return Some(idx);
            }
        }
    }
    None
}

/// Parse loopback `GET /api/report/{sid}` JSON payload matching
/// `crates/sdk/humanymous-core/src/signals/report/{scoring.rs,session.rs}`.
pub fn parse_loopback_report_json(body: &str) -> Option<LoopbackReportData> {
    if body.len() > MAX_JSON_BYTES {
        return None;
    }
    let mut parser = JsonParser::new(body);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != body.len() {
        return None;
    }
    let scoring = root.get("scoring")?;

    let verdict = scoring
        .get("verdict")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let risk_score = scoring.get("riskScore").and_then(JsonVal::as_f64);
    let hard_rule_fired = scoring
        .get("hardRuleFired")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let policy_version = scoring
        .get("policyVersion")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut top_contributors = Vec::new();
    if let Some(items) = scoring.get("topContributors").and_then(JsonVal::as_array) {
        for item in items.iter().take(MAX_CONTRIBUTORS) {
            if let Some(id) = item.get("id").and_then(JsonVal::as_str)
                && !id.is_empty()
            {
                let score = item.get("score").and_then(JsonVal::as_f64).unwrap_or(0.0);
                top_contributors.push(ServerContributor {
                    id: truncate_sanitized_detail(id, 64),
                    score,
                });
            }
        }
    }

    let mut crosschecks = Vec::new();
    if let Some(items) = root.get("crosschecks").and_then(JsonVal::as_array) {
        for item in items.iter().take(MAX_CROSSCHECKS) {
            if let Some(id) = item.get("id").and_then(JsonVal::as_str)
                && !id.is_empty()
            {
                let claim = item.get("claim").and_then(JsonVal::as_str).unwrap_or("—");
                let observed = item
                    .get("observed")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("—");
                let consistent = item
                    .get("consistent")
                    .and_then(JsonVal::as_bool)
                    .unwrap_or(false);
                let score = item.get("score").and_then(JsonVal::as_f64).unwrap_or(0.0);
                crosschecks.push(ServerCrosscheck {
                    id: truncate_sanitized_detail(id, 64),
                    claim: truncate_sanitized_detail(claim, 40),
                    observed: truncate_sanitized_detail(observed, 40),
                    consistent,
                    score,
                });
            }
        }
    }

    let mut layer_coverage = LayerCoverage::default();
    let client_arr = root
        .get("client")
        .and_then(|c| c.get("signals"))
        .and_then(JsonVal::as_array);
    let client_signals = client_arr.map_or(0, <[JsonVal]>::len);
    if let Some(signals) = client_arr {
        for sig in signals {
            if let Some(idx) = layer_index_from_signal(sig) {
                layer_coverage.counts[idx] = layer_coverage.counts[idx].saturating_add(1);
            }
        }
    }

    let network_obj = root.get("network");
    let network_arr = network_obj
        .and_then(|n| n.get("signals"))
        .and_then(JsonVal::as_array);
    let network_signals = network_arr.map_or(0, <[JsonVal]>::len);
    if let Some(signals) = network_arr {
        for sig in signals {
            if let Some(idx) = layer_index_from_signal(sig) {
                layer_coverage.counts[idx] = layer_coverage.counts[idx].saturating_add(1);
            }
        }
    }
    let has_l5_wire_fields = network_obj.is_some_and(|n| {
        [
            "ja3",
            "ja4",
            "tlsVersion",
            "negotiatedAlpn",
            "ja4Engine",
            "h2Engine",
        ]
        .iter()
        .any(|k| {
            n.get(k)
                .and_then(JsonVal::as_str)
                .is_some_and(|s| !s.is_empty())
        })
    });
    if has_l5_wire_fields && layer_coverage.counts[4] == 0 {
        layer_coverage.counts[4] = 1;
    }

    layer_coverage.counts[5] = layer_coverage.counts[5].max(crosschecks.len());
    if verdict.is_some() {
        layer_coverage.counts[6] = layer_coverage.counts[6].max(1);
    }

    let session_stage = if verdict.is_some() {
        LoopbackSessionStage::Scored
    } else if client_signals > 0 || network_signals > 0 || !crosschecks.is_empty() {
        LoopbackSessionStage::Collecting
    } else {
        LoopbackSessionStage::SessionIssued
    };

    Some(LoopbackReportData {
        verdict,
        risk_score,
        hard_rule_fired,
        policy_version,
        client_signals,
        network_signals,
        top_contributors,
        crosschecks,
        layer_coverage,
        session_stage,
    })
}

/// Extract `hsid=<1..=64 hex>` exclusively for configured loopback demo correlation in RAM.
pub fn extract_loopback_hsid(raw_set_cookie: &str) -> Option<String> {
    let first_pair = raw_set_cookie.split(';').next()?.trim();
    let (name, value) = first_pair.split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("hsid") {
        return None;
    }
    let trimmed = value.trim().trim_matches('"');
    if (1..=64).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Mask session identifier for UI display so full tokens are never surfaced.
pub fn mask_session_id(sid: &str) -> String {
    if sid.is_empty() {
        return "hsid=***".to_owned();
    }
    if sid.len() <= 8 {
        let head = sid.chars().next().unwrap_or('*');
        let tail = sid.chars().last().unwrap_or('*');
        return format!("hsid={head}***{tail}");
    }
    let head = &sid[..4];
    let tail = &sid[sid.len() - 4..];
    format!("hsid={head}...{tail}")
}

/// Return true if a URL belongs to an exact loopback socket address (`host` + effective port).
pub fn url_matches_socket_addr(raw_url: &str, addr: std::net::SocketAddr) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if parsed.scheme() != "http" || parsed.port_or_known_default() != Some(addr.port()) {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            domain.eq_ignore_ascii_case("localhost") && addr.ip().is_loopback()
        }
        Some(Host::Ipv4(ip)) => std::net::IpAddr::V4(ip) == addr.ip(),
        Some(Host::Ipv6(ip)) => std::net::IpAddr::V6(ip) == addr.ip(),
        None => false,
    }
}

/// One badge + detail row inside the structured Inspector panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorRow {
    /// Visual tone for CSS pill styling.
    pub tone: PillTone,
    /// Short pill label (e.g. `PASS`, `MISSING`, `NOT_OBSERVABLE`).
    pub badge: String,
    /// Explanatory text rendered next to the badge.
    pub detail: String,
}

impl InspectorRow {
    fn new(tone: PillTone, badge: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            tone,
            badge: badge.into(),
            detail: detail.into(),
        }
    }
}

/// Complete fixed-slot UI projection backing all 3 tabs of the Research Inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorViewModel {
    /// Top summary in `Engine` tab.
    pub engine_summary: String,
    /// TLS / certificate row in `Engine` tab.
    pub tls_row: InspectorRow,
    /// Six security header checklist rows (HSTS, CSP, Frame/XFO, Nosniff, Referrer, COOP/COEP).
    pub header_rows: [InspectorRow; 6],
    /// Client Hints (`Accept-CH` / `Critical-CH`) row in `Engine` tab.
    pub ch_row: InspectorRow,
    /// `Vary: Sec-CH-UA*` row in `Engine` tab.
    pub vary_row: InspectorRow,
    /// `Permissions-Policy` row in `Engine` tab.
    pub permissions_row: InspectorRow,
    /// `Cross-Origin-Resource-Policy` row in `Engine` tab.
    pub corp_row: InspectorRow,
    /// Edge & bot-defense header observation (`CF-Ray`, `X-DataDome`, `X-PX`, `Server-Timing`, `cf-mitigated`).
    pub edge_headers_row: InspectorRow,
    /// Recognized bot-defense cookie names & security flags ONLY (`RSRCH-12`).
    pub cookies_row: InspectorRow,
    /// Bounded security timeline summary (`N/24`, dropped count, category breakdown).
    pub timeline_summary: String,
    /// Up to 6 most recent sanitized security timeline entries.
    pub timeline_rows: [InspectorRow; 6],
    /// Subresource & blocked counter line in `Engine` tab.
    pub audit_detail: String,
    /// Sandbox status line in `Engine` tab.
    pub sandbox_detail: String,
    /// Explicit `RSRCH-10` Observer status and contamination disclosure.
    pub observer_disclosure: String,
    /// Explicit `wire_observed` boundary disclosure.
    pub wire_limit_note: String,
    /// Top site protection classification row in `Page exposure` tab.
    pub protection_row: InspectorRow,
    /// Passive 7-pillar status rows in `Page exposure` tab.
    pub pillar_rows: [InspectorRow; 7],
    /// Bounded top-4 finding and remediation rows in `Page exposure` tab.
    pub finding_rows: [InspectorRow; 4],
    /// Detected defense and third-party origin summary.
    pub surface_note: String,
    /// Deficit-pillar Next-Step guide rationale in `Page exposure` tab.
    pub next_step_summary: String,
    /// Primary CLI command in Next-Step guide (`humanymous check ...`).
    pub next_step_cmd_1: String,
    /// Secondary CLI command in Next-Step guide (`humanymous init ...` or `humanymous demo ...`).
    pub next_step_cmd_2: String,
    /// Primary server status row in `Server` tab.
    pub server_status_row: InspectorRow,
    /// Joined verdict, risk score, hard rule, and policy text.
    pub verdict_detail: String,
    /// Masked session identifier and signal counts.
    pub signals_detail: String,
    /// Loopback session lifecycle stage (`awaiting_session`, `session_issued`, `collecting`, `scored`) or `not_integrated`.
    pub session_stage_detail: String,
    /// Loopback demo Core and AdminPlane health summary.
    pub demo_detail: String,
    /// 7-Layer Explainability coverage rows (`L1`..`L7`) in `Server` tab.
    pub layer_rows: [InspectorRow; 7],
    /// Up to 4 top score contributors (`scoring.topContributors`) in `Server` tab.
    pub contributor_rows: [InspectorRow; 4],
    /// Up to 4 L6 consistency cross-checks (`crosschecks`) in `Server` tab.
    pub crosscheck_rows: [InspectorRow; 4],
    /// Explicit server evidence boundary note.
    pub server_boundary_note: String,
    /// `RSRCH-12` sanitized posture JSON string for clipboard export.
    pub sanitized_json: String,
}

fn header_row(present: bool, pass_detail: impl Into<String>, missing_detail: &str) -> InspectorRow {
    if present {
        InspectorRow::new(PillTone::Ok, "PASS", pass_detail)
    } else {
        InspectorRow::new(PillTone::Warn, "MISSING", missing_detail)
    }
}

fn evaluate_findings(input: &PageObservationInput) -> Vec<InspectorRow> {
    if input.is_internal {
        return vec![InspectorRow::new(
            PillTone::Ok,
            "OK",
            "Local built-in route. Strict read-only CSP applies; no external network exposure.",
        )];
    }

    let mut findings = Vec::new();
    if input.headers.leaked_internal_headers {
        findings.push(InspectorRow::new(
            PillTone::Bad,
            "CRITICAL",
            "INTERNAL_VERDICT_HEADER_LEAKED: Strip internal X-Humanymous-Score/Debug/Internal headers at edge.",
        ));
    }
    if !input.is_https {
        findings.push(InspectorRow::new(
            if input.is_loopback_http {
                PillTone::Warn
            } else {
                PillTone::Bad
            },
            if input.is_loopback_http {
                "WARN"
            } else {
                "CRITICAL"
            },
            "TLS_ABSENT: Serve production origins over TLS 1.2/1.3 at the edge gateway.",
        ));
    } else if input.cert_valid == Some(false) {
        findings.push(InspectorRow::new(
            PillTone::Bad,
            "CRITICAL",
            "CERT_INVALID: Fix untrusted or mismatched TLS certificate on origin.",
        ));
    }
    if input.is_https && input.headers.hsts.is_none() {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "WARN",
            "HSTS_MISSING: Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        ));
    }
    if !input.headers.csp {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "WARN",
            if input.headers.csp_report_only {
                "CSP_REPORT_ONLY: Promote Content-Security-Policy-Report-Only to enforcing CSP."
            } else {
                "CSP_MISSING: Enforce Content-Security-Policy (script-src / frame-ancestors)."
            },
        ));
    }
    if !input.has_humanymous_endpoints && !input.has_equivalent_defense {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "WARN",
            "NO_EDGE_BOT_DEFENSE: Deploy humanymous Gate or equivalent edge challenge layer.",
        ));
    }
    if !input.headers.xfo_or_frame_ancestors {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "WARN",
            "CLICKJACKING_UNGUARDED: Set X-Frame-Options or CSP frame-ancestors.",
        ));
    }
    if !input.headers.nosniff {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "WARN",
            "NOSNIFF_MISSING: Set X-Content-Type-Options: nosniff.",
        ));
    }
    if !input.headers.has_hardened_cookie
        && (input.has_humanymous_endpoints || input.has_equivalent_defense)
    {
        findings.push(InspectorRow::new(
            PillTone::Warn,
            "INFO",
            "HARDENED_COOKIE_UNSEEN: Bind verdict cookies with HttpOnly; Secure; SameSite.",
        ));
    }
    if findings.is_empty() {
        findings.push(InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "No passive header or transport hygiene gaps observed on main document.",
        ));
    }
    findings
}

/// Evaluate passive per-tab CEF observations into structured 3-plane Inspector data.
pub fn evaluate_passive(input: &PageObservationInput) -> InspectorViewModel {
    let target_url = if input.url.is_empty() {
        "humanymous://newtab/"
    } else {
        input.url.as_str()
    };
    let status_label = input
        .http_status
        .map(|code| format!("HTTP {code}"))
        .unwrap_or_else(|| {
            if input.loading {
                "loading".to_owned()
            } else {
                "committed".to_owned()
            }
        });

    let engine_summary = if let Some(msg) = &input.browse_notice {
        format!("{msg} · {target_url}")
    } else if input.page_title.is_empty() {
        format!(
            "{target_url} ({status_label}, {} redirect(s))",
            input.redirect_hops
        )
    } else {
        format!(
            "{} · {} ({}, {} redirect(s))",
            input.page_title, target_url, status_label, input.redirect_hops
        )
    };

    let tls_row = if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "LOCAL",
            "App-owned internal protocol route (no remote TLS socket).",
        )
    } else if input.is_loopback_http {
        InspectorRow::new(
            PillTone::Warn,
            "LOOPBACK",
            format!("Cleartext loopback HTTP permitted for local dev · {status_label}"),
        )
    } else if input.is_https {
        match (input.ssl_secure, input.cert_valid) {
            (Some(true), Some(true)) => InspectorRow::new(
                PillTone::Ok,
                "TLS OK",
                format!("HTTPS verified (NavigationEntry cert_status=NONE) · {status_label}"),
            ),
            (Some(_), Some(false)) => InspectorRow::new(
                PillTone::Bad,
                "CERT ERR",
                format!("HTTPS certificate status warning/error · {status_label}"),
            ),
            _ if input.loading => InspectorRow::new(
                PillTone::Off,
                "PENDING",
                format!("HTTPS handshake/navigation in progress · {status_label}"),
            ),
            _ => InspectorRow::new(
                PillTone::Ok,
                "HTTPS",
                format!("HTTPS transport · {status_label}"),
            ),
        }
    } else {
        InspectorRow::new(
            PillTone::Bad,
            "NO TLS",
            format!("Non-HTTPS scheme · {status_label}"),
        )
    };

    let h = &input.headers;
    let hsts_row = if let Some(val) = &h.hsts {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            format!("Strict-Transport-Security: {val}"),
        )
    } else if input.is_internal || input.is_loopback_http {
        InspectorRow::new(
            PillTone::Off,
            "N/A",
            "HSTS not applicable on local/loopback scheme.",
        )
    } else {
        InspectorRow::new(
            PillTone::Warn,
            "MISSING",
            "Strict-Transport-Security header absent.",
        )
    };

    let csp_row = if h.csp {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "Enforcing Content-Security-Policy observed.",
        )
    } else if h.csp_report_only {
        InspectorRow::new(
            PillTone::Warn,
            "REPORT ONLY",
            "Content-Security-Policy-Report-Only present (not enforcing).",
        )
    } else if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "Built-in read-only local page CSP enforced.",
        )
    } else {
        InspectorRow::new(PillTone::Warn, "MISSING", "Content-Security-Policy absent.")
    };

    let xfo_row = if h.xfo_or_frame_ancestors || input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            if input.is_internal {
                "Top-level internal route isolated from subframes."
            } else {
                "X-Frame-Options or CSP frame-ancestors present."
            },
        )
    } else {
        InspectorRow::new(
            PillTone::Warn,
            "MISSING",
            "No X-Frame-Options or frame-ancestors directive.",
        )
    };

    let nosniff_row = header_row(
        h.nosniff || input.is_internal,
        "X-Content-Type-Options: nosniff",
        "X-Content-Type-Options: nosniff absent.",
    );

    let referrer_row = if let Some(policy) = &h.referrer_policy {
        InspectorRow::new(PillTone::Ok, "PASS", format!("Referrer-Policy: {policy}"))
    } else if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "Referrer-Policy: no-referrer (local route)",
        )
    } else {
        InspectorRow::new(PillTone::Warn, "MISSING", "Referrer-Policy header absent.")
    };

    let coop_row = if h.coop_or_coep {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "COOP / COEP cross-origin isolation header present.",
        )
    } else {
        InspectorRow::new(
            PillTone::Off,
            "ABSENT",
            "Cross-Origin-Opener-Policy / COEP not set.",
        )
    };

    let header_rows = [
        hsts_row,
        csp_row,
        xfo_row,
        nosniff_row,
        referrer_row,
        coop_row,
    ];

    let ch_row = match (&h.accept_ch, &h.critical_ch) {
        (Some(ach), Some(cch)) => InspectorRow::new(
            PillTone::Ok,
            "PASS",
            format!("Accept-CH: {ach} · Critical-CH: {cch}"),
        ),
        (Some(ach), None) => InspectorRow::new(PillTone::Ok, "PASS", format!("Accept-CH: {ach}")),
        (None, Some(cch)) => InspectorRow::new(
            PillTone::Warn,
            "PARTIAL",
            format!("Critical-CH: {cch} (no Accept-CH)"),
        ),
        (None, None) if input.is_internal => InspectorRow::new(
            PillTone::Off,
            "N/A",
            "Client Hints not requested on local route.",
        ),
        (None, None) => InspectorRow::new(
            PillTone::Off,
            "ABSENT",
            "Accept-CH / Critical-CH not requested.",
        ),
    };

    let vary_row = if h.vary_sec_ch_ua {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "Vary includes Sec-CH-UA* client hint variance.",
        )
    } else if input.is_internal {
        InspectorRow::new(PillTone::Off, "N/A", "Static local route.")
    } else {
        InspectorRow::new(PillTone::Off, "ABSENT", "Vary does not include Sec-CH-UA*.")
    };

    let permissions_row = if let Some(val) = &h.permissions_policy {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            format!("Permissions-Policy: {}", truncate_sanitized_detail(val, 96)),
        )
    } else if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "All sensitive permissions denied locally.",
        )
    } else {
        InspectorRow::new(
            PillTone::Warn,
            "MISSING",
            "Permissions-Policy header absent.",
        )
    };

    let corp_row = if let Some(val) = &h.corp {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            format!("Cross-Origin-Resource-Policy: {val}"),
        )
    } else if input.is_internal {
        InspectorRow::new(PillTone::Ok, "PASS", "Internal isolated origin.")
    } else {
        InspectorRow::new(
            PillTone::Off,
            "ABSENT",
            "Cross-Origin-Resource-Policy header not set.",
        )
    };

    let mut edge_tags = Vec::new();
    if let Some(ray) = &h.cf_ray {
        edge_tags.push(format!("CF-Ray={}", truncate_sanitized_detail(ray, 32)));
    }
    if let Some(dd) = &h.x_datadome {
        edge_tags.push(format!("X-DataDome={}", truncate_sanitized_detail(dd, 24)));
    }
    if let Some(px) = &h.x_px {
        edge_tags.push(format!("X-PX={}", truncate_sanitized_detail(px, 24)));
    }
    if let Some(st) = &h.server_timing {
        edge_tags.push(format!(
            "Server-Timing={}",
            truncate_sanitized_detail(st, 36)
        ));
    }
    if let Some(hint) = &h.edge_challenge_hint {
        edge_tags.push(format!("Challenge={hint}"));
    }
    let edge_headers_row = if edge_tags.is_empty() {
        InspectorRow::new(
            PillTone::Off,
            "NONE",
            "No CF-Ray, X-DataDome, X-PX, or Server-Timing headers observed.",
        )
    } else {
        InspectorRow::new(
            if h.edge_challenge_hint.is_some() || h.x_datadome.is_some() || h.x_px.is_some() {
                PillTone::Ok
            } else {
                PillTone::Warn
            },
            "OBSERVED",
            edge_tags.join(" · "),
        )
    };

    let cookies_row = if h.defense_cookies.is_empty() {
        InspectorRow::new(
            PillTone::Off,
            "NONE",
            "No recognized bot-defense/session cookies observed (values always discarded).",
        )
    } else {
        let all_hardened = h
            .defense_cookies
            .iter()
            .all(|c| c.http_only && c.secure && c.same_site.is_some());
        let formatted: Vec<String> = h
            .defense_cookies
            .iter()
            .map(|c| {
                let mut flags = Vec::new();
                if c.http_only {
                    flags.push("HttpOnly");
                }
                if c.secure {
                    flags.push("Secure");
                }
                if let Some(ss) = &c.same_site {
                    flags.push(match ss.as_str() {
                        "Strict" => "SameSite=Strict",
                        "Lax" => "SameSite=Lax",
                        "None" => "SameSite=None",
                        _ => "SameSite",
                    });
                }
                if flags.is_empty() {
                    format!("{}(unhardened)", c.name)
                } else {
                    format!("{}({})", c.name, flags.join(";"))
                }
            })
            .collect();
        InspectorRow::new(
            if all_hardened {
                PillTone::Ok
            } else {
                PillTone::Warn
            },
            if all_hardened { "HARDENED" } else { "PARTIAL" },
            format!("{} (values discarded)", formatted.join(", ")),
        )
    };

    let (redirects_cnt, challenges_cnt, blocks_cnt, beacons_cnt) =
        timeline_category_counts(&input.security_timeline);
    let timeline_summary = format!(
        "Events: {}/{} (total={}, dropped={}) · redirect={}, challenge={}, block={}, beacon={}",
        input.security_timeline.len(),
        MAX_SECURITY_TIMELINE,
        input.timeline_total,
        input.timeline_dropped,
        redirects_cnt,
        challenges_cnt,
        blocks_cnt,
        beacons_cnt,
    );
    let recent_tl: Vec<&SecurityEvent> = input.security_timeline.iter().rev().take(6).collect();
    let timeline_rows = std::array::from_fn(|idx| {
        if let Some(ev) = recent_tl.get(idx) {
            let tone = match ev.kind {
                SecurityEventKind::HostBlock | SecurityEventKind::ChallengeResponse => {
                    PillTone::Warn
                }
                SecurityEventKind::RedirectHop | SecurityEventKind::CollectorBeacon => PillTone::Ok,
            };
            let status_part = ev.status.map(|s| format!(" HTTP {s}")).unwrap_or_default();
            InspectorRow::new(
                tone,
                ev.kind.label(),
                format!("#{}{status_part} {} — {}", ev.seq, ev.target, ev.detail),
            )
        } else {
            InspectorRow::new(PillTone::Off, "NONE", "—")
        }
    });

    let blocked_total = input
        .blocked_requests
        .saturating_add(input.blocked_navigations)
        .saturating_add(input.blocked_downloads)
        .saturating_add(input.blocked_popups);
    let last_blk = input
        .last_blocked
        .as_deref()
        .map(|s| format!(" · last={s}"))
        .unwrap_or_default();
    let audit_detail = format!(
        "Subresources: {} 1st-party / {} 3rd-party ({} hosts) · Blocked: {} (nav={}, res={}, dl={}, popup={}){}",
        input.first_party_subresources,
        input.third_party_subresources,
        input.third_party_hosts.len(),
        blocked_total,
        input.blocked_navigations,
        input.blocked_requests,
        input.blocked_downloads,
        input.blocked_popups,
        last_blk
    );

    let sandbox_detail = if input.sandbox_access_denied {
        format!(
            "no_sandbox=0; renderer file probe ERROR_ACCESS_DENIED ({} probe(s)). Zero filesystem/IPC bridge.",
            input.sandbox_probes
        )
    } else {
        format!(
            "no_sandbox=0; renderer file probes observed: {}. Zero filesystem/IPC bridge.",
            input.sandbox_probes
        )
    };

    let observer_disclosure = format!(
        "RSRCH-10 observer: passive_resource_observer={} · devtools_process_observer={}. Passive response/header hooks inject zero DOM scripts or request headers; DevTools/non-fresh profiles can produce observable tells (compare fresh-profile/observer-off controls).",
        if input.observer_active {
            "active"
        } else {
            "inactive"
        },
        if input.devtools_process_observer {
            "attached_startup_only"
        } else {
            "off"
        }
    );

    let wire_limit_note =
        "wire_observed boundary: TLS JA3/JA4 & HTTP/2 SETTINGS require server/ingress capture; unavailable from browser callbacks alone."
            .to_owned();

    let protection_row = if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "LOCAL ROUTE",
            "Built-in read-only page. Zero external scripts or tracking.",
        )
    } else if input.has_humanymous_endpoints || h.humanymous_protocol.is_some() {
        InspectorRow::new(
            PillTone::Ok,
            "HUMANYMOUS NATIVE",
            format!(
                "Origin {}: humanymous endpoint/protocol headers detected passively.",
                input.origin
            ),
        )
    } else if input.has_equivalent_defense || h.edge_challenge_hint.is_some() {
        let list = if input.detected_defenses.is_empty() {
            h.edge_challenge_hint
                .clone()
                .unwrap_or_else(|| "Edge bot defense".to_owned())
        } else {
            input.detected_defenses.join(", ")
        };
        InspectorRow::new(
            PillTone::Ok,
            "EQUIVALENT DEFENSE",
            format!(
                "Origin {}: third-party bot defense detected ({list}).",
                input.origin
            ),
        )
    } else if input.is_https && (h.csp || h.hsts.is_some() || h.nosniff) {
        InspectorRow::new(
            PillTone::Warn,
            "PARTIAL PROTECTION",
            format!(
                "Origin {}: baseline HTTP security headers present, no bot-defense layer observed.",
                input.origin
            ),
        )
    } else {
        InspectorRow::new(
            PillTone::Off,
            "UNPROTECTED",
            format!(
                "Origin {}: neither humanymous nor third-party bot defense observed (not_integrated).",
                input.origin
            ),
        )
    };

    let p1_transport = if input.is_internal {
        InspectorRow::new(PillTone::Ok, "LOCAL", "Internal isolated scheme.")
    } else if input.is_https && h.hsts.is_some() && input.cert_valid != Some(false) {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "HTTPS verified + HSTS header set (ALPN wire_observed N/A).",
        )
    } else if input.is_https {
        InspectorRow::new(
            if input.cert_valid == Some(false) {
                PillTone::Bad
            } else {
                PillTone::Warn
            },
            if input.cert_valid == Some(false) {
                "FAIL"
            } else {
                "PARTIAL"
            },
            "HTTPS active; HSTS missing or certificate status unverified.",
        )
    } else {
        InspectorRow::new(
            if input.is_loopback_http {
                PillTone::Warn
            } else {
                PillTone::Bad
            },
            if input.is_loopback_http {
                "DEV HTTP"
            } else {
                "ABSENT"
            },
            "Cleartext HTTP (no TLS/HSTS).",
        )
    };

    let p2_challenge = if input.is_internal {
        InspectorRow::new(
            PillTone::Off,
            "N/A",
            "No user auth/challenge on local diagnostic route.",
        )
    } else if input.has_humanymous_endpoints
        || input.has_equivalent_defense
        || h.edge_challenge_hint.is_some()
    {
        InspectorRow::new(
            if h.has_hardened_cookie {
                PillTone::Ok
            } else {
                PillTone::Warn
            },
            if h.has_hardened_cookie {
                "PASS"
            } else {
                "PARTIAL"
            },
            format!(
                "Defense layer detected ({}); hardened HttpOnly+Secure+SameSite cookie={}.",
                if input.detected_defenses.is_empty() {
                    "header".to_owned()
                } else {
                    input.detected_defenses.join(", ")
                },
                h.has_hardened_cookie
            ),
        )
    } else {
        InspectorRow::new(
            PillTone::Warn,
            "ABSENT",
            "No /_humanymous/* endpoint or equivalent challenge observed passively.",
        )
    };

    let p3_collector = if input.is_internal {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "Script-free static page with strict CSP.",
        )
    } else if input.has_client_collector {
        InspectorRow::new(
            if h.csp { PillTone::Ok } else { PillTone::Warn },
            if h.csp { "PASS" } else { "PARTIAL" },
            format!("Collector asset observed; enforcing CSP={}.", h.csp),
        )
    } else {
        InspectorRow::new(
            PillTone::Off,
            "ABSENT",
            "No humanymous WASM/collector asset seen in page subresources.",
        )
    };

    let p4_hygiene = if h.leaked_internal_headers {
        InspectorRow::new(
            PillTone::Bad,
            "LEAK",
            "Internal verdict/score/debug header exposed in HTTP response.",
        )
    } else if (h.nosniff && h.xfo_or_frame_ancestors && h.referrer_policy.is_some())
        || input.is_internal
    {
        InspectorRow::new(
            PillTone::Ok,
            "PASS",
            "No leaked internal headers; nosniff, frame guard, Referrer-Policy present.",
        )
    } else {
        InspectorRow::new(
            PillTone::Warn,
            "PARTIAL",
            "No internal header leak; one or more defensive response headers missing.",
        )
    };

    let p5_stepup = if input.is_internal {
        InspectorRow::new(
            PillTone::Off,
            "N/A",
            "Local route has no server replay surface.",
        )
    } else if h.cache_no_store || h.rate_limit_signal {
        InspectorRow::new(
            PillTone::Warn,
            "PARTIAL",
            format!(
                "Cache-Control: no-store={}, rate-limit header={}; active Pass PoW not probed passively.",
                h.cache_no_store, h.rate_limit_signal
            ),
        )
    } else {
        InspectorRow::new(
            PillTone::Off,
            "NOT_OBSERVABLE",
            "Step-up trigger / replay headers not triggered during passive read.",
        )
    };

    let p6_failclosed = InspectorRow::new(
        PillTone::Off,
        "NOT_OBSERVABLE",
        "Fail-closed missing-signal policy & audit WAL require server receipt or authorized test (RSRCH-02).",
    );

    let p7_a11y = InspectorRow::new(
        PillTone::Off,
        "NOT_OBSERVABLE",
        "No-motor Pass / recovery equity is not claimed from passive external browsing.",
    );

    let pillar_rows = [
        p1_transport,
        p2_challenge,
        p3_collector,
        p4_hygiene,
        p5_stepup,
        p6_failclosed,
        p7_a11y,
    ];

    let raw_findings = evaluate_findings(input);
    let finding_rows = [
        raw_findings
            .first()
            .cloned()
            .unwrap_or_else(|| InspectorRow::new(PillTone::Off, "NONE", "—")),
        raw_findings
            .get(1)
            .cloned()
            .unwrap_or_else(|| InspectorRow::new(PillTone::Off, "NONE", "—")),
        raw_findings
            .get(2)
            .cloned()
            .unwrap_or_else(|| InspectorRow::new(PillTone::Off, "NONE", "—")),
        raw_findings
            .get(3)
            .cloned()
            .unwrap_or_else(|| InspectorRow::new(PillTone::Off, "NONE", "—")),
    ];

    let hosts_preview = if input.third_party_hosts.is_empty() {
        "none".to_owned()
    } else {
        input.third_party_hosts.join(", ")
    };
    let defenses_preview = if input.detected_defenses.is_empty() {
        "none".to_owned()
    } else {
        input.detected_defenses.join(", ")
    };
    let surface_note = format!(
        "Detected defenses: {defenses_preview} · 3rd-party hosts ({}): {hosts_preview}",
        input.third_party_hosts.len()
    );

    let (next_step_summary, next_step_cmd_1, next_step_cmd_2) =
        build_next_step_guide(input, &pillar_rows);

    let (
        server_status_row,
        verdict_detail,
        signals_detail,
        session_stage_detail,
        demo_detail,
        layer_rows,
        contributor_rows,
        crosscheck_rows,
        server_boundary_note,
    ) = match &input.server_join {
        ServerJoinObservation::LoopbackDemo {
            core_url,
            core_status,
            admin_url,
            admin_status,
            session_masked,
            verdict,
            risk_score,
            hard_rule_fired,
            policy_version,
            client_signals,
            network_signals,
            top_contributors,
            crosschecks,
            layer_coverage,
            session_stage,
        } => {
            let (tone, badge, summary) = match verdict.as_deref() {
                Some("ALLOW") => (
                    PillTone::Ok,
                    "ALLOW",
                    format!(
                        "Live loopback demo verdict=ALLOW (score={:.1})",
                        risk_score.unwrap_or(0.0)
                    ),
                ),
                Some("CHALLENGE") => (
                    PillTone::Warn,
                    "CHALLENGE",
                    format!(
                        "Live loopback demo verdict=CHALLENGE (score={:.1})",
                        risk_score.unwrap_or(0.0)
                    ),
                ),
                Some("DENY") => (
                    PillTone::Bad,
                    "DENY",
                    format!(
                        "Live loopback demo verdict=DENY (score={:.1})",
                        risk_score.unwrap_or(0.0)
                    ),
                ),
                Some(other) => (
                    PillTone::Ok,
                    "CONNECTED",
                    format!("Loopback demo report verdict={other}"),
                ),
                None => (
                    PillTone::Warn,
                    "COLLECTING",
                    format!(
                        "Connected to {core_url}; awaiting WASM /api/collect session report..."
                    ),
                ),
            };
            let rule_text = hard_rule_fired
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let policy_text = policy_version
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("frozen default");
            let verdict_str = match (verdict.as_deref(), risk_score) {
                (Some(v), Some(s)) => {
                    format!(
                        "verdict={v} · riskScore={s:.1} · hardRule={rule_text} · policy={policy_text}"
                    )
                }
                _ => format!("pending /api/report receipt · policy={policy_text}"),
            };
            let sig_str = format!(
                "{} · clientSignals={} · networkSignals={}",
                session_masked.as_deref().unwrap_or("hsid=pending"),
                client_signals,
                network_signals
            );
            let stage_str = format!(
                "stage={} · contributors={} · crosschecks={}",
                session_stage.as_str(),
                top_contributors.len(),
                crosschecks.len()
            );
            let demo_str = format!(
                "Core ({core_url}): {core_status} · AdminPlane ({admin_url}): {admin_status}"
            );
            let layer_names = [
                ("L1 Static", "DOM/navigator/automation artifact checks"),
                ("L2 Fingerprint", "Canvas/WebGL/audio/font surfaces"),
                ("L3 Integrity", "Injection/prototype/worker guards"),
                ("L4 Behavioral", "Reduced cursor/key/scroll summary"),
                ("L5 Network", "JA3/JA4/ALPN/HTTP2 server capture"),
                ("L6 Consistency", "Cross-layer claim vs observed checks"),
                ("L7 Scoring", "Frozen riskScore & verdict evaluation"),
            ];
            let layer_rows = std::array::from_fn(|idx| {
                let count = layer_coverage.counts[idx];
                let (label, desc) = layer_names[idx];
                if count > 0 {
                    InspectorRow::new(
                        PillTone::Ok,
                        format!("{count}"),
                        format!("{label}: {count} signal(s)/check(s) · {desc}"),
                    )
                } else {
                    InspectorRow::new(
                        PillTone::Off,
                        "0",
                        format!("{label}: none recorded yet · {desc}"),
                    )
                }
            });
            let contributor_rows = std::array::from_fn(|idx| {
                if let Some(c) = top_contributors.get(idx) {
                    let tone = if c.score >= 15.0 {
                        PillTone::Bad
                    } else if c.score > 0.0 {
                        PillTone::Warn
                    } else {
                        PillTone::Ok
                    };
                    InspectorRow::new(tone, format!("{:+.1}", c.score), c.id.clone())
                } else {
                    InspectorRow::new(PillTone::Off, "NONE", "—")
                }
            });
            let crosscheck_rows = std::array::from_fn(|idx| {
                if let Some(xc) = crosschecks.get(idx) {
                    InspectorRow::new(
                        if xc.consistent {
                            PillTone::Ok
                        } else {
                            PillTone::Bad
                        },
                        if xc.consistent { "MATCH" } else { "MISMATCH" },
                        format!(
                            "{}: claim={} vs observed={} (score={:+.1})",
                            xc.id, xc.claim, xc.observed, xc.score
                        ),
                    )
                } else {
                    InspectorRow::new(PillTone::Off, "NONE", "—")
                }
            });
            (
                InspectorRow::new(tone, badge, summary),
                verdict_str,
                sig_str,
                stage_str,
                demo_str,
                layer_rows,
                contributor_rows,
                crosscheck_rows,
                "Receipt joined exclusively from local loopback Core (/api/report/{sid}); session token masked in UI (BRW-07 verbatim)."
                    .to_owned(),
            )
        }
        ServerJoinObservation::HeaderReceipt {
            protocol,
            verdict,
            request_id,
            policy,
            demo_summary,
        } => {
            let empty_layers = std::array::from_fn(|idx| {
                InspectorRow::new(
                    PillTone::Off,
                    "N/A",
                    format!(
                        "L{}: header receipt only (full report requires loopback Core).",
                        idx + 1
                    ),
                )
            });
            let empty_4 = std::array::from_fn(|_| InspectorRow::new(PillTone::Off, "NONE", "—"));
            (
                InspectorRow::new(
                    PillTone::Ok,
                    verdict.as_deref().unwrap_or("RECEIPT"),
                    format!(
                        "X-Humanymous-Protocol={} on origin {}",
                        protocol.as_deref().unwrap_or("present"),
                        input.origin
                    ),
                ),
                format!(
                    "header verdict={} · policy={}",
                    verdict.as_deref().unwrap_or("unexposed"),
                    policy.as_deref().unwrap_or("unexposed")
                ),
                format!(
                    "X-Humanymous-Request-Id={}",
                    request_id.as_deref().unwrap_or("absent")
                ),
                "stage=header_receipt (per-layer breakdown private to server)".to_owned(),
                demo_summary.clone(),
                empty_layers,
                empty_4.clone(),
                empty_4,
                "Header receipt observed passively; scoring rules and thresholds remain frozen server-side."
                    .to_owned(),
            )
        }
        ServerJoinObservation::NotIntegrated {
            demo_core_url,
            demo_core_reachable,
            demo_core_status,
            demo_admin_url,
            demo_admin_reachable,
            demo_admin_status,
        } => {
            let status_row = if input.is_internal {
                InspectorRow::new(
                    PillTone::Off,
                    "LOCAL",
                    "not_integrated (built-in local route — use Page exposure or visit loopback demo).",
                )
            } else {
                InspectorRow::new(
                    PillTone::Off,
                    "NOT INTEGRATED",
                    format!(
                        "not_integrated: {} exposes no humanymous Gate receipt.",
                        input.origin
                    ),
                )
            };
            let demo_str = if *demo_core_reachable || *demo_admin_reachable {
                format!(
                    "Loopback demo CONNECTED · Core ({demo_core_url}): {demo_core_status} · Admin ({demo_admin_url}): {demo_admin_status}"
                )
            } else {
                format!(
                    "Loopback demo OFFLINE ({demo_core_url} / {demo_admin_url}). Run `humanymous demo --print-dev-tokens` and visit {demo_core_url}/demo."
                )
            };
            let empty_layers = std::array::from_fn(|idx| {
                InspectorRow::new(
                    PillTone::Off,
                    "NOT_INTEGRATED",
                    format!("L{}: not_integrated (no server receipt joined).", idx + 1),
                )
            });
            let empty_4 = std::array::from_fn(|_| InspectorRow::new(PillTone::Off, "NONE", "—"));
            (
                status_row,
                "verdict=not_integrated (no server decision invented for external origin)".to_owned(),
                "No X-Humanymous-* server receipt headers on current page.".to_owned(),
                "stage=not_integrated".to_owned(),
                demo_str,
                empty_layers,
                empty_4.clone(),
                empty_4,
                "External sites without a verified server receipt remain explicitly marked not_integrated (RSRCH-03)."
                    .to_owned(),
            )
        }
    };

    let mut vm = InspectorViewModel {
        engine_summary,
        tls_row,
        header_rows,
        ch_row,
        vary_row,
        permissions_row,
        corp_row,
        edge_headers_row,
        cookies_row,
        timeline_summary,
        timeline_rows,
        audit_detail,
        sandbox_detail,
        observer_disclosure,
        wire_limit_note,
        protection_row,
        pillar_rows,
        finding_rows,
        surface_note,
        next_step_summary,
        next_step_cmd_1,
        next_step_cmd_2,
        server_status_row,
        verdict_detail,
        signals_detail,
        session_stage_detail,
        demo_detail,
        layer_rows,
        contributor_rows,
        crosscheck_rows,
        server_boundary_note,
        sanitized_json: String::new(),
    };
    vm.sanitized_json = serialize_sanitized_posture_with_vm(input, &vm);
    vm
}

fn timeline_category_counts(events: &[SecurityEvent]) -> (usize, usize, usize, usize) {
    let mut redirects = 0usize;
    let mut challenges = 0usize;
    let mut blocks = 0usize;
    let mut beacons = 0usize;
    for ev in events {
        match ev.kind {
            SecurityEventKind::RedirectHop => redirects += 1,
            SecurityEventKind::ChallengeResponse => challenges += 1,
            SecurityEventKind::HostBlock => blocks += 1,
            SecurityEventKind::CollectorBeacon => beacons += 1,
        }
    }
    (redirects, challenges, blocks, beacons)
}

fn build_next_step_guide(
    input: &PageObservationInput,
    pillar_rows: &[InspectorRow; 7],
) -> (String, String, String) {
    if input.is_internal {
        return (
            "Built-in local route: copy sanitized posture JSON or start loopback demo to inspect live L1-L7 scoring."
                .to_owned(),
            "humanymous demo --print-dev-tokens".to_owned(),
            "humanymous check --input posture.json".to_owned(),
        );
    }
    let mut deficits = Vec::new();
    let names = [
        "Transport",
        "Challenge",
        "Collector",
        "Headers",
        "Step-Up",
        "Fail-Closed",
        "A11y Pass",
    ];
    for (idx, row) in pillar_rows.iter().take(5).enumerate() {
        if matches!(
            row.badge.as_str(),
            "ABSENT" | "MISSING" | "PARTIAL" | "FAIL" | "LEAK" | "DEV HTTP" | "NOT_OBSERVABLE"
        ) {
            deficits.push(names[idx]);
        }
    }
    if deficits.is_empty() {
        (
            "Observable passive pillars (1-5) passed; verify Fail-Closed (6) & A11y Pass (7) via authorized CLI check."
                .to_owned(),
            "humanymous check --input posture.json".to_owned(),
            "humanymous demo --print-dev-tokens".to_owned(),
        )
    } else {
        let needs_init = !input.has_humanymous_endpoints && !input.has_client_collector;
        let cmd2 = if needs_init {
            "humanymous init --framework node --dry-run".to_owned()
        } else {
            "humanymous init --dry-run".to_owned()
        };
        (
            format!(
                "Deficit/unverified pillars: {}. Copy sanitized JSON to posture.json, then run:",
                deficits.join(", ")
            ),
            "humanymous check --input posture.json".to_owned(),
            cmd2,
        )
    }
}

fn push_json_str(out: &mut String, val: &str) {
    out.push('"');
    for ch in val.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serialize a `RSRCH-12`-compliant sanitized posture JSON snapshot
/// (origin, header flags, 7-pillar summary, detected defense classes, cookie names+flags,
/// event counts — zero raw cookie values, query strings, bodies, or tokens).
pub fn serialize_sanitized_posture(input: &PageObservationInput) -> String {
    let vm = evaluate_passive(input);
    vm.sanitized_json
}

fn serialize_sanitized_posture_with_vm(
    input: &PageObservationInput,
    vm: &InspectorViewModel,
) -> String {
    use std::fmt::Write as _;
    let clean_origin = sanitize_origin(&input.origin);
    let scheme_label = if input.is_internal {
        "internal"
    } else if input.is_loopback_http {
        "loopback_http"
    } else if input.is_https {
        "https"
    } else {
        "http"
    };
    let h = &input.headers;
    let (redirects_cnt, challenges_cnt, blocks_cnt, beacons_cnt) =
        timeline_category_counts(&input.security_timeline);

    let mut out = String::with_capacity(2048);
    out.push('{');
    out.push_str("\"schema\":\"humanymous.browser.posture/1\",");
    out.push_str("\"rsrch_12_sanitized\":true,");
    let _ = write!(
        out,
        "\"rsrch_10_observer\":{{\"passive_resource_observer\":{},\"devtools_process_observer\":{},\"wire_observed_available\":false}},",
        input.observer_active, input.devtools_process_observer
    );
    out.push_str("\"origin\":");
    push_json_str(&mut out, &clean_origin);
    out.push_str(",\"scheme\":");
    push_json_str(&mut out, scheme_label);
    out.push_str(",\"protection_class\":");
    push_json_str(&mut out, &vm.protection_row.badge);
    match input.http_status {
        Some(code) => {
            let _ = write!(out, ",\"http_status\":{code}");
        }
        None => out.push_str(",\"http_status\":null"),
    }
    let _ = write!(out, ",\"redirect_hops\":{}", input.redirect_hops);

    let _ = write!(
        out,
        ",\"header_flags\":{{\"hsts\":{},\"csp\":{},\"csp_report_only\":{},\"xfo_or_frame_ancestors\":{},\"nosniff\":{},\"referrer_policy\":{},\"coop_or_coep\":{},\"accept_ch\":{},\"critical_ch\":{},\"vary_sec_ch_ua\":{},\"permissions_policy\":{},\"corp\":{},\"cache_no_store\":{},\"rate_limit_signal\":{},\"leaked_internal_headers\":{},\"has_hardened_cookie\":{},\"cf_ray\":{},\"x_datadome\":{},\"x_px\":{},\"server_timing\":{},\"cf_mitigated\":{},\"humanymous_protocol\":{}}}",
        h.hsts.is_some(),
        h.csp,
        h.csp_report_only,
        h.xfo_or_frame_ancestors,
        h.nosniff,
        h.referrer_policy.is_some(),
        h.coop_or_coep,
        h.accept_ch.is_some(),
        h.critical_ch.is_some(),
        h.vary_sec_ch_ua,
        h.permissions_policy.is_some(),
        h.corp.is_some(),
        h.cache_no_store,
        h.rate_limit_signal,
        h.leaked_internal_headers,
        h.has_hardened_cookie,
        h.cf_ray.is_some(),
        h.x_datadome.is_some(),
        h.x_px.is_some(),
        h.server_timing.is_some(),
        h.edge_challenge_hint.is_some(),
        h.humanymous_protocol.is_some(),
    );

    let pillar_ids = [
        "transport_integrity",
        "challenge_enforcement",
        "client_collector",
        "header_hygiene",
        "step_up_and_replay",
        "fail_closed_isolation",
        "a11y_non_blocking",
    ];
    out.push_str(",\"pillars\":[");
    for (idx, row) in vm.pillar_rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, pillar_ids[idx]);
        out.push_str(",\"status\":");
        push_json_str(&mut out, &row.badge);
        out.push('}');
    }
    out.push(']');

    out.push_str(",\"detected_defenses\":[");
    for (idx, def) in input.detected_defenses.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, def);
    }
    out.push(']');

    out.push_str(",\"defense_cookies\":[");
    for (idx, c) in h.defense_cookies.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_str(&mut out, &c.name);
        let _ = write!(
            out,
            ",\"http_only\":{},\"secure\":{},\"same_site\":",
            c.http_only, c.secure
        );
        match &c.same_site {
            Some(ss) => push_json_str(&mut out, ss),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push(']');

    let _ = write!(
        out,
        ",\"event_counts\":{{\"first_party_subresources\":{},\"third_party_subresources\":{},\"third_party_hosts\":{},\"blocked_requests\":{},\"blocked_navigations\":{},\"blocked_downloads\":{},\"blocked_popups\":{},\"timeline_retained\":{},\"timeline_total\":{},\"timeline_dropped\":{},\"redirect_hops\":{},\"challenge_responses\":{},\"host_blocks\":{},\"collector_beacons\":{}}}",
        input.first_party_subresources,
        input.third_party_subresources,
        input.third_party_hosts.len(),
        input.blocked_requests,
        input.blocked_navigations,
        input.blocked_downloads,
        input.blocked_popups,
        input.security_timeline.len(),
        input.timeline_total,
        input.timeline_dropped,
        redirects_cnt,
        challenges_cnt,
        blocks_cnt,
        beacons_cnt,
    );

    out.push_str(",\"server_join\":");
    match &input.server_join {
        ServerJoinObservation::LoopbackDemo {
            session_masked,
            verdict,
            risk_score,
            policy_version,
            client_signals,
            network_signals,
            top_contributors,
            crosschecks,
            layer_coverage,
            session_stage,
            ..
        } => {
            out.push_str("{\"plane\":\"loopback_demo\",\"session_stage\":");
            push_json_str(&mut out, session_stage.as_str());
            out.push_str(",\"session_masked\":");
            match session_masked {
                Some(m) => push_json_str(&mut out, m),
                None => out.push_str("null"),
            }
            out.push_str(",\"verdict\":");
            match verdict {
                Some(v) => push_json_str(&mut out, v),
                None => out.push_str("null"),
            }
            match risk_score {
                Some(s) if s.is_finite() => {
                    let _ = write!(out, ",\"risk_score\":{s:.2}");
                }
                _ => out.push_str(",\"risk_score\":null"),
            }
            out.push_str(",\"policy_version\":");
            match policy_version {
                Some(p) => push_json_str(&mut out, p),
                None => out.push_str("null"),
            }
            let _ = write!(
                out,
                ",\"client_signals\":{client_signals},\"network_signals\":{network_signals},\"top_contributors\":{},\"crosschecks\":{},\"layer_coverage\":[{},{},{},{},{},{},{}]}}",
                top_contributors.len(),
                crosschecks.len(),
                layer_coverage.counts[0],
                layer_coverage.counts[1],
                layer_coverage.counts[2],
                layer_coverage.counts[3],
                layer_coverage.counts[4],
                layer_coverage.counts[5],
                layer_coverage.counts[6],
            );
        }
        ServerJoinObservation::HeaderReceipt {
            verdict, policy, ..
        } => {
            out.push_str("{\"plane\":\"header_receipt\",\"verdict\":");
            match verdict {
                Some(v) => push_json_str(&mut out, v),
                None => out.push_str("null"),
            }
            out.push_str(",\"policy\":");
            match policy {
                Some(p) => push_json_str(&mut out, p),
                None => out.push_str("null"),
            }
            out.push('}');
        }
        ServerJoinObservation::NotIntegrated { .. } => {
            out.push_str("{\"plane\":\"not_integrated\"}");
        }
    }

    out.push_str(",\"next_steps\":[");
    push_json_str(&mut out, &vm.next_step_cmd_1);
    out.push(',');
    push_json_str(&mut out, &vm.next_step_cmd_2);
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_site_with_turnstile_and_headers_keeps_server_not_integrated() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "https://example.org/app",
            "https://example.org",
            false,
            true,
            false,
        );
        obs.http_status = Some(200);
        obs.ssl_secure = Some(true);
        obs.cert_valid = Some(true);
        obs.page_title = "Example App".to_owned();
        obs.headers.hsts = Some("max-age=31536000".to_owned());
        obs.headers.csp = true;
        obs.headers.xfo_or_frame_ancestors = true;
        obs.headers.nosniff = true;
        obs.headers.referrer_policy = Some("strict-origin-when-cross-origin".to_owned());
        obs.headers.has_hardened_cookie = true;
        obs.record_subresource("https://challenges.cloudflare.com/turnstile/v0/api.js");
        obs.record_subresource("https://example.org/static/app.js");

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.tls_row.badge, "TLS OK");
        assert_eq!(vm.header_rows[0].badge, "PASS");
        assert_eq!(vm.header_rows[1].badge, "PASS");
        assert_eq!(vm.protection_row.badge, "EQUIVALENT DEFENSE");
        assert_eq!(vm.pillar_rows[5].badge, "NOT_OBSERVABLE");
        assert_eq!(vm.pillar_rows[6].badge, "NOT_OBSERVABLE");
        assert_eq!(vm.server_status_row.badge, "NOT INTEGRATED");
        assert!(vm.verdict_detail.contains("not_integrated"));
    }

    #[test]
    fn leaked_internal_header_raises_critical_finding() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "https://leaky.example/",
            "https://leaky.example",
            false,
            true,
            false,
        );
        obs.http_status = Some(200);
        obs.headers.leaked_internal_headers = true;

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.pillar_rows[3].badge, "LEAK");
        assert_eq!(vm.finding_rows[0].badge, "CRITICAL");
        assert!(
            vm.finding_rows[0]
                .detail
                .contains("INTERNAL_VERDICT_HEADER_LEAKED")
        );
    }

    #[test]
    fn loopback_demo_joins_real_server_verdict_with_masked_session() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "http://127.0.0.1:8080/demo",
            "http://127.0.0.1:8080",
            false,
            false,
            true,
        );
        obs.http_status = Some(200);
        obs.record_subresource("http://127.0.0.1:8080/static/js/demo.js");
        let masked = mask_session_id("0123456789abcdef0123456789abcdef");
        assert_eq!(masked, "hsid=0123...cdef");
        obs.server_join = ServerJoinObservation::LoopbackDemo {
            core_url: "http://127.0.0.1:8080".to_owned(),
            core_status: "HTTP/1.1 200 OK".to_owned(),
            admin_url: "http://127.0.0.1:8445".to_owned(),
            admin_status: "Listening".to_owned(),
            session_masked: Some(masked.clone()),
            verdict: Some("ALLOW".to_owned()),
            risk_score: Some(12.5),
            hard_rule_fired: None,
            policy_version: Some("v1".to_owned()),
            client_signals: 8,
            network_signals: 2,
            top_contributors: vec![ServerContributor {
                id: "l1.navigator.webdriver".to_owned(),
                score: 0.0,
            }],
            crosschecks: vec![ServerCrosscheck {
                id: "ua_vs_ja4".to_owned(),
                claim: "chrome".to_owned(),
                observed: "chrome".to_owned(),
                consistent: true,
                score: 0.0,
            }],
            layer_coverage: LayerCoverage {
                counts: [3, 2, 2, 1, 2, 1, 1],
            },
            session_stage: LoopbackSessionStage::Scored,
        };

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.protection_row.badge, "HUMANYMOUS NATIVE");
        assert_eq!(vm.server_status_row.badge, "ALLOW");
        assert!(vm.verdict_detail.contains("riskScore=12.5"));
        assert!(vm.signals_detail.contains(&masked));
        assert!(vm.signals_detail.contains("clientSignals=8"));
        assert_eq!(vm.layer_rows[0].badge, "3");
        assert_eq!(vm.layer_rows[4].badge, "2");
        assert_eq!(vm.crosscheck_rows[0].badge, "MATCH");
        assert!(vm.session_stage_detail.contains("stage=scored"));
    }

    #[test]
    fn internal_newtab_produces_clean_local_state_without_false_findings() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "humanymous://newtab/",
            "humanymous://newtab",
            true,
            false,
            false,
        );
        obs.sandbox_probes = 1;
        obs.sandbox_access_denied = true;

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.tls_row.badge, "LOCAL");
        assert_eq!(vm.protection_row.badge, "LOCAL ROUTE");
        assert_eq!(vm.finding_rows[0].badge, "OK");
        assert_eq!(vm.server_status_row.badge, "LOCAL");
        assert!(vm.sandbox_detail.contains("ERROR_ACCESS_DENIED"));
    }

    #[test]
    fn loopback_cookie_and_socket_match_reject_foreign_origins() {
        let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(url_matches_socket_addr("http://127.0.0.1:8080/demo", addr));
        assert!(url_matches_socket_addr(
            "http://localhost:8080/api/collect",
            addr
        ));
        assert!(!url_matches_socket_addr(
            "https://127.0.0.1:8080/demo",
            addr
        ));
        assert!(!url_matches_socket_addr("http://127.0.0.1:9090/demo", addr));
        assert!(!url_matches_socket_addr("https://example.com/", addr));

        assert_eq!(
            extract_loopback_hsid("hsid=deadbeef01234567; Path=/; HttpOnly; Secure; SameSite=Lax")
                .as_deref(),
            Some("deadbeef01234567")
        );
        assert!(extract_loopback_hsid("hsid=not_hex!; Path=/").is_none());
        assert_eq!(mask_session_id(""), "hsid=***");
        assert_eq!(mask_session_id("a"), "hsid=a***a");
        assert_eq!(mask_session_id("abcd1234"), "hsid=a***4");
        assert_eq!(mask_session_id("0123456789abcdef"), "hsid=0123...cdef");
        assert!(cookie_is_hardened(
            "hsid=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
        ));
        assert!(!cookie_is_hardened("sid=abc; Path=/; HttpOnly"));
    }

    #[test]
    fn wasm_bridge_static_assets_and_long_akamai_cookie_flags_are_detected() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "http://127.0.0.1:8080/",
            "http://127.0.0.1:8080",
            false,
            false,
            true,
        );
        obs.record_subresource("http://127.0.0.1:8080/static/js/loader.js");
        obs.record_subresource("http://127.0.0.1:8080/static/detector.js");
        obs.record_subresource("http://127.0.0.1:8080/static/detector.wasm");
        assert!(obs.has_humanymous_endpoints);
        assert!(obs.has_client_collector);

        let long_val = "A".repeat(1200);
        let raw_abck = format!("_abck={long_val}; Path=/; HttpOnly; Secure; SameSite=Strict");
        obs.record_defense_cookie(&raw_abck);
        assert!(obs.headers.has_hardened_cookie);
        assert_eq!(obs.headers.defense_cookies.len(), 1);
        assert_eq!(obs.headers.defense_cookies[0].name, "_abck");
        assert!(obs.headers.defense_cookies[0].http_only);
        assert!(obs.headers.defense_cookies[0].secure);
        assert_eq!(
            obs.headers.defense_cookies[0].same_site.as_deref(),
            Some("Strict")
        );
    }

    #[test]
    fn bot_defense_cookie_parser_discards_values_and_extracts_security_flags() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "https://protected.example/login?token=SECRET_QUERY_TOKEN",
            "https://protected.example",
            false,
            true,
            false,
        );
        obs.record_defense_cookie(
            "__cf_bm=RAW_SECRET_CF_COOKIE_VALUE_DO_NOT_RETAIN; Path=/; HttpOnly; Secure; SameSite=None",
        );
        obs.record_defense_cookie("_px3=RAW_PX_TOKEN_SECRET_VALUE; Path=/; Secure; SameSite=Lax");
        obs.record_defense_cookie("unrelated_session=SHOULD_NOT_RECORD_NAME; HttpOnly");

        assert_eq!(obs.headers.defense_cookies.len(), 2);
        assert_eq!(obs.headers.defense_cookies[0].name, "__cf_bm");
        assert!(obs.headers.defense_cookies[0].http_only);
        assert!(obs.headers.defense_cookies[0].secure);
        assert_eq!(
            obs.headers.defense_cookies[0].same_site.as_deref(),
            Some("None")
        );
        assert_eq!(obs.headers.defense_cookies[1].name, "_px3");
        assert!(!obs.headers.defense_cookies[1].http_only);
        assert!(obs.headers.defense_cookies[1].secure);
        assert_eq!(
            obs.headers.defense_cookies[1].same_site.as_deref(),
            Some("Lax")
        );

        let vm = evaluate_passive(&obs);
        assert!(vm.cookies_row.detail.contains("__cf_bm"));
        assert!(vm.cookies_row.detail.contains("_px3"));
        assert!(!vm.cookies_row.detail.contains("RAW_SECRET_CF_COOKIE_VALUE"));
        assert!(!vm.cookies_row.detail.contains("RAW_PX_TOKEN_SECRET_VALUE"));

        let json = serialize_sanitized_posture(&obs);
        assert!(json.contains("\"rsrch_12_sanitized\":true"));
        assert!(json.contains("\"origin\":\"https://protected.example\""));
        assert!(!json.contains("RAW_SECRET_CF_COOKIE_VALUE"));
        assert!(!json.contains("RAW_PX_TOKEN_SECRET_VALUE"));
        assert!(!json.contains("SECRET_QUERY_TOKEN"));
        assert!(!json.contains("SHOULD_NOT_RECORD_NAME"));
    }

    #[test]
    fn security_timeline_is_bounded_at_24_and_strips_queries_and_credentials() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "https://app.example/",
            "https://app.example",
            false,
            true,
            false,
        );
        for i in 0..30 {
            obs.push_security_event(
                if i % 4 == 0 {
                    SecurityEventKind::RedirectHop
                } else if i % 4 == 1 {
                    SecurityEventKind::ChallengeResponse
                } else if i % 4 == 2 {
                    SecurityEventKind::HostBlock
                } else {
                    SecurityEventKind::CollectorBeacon
                },
                Some(403),
                &format!("https://user:pass@app.example/step/{i}?session=LEAK_{i}#frag"),
                &format!("challenge step {i}?secret=1"),
            );
        }

        assert_eq!(obs.security_timeline.len(), MAX_SECURITY_TIMELINE);
        assert_eq!(obs.timeline_total, 30);
        assert_eq!(obs.timeline_dropped, 6);
        assert_eq!(obs.security_timeline[0].seq, 7);
        assert_eq!(obs.security_timeline[23].seq, 30);
        for ev in &obs.security_timeline {
            assert!(!ev.target.contains("LEAK_"));
            assert!(!ev.target.contains("pass"));
            assert!(!ev.target.contains('?'));
            assert!(!ev.target.contains('#'));
            assert!(!ev.detail.contains("secret=1"));
        }

        let vm = evaluate_passive(&obs);
        assert!(vm.timeline_summary.contains("24/24"));
        assert!(vm.timeline_summary.contains("dropped=6"));
    }

    #[test]
    fn loopback_report_json_parser_extracts_explainability_and_layer_coverage() {
        let payload = r#"{
            "sessionId": "0123456789abcdef",
            "client": {
                "signals": [
                    {"id": "l1.navigator.webdriver", "layer": "L1", "verdict": "BOT", "score": 12.0},
                    {"id": "l2.adv.no_widevine", "layer": "L2", "verdict": "OK", "score": 0.0},
                    {"id": "l3.integrity.native_tostring", "layer": "L3", "verdict": "SUSPICIOUS", "score": 5.0},
                    {"id": "l4.mouse.straightness", "layer": "L4", "verdict": "BOT", "score": 9.5}
                ]
            },
            "network": {
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "signals": [
                    {"id": "l5.http2.engine_mismatch", "layer": "L5", "verdict": "BOT", "score": 18.0}
                ]
            },
            "crosschecks": [
                {"id": "ua_vs_ja4", "claim": "chrome", "observed": "go", "consistent": false, "weight": 20.0, "score": 20.0}
            ],
            "scoring": {
                "verdict": "CHALLENGE",
                "riskScore": 64.5,
                "hardRuleFired": "hr.ja4_ua_mismatch",
                "policyVersion": "v2.frozen",
                "topContributors": [
                    {"id": "l5.http2.engine_mismatch", "score": 18.0},
                    {"id": "l1.navigator.webdriver", "score": 12.0}
                ]
            }
        }"#;
        let parsed = parse_loopback_report_json(payload).expect("valid report JSON");
        assert_eq!(parsed.verdict.as_deref(), Some("CHALLENGE"));
        assert_eq!(parsed.risk_score, Some(64.5));
        assert_eq!(
            parsed.hard_rule_fired.as_deref(),
            Some("hr.ja4_ua_mismatch")
        );
        assert_eq!(parsed.policy_version.as_deref(), Some("v2.frozen"));
        assert_eq!(parsed.client_signals, 4);
        assert_eq!(parsed.network_signals, 1);
        assert_eq!(parsed.layer_coverage.counts, [1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(parsed.top_contributors.len(), 2);
        assert_eq!(parsed.top_contributors[0].id, "l5.http2.engine_mismatch");
        assert_eq!(parsed.crosschecks.len(), 1);
        assert!(!parsed.crosschecks[0].consistent);
        assert_eq!(parsed.session_stage, LoopbackSessionStage::Scored);
    }

    #[test]
    fn client_hints_edge_headers_and_rsrch10_disclosure_surface_cleanly() {
        let mut obs = PageObservationInput::default();
        obs.reset_for_navigation(
            "https://edge.example/",
            "https://edge.example",
            false,
            true,
            false,
        );
        obs.observer_active = true;
        obs.headers.accept_ch = Some("Sec-CH-UA-Platform, Sec-CH-UA-Model".to_owned());
        obs.headers.critical_ch = Some("Sec-CH-UA-Model".to_owned());
        obs.headers.vary_sec_ch_ua = vary_contains_sec_ch_ua("Accept-Encoding, Sec-CH-UA-Model");
        obs.headers.permissions_policy = Some("geolocation=(), microphone=()".to_owned());
        obs.headers.corp = Some("same-origin".to_owned());
        obs.headers.cf_ray = Some("8abc1234-IAD".to_owned());
        obs.headers.server_timing = Some("cfL4;desc=TCP".to_owned());

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.ch_row.badge, "PASS");
        assert_eq!(vm.vary_row.badge, "PASS");
        assert_eq!(vm.permissions_row.badge, "PASS");
        assert_eq!(vm.corp_row.badge, "PASS");
        assert_eq!(vm.edge_headers_row.badge, "OBSERVED");
        assert!(vm.observer_disclosure.contains("RSRCH-10"));
        assert!(
            vm.observer_disclosure
                .contains("passive_resource_observer=active")
        );
        assert!(vm.next_step_cmd_1.contains("humanymous check"));
        assert!(vm.next_step_cmd_2.contains("humanymous init"));
    }
}
