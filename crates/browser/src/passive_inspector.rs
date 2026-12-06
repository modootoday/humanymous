//! Pure passive humanymous Research Inspector evaluation (UI-44).
//! Strictly passive observation only: zero active external probing, zero
//! raw cookie/body/credential retention, and zero duplicate scoring weights.
use url::{Host, Url};

const MAX_THIRD_PARTY_HOSTS: usize = 12;
const MAX_DEFENSES: usize = 8;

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
    /// Whether `Cache-Control: no-store` was seen.
    pub cache_no_store: bool,
    /// Whether rate-limit / `Retry-After` signaling header was seen.
    pub rate_limit_signal: bool,
    /// Whether internal verdict/score/debug headers leaked into response.
    pub leaked_internal_headers: bool,
    /// Whether an `HttpOnly; Secure; SameSite=` cookie was observed.
    pub has_hardened_cookie: bool,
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
    /// Joined server observation state.
    pub server_join: ServerJoinObservation,
}

impl PageObservationInput {
    /// Clear page-scoped observations at the start of a new top-level navigation.
    /// Process-level sandbox attestation (`sandbox_probes`, `sandbox_access_denied`) persists.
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
        self.server_join = ServerJoinObservation::default();
    }

    /// Record one allowed subresource request URL and passively classify first/third-party and defense hints.
    pub fn record_subresource(&mut self, resource_url: &str) {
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
        if path.starts_with("/_humanymous/")
            || path == "/api/collect"
            || path == "/api/session"
            || path == "/static/js/demo.js"
            || lower_url.contains("humanymous-collector")
            || path.ends_with("collector.wasm")
        {
            self.has_humanymous_endpoints = true;
            if path.contains("collect")
                || path.ends_with("demo.js")
                || lower_url.contains("collector")
                || path.ends_with(".wasm")
            {
                self.has_client_collector = true;
            }
            self.push_defense("humanymous-collector");
        }

        if let Some(host_str) = host.as_deref() {
            if host_matches_domain(host_str, "challenges.cloudflare.com") {
                self.has_equivalent_defense = true;
                self.push_defense("Cloudflare Turnstile");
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
            } else if host_matches_domain(host_str, "perimeterx.net")
                || host_matches_domain(host_str, "px-cdn.net")
            {
                self.has_equivalent_defense = true;
                self.push_defense("PerimeterX");
            }
        }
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
    if sid.len() <= 8 {
        return format!("hsid={sid}");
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
    /// Subresource & blocked counter line in `Engine` tab.
    pub audit_detail: String,
    /// Sandbox status line in `Engine` tab.
    pub sandbox_detail: String,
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
    /// Primary server status row in `Server` tab.
    pub server_status_row: InspectorRow,
    /// Joined verdict, risk score, hard rule, and policy text.
    pub verdict_detail: String,
    /// Masked session identifier and signal counts.
    pub signals_detail: String,
    /// Loopback demo Core and AdminPlane health summary.
    pub demo_detail: String,
    /// Explicit server evidence boundary note.
    pub server_boundary_note: String,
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

    let (server_status_row, verdict_detail, signals_detail, demo_detail, server_boundary_note) =
        match &input.server_join {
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
            } => {
                let (tone, badge, summary) = match verdict.as_deref() {
                    Some("ALLOW") => (
                        PillTone::Ok,
                        "ALLOW",
                        format!("Live loopback demo verdict=ALLOW (score={:.1})", risk_score.unwrap_or(0.0)),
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
                        format!("Live loopback demo verdict=DENY (score={:.1})", risk_score.unwrap_or(0.0)),
                    ),
                    Some(other) => (
                        PillTone::Ok,
                        "CONNECTED",
                        format!("Loopback demo report verdict={other}"),
                    ),
                    None => (
                        PillTone::Warn,
                        "COLLECTING",
                        format!("Connected to {core_url}; awaiting WASM /api/collect session report..."),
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
                        format!("verdict={v} · riskScore={s:.1} · hardRule={rule_text} · policy={policy_text}")
                    }
                    _ => format!("pending /api/report receipt · policy={policy_text}"),
                };
                let sig_str = format!(
                    "{} · clientSignals={} · networkSignals={}",
                    session_masked.as_deref().unwrap_or("hsid=pending"),
                    client_signals,
                    network_signals
                );
                let demo_str = format!(
                    "Core ({core_url}): {core_status} · AdminPlane ({admin_url}): {admin_status}"
                );
                (
                    InspectorRow::new(tone, badge, summary),
                    verdict_str,
                    sig_str,
                    demo_str,
                    "Receipt joined exclusively from local loopback Core (/api/report/{sid}); session token masked in UI.".to_owned(),
                )
            }
            ServerJoinObservation::HeaderReceipt {
                protocol,
                verdict,
                request_id,
                policy,
                demo_summary,
            } => (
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
                format!("X-Humanymous-Request-Id={}", request_id.as_deref().unwrap_or("absent")),
                demo_summary.clone(),
                "Header receipt observed passively; scoring rules and thresholds remain frozen server-side.".to_owned(),
            ),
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
                (
                    status_row,
                    "verdict=not_integrated (no server decision invented for external origin)".to_owned(),
                    "No X-Humanymous-* server receipt headers on current page.".to_owned(),
                    demo_str,
                    "External sites without a verified server receipt remain explicitly marked not_integrated (RSRCH-03).".to_owned(),
                )
            }
        };

    InspectorViewModel {
        engine_summary,
        tls_row,
        header_rows,
        audit_detail,
        sandbox_detail,
        wire_limit_note,
        protection_row,
        pillar_rows,
        finding_rows,
        surface_note,
        server_status_row,
        verdict_detail,
        signals_detail,
        demo_detail,
        server_boundary_note,
    }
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
        };

        let vm = evaluate_passive(&obs);
        assert_eq!(vm.protection_row.badge, "HUMANYMOUS NATIVE");
        assert_eq!(vm.server_status_row.badge, "ALLOW");
        assert!(vm.verdict_detail.contains("riskScore=12.5"));
        assert!(vm.signals_detail.contains(&masked));
        assert!(vm.signals_detail.contains("clientSignals=8"));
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
        assert!(cookie_is_hardened(
            "hsid=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
        ));
        assert!(!cookie_is_hardened("sid=abc; Path=/; HttpOnly"));
    }
}
