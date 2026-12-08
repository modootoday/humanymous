//! Served-path ports of legacy internal/gate ban_integration_test.go,
//! forward_fidelity_test.go, prodhardening_test.go (security headers and
//! probes) and wargame_escalation_r161_test.go R162 at baseline 981d25c.
//! Every exchange goes through `Application::serve` on a real loopback
//! listener with a counting origin; expected bytes come from the oracle
//! capture `tests/fixtures/gateway/edge-gates-go-golden.json`.
use super::*;
use crate::gateway::admin_approval::Role;
use crate::gateway::admin_plane::{AdminPlane, PREFIX};
use crate::gateway::ban::{Store, gate::Mode};
use crate::gateway::guard::OriginKey;
use crate::gateway::service::ShutdownRequest;
use crate::network::history::rate::{Config as RateConfig, Limits};
use std::time::{Duration, Instant};

const ORIGIN_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn golden() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/gateway/edge-gates-go-golden.json"
    ))
    .unwrap()
}

/// Oracle capture of the probes per method over a real listener.
fn probe_methods_golden() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/gateway/edge-probe-methods-go-golden.json"
    ))
    .unwrap()
}

/// A parsed downstream response: status, fields in wire order and body.
struct Reply {
    status: u16,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn parse(bytes: &[u8]) -> Self {
        let end = bytes.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let fields = lines
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                (name.to_owned(), value.trim().to_owned())
            })
            .collect();
        Self {
            status,
            fields,
            body: bytes[end + 4..].to_vec(),
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Status, body and every field the oracle recorded, compared exactly;
    /// `Retry-After` is compared separately (see the callers).
    fn assert_matches(&self, go: &Value) {
        assert_eq!(u64::from(self.status), go["status"].as_u64().unwrap());
        assert_eq!(
            std::str::from_utf8(&self.body).unwrap(),
            go["body"].as_str().unwrap()
        );
        for (name, value) in go["headers"].as_object().unwrap() {
            if name != "Retry-After" {
                assert_eq!(self.field(name), value.as_str(), "{name}");
            }
        }
    }
}

/// Header fields of one forwarded request, in arrival order.
type Fields = Vec<(String, String)>;

/// Counting origin that records each forwarded request's fields and answers
/// `response`.
struct Origin {
    address: std::net::SocketAddr,
    hits: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Fields>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Origin {
    async fn start(response: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (counter, record) = (hits.clone(), seen.clone());
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let request = crate::gateway::http::read(&mut socket).await.unwrap();
                record.lock().unwrap().push(request.headers);
                socket.write_all(response).await.unwrap();
            }
        });
        Self {
            address,
            hits,
            seen,
            task,
        }
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn plain(target: &str, extra: &[(&str, &str)]) -> Request {
    let mut headers = vec![
        ("Host".to_owned(), "owned.test".to_owned()),
        ("Content-Length".to_owned(), "0".to_owned()),
    ];
    headers.extend(
        extra
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    Request {
        method: "GET".into(),
        target: target.into(),
        headers,
        body: Vec::new(),
    }
}

async fn serve(
    app: Application,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (address, tokio::spawn(app.serve(listener)))
}

fn records(audit: &Audit, event: &str) -> Vec<Record> {
    let all = audit.records.lock().unwrap();
    all.iter()
        .filter(|r| r.event_type == event)
        .cloned()
        .collect()
}

/// Go TestProxyBlocksSpoofedTrustHeaders: each forged trust header is denied
/// with the Go response and HR-27b record; the origin is never contacted.
#[tokio::test]
async fn spoofed_trust_headers_are_denied_before_origin() {
    let go = golden();
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let audit = Audit::default();
    let app = Application::new(
        configuration(origin.address),
        Default::default(),
        Box::new(audit.clone()),
    )
    .unwrap();
    let (address, server) = serve(app).await;
    for name in [
        "X-Forwarded-For",
        "X-Real-Ip",
        "X-Hmny-Origin-Auth",
        "Forwarded",
        "Cf-Connecting-Ip",
        "X-Hmn-Verdict",
    ] {
        let reply =
            Reply::parse(&exchange(address, &plain("/api/thing", &[(name, "9.9.9.9")])).await);
        reply.assert_matches(&go["spoof"][name]);
        let record = records(&audit, "hdr.internal_header_ingress")
            .pop()
            .unwrap();
        assert_eq!(
            record.fail_reason,
            format!("inbound internal headers: {name}")
        );
        assert_eq!(record.triggered_rules, Some(vec!["HR-27b".to_owned()]));
        assert_eq!(
            (
                record.enforcement_action.as_str(),
                record.enforcement_mode.as_str()
            ),
            ("block", "enforce")
        );
    }
    // An empty value is no forged claim (Go spoofScan): no record, no deny.
    let reply = Reply::parse(&exchange(address, &plain("/api/thing", &[("X-Real-Ip", "")])).await);
    assert_eq!(
        (
            reply.status,
            records(&audit, "hdr.internal_header_ingress").len()
        ),
        (409, 6)
    );
    // HEAD: the same refusal head and Content-Length without body bytes.
    let mut head = plain("/api/thing", &[("X-Real-Ip", "9.9.9.9")]);
    head.method = "HEAD".into();
    let reply = Reply::parse(&exchange(address, &head).await);
    let go_body = go["spoof"]["X-Real-Ip"]["body"].as_str().unwrap();
    assert_eq!(reply.status, 403);
    assert_eq!(
        reply.field("Content-Length"),
        Some(go_body.len().to_string().as_str())
    );
    assert!(reply.body.is_empty());
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    server.abort();
}

/// Go spoofHeaderGate demotion: a non-enforcing mode records mode `monitor`
/// and the request continues (here to the route inventory refusal).
#[test]
fn spoof_gate_monitor_records_and_continues() {
    for mode in [Mode::Monitor, Mode::Shadow, Mode::Off] {
        let audit = Audit::default();
        let mut cfg = config();
        cfg.edge.spoof_header = mode;
        let mut app = Application::new(cfg, Default::default(), Box::new(audit.clone())).unwrap();
        let req = plain("/api/thing", &[("Forwarded", "for=9.9.9.9")]);
        assert_eq!(
            app.decide(&req, || Ok(10_000)).err(),
            Some(crate::gateway::Rejection::new(409, "route_inventory"))
        );
        let record = records(&audit, "hdr.internal_header_ingress")
            .pop()
            .unwrap();
        assert_eq!(record.enforcement_mode, "monitor", "{mode:?}");
    }
}

/// Signed protected request with `extra` fields, decided after a collect;
/// returns the decision record.
fn scored_record(mode: Mode, extra: &[(&str, &str)]) -> Record {
    let audit = Audit::default();
    let cfg = config();
    let mut app_cfg = config();
    app_cfg.edge.spoof_header = mode;
    let mut app = Application::new(app_cfg, Default::default(), Box::new(audit.clone())).unwrap();
    let issued = issue(&mut app, 10_000);
    collected(&mut app, &cfg, &issued, 10_000);
    let mut req = request("POST", "/effect?exact=1", b"original bytes".to_vec());
    req.headers.extend(
        extra
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    sign(
        &cfg,
        &mut req,
        issued["session"].as_str().unwrap(),
        issued["key"].as_str().unwrap(),
        2,
        10_000,
    );
    // Integrity covers the bytes the client signed, forged field included:
    // the request is authorized and scored (no 4xx rejection).
    app.decide(&req, || Ok(10_000)).unwrap();
    records(&audit, "runtime.decision").pop().unwrap()
}

/// Go spoofHeaderGate calls stripInbound(r) before the mode check: in
/// monitor, shadow and off mode the forged trust headers are removed from
/// the request the scorer sees, so the decision equals that of the clean
/// request, while the commitment still binds the bytes the client sent.
#[test]
fn spoof_gate_monitor_strips_forged_headers_before_scoring() {
    let clean = scored_record(Mode::Monitor, &[]);
    assert_eq!(clean.verdict, "ALLOW");
    // Control: a laundering header outside the internal set reaches the
    // scorer (HR-24 CHALLENGE). Cf-Connecting-Ip would fire the same rule
    // if it were not stripped, so the equality below is meaningful.
    let seen = scored_record(Mode::Monitor, &[("True-Client-Ip", "203.0.113.9")]);
    assert_eq!(
        (seen.verdict.as_str(), seen.triggered_rules),
        ("CHALLENGE", Some(vec!["HR-24".to_owned()]))
    );
    for mode in [Mode::Monitor, Mode::Shadow, Mode::Off] {
        let forged = scored_record(
            mode,
            &[
                ("X-Forwarded-For", "203.0.113.9, 198.51.100.7"),
                ("Forwarded", "for=203.0.113.9, for=198.51.100.7"),
                ("Cf-Connecting-Ip", "203.0.113.9"),
                ("X-Real-Ip", "203.0.113.9"),
            ],
        );
        assert_eq!(
            (&forged.verdict, forged.risk_score, &forged.triggered_rules),
            (&clean.verdict, clean.risk_score, &clean.triggered_rules),
            "{mode:?}"
        );
        assert_ne!(forged.correlation_id, clean.correlation_id, "{mode:?}");
    }
}

/// A gate record that cannot be appended fails closed and poisons the epoch.
#[test]
fn unaudited_gate_effect_is_refused_and_poisons_the_epoch() {
    let audit = Audit::default();
    audit.fail.store(true, Ordering::SeqCst);
    let mut app = Application::new(config(), Default::default(), Box::new(audit.clone())).unwrap();
    let req = plain("/api/thing", &[("X-Forwarded-For", "9.9.9.9")]);
    assert_eq!(
        app.decide(&req, || Ok(10_000)).err(),
        Some(crate::gateway::Rejection::new(503, "durable_audit"))
    );
    assert!(!app.epoch_health().serving());
}

/// Full ALLOW exchange through `serve`; returns the downstream reply and the
/// fields the origin received.
async fn allowed_exchange(
    cfg_edit: impl Fn(&mut Configuration),
    origin_response: &'static [u8],
) -> (Reply, Vec<(String, String)>) {
    let origin = Origin::start(origin_response).await;
    let mut cfg = configuration(origin.address);
    cfg_edit(&mut cfg);
    let mut app_cfg = configuration(origin.address);
    cfg_edit(&mut app_cfg);
    let app = Application::new(app_cfg, Default::default(), Box::new(Audit::default())).unwrap();
    let (address, server) = serve(app).await;
    let issued =
        json_body(&exchange(address, &request("POST", "/_humanymous/session", vec![])).await);
    let now = crate::authority::now_ms().unwrap();
    let mut collect = request(
        "POST",
        "/_humanymous/collect",
        client_report(issued["session"].as_str().unwrap()),
    );
    sign(
        &cfg,
        &mut collect,
        issued["session"].as_str().unwrap(),
        issued["key"].as_str().unwrap(),
        1,
        now,
    );
    assert!(
        exchange(address, &collect)
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    let reply = Reply::parse(&exchange(address, &protected(&cfg, &issued, 2, now)).await);
    server.abort();
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1, "one origin effect");
    let seen = origin.seen.lock().unwrap().pop().unwrap();
    (reply, seen)
}

/// Go TestProxyForwardsClientRequestFaithfully (origin-cloak half) and
/// TestSecurityHeadersAddOnly on the plaintext listener: the forwarded
/// request carries one valid `X-Hmny-Origin-Auth`; the proxied response gains
/// the missing security fields and keeps the origin's own values.
#[tokio::test]
async fn forwarded_request_is_cloaked_and_response_gains_add_only_security_headers() {
    let go = golden();
    let (reply, seen) = allowed_exchange(
        |cfg| cfg.edge.origin_key_hex = Some(ORIGIN_KEY.to_owned().into()),
        b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nSet-Cookie: up=1\r\n\r\nok",
    )
    .await;
    let tokens: Vec<_> = seen
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-hmny-origin-auth"))
        .collect();
    assert_eq!(tokens.len(), 1);
    let key = OriginKey::new(hex::decode(ORIGIN_KEY).unwrap()).unwrap();
    let now = i64::try_from(crate::authority::now_ms().unwrap() / 1000).unwrap();
    assert!(key.valid(&tokens[0].1, now));
    assert_eq!((reply.status, reply.body.as_slice()), (201, &b"ok"[..]));
    assert_eq!(reply.field("Set-Cookie"), Some("up=1"));
    let origin_set = &go["security_origin_set"]["headers"];
    for name in [
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Frame-Options",
    ] {
        assert_eq!(reply.field(name), origin_set[name].as_str(), "{name}");
    }
    assert!(reply.field("Strict-Transport-Security").is_none());

    // Without a configured key no cloak field is attached; Go defaults apply.
    let (reply, seen) =
        allowed_exchange(|_| {}, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    assert!(
        !seen
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-hmny-origin-auth"))
    );
    let defaults = &go["security_default"]["headers"];
    for name in [
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Frame-Options",
    ] {
        assert_eq!(reply.field(name), defaults[name].as_str(), "{name}");
    }
    assert!(go["security_hsts"]["headers"]["Strict-Transport-Security"].is_string());
    assert!(reply.field("Strict-Transport-Security").is_none());
}

/// Owner decision C10: enabled cloaking without a valid key and HSTS on the
/// plaintext listener are configuration refusals.
#[test]
fn invalid_origin_key_and_plaintext_hsts_are_refused() {
    let mut cfg = config();
    cfg.edge.origin_key_hex = Some("ab".repeat(31).into());
    assert!(cfg.validate().is_err());
    assert!(Application::new(cfg, Default::default(), Box::new(Audit::default())).is_err());
    let mut cfg = config();
    cfg.edge.hsts = true;
    assert!(cfg.validate().is_err());
    let cfg = config();
    assert_eq!(
        cfg.readiness()["edge"],
        json!({"spoof_header":"enforce","ban":"enforce","hsts":false,"origin_cloak":false})
    );
}

/// Go TestReadinessProbe: ready, then draining (503) after the switch, while
/// liveness stays ok; the bodies are the oracle's.
#[tokio::test]
async fn readiness_probe_drains_and_liveness_stays_ok() {
    let go = golden();
    let app = Application::new(config(), Default::default(), Box::new(Audit::default())).unwrap();
    let switch = app.readiness_switch();
    let (address, server) = serve(app).await;
    let probe = move |target: &'static str| async move {
        Reply::parse(&exchange(address, &plain(target, &[])).await)
    };
    probe("/_humanymous/healthz")
        .await
        .assert_matches(&go["healthz"]);
    probe("/_humanymous/readyz")
        .await
        .assert_matches(&go["readyz"]);
    switch.set_ready(false);
    probe("/_humanymous/readyz")
        .await
        .assert_matches(&go["readyz_draining"]);
    probe("/_humanymous/healthz")
        .await
        .assert_matches(&go["healthz_draining"]);
    switch.set_ready(true);
    probe("/_humanymous/readyz")
        .await
        .assert_matches(&go["readyz"]);
    // HEAD (Go's mux answered every method): the GET head and Content-Length
    // over a real listener, no body bytes.
    let methods = probe_methods_golden();
    let head = move |target: &'static str| async move {
        let mut req = plain(target, &[]);
        req.method = "HEAD".into();
        Reply::parse(&exchange(address, &req).await)
    };
    for (target, row) in [
        ("/_humanymous/healthz", "healthz_HEAD"),
        ("/_humanymous/readyz", "readyz_HEAD"),
    ] {
        let reply = head(target).await;
        let go = &methods[row];
        assert_eq!(u64::from(reply.status), go["status"].as_u64().unwrap());
        assert_eq!(
            reply.field("Content-Length"),
            go["headers"]["Content-Length"].as_str()
        );
        assert_eq!(
            reply.field("Content-Type"),
            go["headers"]["Content-Type"].as_str()
        );
        assert!(reply.body.is_empty() && go["body"] == "");
    }
    switch.set_ready(false);
    let reply = head("/_humanymous/readyz").await;
    let go = &methods["readyz_draining_HEAD"];
    assert_eq!(u64::from(reply.status), go["status"].as_u64().unwrap());
    assert_eq!(
        reply.field("Content-Length"),
        go["headers"]["Content-Length"].as_str()
    );
    // Named deviation: Go sniffed text/plain for the draining body.
    assert_eq!(reply.field("Content-Type"), Some("application/json"));
    assert!(reply.body.is_empty());
    switch.set_ready(true);
    // Only GET and HEAD with the configured authority; other methods and
    // authorities stay refused (Go's mux answered every method).
    assert_eq!(methods["readyz_POST"]["status"], 200);
    let mut wrong_host = plain("/_humanymous/readyz", &[]);
    wrong_host.headers[0].1 = "other.test".into();
    assert!(
        exchange(address, &wrong_host)
            .await
            .starts_with(b"HTTP/1.1 403")
    );
    let mut post = plain("/_humanymous/readyz", &[]);
    post.method = "POST".into();
    assert_eq!(
        json_body(&exchange(address, &post).await)["error"],
        "reserved_route"
    );
    server.abort();
}

/// Readiness is withdrawn once the serving epoch has failed closed.
#[test]
fn poisoned_epoch_is_not_ready() {
    let audit = Audit::default();
    let mut app = Application::new(config(), Default::default(), Box::new(audit.clone())).unwrap();
    audit.fail.store(true, Ordering::SeqCst);
    let _ = app.decide(&plain("/api/thing", &[("X-Real-Ip", "1.2.3.4")]), || {
        Ok(10_000)
    });
    let Decision::Probe(status, body) = app
        .decide(&plain("/_humanymous/readyz", &[]), || Ok(10_000))
        .unwrap()
    else {
        panic!("probe")
    };
    assert_eq!(
        (status, body),
        (503, "{\"plane\":\"gate\",\"status\":\"draining\"}\n")
    );
}

pub(super) fn ban_store(soft: usize, hard: usize) -> Arc<Mutex<Store>> {
    let limits = Limits::new(64, 64, 128, Duration::from_secs(60), 1 << 20, 64).unwrap();
    let rate = RateConfig::new(Duration::from_secs(60), soft, hard, limits).unwrap();
    Arc::new(Mutex::new(Store::new(rate, 64).unwrap()))
}

pub(super) fn edge_config(origin: std::net::SocketAddr) -> Configuration {
    let mut cfg = configuration(origin);
    cfg.ip_reputation = Some(
        serde_json::from_value(json!({"snapshot":"/nonexistent/ip-intel.json",
            "client_address":"proxy_v2","proxy_header_timeout_ms":1000}))
        .unwrap(),
    );
    cfg
}

fn proxy_v2(source: [u8; 4]) -> Vec<u8> {
    let mut header = crate::network::proxy::SIGNATURE.to_vec();
    header.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
    header.extend_from_slice(&source);
    header.extend_from_slice(&[127, 0, 0, 1, 0x30, 0x39, 0x01, 0xbb]);
    header
}

async fn from(address: std::net::SocketAddr, source: [u8; 4], request: &Request) -> Reply {
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(&proxy_v2(source)).await.unwrap();
    socket.write_all(&encode(request)).await.unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    Reply::parse(&bytes)
}

/// Served application with an installed ban store behind a PROXY v2 edge.
async fn banned_edge(
    store: Arc<Mutex<Store>>,
    origin: &Origin,
) -> (
    Audit,
    std::net::SocketAddr,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let audit = Audit::default();
    let mut app = Application::new(
        edge_config(origin.address),
        Default::default(),
        Box::new(audit.clone()),
    )
    .unwrap();
    app.install_bans(store, Instant::now()).unwrap();
    let (address, server) = serve(app).await;
    (audit, address, server)
}

fn retry_after(reply: &Reply) -> u64 {
    reply.field("Retry-After").unwrap().parse().unwrap()
}

/// Go TestAutoBanEndToEnd: a flood past the hard threshold is banned at the
/// edge with the Go response and record sequence; the origin is never
/// contacted for the banned source and an unrelated address is unaffected.
#[tokio::test]
async fn flood_is_auto_banned_at_the_edge_and_spares_other_address() {
    let go = golden();
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let (audit, address, server) = banned_edge(ban_store(8, 10), &origin).await;
    let mut statuses = Vec::new();
    let mut replies = Vec::new();
    for _ in 0..12 {
        let reply = from(address, [203, 0, 113, 9], &plain("/data", &[])).await;
        statuses.push(reply.status == 403);
        replies.push(reply);
    }
    let expected: Vec<bool> = go["ban_statuses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|status| status == 403)
        .collect();
    assert_eq!(statuses, expected);
    // Go measured 3599 for the first block (its clock had moved on); the
    // kernel evaluates creation and block at one instant, so 3600 or 3599.
    for reply in &replies[9..] {
        reply.assert_matches(&go["ban_blocked_response"]);
        assert!((3599..=3600).contains(&retry_after(reply)));
    }
    let events: Vec<_> = audit
        .records
        .lock()
        .unwrap()
        .iter()
        .map(|r| {
            json!({"event":r.event_type,"actor":r.actor.kind,"action":r.enforcement_action,
                "mode":r.enforcement_mode,"verdict":r.verdict.to_ascii_lowercase(),
                "rules":r.triggered_rules.clone().unwrap_or_default(),"fail_reason":r.fail_reason,
                "route_class":r.route_class})
        })
        .collect();
    assert_eq!(Value::Array(events), go["ban_events"]);
    let other = from(address, [198, 51, 100, 2], &plain("/data", &[])).await;
    assert_ne!(other.status, 403);
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    server.abort();
}

/// Go TestFingerprintAutoBan: a flood that rotates its address but keeps one
/// header fingerprint is banned by `fp:`, and a fresh address with that
/// fingerprint is blocked.
#[tokio::test]
async fn ip_rotating_flood_is_banned_by_fingerprint_on_the_served_path() {
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let store = ban_store(8, 10);
    let (_, address, server) = banned_edge(store.clone(), &origin).await;
    let browser = [
        ("User-Agent", "Mozilla/5.0 Chrome/126.0 Safari/537.36"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("sec-ch-ua", "\"Chromium\";v=\"126\""),
    ];
    for i in 0..20u8 {
        from(address, [10, 0, 0, i], &plain("/data", &browser)).await;
    }
    let fresh = from(address, [172, 16, 9, 9], &plain("/data", &browser)).await;
    assert_eq!(fresh.status, 403);
    let bans = store.lock().unwrap().list(Duration::ZERO);
    assert!(
        bans.iter()
            .any(|entry| entry.key.as_str().starts_with("fp:"))
    );
    server.abort();
}

/// An unattributed edge connection cannot be metered: refused when the ban
/// gate enforces. Installing a store without a client-address source is
/// refused.
#[tokio::test]
async fn ban_gate_requires_a_trusted_client_address() {
    let mut app =
        Application::new(config(), Default::default(), Box::new(Audit::default())).unwrap();
    assert!(app.install_bans(ban_store(8, 10), Instant::now()).is_err());
    let mut cfg = config();
    cfg.edge.ban = Mode::Off;
    let mut app = Application::new(cfg, Default::default(), Box::new(Audit::default())).unwrap();
    assert!(app.install_bans(ban_store(8, 10), Instant::now()).is_ok());

    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let (_, address, server) = banned_edge(ban_store(8, 10), &origin).await;
    let mut socket = TcpStream::connect(address).await.unwrap();
    let mut local = crate::network::proxy::SIGNATURE.to_vec();
    local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    socket.write_all(&local).await.unwrap();
    socket
        .write_all(&encode(&plain("/data", &[])))
        .await
        .unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(json_body(&bytes)["error"], "ban_client_address");
    assert!(bytes.starts_with(b"HTTP/1.1 503"));
    server.abort();
}

/// Admin plane on its own loopback listener sharing the ban store.
struct Admin {
    address: std::net::SocketAddr,
    #[cfg_attr(not(unix), allow(dead_code))]
    plane: Arc<AdminPlane>,
    _stop: tokio::sync::watch::Sender<Option<ShutdownRequest>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for Admin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Admin {
    async fn start(store: Arc<Mutex<Store>>) -> Self {
        let plane = Arc::new(AdminPlane::new(
            "test",
            dual_control::scope(),
            b"k",
            store,
            Box::new(Audit::default()),
        ));
        for role in [Role::Operator, Role::Approver] {
            plane
                .auth()
                .add(
                    &format!("{}-token-0123456789", role.as_str()),
                    &format!("{}-1", role.as_str()),
                    role,
                )
                .unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(None);
        let task = tokio::spawn(plane.clone().serve_until(listener, shutdown));
        Self {
            address,
            plane,
            _stop: stop,
            task,
        }
    }

    async fn call(&self, role: &str, method: &str, sub: &str, body: &str) -> (u16, Value) {
        let mut bytes = format!(
            "{method} {PREFIX}{sub} HTTP/1.1\r\nHost: admin\r\nContent-Length: {}\r\nAuthorization: Bearer {role}-token-0123456789\r\n",
            body.len()
        );
        if !body.is_empty() {
            bytes.push_str("Content-Type: application/json\r\n");
        }
        bytes.push_str("\r\n");
        bytes.push_str(body);
        let mut socket = TcpStream::connect(self.address).await.unwrap();
        socket.write_all(bytes.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).await.unwrap();
        let reply = Reply::parse(&reply);
        (
            reply.status,
            serde_json::from_slice(&reply.body).unwrap_or(Value::Null),
        )
    }
}

/// Go TestConsoleBanManagement over the served path: an operator's
/// temporary ban on the admin plane blocks the source at the public edge
/// with Retry-After, is listed, and passes again once lifted.
#[tokio::test]
async fn admin_temporary_ban_blocks_at_the_edge_until_lifted() {
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let store = ban_store(998, 1000);
    let (_, address, server) = banned_edge(store.clone(), &origin).await;
    let admin = Admin::start(store).await;
    let (status, _) = admin
        .call(
            "operator",
            "POST",
            "bans",
            r#"{"Key":"ip:192.0.2.44","Reason":"manual investigation","DurationSec":3600,"Incident":"INC-9"}"#,
        )
        .await;
    assert_eq!(status, 200);
    let blocked = from(address, [192, 0, 2, 44], &plain("/", &[])).await;
    assert_eq!(blocked.status, 403);
    assert!((3590..=3600).contains(&retry_after(&blocked)));
    let (_, listed) = admin.call("operator", "GET", "bans", "").await;
    assert!(listed.to_string().contains("192.0.2.44"));
    let (status, _) = admin
        .call("operator", "POST", "bans/lift?key=ip:192.0.2.44", "")
        .await;
    assert_eq!(status, 200);
    assert_ne!(
        from(address, [192, 0, 2, 44], &plain("/", &[]))
            .await
            .status,
        403
    );
    assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
    server.abort();
}

/// Commits with a retained signed permit from a real control ledger.
mod dual_control {
    #[cfg(unix)]
    use super::*;
    use crate::audit::control::Scope;

    pub(super) fn scope() -> Scope {
        Scope {
            installation: "installation".into(),
            node: "node".into(),
        }
    }

    #[cfg(unix)]
    mod ledger {
        use super::*;
        use crate::audit::control::{
            Action, Administrators, Approval, ApprovalRequest, ControlAuthority, LedgerBootstrap,
            NativeAnchorRetainer, RetainedActionPermit, RetentionRequirement,
        };
        use crate::audit::keys::custody::Owner;
        use crate::gateway::ban::Key;
        use ed25519_dalek::{Signer, SigningKey};
        use std::collections::BTreeMap;
        use std::path::PathBuf;
        use std::sync::atomic::AtomicU64;

        static NEXT: AtomicU64 = AtomicU64::new(0);

        struct Dir(PathBuf);

        impl Dir {
            fn new() -> Self {
                use std::os::unix::fs::PermissionsExt;
                let path = std::env::temp_dir().join(format!(
                    "humanymous-edge-gates-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir(&path).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
                Self(std::fs::canonicalize(path).unwrap())
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }

        fn signers() -> [(&'static str, SigningKey); 2] {
            [
                ("one", SigningKey::from_bytes(&[11; 32])),
                ("two", SigningKey::from_bytes(&[12; 32])),
            ]
        }

        /// One permanent-ban permit for `key`, approved by both fixture
        /// administrators and retained by an independent anchor.
        fn ban_permit(key: &str) -> RetainedActionPermit {
            let (local, independent) = (Dir::new(), Dir::new());
            let administrators = Administrators::new(
                scope(),
                signers()
                    .iter()
                    .map(|(id, key)| ((*id).to_owned(), key.verifying_key().to_bytes()))
                    .collect::<BTreeMap<_, _>>(),
                100,
            )
            .unwrap();
            let mut authority = ControlAuthority::open(
                &local.0,
                Owner::CurrentUser,
                &[13; 32],
                administrators,
                20,
                LedgerBootstrap::New,
            )
            .unwrap();
            let mut retainer = NativeAnchorRetainer::open(
                &independent.0,
                Owner::CurrentUser,
                scope(),
                authority.public_key(),
                authority.anchor(),
                true,
            )
            .unwrap();
            let now = crate::authority::now_ms().unwrap() / 1000;
            let proposal = authority
                .propose(
                    Action::PermanentBan,
                    Key::parse(key).unwrap().commitment(),
                    now,
                    now + 90,
                )
                .unwrap();
            let approvals: Vec<Approval> = signers()
                .iter()
                .map(|(id, signer)| Approval {
                    administrator: (*id).into(),
                    signature: hex::encode(
                        signer.sign(&proposal.signing_bytes().unwrap()).to_bytes(),
                    ),
                })
                .collect();
            authority
                .authorize_retained_action(
                    ApprovalRequest {
                        proposal: &proposal,
                        approvals: &approvals,
                        now,
                    },
                    &mut retainer,
                    RetentionRequirement::FileSynced,
                )
                .unwrap()
        }

        /// Go TestWargameR162_CommitThenEdgeDenies: after the dual-control
        /// commit on the admin plane, the public listener answers 403 for
        /// that source from the shared ban store, without Retry-After.
        #[tokio::test]
        async fn r162_commit_then_edge_denies() {
            let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let store = ban_store(998, 1000);
            let (_, address, server) = banned_edge(store.clone(), &origin).await;
            let admin = Admin::start(store).await;
            admin
                .plane
                .retain_ban_permit(ban_permit("ip:203.0.113.162"))
                .unwrap();
            assert_ne!(
                from(address, [203, 0, 113, 162], &plain("/", &[]))
                    .await
                    .status,
                403
            );
            let (_, pending) = admin
                .call(
                    "operator",
                    "POST",
                    "bans",
                    r#"{"Key":"ip:203.0.113.162","DurationSec":0,"Reason":"r162"}"#,
                )
                .await;
            let id = pending["approvalId"].as_str().unwrap().to_owned();
            let (status, _) = admin
                .call("approver", "POST", &format!("approvals/{id}"), "")
                .await;
            assert_eq!(status, 200);
            let denied = from(address, [203, 0, 113, 162], &plain("/", &[])).await;
            assert_eq!(denied.status, 403);
            assert_eq!(denied.field("X-Hmn-Incident"), Some("see-audit-log"));
            assert!(denied.field("Retry-After").is_none(), "permanent");
            assert_eq!(origin.hits.load(Ordering::SeqCst), 0);
            server.abort();
        }
    }
}

/// Active-overlay slot holding `gates` (owner decision #3).
fn overlay_slot(
    gates: &[(&str, crate::gateway::settings::overlay::Mode)],
) -> Arc<std::sync::RwLock<Option<crate::gateway::settings::overlay::Overlay>>> {
    let overlay = crate::gateway::settings::overlay::Overlay {
        schema_version: "1.0.0".into(),
        overlay_id: "ovl_test".into(),
        status: "active".into(),
        gates: gates
            .iter()
            .map(|(id, mode)| ((*id).to_owned(), mode.clone()))
            .collect(),
        ..Default::default()
    };
    Arc::new(std::sync::RwLock::new(Some(overlay)))
}

/// Go TestSettingsGateBanMonitorIsAuditOnly at 981d25c: with the configured
/// ban gate enforcing, an overlay naming `gate.ban: monitor` lets a flood
/// past the hard threshold through, creates no ban and records
/// `would_auto_ban` in mode `monitor`. Clearing the overlay restores the
/// boot mode on the next request.
#[tokio::test]
async fn settings_overlay_ban_monitor_is_audit_only() {
    use crate::gateway::settings::overlay::Mode as Overlay;
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let store = ban_store(1, 2);
    let slot = overlay_slot(&[("gate.ban", Overlay::Monitor)]);
    let audit = Audit::default();
    let cfg = edge_config(origin.address);
    assert_eq!(cfg.edge.ban, Mode::Enforce);
    let mut app = Application::new(cfg, Default::default(), Box::new(audit.clone())).unwrap();
    app.install_bans(store.clone(), Instant::now()).unwrap();
    app.install_gate_overlay(slot.clone());
    let (address, server) = serve(app).await;
    for i in 0..4 {
        let reply = from(address, [198, 51, 100, 44], &plain("/data", &[])).await;
        assert_ne!(reply.status, 403, "monitor request {i} blocked");
    }
    assert!(store.lock().unwrap().list(Duration::ZERO).is_empty());
    assert!(
        records(&audit, "ratelimit.hard_exceeded")
            .iter()
            .any(|r| r.enforcement_mode == "monitor" && r.enforcement_action == "would_auto_ban")
    );
    // Rolled back: the boot mode (enforce) applies to the next requests.
    *slot.write().unwrap() = None;
    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(
            from(address, [198, 51, 100, 45], &plain("/data", &[]))
                .await
                .status,
        );
    }
    assert!(statuses.contains(&403), "{statuses:?}");
    assert!(!store.lock().unwrap().list(Duration::ZERO).is_empty());
    server.abort();
}

/// A gate the overlay does not name keeps its configured boot mode.
#[tokio::test]
async fn settings_overlay_without_the_gate_keeps_the_boot_mode() {
    use crate::gateway::settings::overlay::Mode as Overlay;
    let origin = Origin::start(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let store = ban_store(1, 2);
    let mut app = Application::new(
        edge_config(origin.address),
        Default::default(),
        Box::new(Audit::default()),
    )
    .unwrap();
    app.install_bans(store.clone(), Instant::now()).unwrap();
    app.install_gate_overlay(overlay_slot(&[
        ("gate.inject", Overlay::Monitor),
        ("gate.spoof_header", Overlay::Monitor),
    ]));
    let (address, server) = serve(app).await;
    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(
            from(address, [198, 51, 100, 46], &plain("/data", &[]))
                .await
                .status,
        );
    }
    assert!(statuses.contains(&403), "{statuses:?}");
    server.abort();
}

/// The overlay's `gate.spoof_header` replaces the boot mode both ways: monitor
/// over a configured enforce records mode `monitor` and continues; enforce
/// over a configured monitor denies.
#[test]
fn settings_overlay_sets_the_spoof_header_mode() {
    use crate::gateway::settings::overlay::Mode as Overlay;
    let req = plain("/api/thing", &[("Forwarded", "for=9.9.9.9")]);
    let audit = Audit::default();
    let mut app = Application::new(config(), Default::default(), Box::new(audit.clone())).unwrap();
    app.install_gate_overlay(overlay_slot(&[("gate.spoof_header", Overlay::Monitor)]));
    assert_eq!(
        app.decide(&req, || Ok(10_000)).err(),
        Some(crate::gateway::Rejection::new(409, "route_inventory"))
    );
    let record = records(&audit, "hdr.internal_header_ingress")
        .pop()
        .unwrap();
    assert_eq!(record.enforcement_mode, "monitor");

    let audit = Audit::default();
    let mut cfg = config();
    cfg.edge.spoof_header = Mode::Monitor;
    let mut app = Application::new(cfg, Default::default(), Box::new(audit.clone())).unwrap();
    app.install_gate_overlay(overlay_slot(&[("gate.spoof_header", Overlay::Enforce)]));
    assert!(matches!(
        app.decide(&req, || Ok(10_000)),
        Ok(Decision::Gate(crate::gateway::application::GateResponse {
            status: 403,
            ..
        }))
    ));
    let record = records(&audit, "hdr.internal_header_ingress")
        .pop()
        .unwrap();
    assert_eq!(
        (
            record.enforcement_action.as_str(),
            record.enforcement_mode.as_str()
        ),
        ("block", "enforce")
    );
}

/// HTML page an inject-route origin answers.
const PAGE: &str = "<html><head><title>t</title></head><body>x</body></html>";

/// Inventory a GET `/page` route and, with `inject`, list it for injection
/// with the loader at `/static/loader.js`.
fn inject_config(origin: std::net::SocketAddr, inject: bool) -> Configuration {
    let mut cfg = configuration(origin);
    cfg.routes.push(
        serde_json::from_value(
            json!({"method":"GET","path":"/page","required":{"raw_tls":false,
            "original_h2":false,"raw_header_order":true,"collector":false,"rit":true}}),
        )
        .unwrap(),
    );
    if inject {
        cfg.inject = Some(
            serde_json::from_value(json!({"routes":["/page"],"loader_src":"/static/loader.js"}))
                .unwrap(),
        );
    }
    cfg
}

/// One signed GET `/page` through a served application whose origin answers
/// `origin_response`; returns the reply, the forwarded fields and the audit.
async fn page_exchange(
    inject: bool,
    overlay: Option<crate::gateway::settings::overlay::Mode>,
    origin_response: &'static [u8],
) -> (Reply, Vec<(String, String)>, Audit) {
    let origin = Origin::start(origin_response).await;
    let cfg = inject_config(origin.address, inject);
    let audit = Audit::default();
    let mut app = Application::new(
        inject_config(origin.address, inject),
        Default::default(),
        Box::new(audit.clone()),
    )
    .unwrap();
    if let Some(mode) = overlay {
        app.install_gate_overlay(overlay_slot(&[("gate.inject", mode)]));
    }
    let (address, server) = serve(app).await;
    let issued =
        json_body(&exchange(address, &request("POST", "/_humanymous/session", vec![])).await);
    let (id, key) = (
        issued["session"].as_str().unwrap(),
        issued["key"].as_str().unwrap(),
    );
    let now = crate::authority::now_ms().unwrap();
    let mut collect = request("POST", "/_humanymous/collect", client_report(id));
    sign(&cfg, &mut collect, id, key, 1, now);
    assert!(
        exchange(address, &collect)
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    let mut page = request("GET", "/page", Vec::new());
    sign(&cfg, &mut page, id, key, 2, now);
    let reply = Reply::parse(&exchange(address, &page).await);
    server.abort();
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1, "one origin effect");
    let seen = origin.seen.lock().unwrap().pop().unwrap();
    (reply, seen, audit)
}

fn accept_encoding(seen: &[(String, String)]) -> Vec<&str> {
    seen.iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// Owner decision #7 (Go `modifyResponse` with gate.inject enforcing): the
/// inject route asks the origin for an identity entity, and its 200
/// `text/html` response carries Go's snippet once after `<head>`, a new
/// Content-Length and `Cache-Control: no-store`, with no skip record.
#[tokio::test]
async fn inject_route_html_carries_the_loader_once() {
    let (reply, seen, audit) = page_exchange(
        true,
        None,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: max-age=60\r\nContent-Length: 56\r\n\r\n<html><head><title>t</title></head><body>x</body></html>",
    )
    .await;
    assert_eq!(accept_encoding(&seen), vec!["identity"]);
    let body = std::str::from_utf8(&reply.body).unwrap();
    assert_eq!(
        body,
        "<html><head><!--hmn-injected--><script src=\"/static/loader.js\" defer></script><title>t</title></head><body>x</body></html>"
    );
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.field("Content-Length"),
        Some(body.len().to_string().as_str())
    );
    assert_eq!(reply.field("Cache-Control"), Some("no-store"));
    assert_eq!(
        reply
            .fields
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
            .count(),
        1
    );
    assert_eq!(reply.field("X-Content-Type-Options"), Some("nosniff"));
    assert!(records(&audit, "html.injection.skipped").is_empty());
}

/// The rest of Go's `modifyResponse` branches, and the default: without an
/// `inject` object nothing changes and the client's Accept-Encoding reaches
/// the origin; a non-HTML response and an already-marked page pass
/// unrecorded; a compressed entity passes with a `decomp_bomb_guard` record.
#[tokio::test]
async fn inject_skips_are_go_branches() {
    const HTML: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 56\r\n\r\n<html><head><title>t</title></head><body>x</body></html>";
    let (reply, seen, audit) = page_exchange(false, None, HTML).await;
    assert_eq!(accept_encoding(&seen), vec!["gzip, deflate, br, zstd"]);
    assert_eq!(reply.body, PAGE.as_bytes());
    assert!(reply.field("Cache-Control").is_none());
    assert!(records(&audit, "html.injection.skipped").is_empty());

    let (reply, _, audit) = page_exchange(
        true,
        None,
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert_eq!(reply.body, b"{}");
    assert!(records(&audit, "html.injection.skipped").is_empty());

    let (reply, _, audit) = page_exchange(
        true,
        None,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 36\r\n\r\n<!--hmn-injected--><head></head>done",
    )
    .await;
    assert_eq!(reply.body, b"<!--hmn-injected--><head></head>done");
    assert!(records(&audit, "html.injection.skipped").is_empty());

    let (reply, _, audit) = page_exchange(
        true,
        None,
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nzzzz",
    )
    .await;
    assert_eq!(reply.body, b"zzzz");
    let skipped = records(&audit, "html.injection.skipped");
    assert_eq!(skipped.len(), 1);
    assert_eq!(
        (
            skipped[0].fail_reason.as_str(),
            skipped[0].enforcement_mode.as_str(),
            skipped[0].route_class.as_str(),
            skipped[0].actor.kind.as_str(),
            skipped[0].triggered_rules.clone()
        ),
        (
            "decomp_bomb_guard",
            "enforce",
            "html",
            "system",
            Some(vec!["HR-27a".to_owned()])
        )
    );
}

/// Go TestSettingsInjectMonitorLeavesHTMLUntouched at 981d25c: with the
/// overlay naming `gate.inject: monitor` the HTML is unchanged and a
/// `would inject` record in mode `monitor` is written; `off` writes none.
#[tokio::test]
async fn settings_overlay_inject_monitor_leaves_html_untouched() {
    use crate::gateway::settings::overlay::Mode as Overlay;
    const HTML: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 56\r\n\r\n<html><head><title>t</title></head><body>x</body></html>";
    let (reply, _, audit) = page_exchange(true, Some(Overlay::Monitor), HTML).await;
    assert_eq!(
        (reply.status, reply.body.as_slice()),
        (200, PAGE.as_bytes())
    );
    let skipped = records(&audit, "html.injection.skipped");
    assert_eq!(skipped.len(), 1);
    assert_eq!(
        (
            skipped[0].fail_reason.as_str(),
            skipped[0].enforcement_mode.as_str()
        ),
        ("gate.inject monitor (would inject)", "monitor")
    );
    let (reply, _, audit) = page_exchange(true, Some(Overlay::Off), HTML).await;
    assert_eq!(reply.body, PAGE.as_bytes());
    assert!(records(&audit, "html.injection.skipped").is_empty());
}

/// A laundering-header request (HR-24 CHALLENGE, see
/// `spoof_gate_monitor_strips_forged_headers_before_scoring`) on `/effect`
/// with the route's `preset`; returns the decision and its record.
fn challenged_on(preset: Option<&str>) -> (Decision, Record) {
    let audit = Audit::default();
    let mut cfg = config();
    cfg.routes[0].preset = preset.map(str::to_owned);
    let mut app_cfg = config();
    app_cfg.routes[0].preset = preset.map(str::to_owned);
    let mut app = Application::new(app_cfg, Default::default(), Box::new(audit.clone())).unwrap();
    let issued = issue(&mut app, 10_000);
    collected(&mut app, &cfg, &issued, 10_000);
    let mut req = request("POST", "/effect?exact=1", b"original bytes".to_vec());
    req.headers
        .push(("True-Client-Ip".into(), "203.0.113.9".into()));
    sign(
        &cfg,
        &mut req,
        issued["session"].as_str().unwrap(),
        issued["key"].as_str().unwrap(),
        2,
        10_000,
    );
    let decision = app.decide(&req, || Ok(10_000)).unwrap();
    (decision, records(&audit, "runtime.decision").pop().unwrap())
}

/// Owner decision #4, route presets (Go `applyVerdict` with
/// `enforcing(route)`): `balanced` (the default) and `strict` refuse a
/// CHALLENGE locally; `monitor` and `off` record it in mode `monitor` and pass
/// through to the origin. Scoring is unchanged: the verdict, score and rules
/// are the same under every preset.
#[test]
fn route_preset_monitor_and_off_pass_through_and_record_monitor() {
    let (decision, enforced) = challenged_on(None);
    assert!(matches!(decision, Decision::Local(403, _)));
    assert_eq!(
        (
            enforced.verdict.as_str(),
            enforced.enforcement_mode.as_str()
        ),
        ("CHALLENGE", "enforce")
    );
    let (decision, strict) = challenged_on(Some("strict"));
    assert!(matches!(decision, Decision::Local(403, _)));
    assert_eq!(strict.enforcement_mode, "enforce");
    for preset in ["monitor", "off"] {
        let (decision, record) = challenged_on(Some(preset));
        assert!(matches!(decision, Decision::Origin { .. }), "{preset}");
        assert_eq!(
            (
                record.verdict.as_str(),
                record.enforcement_mode.as_str(),
                record.risk_score,
                &record.triggered_rules
            ),
            (
                "CHALLENGE",
                "monitor",
                enforced.risk_score,
                &enforced.triggered_rules
            ),
            "{preset}"
        );
    }
}

/// Served presets are the routes-file vocabulary without `attested`, whose
/// attestation floor has no step-up proof source yet
/// (`plan:root/20261123121500`); readiness names each route's preset, and an
/// `off` route cannot be listed for injection (Go `off` does not inject).
#[test]
fn route_presets_are_validated_and_reported() {
    for (preset, ok) in [
        ("strict", true),
        ("balanced", true),
        ("monitor", true),
        ("off", true),
        ("attested", false),
        ("Strict", false),
        ("", false),
    ] {
        let mut cfg = config();
        cfg.routes[0].preset = Some(preset.into());
        assert_eq!(cfg.validate().is_ok(), ok, "{preset}");
    }
    let mut cfg = config();
    assert_eq!(cfg.readiness()["routes"][0]["preset"], "balanced");
    cfg.routes[0].preset = Some("monitor".into());
    assert_eq!(cfg.readiness()["routes"][0]["preset"], "monitor");

    let mut cfg = inject_config("127.0.0.1:32123".parse().unwrap(), true);
    assert!(cfg.validate().is_ok());
    cfg.routes[1].preset = Some("off".into());
    assert!(cfg.validate().is_err());
    cfg.routes[1].preset = Some("monitor".into());
    assert!(cfg.validate().is_ok());
}
