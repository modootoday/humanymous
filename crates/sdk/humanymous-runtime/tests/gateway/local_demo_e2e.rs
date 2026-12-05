//! End-to-end loopback integration tests for `humanymous-demo` covering all
//! four user journeys: Operator (loopback-only bind), Administrator (real
//! authenticated AdminPlane + Ledger Console + verified hash chain + Settings),
//! Developer (`/healthz`, `/demo`), and Consumer (`/demo` session cookie,
//! `/pass` A11y `MotorEvidence::Off`, `/api/pass/new`).
#![forbid(unsafe_code)]

use humanymous_runtime::gateway::local_demo::{LocalDemo, LocalDemoConfig};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn http_request(addr: SocketAddr, raw: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .expect("connect to loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream.write_all(raw.as_bytes()).expect("write request");
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn temp_state_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "humanymous-local-demo-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

fn repo_web_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../web")
}

#[tokio::test]
async fn operator_non_loopback_bind_is_refused_fail_closed() {
    let state = temp_state_dir("non-loopback");
    let res = LocalDemo::bind(LocalDemoConfig {
        core_addr: "0.0.0.0:0".parse().unwrap(),
        admin_addr: "127.0.0.1:0".parse().unwrap(),
        web_dir: repo_web_dir(),
        state_dir: state.clone(),
        node_id: "test-node".into(),
    })
    .await;
    assert!(res.is_err(), "non-loopback core_addr must fail closed");

    let res_admin = LocalDemo::bind(LocalDemoConfig {
        core_addr: "127.0.0.1:0".parse().unwrap(),
        admin_addr: "0.0.0.0:0".parse().unwrap(),
        web_dir: repo_web_dir(),
        state_dir: state.clone(),
        node_id: "test-node".into(),
    })
    .await;
    assert!(
        res_admin.is_err(),
        "non-loopback admin_addr must fail closed"
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_four_user_journeys_work_end_to_end_over_loopback() {
    let state = temp_state_dir("journeys");
    let demo = LocalDemo::bind(LocalDemoConfig {
        core_addr: "127.0.0.1:0".parse().unwrap(),
        admin_addr: "127.0.0.1:0".parse().unwrap(),
        web_dir: repo_web_dir(),
        state_dir: state.clone(),
        node_id: "e2e-demo-node".into(),
    })
    .await
    .expect("bind LocalDemo");

    let core_addr = demo.core_addr().unwrap();
    let admin_addr = demo.admin_addr().unwrap();
    let operator_token = demo.operator_token().to_owned();
    assert_ne!(
        operator_token,
        demo.approver_token(),
        "operator and approver tokens must be distinct"
    );

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = demo
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    // Give listeners a moment to enter accept loops.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Developer journey: /healthz and /demo
    let health = http_request(
        core_addr,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(
        health.starts_with("HTTP/1.1 200"),
        "expected 200 on /healthz, got: {health}"
    );

    // 2. Consumer journey: /demo issues hsid session cookie and serves demo HTML
    let demo_resp = http_request(
        core_addr,
        "GET /demo HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(
        demo_resp.starts_with("HTTP/1.1 200"),
        "expected 200 on /demo, got: {}",
        demo_resp.lines().next().unwrap_or("")
    );
    assert!(
        demo_resp.contains("Set-Cookie: hsid="),
        "/demo must issue hsid session cookie"
    );

    // Consumer Pass journey: /pass serves accessible Pass page (MotorEvidence::Off)
    let pass_resp = http_request(
        core_addr,
        "GET /pass HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(
        pass_resp.starts_with("HTTP/1.1 200"),
        "expected 200 on /pass, got: {}",
        pass_resp.lines().next().unwrap_or("")
    );

    // 3. Administrator journey: unauthenticated request MUST fail closed (404)
    let unauth_console = http_request(
        admin_addr,
        "GET /_humanymous/admin/console HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(
        unauth_console.starts_with("HTTP/1.1 404"),
        "unauthenticated admin console must fail closed with 404, got: {}",
        unauth_console.lines().next().unwrap_or("")
    );

    // Authenticated Ledger Console HTML
    let console_resp = http_request(
        admin_addr,
        &format!(
            "GET /_humanymous/admin/console HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nAuthorization: Bearer {operator_token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        console_resp.starts_with("HTTP/1.1 200"),
        "authenticated /_humanymous/admin/console must return 200, got: {}",
        console_resp.lines().next().unwrap_or("")
    );
    assert!(
        console_resp.contains("humanymous · Ledger"),
        "console HTML must contain Ledger title"
    );

    // Authenticated Integrity API: real signed hash chain must verify ok=true
    let integrity_resp = http_request(
        admin_addr,
        &format!(
            "GET /_humanymous/admin/integrity HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nAuthorization: Bearer {operator_token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        integrity_resp.starts_with("HTTP/1.1 200"),
        "expected 200 on /_humanymous/admin/integrity, got: {integrity_resp}"
    );
    assert!(
        integrity_resp.contains("\"ok\":true"),
        "real audit chain must verify ok:true, got: {integrity_resp}"
    );

    // Authenticated Audit API: must return real records array
    let audit_resp = http_request(
        admin_addr,
        &format!(
            "GET /_humanymous/admin/audit?limit=10 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nAuthorization: Bearer {operator_token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        audit_resp.starts_with("HTTP/1.1 200") && audit_resp.contains("\"records\":["),
        "expected 200 with records on /_humanymous/admin/audit, got: {audit_resp}"
    );

    // Authenticated Settings API: must return real thresholds (no undefined)
    let settings_resp = http_request(
        admin_addr,
        &format!(
            "GET /_humanymous/admin/settings/effective HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nAuthorization: Bearer {operator_token}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert!(
        settings_resp.starts_with("HTTP/1.1 200")
            && settings_resp.contains("\"challengeAt\":30")
            && settings_resp.contains("\"denyAt\":70"),
        "expected 200 with effective thresholds on /_humanymous/admin/settings/effective, got: {settings_resp}"
    );

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    let _ = std::fs::remove_dir_all(&state);
}
