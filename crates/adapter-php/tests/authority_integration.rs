//! Integration tests exercising `humanymous-adapter-php` and
//! `humanymous-adapter-php-pilot` against a live local `humanymous-runtime`
//! authority listener (`ALLOW`, `CHALLENGE`, `DENY`, and fail-closed errors).
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::STANDARD};
use humanymous_adapter_framework::Configuration as AdapterConfiguration;
use humanymous_adapter_php::{PsrRequestInput, evaluate};
use humanymous_core::integrity::adapter::ValidatedRequest;
use humanymous_core::signals::report::SessionReport;
use humanymous_runtime::audit::{
    log::{Config as AuditConfig, Log},
    storage::{Wal, WalOptions},
};
use humanymous_runtime::authority::{
    Rejection,
    configuration::Configuration as AuthorityConfiguration,
    decision::{ApplicationHttp, Authority, Evidence},
    transport::Listener,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "h-php-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FrozenEvidence {
    observed_headers: Arc<std::sync::Mutex<Vec<Vec<[String; 2]>>>>,
}

impl Evidence for FrozenEvidence {
    fn report(
        &mut self,
        request: &ValidatedRequest,
        raw: bool,
    ) -> Result<SessionReport, Rejection> {
        self.observed_headers
            .lock()
            .unwrap()
            .push(request.headers().to_vec());
        let path = request.request_target().1.split('?').next().unwrap_or("");
        if path == "/production" {
            return ApplicationHttp.report(request, raw);
        }
        let fixture = match path {
            "/deny" => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/selenium-hr1.json"
            ),
            "/challenge" => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/no-client-hr10.json"
            ),
            _ => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/human-chrome-allow.json"
            ),
        };
        let value: Value = serde_json::from_str(fixture)
            .map_err(|_| Rejection::new(503, "fixture_unavailable"))?;
        serde_json::from_value(value["report"].clone())
            .map_err(|_| Rejection::new(503, "fixture_unavailable"))
    }
}

struct LiveAuthority {
    _dir: TempDir,
    adapter_config: AdapterConfiguration,
    adapter_config_json: String,
    observed_headers: Arc<std::sync::Mutex<Vec<Vec<[String; 2]>>>>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Drop for LiveAuthority {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn start_authority(client_pid: u32) -> LiveAuthority {
    let dir = TempDir::new();
    let audit_dir = dir.0.join("audit");
    fs::create_dir(&audit_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut key = [0u8; 32];
    let mut seed = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    getrandom::fill(&mut seed).unwrap();

    #[cfg(unix)]
    let (endpoint, peer) = {
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata(&dir.0).unwrap().uid();
        (
            dir.0.join("decision.sock").to_string_lossy().into_owned(),
            json!({"kind": "unix", "uid": uid}),
        )
    };
    #[cfg(windows)]
    let (endpoint, peer) = {
        let sid = humanymous_runtime::native_security::process::current_identity()
            .unwrap()
            .sid()
            .to_owned();
        (
            format!(
                r"\\.\pipe\h-php-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ),
            json!({"kind": "windows", "sid": sid, "pid": client_pid}),
        )
    };
    #[cfg(not(windows))]
    let _ = client_pid;

    let route_paths = ["/allow", "/challenge", "/deny", "/production"];
    let routes: Vec<_> = route_paths
        .iter()
        .map(|path| {
            json!({
                "method": "POST",
                "path": path,
                "required": {
                    "raw_tls": false,
                    "original_h2": false,
                    "raw_header_order": false,
                    "collector": false,
                    "rit": false
                }
            })
        })
        .collect();

    let auth_cfg: AuthorityConfiguration = serde_json::from_value(json!({
        "adapter": "php-psr",
        "endpoint": endpoint,
        "scope": {
            "installation": "php-test",
            "tenant": "t",
            "origin": "o",
            "revision": "r",
            "authority": "example.test"
        },
        "peer": peer,
        "routes": routes,
        "audit": {
            "directory": audit_dir,
            "node_id": "php-pilot",
            "hmac_key_hex": hex::encode(key),
            "signing_seed_hex": hex::encode(seed),
            "allow_new": true,
            "trusted_head": null
        },
        "capacity": 8,
        "replay_capacity": 128,
        "rate_per_second": 100,
        "timeout_ms": 1500,
        "clock_skew_ms": 1000
    }))
    .unwrap();
    auth_cfg.validate().unwrap();
    let log = Log::open(
        Wal::open(&audit_dir, WalOptions::default()).unwrap(),
        AuditConfig {
            node_id: "php-pilot".into(),
            hmac_key: key.to_vec(),
            signing_seed: seed,
            checkpoint_every: 1,
            witness: None,
        },
        None,
        true,
    )
    .unwrap();
    let listener = Listener::bind(&auth_cfg).unwrap();
    let observed_headers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let authority = Authority::new(
        auth_cfg,
        Default::default(),
        Box::new(FrozenEvidence {
            observed_headers: observed_headers.clone(),
        }),
        Box::new(log),
    )
    .unwrap();
    let credential = authority.credential().to_owned();
    let task = tokio::spawn(listener.serve(authority, 8, 100, 1500));

    let adapter_config_json = json!({
        "installation": "php-test",
        "tenant": "t",
        "origin": "o",
        "revision": "r",
        "endpoint": endpoint,
        "credential": credential,
        "server": peer,
        "routes": route_paths,
        "timeoutMs": 1500,
        "maxBody": 64
    })
    .to_string();
    let adapter_config = AdapterConfiguration::parse(&adapter_config_json).unwrap();
    LiveAuthority {
        _dir: dir,
        adapter_config,
        adapter_config_json,
        observed_headers,
        task,
    }
}

fn make_request(target: &str, body: &[u8]) -> PsrRequestInput {
    PsrRequestInput {
        method: "POST".into(),
        target: target.into(),
        authority: "example.test".into(),
        headers: vec![
            ["Host".into(), "example.test".into()],
            ["Content-Length".into(), body.len().to_string()],
            ["X-Humanymous-Allow".into(), "forged".into()],
            ["X-Forwarded-For".into(), "203.0.113.9".into()],
            ["X-App-Custom".into(), "kept".into()],
        ],
        body_base64: STANDARD.encode(body),
        content_length: Some(body.len().to_string()),
        aborted: false,
        upgrade: false,
    }
}

#[tokio::test]
async fn live_authority_enforces_allow_challenge_deny_and_strips_forged_headers() {
    let live = start_authority(std::process::id());
    let origin_calls = AtomicUsize::new(0);

    let allow = evaluate(
        &live.adapter_config,
        &make_request("/allow?ok=1", &[0, 255]),
    )
    .await;
    assert_eq!(allow.verdict, "ALLOW");
    assert_eq!(allow.status, 200);
    assert!(allow.allow_origin);
    if allow.allow_origin {
        origin_calls.fetch_add(1, Ordering::AcqRel);
    }

    let challenge = evaluate(&live.adapter_config, &make_request("/challenge", b"hi")).await;
    assert_eq!(challenge.verdict, "CHALLENGE");
    assert_eq!(challenge.status, 409);
    assert!(!challenge.allow_origin);

    let deny = evaluate(&live.adapter_config, &make_request("/deny", b"hi")).await;
    assert_eq!(deny.verdict, "DENY");
    assert_eq!(deny.status, 403);
    assert!(!deny.allow_origin);

    let prod = evaluate(&live.adapter_config, &make_request("/production", b"hi")).await;
    assert!(!prod.allow_origin);
    assert_ne!(prod.verdict, "ALLOW");

    assert_eq!(origin_calls.load(Ordering::Acquire), 1);

    {
        let recorded = live.observed_headers.lock().unwrap();
        assert_eq!(recorded.len(), 4);
        for headers in recorded.iter() {
            assert!(
                !headers
                    .iter()
                    .any(|[name, _]| name.eq_ignore_ascii_case("x-humanymous-allow")
                        || name.eq_ignore_ascii_case("x-forwarded-for"))
            );
            assert!(
                headers
                    .iter()
                    .any(|[name, val]| name == "X-App-Custom" && val == "kept")
            );
        }
    }

    // Wrong authority credential must fail closed without touching origin.
    let mut bad_cfg_val: Value = serde_json::from_str(&live.adapter_config_json).unwrap();
    bad_cfg_val["credential"] = json!("b".repeat(32));
    let bad_cfg = AdapterConfiguration::parse(&bad_cfg_val.to_string()).unwrap();
    let bad_auth = evaluate(&bad_cfg, &make_request("/allow", b"hi")).await;
    assert!(!bad_auth.allow_origin);
    assert_eq!(bad_auth.verdict, "ERROR");
    assert_eq!(bad_auth.status, 503);
}

#[test]
fn pilot_binary_capabilities_and_fail_closed_when_authority_missing() {
    let bin = env!("CARGO_BIN_EXE_humanymous-adapter-php-pilot");

    let caps_out = Command::new(bin).arg("capabilities").output().unwrap();
    assert!(caps_out.status.success());
    let caps: Value = serde_json::from_slice(&caps_out.stdout).unwrap();
    assert_eq!(caps["adapter"], "humanymous.php");
    assert_eq!(caps["profile"], "php-psr");
    assert_eq!(caps["rawTls"], false);

    let missing_endpoint = if cfg!(windows) {
        r"\\.\pipe\humanymous-php-missing-authority"
    } else {
        "/tmp/humanymous-php-missing-authority.sock"
    };
    let bundle = json!({
        "config": {
            "installation": "php-test",
            "tenant": "t",
            "origin": "o",
            "revision": "r",
            "endpoint": missing_endpoint,
            "credential": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "server": {"kind": "unix", "uid": 0},
            "routes": ["/api"],
            "timeoutMs": 200,
            "maxBody": 64
        },
        "request": {
            "method": "POST",
            "target": "/api",
            "authority": "example.test",
            "headers": [["Host", "example.test"], ["Content-Length", "2"]],
            "bodyBase64": STANDARD.encode(b"ok"),
            "contentLength": "2"
        }
    });

    let mut child = Command::new(bin)
        .args(["evaluate", "--stdin-bundle"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&bundle).unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let decision: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(decision["verdict"], "ERROR");
    assert_eq!(decision["allowOrigin"], false);
    assert_eq!(decision["status"], 503);
}
