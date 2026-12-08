//! Clean-room Docker verification for Python 3.12 / 3.13 PyO3 wheel,
//! Waitress (WSGI), and Uvicorn (ASGI) against real `humanymous-authority`.
#![cfg(all(feature = "host-pilot", unix))]
#![forbid(unsafe_code)]

#[path = "../../adapter-node/tests/support/http.rs"]
mod http;

use humanymous_core::integrity::adapter::{AdapterProfile, ValidatedRequest};
use humanymous_core::signals::report::SessionReport;
use humanymous_runtime::audit::{
    log::{Config as AuditConfig, Log},
    storage::{Wal, WalOptions},
};
use humanymous_runtime::authority::{
    Rejection,
    configuration::Configuration,
    decision::{Authority, Evidence},
    transport::Listener,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "hpy-cleanroom-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ScenarioEvidence {
    observed: Arc<Mutex<Vec<(String, Vec<[String; 2]>)>>>,
}

impl Evidence for ScenarioEvidence {
    fn report(&mut self, request: &ValidatedRequest, _: bool) -> Result<SessionReport, Rejection> {
        let scenario = request
            .headers()
            .iter()
            .find(|[name, _]| name.eq_ignore_ascii_case("x-pilot-scenario"))
            .map(|[_, value]| value.as_str())
            .unwrap_or("allow")
            .to_owned();
        self.observed
            .lock()
            .unwrap()
            .push((scenario.clone(), request.headers().to_vec()));
        let fixture = match scenario.as_str() {
            "deny" => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/selenium-hr1.json"
            ),
            "challenge" => include_str!(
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

#[derive(Clone, Copy)]
struct AuditKeys {
    hmac_key: [u8; 32],
    signing_seed: [u8; 32],
}

impl AuditKeys {
    fn random_32() -> [u8; 32] {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            let word = RandomState::new().build_hasher().finish().to_le_bytes();
            chunk.copy_from_slice(&word);
        }
        out
    }

    fn generate() -> Self {
        Self {
            hmac_key: Self::random_32(),
            signing_seed: Self::random_32(),
        }
    }
}

fn audit_log(directory: &Path, node_id: &str, keys: AuditKeys, create: bool) -> Log {
    Log::open(
        Wal::open(directory, WalOptions::default()).unwrap(),
        AuditConfig {
            node_id: node_id.into(),
            hmac_key: keys.hmac_key.to_vec(),
            signing_seed: keys.signing_seed,
            checkpoint_every: 1,
            witness: None,
        },
        None,
        create,
    )
    .unwrap()
}

fn env_path(var: &str, default: &str) -> PathBuf {
    let path = std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default));
    assert!(
        path.is_absolute() && path.is_file(),
        "required binary/file missing at {}",
        path.display()
    );
    path
}

fn authority_config(directory: &Directory, node: &str, profile: &str, keys: AuditKeys) -> Value {
    json!({
        "adapter": profile,
        "endpoint": directory.0.join("authority.sock"),
        "peer": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "scope": {
            "installation": "cleanroom-py",
            "tenant": "t",
            "origin": "o",
            "revision": "r",
            "authority": "example.test"
        },
        "routes": [{
            "method": "POST",
            "path": "/api",
            "required": {
                "raw_tls": false,
                "original_h2": false,
                "raw_header_order": false,
                "collector": false,
                "rit": false
            }
        }],
        "audit": {
            "directory": directory.0,
            "node_id": node,
            "hmac_key_hex": hex::encode(keys.hmac_key),
            "signing_seed_hex": hex::encode(keys.signing_seed),
            "allow_new": true,
            "trusted_head": null
        },
        "capacity": 16,
        "replay_capacity": 64,
        "rate_per_second": 100,
        "timeout_ms": 2000,
        "clock_skew_ms": 1000
    })
}

fn start_production_authority(
    directory: &Directory,
    profile: &str,
    keys: AuditKeys,
) -> (OwnedChild, String, String) {
    let bin = env_path(
        "HUMANYMOUS_AUTHORITY_BIN",
        "/usr/local/bin/humanymous-authority",
    );
    let config = authority_config(directory, "py-cleanroom-prod", profile, keys);
    let mut child = OwnedChild(
        Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(directory.0.join("authority-stderr.log")).unwrap())
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&config).unwrap())
        .unwrap();
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout)
            .take(65537)
            .read_line(&mut line)
            .unwrap();
        let _ = tx.send(line);
    });
    let ready: Value = serde_json::from_str(
        &rx.recv_timeout(Duration::from_secs(15))
            .expect("production humanymous-authority readiness deadline"),
    )
    .unwrap();
    reader.join().unwrap();
    (
        child,
        config["endpoint"].as_str().unwrap().to_owned(),
        ready["credential"].as_str().unwrap().to_owned(),
    )
}

struct FixtureAuthority {
    endpoint: String,
    credential: String,
    keys: AuditKeys,
    observed: Arc<Mutex<Vec<(String, Vec<[String; 2]>)>>>,
    runtime: tokio::runtime::Runtime,
    service: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl FixtureAuthority {
    fn start(directory: &Directory, node: &str, profile: &str) -> Self {
        let keys = AuditKeys::generate();
        let value = authority_config(directory, node, profile, keys);
        let config: Configuration = serde_json::from_value(value.clone()).unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let audit = audit_log(&directory.0, node, keys, true);
        let authority = Authority::new(
            config,
            Default::default(),
            Box::new(ScenarioEvidence {
                observed: Arc::clone(&observed),
            }),
            Box::new(audit),
        )
        .unwrap();
        let credential = authority.credential().to_owned();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let config: Configuration = serde_json::from_value(value.clone()).unwrap();
        let listener = {
            let _guard = runtime.enter();
            Listener::bind(&config).unwrap()
        };
        let service = runtime.spawn(async move { listener.serve(authority, 16, 100, 2000).await });
        Self {
            endpoint: value["endpoint"].as_str().unwrap().to_owned(),
            credential,
            keys,
            observed,
            runtime,
            service,
        }
    }

    fn finish(
        self,
        directory: &Directory,
        node: &str,
    ) -> Vec<humanymous_runtime::audit::record::Record> {
        self.service.abort();
        let _ = self.runtime.block_on(self.service);
        self.runtime.shutdown_timeout(Duration::from_secs(2));
        audit_log(&directory.0, node, self.keys, false)
            .records()
            .unwrap()
    }
}

fn spawn_server(
    directory: &Directory,
    asgi: bool,
    framework: &str,
    endpoint: &str,
    credential: &str,
) -> (OwnedChild, u16) {
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let port_arg = format!("--port={port}");
    let args: Vec<&str> = if asgi {
        vec![
            "--host=127.0.0.1",
            &port_arg,
            "--factory",
            "--workers=1",
            "--interface=asgi3",
            "--loop=asyncio",
            "--http=h11",
            "--ws=none",
            "--no-proxy-headers",
            "--no-access-log",
            "--limit-concurrency=8",
            "--timeout-graceful-shutdown=2",
            if framework == "django" {
                "--lifespan=off"
            } else {
                "--lifespan=on"
            },
            "humanymous_python:pilot_asgi",
        ]
    } else {
        vec![
            "--host=127.0.0.1",
            &port_arg,
            "--channel-request-lookahead=1",
            "--channel-timeout=2",
            "--cleanup-interval=1",
            "--max-request-body-size=2048",
            "--call",
            "humanymous_python:pilot_wsgi",
        ]
    };
    let bin = if asgi {
        env_path("HUMANYMOUS_UVICORN", "/opt/pilot-venv/bin/uvicorn")
    } else {
        env_path(
            "HUMANYMOUS_WAITRESS_SERVE",
            "/opt/pilot-venv/bin/waitress-serve",
        )
    };
    let mut cmd = Command::new(bin);
    if asgi {
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("UVICORN_") {
                cmd.env_remove(name);
            }
        }
        cmd.env_remove("WEB_CONCURRENCY");
    }
    if let Some(module_dir) = std::env::var_os("HUMANYMOUS_PYTHON_MODULE_DIR") {
        cmd.env("PYTHONPATH", module_dir);
    }
    let mut child = OwnedChild(
        cmd.args(args)
            .env("PYTHONNOUSERSITE", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("HUMANYMOUS_HOSTED_NATIVE_PILOT", "1")
            .env_remove("PYTHONSTARTUP")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(fs::File::create(directory.0.join("server-stderr.log")).unwrap())
            .spawn()
            .expect("cleanroom server process"),
    );
    let options = json!({
        "installation": "cleanroom-py",
        "tenant": "t",
        "origin": "o",
        "revision": "r",
        "endpoint": endpoint,
        "credential": credential,
        "server": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "routes": ["/api"],
        "timeoutMs": 1500,
        "maxBody": 1024,
        "syncInputDeadlineEnforced": !asgi
    });
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(
            &serde_json::to_vec(&json!({
                "framework": framework,
                "configuration": options.to_string(),
                "effect_file": directory.0.join("effects.jsonl")
            }))
            .unwrap(),
        )
        .unwrap();
    let started = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            let stderr =
                fs::read_to_string(directory.0.join("server-stderr.log")).unwrap_or_default();
            panic!("server exited early ({status}): {stderr}");
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "server readiness timeout: {}",
            fs::read_to_string(directory.0.join("server-stderr.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (child, port)
}

fn post(port: u16, target: &str, body: &[u8], extra_headers: &str) -> Vec<u8> {
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        socket,
        "POST {target} HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    socket.write_all(body).unwrap();
    http::receive(&mut socket).unwrap()
}

fn run_server_matrix(asgi: bool, frameworks: &[&str]) {
    let profile = if asgi { "python-asgi" } else { "python-wsgi" };
    let expected_mode = if asgi {
        "asgi-normalized"
    } else {
        "wsgi-normalized"
    };
    let _ = expected_mode;

    for &framework in frameworks {
        // 1. Real humanymous-authority binary (ApplicationHttp -> CHALLENGE 409)
        {
            let dir = Directory::new();
            let keys = AuditKeys::generate();
            let (authority, endpoint, credential) = start_production_authority(&dir, profile, keys);
            let (server, port) = spawn_server(&dir, asgi, framework, &endpoint, &credential);
            let wire = post(port, "/api", &[0, 255, 42], "");
            assert!(
                wire.starts_with(b"HTTP/1.1 409") || wire.starts_with(b"HTTP/1.1 403"),
                "expected 409/403 from production authority, got {}",
                String::from_utf8_lossy(&wire)
            );
            assert!(
                !dir.0.join("effects.jsonl").exists(),
                "non-ALLOW reached origin"
            );
            drop(server);
            drop(authority);
            assert_eq!(
                audit_log(&dir.0, "py-cleanroom-prod", keys, false)
                    .records()
                    .unwrap()
                    .len(),
                1
            );
            println!(
                "{}",
                json!({"group":"production-authority","asgi":asgi,"framework":framework,"status":"passed","auditRecords":1,"originEffects":0})
            );
        }

        // 2. Real Authority + Engine::default() + Log (ALLOW / CHALLENGE / DENY / negative routes)
        {
            let dir = Directory::new();
            let engine = FixtureAuthority::start(&dir, "py-cleanroom-matrix", profile);
            let (server, port) =
                spawn_server(&dir, asgi, framework, &engine.endpoint, &engine.credential);
            let body = [0, 255, 13, 10, 42];

            let allow_wire = post(
                port,
                "/api?q=1",
                &body,
                "X-Pilot-Scenario: allow\r\nX-Humanymous-Allow: forged\r\nX-Forwarded-For: 203.0.113.9\r\n",
            );
            assert!(
                allow_wire.starts_with(b"HTTP/1.1 201"),
                "expected 201 ALLOW, got {}",
                String::from_utf8_lossy(&allow_wire)
            );
            assert_eq!(http::body(&allow_wire), body);
            let split = allow_wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap();
            let head = std::str::from_utf8(&allow_wire[..split])
                .unwrap()
                .to_ascii_lowercase();
            assert_eq!(
                head.lines()
                    .filter(|l| l.starts_with("set-cookie:"))
                    .count(),
                2
            );

            let challenge_wire = post(port, "/api", &body, "X-Pilot-Scenario: challenge\r\n");
            assert!(challenge_wire.starts_with(b"HTTP/1.1 409"));

            let deny_wire = post(port, "/api", &body, "X-Pilot-Scenario: deny\r\n");
            assert!(deny_wire.starts_with(b"HTTP/1.1 403"));

            for target in ["/unknown", "/_humanymous/admin"] {
                let rej = post(port, target, &body, "");
                assert!(rej.starts_with(b"HTTP/1.1 503"));
            }

            let effects = fs::read_to_string(dir.0.join("effects.jsonl")).unwrap();
            let rows: Vec<Value> = effects
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["bodyLength"], body.len());
            assert_eq!(rows[0]["bodySha256"], hex::encode(Sha256::digest(body)));

            {
                let obs = engine.observed.lock().unwrap();
                assert_eq!(obs.len(), 3);
                for (_, headers) in obs.iter() {
                    assert!(
                        !headers.iter().any(|[k, _]| {
                            k.eq_ignore_ascii_case("x-humanymous-allow")
                                || k.eq_ignore_ascii_case("x-forwarded-for")
                        }),
                        "spoofed internal header leaked to authority"
                    );
                }
            }

            drop(server);
            let records = engine.finish(&dir, "py-cleanroom-matrix");
            assert_eq!(records.len(), 3);
            assert_eq!(records[0].verdict, "ALLOW");
            assert_eq!(records[1].verdict, "CHALLENGE");
            assert_eq!(records[2].verdict, "DENY");
            println!(
                "{}",
                json!({"group":"authority-verdict-matrix","asgi":asgi,"framework":framework,"verdicts":["ALLOW","CHALLENGE","DENY"],"negativeRoutes":2,"auditRecords":3,"originEffects":1})
            );
        }

        // 3. Missing authority -> fail-closed 503
        {
            let dir = Directory::new();
            let missing = dir.0.join("missing.sock");
            let (server, port) = spawn_server(
                &dir,
                asgi,
                framework,
                missing.to_str().unwrap(),
                &"a".repeat(32),
            );
            for target in ["/api", "/unknown", "/_humanymous/admin"] {
                let wire = post(port, target, &[0, 255], "");
                assert!(wire.starts_with(b"HTTP/1.1 503"));
            }
            assert!(!dir.0.join("effects.jsonl").exists());
            drop(server);
            println!(
                "{}",
                json!({"group":"missing-authority-fail-closed","asgi":asgi,"framework":framework,"cases":3,"status":503,"originEffects":0})
            );
        }
    }
}

fn find_single_file(dir: &Path, suffix: &str) -> PathBuf {
    let mut matches: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(suffix))
        })
        .collect();
    matches.sort();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one {suffix} in {}, found {}",
        dir.display(),
        matches.len()
    );
    matches.remove(0)
}

#[test]
#[ignore = "clean-room Docker verification for PyO3 wheel, Waitress WSGI, and Uvicorn ASGI"]
fn production_wheel_and_sdist_metadata_and_clean_install() {
    let wheels_dir = std::env::var_os("HUMANYMOUS_PYTHON_WHEELS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/out/wheels"));
    let wheel = find_single_file(&wheels_dir, ".whl");
    let sdist = find_single_file(&wheels_dir, ".tar.gz");
    assert!(fs::metadata(&sdist).unwrap().len() > 0);

    let pkg_bin = env_path(
        "HUMANYMOUS_PYTHON_PACKAGE_BIN",
        "/usr/local/bin/humanymous-adapter-python-package",
    );
    let python_bin = env_path("HUMANYMOUS_PYTHON_BIN", "/opt/pilot-venv/bin/python3");

    let inspect = Command::new(&pkg_bin)
        .arg("inspect")
        .arg(&wheel)
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "wheel inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let receipt: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(receipt["schema"], "humanymous.python-wheel-inspection/1");

    let install = Command::new(&pkg_bin)
        .arg("install-test")
        .arg(&wheel)
        .arg(&python_bin)
        .env("HUMANYMOUS_HOSTED_NATIVE_PILOT", "1")
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "wheel install-test failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&install.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let install_receipt = lines
        .iter()
        .find(|v| v["schema"] == "humanymous.python-wheel-install/1")
        .expect("clean install receipt missing");
    assert_eq!(install_receipt["status"], "clean-install-import-succeeded");
    assert_eq!(install_receipt["native_api"], json!(["Wsgi", "Asgi"]));

    // Verify AdapterProfile runtime compatibility.
    assert_eq!(
        AdapterProfile::PythonWsgi.expected().id,
        "humanymous.python"
    );
    assert_eq!(
        AdapterProfile::PythonWsgi.expected().version,
        "0.1.0-experimental.1"
    );
    assert_eq!(
        AdapterProfile::PythonAsgi.expected().version,
        "0.1.0-experimental.1"
    );
    println!(
        "{}",
        json!({
            "group": "wheel-sdist-clean-install",
            "wheel": wheel.file_name().unwrap().to_string_lossy(),
            "wheelSha256": receipt["wheel_sha256"],
            "sdist": sdist.file_name().unwrap().to_string_lossy(),
            "interpreter": install_receipt["interpreter"],
            "adapterVersion": AdapterProfile::PythonWsgi.expected().version
        })
    );
}

#[test]
#[ignore = "clean-room Docker verification for PyO3 wheel, Waitress WSGI, and Uvicorn ASGI"]
fn waitress_wsgi_cleanroom_against_real_authority() {
    run_server_matrix(false, &["flask", "django"]);
}

#[test]
#[ignore = "clean-room Docker verification for PyO3 wheel, Waitress WSGI, and Uvicorn ASGI"]
fn uvicorn_asgi_cleanroom_against_real_authority() {
    run_server_matrix(true, &["starlette", "fastapi"]);
}
