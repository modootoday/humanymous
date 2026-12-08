//! Clean-room Docker verification for Ruby 3.3 / 3.4 Magnus native gem,
//! Rack::Lint, and Sinatra::Base against real `humanymous-authority`.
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
    configuration::Configuration as AuthorityConfiguration,
    decision::{Authority, Evidence},
    transport::Listener,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "hrb-cleanroom-{}-{}",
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

    fn hex_32(bytes: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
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

fn authority_config(directory: &Directory, node: &str, keys: AuditKeys) -> Value {
    json!({
        "adapter": "ruby-rack",
        "endpoint": directory.0.join("authority.sock"),
        "peer": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "scope": {
            "installation": "cleanroom-rb",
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
            "hmac_key_hex": AuditKeys::hex_32(&keys.hmac_key),
            "signing_seed_hex": AuditKeys::hex_32(&keys.signing_seed),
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
    keys: AuditKeys,
) -> (OwnedChild, String, String) {
    let bin = env_path(
        "HUMANYMOUS_AUTHORITY_BIN",
        "/usr/local/bin/humanymous-authority",
    );
    let config = authority_config(directory, "rb-cleanroom-prod", keys);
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
        &rx.recv_timeout(Duration::from_secs(60))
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

fn spawn_ruby_server(
    directory: &Directory,
    framework: &str,
    endpoint: &str,
    credential: &str,
) -> (OwnedChild, u16) {
    let ruby_bin = env_path("HUMANYMOUS_RUBY_BIN", "/usr/local/bin/ruby");
    let host_so = env_path("HUMANYMOUS_RUBY_HOST_SO", "/out/host/humanymous_ruby.so");
    let mut cmd = OwnedChild(
        Command::new(ruby_bin)
            .args([
                "-rrack",
                "-rrack/lint",
                "-rsinatra/base",
                "-rrackup",
                "-rwebrick",
                "-rstringio",
                "-r",
            ])
            .arg(host_so)
            .args(["-e", ""])
            .env("HUMANYMOUS_HOSTED_NATIVE_PILOT", "1")
            .env("HUMANYMOUS_RUBY_SERVER_PILOT", "1")
            .env_remove("RUBYOPT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(fs::File::create(directory.0.join("ruby-stderr.log")).unwrap())
            .spawn()
            .expect("cleanroom ruby server"),
    );
    let options = json!({
        "installation": "cleanroom-rb",
        "tenant": "t",
        "origin": "o",
        "revision": "r",
        "endpoint": endpoint,
        "credential": credential,
        "server": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "routes": ["/api"],
        "timeoutMs": 1500,
        "maxBody": 1024,
        "syncInputDeadlineEnforced": true
    });
    cmd.0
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

    let stdout = cmd.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout)
            .take(65537)
            .read_line(&mut line)
            .unwrap();
        let _ = tx.send(line);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|_| {
            let err = fs::read_to_string(directory.0.join("ruby-stderr.log")).unwrap_or_default();
            panic!("ruby server readiness timeout: {err}");
        });
    reader.join().unwrap();
    if line.trim().is_empty() {
        let err = fs::read_to_string(directory.0.join("ruby-stderr.log")).unwrap_or_default();
        panic!("ruby server exited without readiness JSON: {err}");
    }
    let ready: Value = serde_json::from_str(&line).unwrap();
    let port = ready["port"].as_u64().unwrap() as u16;
    (cmd, port)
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

#[test]
#[ignore = "clean-room Docker verification for Ruby 3.3/3.4 gem packaging and clean install"]
fn gem_metadata_build_and_clean_install() {
    let ruby_bin = env_path("HUMANYMOUS_RUBY_BIN", "/usr/local/bin/ruby");
    let pkg_bin = env_path(
        "HUMANYMOUS_RUBY_PACKAGE_BIN",
        "/usr/local/bin/humanymous-adapter-ruby-package",
    );
    let prod_so = env_path("HUMANYMOUS_RUBY_PROD_SO", "/out/prod/humanymous_ruby.so");
    let packager_so = env_path(
        "HUMANYMOUS_RUBY_PACKAGER_SO",
        "/out/packager/humanymous_ruby.so",
    );
    let metadata_json = env_path(
        "HUMANYMOUS_RUBY_METADATA",
        "/source/adapters/ruby/gem-metadata.json",
    );
    let readme_md = env_path("HUMANYMOUS_RUBY_README", "/source/adapters/ruby/README.md");
    let license_file = env_path("HUMANYMOUS_LICENSE", "/source/LICENSE");

    let meta: Value = serde_json::from_slice(&fs::read(&metadata_json).unwrap()).unwrap();
    assert_eq!(meta["schema"], "humanymous.native-gem-metadata/1");
    assert_eq!(meta["name"], "humanymous-adapter-ruby");
    assert_eq!(meta["license"], "Apache-2.0");
    assert_eq!(meta["requireName"], "humanymous_ruby");

    let dir = Directory::new();
    let stage = dir.0.join("gem-stage");
    fs::create_dir_all(stage.join("lib")).unwrap();
    fs::copy(&prod_so, stage.join("lib/humanymous_ruby.so")).unwrap();
    fs::copy(&readme_md, stage.join("README.md")).unwrap();
    fs::copy(&license_file, stage.join("LICENSE")).unwrap();

    let build = Command::new(&pkg_bin)
        .arg("build")
        .arg(&ruby_bin)
        .arg(&packager_so)
        .arg(&stage)
        .arg(&metadata_json)
        .env("HUMANYMOUS_HOSTED_NATIVE_PILOT", "1")
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "gem build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let build_receipt: Value = serde_json::from_slice(&build.stdout).unwrap();
    assert_eq!(build_receipt["schema"], "humanymous.native-gem-build/1");
    assert_eq!(build_receipt["generator"], "RubyGems::Package");
    let gem_name = build_receipt["artifact"].as_str().unwrap();
    let gem_path = stage.join(gem_name);
    assert!(
        gem_path.is_file(),
        "built gem missing: {}",
        gem_path.display()
    );

    let install = Command::new(&pkg_bin)
        .arg("install-test")
        .arg(&ruby_bin)
        .arg(&gem_path)
        .env("HUMANYMOUS_HOSTED_NATIVE_PILOT", "1")
        .output()
        .unwrap();
    assert!(
        install.status.success(),
        "gem install-test failed: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    let install_receipt: Value = serde_json::from_slice(&install.stdout).unwrap();
    assert_eq!(install_receipt["schema"], "humanymous.native-gem-install/1");
    assert_eq!(install_receipt["status"], "clean-install-require-succeeded");
    assert_eq!(
        install_receipt["capabilities"]["adapter"],
        AdapterProfile::RubyRack.expected().id
    );
    assert_eq!(
        install_receipt["capabilities"]["version"],
        AdapterProfile::RubyRack.expected().version
    );
    assert_eq!(install_receipt["capabilities"]["hostPilotEnabled"], false);
    assert_eq!(install_receipt["capabilities"]["packageToolEnabled"], false);

    println!(
        "{}",
        json!({
            "group": "gem-build-clean-install",
            "artifact": gem_name,
            "sha256": build_receipt["sha256"],
            "rubygemsVersion": build_receipt["generatorVersion"],
            "adapterVersion": AdapterProfile::RubyRack.expected().version
        })
    );
}

#[test]
#[ignore = "clean-room Docker verification for Ruby 3.3/3.4 Rack and Sinatra against real authority"]
fn rack_and_sinatra_cleanroom_against_real_authority() {
    let ruby_bin = env_path("HUMANYMOUS_RUBY_BIN", "/usr/local/bin/ruby");
    let ver = Command::new(&ruby_bin).arg("-v").output().unwrap();
    assert!(ver.status.success());
    let ruby_version = String::from_utf8_lossy(&ver.stdout).trim().to_owned();

    for framework in ["rack", "sinatra"] {
        // 1. Real humanymous-authority subprocess -> CHALLENGE 409 + 0 origin effects + audit
        {
            let dir = Directory::new();
            let keys = AuditKeys::generate();
            let (authority, endpoint, credential) = start_production_authority(&dir, keys);
            let (server, port) = spawn_ruby_server(&dir, framework, &endpoint, &credential);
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
                audit_log(&dir.0, "rb-cleanroom-prod", keys, false)
                    .records()
                    .unwrap()
                    .len(),
                1
            );
            println!(
                "{}",
                json!({"group":"production-authority","ruby":ruby_version,"framework":framework,"status":"passed","auditRecords":1,"originEffects":0})
            );
        }

        // 2. Real Authority + Engine::default() + Log (ALLOW / CHALLENGE / DENY / negative routes)
        {
            let dir = Directory::new();
            let keys = AuditKeys::generate();
            let auth_val = authority_config(&dir, "rb-cleanroom-matrix", keys);
            let auth_cfg: AuthorityConfiguration =
                serde_json::from_value(auth_val.clone()).unwrap();
            auth_cfg.validate().unwrap();
            let observed = Arc::new(Mutex::new(Vec::new()));
            let log = audit_log(&dir.0, "rb-cleanroom-matrix", keys, true);
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let listener = {
                let _guard = runtime.enter();
                Listener::bind(&auth_cfg).unwrap()
            };
            let authority = Authority::new(
                auth_cfg,
                Default::default(),
                Box::new(ScenarioEvidence {
                    observed: Arc::clone(&observed),
                }),
                Box::new(log),
            )
            .unwrap();
            let credential = authority.credential().to_owned();
            let service =
                runtime.spawn(async move { listener.serve(authority, 16, 100, 2000).await });

            let (server, port) = spawn_ruby_server(
                &dir,
                framework,
                auth_val["endpoint"].as_str().unwrap(),
                &credential,
            );
            let body = [0u8, 255, 13, 10, 42];

            let allow_wire = post(
                port,
                "/api?q=1",
                &body,
                "X-Pilot-Scenario: allow\r\nX-Humanymous-Allow: forged\r\nX-Forwarded-For: 203.0.113.9\r\nX-App-Custom: kept\r\n",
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
            assert_eq!(rows[0]["spoofedPresent"], false);
            assert_eq!(rows[0]["customHeader"], "kept");

            {
                let obs = observed.lock().unwrap();
                assert_eq!(obs.len(), 3);
                for (_, headers) in obs.iter() {
                    assert!(!headers.iter().any(|[k, _]| {
                        k.eq_ignore_ascii_case("x-humanymous-allow")
                            || k.eq_ignore_ascii_case("x-forwarded-for")
                    }));
                }
            }

            drop(server);
            service.abort();
            let _ = runtime.block_on(service);
            runtime.shutdown_timeout(Duration::from_secs(2));
            let records = audit_log(&dir.0, "rb-cleanroom-matrix", keys, false)
                .records()
                .unwrap();
            assert_eq!(records.len(), 3);
            assert_eq!(records[0].verdict, "ALLOW");
            assert_eq!(records[1].verdict, "CHALLENGE");
            assert_eq!(records[2].verdict, "DENY");
            println!(
                "{}",
                json!({"group":"authority-verdict-matrix","ruby":ruby_version,"framework":framework,"verdicts":["ALLOW","CHALLENGE","DENY"],"negativeRoutes":2,"auditRecords":3,"originEffects":1})
            );
        }

        // 3. Missing authority -> fail-closed 503
        {
            let dir = Directory::new();
            let missing = dir.0.join("missing.sock");
            let (server, port) =
                spawn_ruby_server(&dir, framework, missing.to_str().unwrap(), &"a".repeat(32));
            for target in ["/api", "/unknown", "/_humanymous/admin"] {
                let wire = post(port, target, &[0, 255], "");
                assert!(wire.starts_with(b"HTTP/1.1 503"));
            }
            assert!(!dir.0.join("effects.jsonl").exists());
            drop(server);
            println!(
                "{}",
                json!({"group":"missing-authority-fail-closed","ruby":ruby_version,"framework":framework,"cases":3,"status":503,"originEffects":0})
            );
        }
    }
}
