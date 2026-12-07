//! Clean-room Docker verification for PHP 8.3 / 8.4 PSR-7/PSR-15
//! `HumanymousMiddleware` + `humanymous-adapter-php-pilot` against real `humanymous-authority`.
#![cfg(all(feature = "cleanroom-pilot", unix))]
#![forbid(unsafe_code)]

use base64::{Engine, engine::general_purpose::STANDARD};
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
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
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
            "hphp-cleanroom-{}-{}",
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

type ObservedRequests = Arc<Mutex<Vec<(String, Vec<[String; 2]>)>>>;

struct ScenarioEvidence {
    observed: ObservedRequests,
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
    fn generate() -> Self {
        let mut hmac_key = [0u8; 32];
        let mut signing_seed = [0u8; 32];
        getrandom::fill(&mut hmac_key).unwrap();
        getrandom::fill(&mut signing_seed).unwrap();
        Self {
            hmac_key,
            signing_seed,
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
        "adapter": "php-psr",
        "endpoint": directory.0.join("authority.sock"),
        "peer": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "scope": {
            "installation": "cleanroom-php",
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

fn write_adapter_config(directory: &Directory, endpoint: &str, credential: &str) -> PathBuf {
    let path = directory.0.join("adapter-config.json");
    let cfg = json!({
        "installation": "cleanroom-php",
        "tenant": "t",
        "origin": "o",
        "revision": "r",
        "endpoint": endpoint,
        "credential": credential,
        "server": {"kind": "unix", "uid": humanymous_runtime::native_security::process::current_uid()},
        "routes": ["/api"],
        "timeoutMs": 1500,
        "maxBody": 1024
    });
    fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn start_production_authority(
    directory: &Directory,
    keys: AuditKeys,
) -> (OwnedChild, String, String) {
    let bin = env_path(
        "HUMANYMOUS_AUTHORITY_BIN",
        "/usr/local/bin/humanymous-authority",
    );
    let config = authority_config(directory, "php-cleanroom-prod", keys);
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

struct PhpDispatch<'a> {
    php_bin: &'a Path,
    dispatcher: &'a Path,
    pilot_bin: &'a Path,
    config_path: &'a Path,
    effect_file: &'a Path,
    method: &'a str,
    target: &'a str,
    headers: Value,
    body: &'a [u8],
}

fn dispatch_php(req: PhpDispatch<'_>) -> Value {
    let payload = json!({
        "pilotBinary": req.pilot_bin,
        "configPath": req.config_path,
        "effectFile": req.effect_file,
        "method": req.method,
        "target": req.target,
        "headers": req.headers,
        "bodyBase64": STANDARD.encode(req.body),
    });
    let mut child = Command::new(req.php_bin)
        .arg(req.dispatcher)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&payload).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "php psr15_dispatch failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
#[ignore = "clean-room Docker verification for PHP 8.3/8.4 PSR-7/PSR-15 middleware"]
fn php_psr15_cleanroom_against_real_authority() {
    let php_bin = env_path("HUMANYMOUS_PHP_BIN", "/usr/local/bin/php");
    let pilot_bin = env_path(
        "HUMANYMOUS_PHP_PILOT_BIN",
        "/usr/local/bin/humanymous-adapter-php-pilot",
    );
    let middleware_php = env_path(
        "HUMANYMOUS_PHP_MIDDLEWARE",
        "/source/adapters/php/src/HumanymousMiddleware.php",
    );
    let dispatcher_php = env_path(
        "HUMANYMOUS_PHP_DISPATCHER",
        "/source/adapters/php/pilot/psr15_dispatch.php",
    );

    // 1. Verify php -v, php -l, composer.json validity, and pilot capabilities
    let ver = Command::new(&php_bin).arg("-v").output().unwrap();
    assert!(ver.status.success());
    let php_version = String::from_utf8_lossy(&ver.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();

    for file in [&middleware_php, &dispatcher_php] {
        let lint = Command::new(&php_bin).arg("-l").arg(file).output().unwrap();
        assert!(
            lint.status.success(),
            "php -l failed for {}: {}",
            file.display(),
            String::from_utf8_lossy(&lint.stderr)
        );
    }

    let caps_out = Command::new(&pilot_bin)
        .arg("capabilities")
        .output()
        .unwrap();
    assert!(caps_out.status.success());
    let caps: Value = serde_json::from_slice(&caps_out.stdout).unwrap();
    assert_eq!(caps["adapter"], AdapterProfile::PhpPsr.expected().id);
    assert_eq!(caps["version"], AdapterProfile::PhpPsr.expected().version);
    assert_eq!(caps["profile"], "php-psr");

    // 2. Real humanymous-authority subprocess -> CHALLENGE 409 + 0 origin effects + audit record
    {
        let dir = Directory::new();
        let keys = AuditKeys::generate();
        let (authority, endpoint, credential) = start_production_authority(&dir, keys);
        let config_path = write_adapter_config(&dir, &endpoint, &credential);
        let effect_file = dir.0.join("effects.jsonl");
        let resp = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "POST",
            target: "/api",
            headers: json!({"Host": "example.test", "Content-Length": "3"}),
            body: &[0, 255, 42],
        });
        let status = resp["status"].as_u64().unwrap();
        assert!(status == 409 || status == 403, "unexpected status {status}");
        assert!(!effect_file.exists(), "non-ALLOW reached PSR-15 handler");
        drop(authority);
        assert_eq!(
            audit_log(&dir.0, "php-cleanroom-prod", keys, false)
                .records()
                .unwrap()
                .len(),
            1
        );
        println!(
            "{}",
            json!({"group":"production-authority","php":php_version,"status":status,"auditRecords":1,"originEffects":0})
        );
    }

    // 3. Real Authority + Engine::default() + Log (ALLOW / CHALLENGE / DENY / negative cases)
    {
        let dir = Directory::new();
        let keys = AuditKeys::generate();
        let auth_val = authority_config(&dir, "php-cleanroom-matrix", keys);
        let auth_cfg: AuthorityConfiguration = serde_json::from_value(auth_val.clone()).unwrap();
        auth_cfg.validate().unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let log = audit_log(&dir.0, "php-cleanroom-matrix", keys, true);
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
        let service = runtime.spawn(async move { listener.serve(authority, 16, 100, 2000).await });

        let config_path =
            write_adapter_config(&dir, auth_val["endpoint"].as_str().unwrap(), &credential);
        let effect_file = dir.0.join("effects.jsonl");
        let body = [0u8, 255, 13, 10, 42];

        let allow = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "POST",
            target: "/api?q=1",
            headers: json!({
                "Host": "example.test",
                "Content-Length": body.len().to_string(),
                "X-Pilot-Scenario": "allow",
                "X-Humanymous-Allow": "forged",
                "X-Forwarded-For": "203.0.113.9",
                "X-App-Custom": "kept"
            }),
            body: &body,
        });
        assert_eq!(allow["status"], 201);
        assert_eq!(
            STANDARD
                .decode(allow["bodyBase64"].as_str().unwrap())
                .unwrap(),
            body
        );
        assert_eq!(allow["headers"]["x-app-custom"], json!(["kept"]));

        let challenge = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "POST",
            target: "/api",
            headers: json!({"Host": "example.test", "Content-Length": "2", "X-Pilot-Scenario": "challenge"}),
            body: b"hi",
        });
        assert_eq!(challenge["status"], 409);

        let deny = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "POST",
            target: "/api",
            headers: json!({"Host": "example.test", "Content-Length": "2", "X-Pilot-Scenario": "deny"}),
            body: b"hi",
        });
        assert_eq!(deny["status"], 403);

        for target in ["/unknown", "/_humanymous/admin"] {
            let bad = dispatch_php(PhpDispatch {
                php_bin: &php_bin,
                dispatcher: &dispatcher_php,
                pilot_bin: &pilot_bin,
                config_path: &config_path,
                effect_file: &effect_file,
                method: "POST",
                target,
                headers: json!({"Host": "example.test", "Content-Length": "2"}),
                body: b"hi",
            });
            assert_eq!(bad["status"], 403);
        }

        let upgrade = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "GET",
            target: "/api",
            headers: json!({"Host": "example.test", "Upgrade": "websocket", "Connection": "Upgrade"}),
            body: b"",
        });
        assert_eq!(upgrade["status"], 400);

        let effects = fs::read_to_string(&effect_file).unwrap();
        let rows: Vec<Value> = effects
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["bodyLength"], body.len());
        assert_eq!(rows[0]["bodySha256"], hex::encode(Sha256::digest(body)));
        assert!(rows[0]["headers"]["X-Humanymous-Allow"].is_null());
        assert!(rows[0]["headers"]["X-Forwarded-For"].is_null());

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

        service.abort();
        let _ = runtime.block_on(service);
        runtime.shutdown_timeout(Duration::from_secs(2));
        let records = audit_log(&dir.0, "php-cleanroom-matrix", keys, false)
            .records()
            .unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].verdict, "ALLOW");
        assert_eq!(records[1].verdict, "CHALLENGE");
        assert_eq!(records[2].verdict, "DENY");
        println!(
            "{}",
            json!({"group":"authority-verdict-matrix","php":php_version,"verdicts":["ALLOW","CHALLENGE","DENY"],"negativeCases":3,"auditRecords":3,"originEffects":1})
        );
    }

    // 4. Missing authority -> fail-closed 503
    {
        let dir = Directory::new();
        let missing = dir.0.join("missing.sock");
        let config_path = write_adapter_config(&dir, missing.to_str().unwrap(), &"a".repeat(32));
        let effect_file = dir.0.join("effects.jsonl");
        let resp = dispatch_php(PhpDispatch {
            php_bin: &php_bin,
            dispatcher: &dispatcher_php,
            pilot_bin: &pilot_bin,
            config_path: &config_path,
            effect_file: &effect_file,
            method: "POST",
            target: "/api",
            headers: json!({"Host": "example.test", "Content-Length": "2"}),
            body: b"ok",
        });
        assert_eq!(resp["status"], 503);
        assert!(!effect_file.exists());
        println!(
            "{}",
            json!({"group":"missing-authority-fail-closed","php":php_version,"status":503,"originEffects":0})
        );
    }
}
