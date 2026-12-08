//! Source-bound Docker Clean-Room pilot runner for .NET 8 LTS and .NET 10.0.403 (JIT + NativeAOT).
//! Exercises real Humanymous.HostPilot, libhumanymous_adapter_dotnet_export.so,
//! libhumanymous_native_abi_export.so, humanymous-authority, and real Authority engine.
use humanymous_runtime::{
    audit::{
        log::{Config as AuditConfig, Log},
        storage::{Wal, WalOptions},
    },
    authority::{
        configuration::Configuration,
        decision::{Authority, Evidence},
        transport::Listener,
    },
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct VerdictEvidence;
impl Evidence for VerdictEvidence {
    fn report(
        &mut self,
        request: &humanymous_core::integrity::adapter::ValidatedRequest,
        _: bool,
    ) -> Result<
        humanymous_core::signals::report::SessionReport,
        humanymous_runtime::authority::Rejection,
    > {
        let path = request.request_target().1.split('?').next().unwrap_or("");
        let text = match path {
            "/deny" => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/bot-webdriver-cdp-hr9.json"
            ),
            "/challenge" => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/go-http-client.json"
            ),
            _ => include_str!(
                "../../sdk/humanymous-core/tests/scoring/fixtures/frozen/human-chrome-allow.json"
            ),
        };
        let fixture: Value = serde_json::from_str(text).unwrap();
        Ok(serde_json::from_value(fixture["report"].clone()).unwrap())
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{now}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_json_line(reader: &mut BufReader<std::process::ChildStdout>) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(!line.is_empty(), "unexpected EOF waiting for JSON line");
    serde_json::from_str(&line).unwrap()
}

fn read_kind_line(reader: &mut BufReader<std::process::ChildStdout>, expected_kind: &str) -> Value {
    loop {
        let value = read_json_line(reader);
        if value["kind"] == expected_kind {
            return value;
        }
    }
}

fn spawn_host_command(pilot: &Path, dotnet_root: Option<&Path>) -> Command {
    let mut cmd = if pilot.extension().is_some_and(|ext| ext == "dll") {
        let muxer = dotnet_root
            .expect("DOTNET_ROOT required for FDD dll")
            .join("dotnet");
        let mut c = Command::new(muxer);
        c.arg(pilot);
        c
    } else {
        Command::new(pilot)
    };
    if let Some(root) = dotnet_root {
        cmd.env("DOTNET_ROOT", root);
    }
    cmd.env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
        .env("DOTNET_EnableWriteXorExecute", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn decode_chunked(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let Some(end) = wire.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&wire[..end]).unwrap().trim();
        let hex_part = size_line.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(hex_part, 16).unwrap();
        wire = &wire[end + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&wire[..size]);
        wire = &wire[size + 2..];
    }
    out
}

fn http_exchange(port: u16, method: &str, path: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nContent-Length: {}\r\nAuthorization: Bearer application-fixture\r\nX-Forwarded-For: forged\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    let mut wire = Vec::new();
    stream.read_to_end(&mut wire).unwrap();
    let sep = wire.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&wire[..sep]).into_owned();
    let status: u16 = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let raw_body = &wire[sep + 4..];
    let decoded = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    (status, headers, decoded)
}

fn peer_identity() -> (Value, Value) {
    #[cfg(unix)]
    {
        let uid = humanymous_runtime::native_security::process::current_uid();
        (
            json!({"kind":"unix","uid":uid}),
            json!({"kind":"unix","uid":uid}),
        )
    }
    #[cfg(windows)]
    {
        let sid = humanymous_runtime::native_security::process::current_identity()
            .unwrap()
            .sid()
            .to_owned();
        let pid = std::process::id();
        (
            json!({"kind":"windows","sid":sid,"pid":pid}),
            json!({"kind":"windows","sid":sid,"pid":pid}),
        )
    }
}

fn route_specs() -> Vec<Value> {
    [
        "/api",
        "/head",
        "/no-content",
        "/not-modified",
        "/stream",
        "/challenge",
        "/deny",
    ]
    .into_iter()
    .flat_map(|path| {
        ["POST", "HEAD"].into_iter().map(move |method| {
            json!({
                "method": method,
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
    })
    .collect()
}

fn host_config(endpoint: &str, credential: &str, server: &Value) -> Value {
    json!({
        "installation": "i",
        "tenant": "t",
        "origin": "o",
        "revision": "r",
        "endpoint": endpoint,
        "credential": credential,
        "server": server,
        "routes": ["/api", "/head", "/no-content", "/not-modified", "/stream", "/challenge", "/deny"],
        "timeoutMs": 2000,
        "maxBody": 1024
    })
}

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

fn verify_target(
    label: &str,
    pilot: &Path,
    dotnet_root: Option<&Path>,
    expect_aot: bool,
    authority_bin: &Path,
) {
    assert!(
        pilot.is_file(),
        "missing pilot artifact: {}",
        pilot.display()
    );
    // 1. Generic native ABI probe (pointer-free roundtrip + negative ownership).
    let mut probe_cmd = spawn_host_command(pilot, dotnet_root);
    let mut probe_child = probe_cmd.spawn().unwrap();
    probe_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"generic_probe\":true,\"generic_probe_only\":true}\n")
        .unwrap();
    let probe_out = probe_child.wait_with_output().unwrap();
    assert!(
        probe_out.status.success(),
        "{label} generic probe failed: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_text = String::from_utf8_lossy(&probe_out.stdout);
    assert!(
        probe_text.contains("\"kind\":\"generic-native-abi\"")
            && probe_text.contains("\"passed\":1"),
        "{label} generic probe receipt missing: {probe_text}"
    );

    // 2. Production ApplicationHttp via real humanymous-authority binary.
    let prod_dir = TempDir::new("hm-dotnet-prod");
    let prod_sock = prod_dir.0.join("auth.sock");
    let (peer, server) = peer_identity();
    let prod_key = random_32();
    let prod_seed = random_32();
    let auth_cfg = json!({
        "adapter": "aspnetcore",
        "endpoint": prod_sock.to_string_lossy(),
        "peer": peer,
        "scope": {"installation": "i", "tenant": "t", "origin": "o", "revision": "r", "authority": "example.test"},
        "routes": route_specs(),
        "audit": {
            "directory": prod_dir.0,
            "node_id": "dotnet-cleanroom-prod",
            "hmac_key_hex": hex_32(&prod_key),
            "signing_seed_hex": hex_32(&prod_seed),
            "allow_new": true,
            "trusted_head": null
        },
        "capacity": 8,
        "replay_capacity": 64,
        "rate_per_second": 1000,
        "timeout_ms": 2000,
        "clock_skew_ms": 1000
    });
    let mut authority = ChildGuard(
        Command::new(authority_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    authority
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&auth_cfg).unwrap())
        .unwrap();
    let mut auth_reader = BufReader::new(authority.0.stdout.take().unwrap());
    let auth_ready = read_json_line(&mut auth_reader);
    let prod_cred = auth_ready["credential"].as_str().unwrap();

    let mut host = ChildGuard(spawn_host_command(pilot, dotnet_root).spawn().unwrap());
    let mut host_in = host.0.stdin.take().unwrap();
    let mut host_out = BufReader::new(host.0.stdout.take().unwrap());
    let starting = read_json_line(&mut host_out);
    assert_eq!(starting["kind"], "starting");
    let startup = json!({"generic_probe": false, "configuration": host_config(&prod_sock.to_string_lossy(), prod_cred, &server)});
    writeln!(host_in, "{startup}").unwrap();
    host_in.flush().unwrap();
    let ready = read_json_line(&mut host_out);
    assert_eq!(ready["kind"], "ready");
    assert_eq!(ready["dynamic_code"], !expect_aot);
    let runtime_desc = ready["runtime"].as_str().unwrap().to_owned();
    let port: u16 = ready["address"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (prod_status, _, _) = http_exchange(port, "POST", "/api", b"hello");
    assert!(prod_status == 403 || prod_status == 503);
    writeln!(host_in, "{{\"operation\":\"counters\"}}").unwrap();
    host_in.flush().unwrap();
    let counters = read_json_line(&mut host_out);
    assert_eq!(counters["contacts"], 0);
    writeln!(host_in, "{{\"operation\":\"stop\"}}").unwrap();
    host_in.flush().unwrap();
    let stopped = read_json_line(&mut host_out);
    assert_eq!(stopped["kind"], "stopped");
    assert!(host.0.wait().unwrap().success());
    drop(authority);

    // 3. Real Authority engine with frozen ALLOW / CHALLENGE / DENY fixtures.
    let synth_dir = TempDir::new("hm-dotnet-synth");
    let synth_sock = synth_dir.0.join("synth.sock");
    let synth_key = random_32();
    let synth_seed = random_32();
    let synth_cfg_val = json!({
        "adapter": "aspnetcore",
        "endpoint": synth_sock.to_string_lossy(),
        "peer": peer,
        "scope": {"installation": "i", "tenant": "t", "origin": "o", "revision": "r", "authority": "example.test"},
        "routes": route_specs(),
        "audit": {
            "directory": synth_dir.0,
            "node_id": "dotnet-cleanroom-synth",
            "hmac_key_hex": hex_32(&synth_key),
            "signing_seed_hex": hex_32(&synth_seed),
            "allow_new": true,
            "trusted_head": null
        },
        "capacity": 8,
        "replay_capacity": 64,
        "rate_per_second": 1000,
        "timeout_ms": 2000,
        "clock_skew_ms": 1000
    });
    let synth_cfg: Configuration = serde_json::from_value(synth_cfg_val.clone()).unwrap();
    let log = Log::open(
        Wal::open(&synth_dir.0, WalOptions::default()).unwrap(),
        AuditConfig {
            node_id: "dotnet-cleanroom-synth".into(),
            hmac_key: synth_key.to_vec(),
            signing_seed: synth_seed,
            checkpoint_every: 1,
            witness: None,
        },
        None,
        true,
    )
    .unwrap();
    let authority = Authority::new(
        synth_cfg,
        Default::default(),
        Box::new(VerdictEvidence),
        Box::new(log),
    )
    .unwrap();
    let synth_cred = authority.credential().to_owned();
    let synth_cfg: Configuration = serde_json::from_value(synth_cfg_val).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = {
        let _guard = rt.enter();
        Listener::bind(&synth_cfg).unwrap()
    };
    let service = rt.spawn(listener.serve(authority, 8, 1000, 2000));

    let mut host = ChildGuard(spawn_host_command(pilot, dotnet_root).spawn().unwrap());
    let mut host_in = host.0.stdin.take().unwrap();
    let mut host_out = BufReader::new(host.0.stdout.take().unwrap());
    let _ = read_json_line(&mut host_out);
    let startup = json!({"generic_probe": false, "configuration": host_config(&synth_sock.to_string_lossy(), &synth_cred, &server)});
    writeln!(host_in, "{startup}").unwrap();
    host_in.flush().unwrap();
    let ready = read_json_line(&mut host_out);
    let port: u16 = ready["address"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let binary = [0u8, 255, 128, 13, 10, 42];
    let (status, headers, body) = http_exchange(port, "POST", "/api?q=1", &binary);
    assert_eq!(status, 200);
    assert_eq!(body, binary);
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("x-pilot-forwarded: absent")
    );
    assert_eq!(
        headers.to_ascii_lowercase().matches("set-cookie:").count(),
        2
    );

    let (challenge_status, _, _) = http_exchange(port, "POST", "/challenge", &binary);
    assert_eq!(challenge_status, 503);
    let (deny_status, _, _) = http_exchange(port, "POST", "/deny", &binary);
    assert_eq!(deny_status, 403);
    let (head_status, _, head_body) = http_exchange(port, "HEAD", "/head", b"");
    assert_eq!(head_status, 200);
    assert!(head_body.is_empty());
    let (no_content_status, _, _) = http_exchange(port, "POST", "/no-content", b"");
    assert_eq!(no_content_status, 204);
    let (not_mod_status, _, _) = http_exchange(port, "POST", "/not-modified", b"");
    assert_eq!(not_mod_status, 304);
    let (stream_status, _, stream_body) = http_exchange(port, "POST", "/stream", b"");
    assert_eq!(stream_status, 200);
    assert_eq!(stream_body, [1u8, 2]);

    writeln!(host_in, "{{\"operation\":\"counters\"}}").unwrap();
    host_in.flush().unwrap();
    let counters = read_kind_line(&mut host_out, "counters");
    assert_eq!(counters["contacts"], 5);
    assert_eq!(counters["native_resources"], 0);
    writeln!(host_in, "{{\"operation\":\"stop\"}}").unwrap();
    host_in.flush().unwrap();
    let stopped = read_kind_line(&mut host_out, "stopped");
    assert_eq!(stopped["contacts"], 5);
    assert!(host.0.wait().unwrap().success());
    service.abort();
    rt.shutdown_timeout(Duration::from_secs(2));

    let wal = Log::open(
        Wal::open(&synth_dir.0, WalOptions::default()).unwrap(),
        AuditConfig {
            node_id: "dotnet-cleanroom-synth".into(),
            hmac_key: synth_key.to_vec(),
            signing_seed: synth_seed,
            checkpoint_every: 1,
            witness: None,
        },
        None,
        false,
    )
    .unwrap();
    assert_eq!(wal.records().unwrap().len(), 7);

    // 4. Fail-closed on missing authority socket.
    let mut host = ChildGuard(spawn_host_command(pilot, dotnet_root).spawn().unwrap());
    let mut host_in = host.0.stdin.take().unwrap();
    let mut host_out = BufReader::new(host.0.stdout.take().unwrap());
    let _ = read_json_line(&mut host_out);
    let missing = json!({"generic_probe": false, "configuration": host_config("/tmp/humanymous-missing-dotnet/decision.sock", &"a".repeat(64), &server)});
    writeln!(host_in, "{missing}").unwrap();
    host_in.flush().unwrap();
    let ready = read_json_line(&mut host_out);
    let port: u16 = ready["address"]
        .as_str()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let (fail_status, _, _) = http_exchange(port, "POST", "/api", b"x");
    assert_eq!(fail_status, 503);
    writeln!(host_in, "{{\"operation\":\"counters\"}}").unwrap();
    host_in.flush().unwrap();
    assert_eq!(read_json_line(&mut host_out)["contacts"], 0);
    writeln!(host_in, "{{\"operation\":\"stop\"}}").unwrap();
    host_in.flush().unwrap();
    assert!(host.0.wait().unwrap().success());

    println!(
        "{}",
        json!({
            "schema": "humanymous.dotnet-cleanroom/1",
            "label": label,
            "runtime": runtime_desc,
            "dynamic_code": !expect_aot,
            "generic_abi": "passed",
            "authority_production_status": prod_status,
            "allow": 200,
            "challenge": challenge_status,
            "deny": deny_status,
            "fail_closed": fail_status,
            "origin_contacts": 5,
            "audit_records": 7,
            "status": "passed"
        })
    );
}

fn sdk_version(dotnet: &Path) -> String {
    let out = Command::new(dotnet)
        .arg("--version")
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn main() {
    let authority_bin = PathBuf::from(
        std::env::var_os("HUMANYMOUS_AUTHORITY_BIN")
            .unwrap_or_else(|| "/opt/humanymous-authority".into()),
    );
    let dotnet8_sdk = sdk_version(Path::new("/opt/dotnet8/dotnet"));
    let dotnet10_sdk = sdk_version(Path::new("/opt/dotnet10/dotnet"));
    println!(
        "{}",
        json!({
            "schema": "humanymous.dotnet-sdks/1",
            "dotnet8_sdk": dotnet8_sdk,
            "dotnet10_sdk": dotnet10_sdk
        })
    );
    verify_target(
        "net8.0-jit",
        Path::new("/opt/net8-jit/Humanymous.HostPilot.dll"),
        Some(Path::new("/opt/dotnet8")),
        false,
        &authority_bin,
    );
    verify_target(
        "net10.0-jit",
        Path::new("/opt/net10-jit/Humanymous.HostPilot.dll"),
        Some(Path::new("/opt/dotnet10")),
        false,
        &authority_bin,
    );
    verify_target(
        "net10.0-aot",
        Path::new("/opt/net10-aot/Humanymous.HostPilot"),
        None,
        true,
        &authority_bin,
    );
}
