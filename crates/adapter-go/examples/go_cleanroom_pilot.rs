//! Source-bound Docker Clean-Room verifier for Go 1.24 and Go 1.26.10
//! net/http + humanymous-native-abi-export cgo consumers against real
//! humanymous-authority and humanymous-runtime Gate.
use humanymous_adapter_go::{Configuration, Deployment, Host};
use humanymous_runtime::audit::{
    keys::KeyMaterial,
    keys::custody::{Custody, Owner},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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

fn json_str_field(line: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle).unwrap() + needle.len();
    let rest = &line[start..];
    let end = rest.find('"').unwrap();
    rest[..end].to_owned()
}

fn read_line_timeout(reader: &mut BufReader<std::process::ChildStdout>) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(!line.is_empty(), "unexpected EOF waiting for child line");
    line
}

fn http_post(addr: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    let mut wire = Vec::new();
    stream.read_to_end(&mut wire).unwrap();
    let sep = wire.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    let headers = std::str::from_utf8(&wire[..sep]).unwrap();
    let status: u16 = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, wire[sep + 4..].to_vec())
}

fn http_get(addr: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut wire = Vec::new();
    stream.read_to_end(&mut wire).unwrap();
    let sep = wire.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    String::from_utf8_lossy(&wire[sep + 4..]).into_owned()
}

fn verify_toolchain(
    label: &str,
    abi_demo_bin: &Path,
    cleanroom_bin: &Path,
    abi_so: &Path,
    authority_bin: &Path,
    runtime_bin: &Path,
) {
    // 1. Run existing in-tree cgo ABI demo (adapters/native/demos/go/main.go).
    let demo_out = Command::new(abi_demo_bin).arg(abi_so).output().unwrap();
    assert!(
        demo_out.status.success(),
        "{label} abi demo failed: {}",
        String::from_utf8_lossy(&demo_out.stderr)
    );
    let demo_stdout = String::from_utf8_lossy(&demo_out.stdout);
    assert!(demo_stdout.contains("\"status\":\"passed\""));
    print!("{demo_stdout}");

    // 2. Run cleanroom cgo-abi check.
    let cgo_out = Command::new(cleanroom_bin)
        .args(["cgo-abi", abi_so.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cgo_out.status.success());
    print!("{}", String::from_utf8_lossy(&cgo_out.stdout));

    // 3. Go net/http middleware -> real humanymous-authority over UDS + fail-closed.
    let auth_dir = TempDir::new("hm-go-auth");
    let auth_sock = auth_dir.0.join("decision.sock");
    #[cfg(unix)]
    let uid = humanymous_runtime::native_security::process::current_uid();
    #[cfg(not(unix))]
    let uid = 0u32;
    let auth_cfg = format!(
        "{{\"adapter\":\"node\",\"endpoint\":\"{}\",\"peer\":{{\"kind\":\"unix\",\"uid\":{uid}}},\"scope\":{{\"installation\":\"i\",\"tenant\":\"t\",\"origin\":\"o\",\"revision\":\"r\",\"authority\":\"example.test\"}},\"routes\":[{{\"method\":\"POST\",\"path\":\"/api\",\"required\":{{\"raw_tls\":false,\"original_h2\":false,\"raw_header_order\":false,\"collector\":false,\"rit\":false}}}}],\"audit\":{{\"directory\":\"{}\",\"node_id\":\"go-cleanroom-auth\",\"hmac_key_hex\":\"{}\",\"signing_seed_hex\":\"{}\",\"allow_new\":true,\"trusted_head\":null}},\"capacity\":8,\"replay_capacity\":32,\"rate_per_second\":1000,\"timeout_ms\":2000,\"clock_skew_ms\":1000}}",
        auth_sock.display(),
        auth_dir.0.display(),
        "aa".repeat(32),
        "bb".repeat(32),
    );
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
        .write_all(auth_cfg.as_bytes())
        .unwrap();
    let mut auth_reader = BufReader::new(authority.0.stdout.take().unwrap());
    let auth_ready = read_line_timeout(&mut auth_reader);
    let cred = json_str_field(&auth_ready, "credential");

    let mut mw = ChildGuard(
        Command::new(cleanroom_bin)
            .args([
                "serve-authority-middleware",
                auth_sock.to_str().unwrap(),
                &cred,
                abi_so.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut mw_reader = BufReader::new(mw.0.stdout.take().unwrap());
    let mw_ready = read_line_timeout(&mut mw_reader);
    let mw_addr = json_str_field(&mw_ready, "listen");
    let (auth_status, auth_body) = http_post(&mw_addr, "/api", b"hello");
    assert!(
        auth_status == 403 || auth_status == 409,
        "{label} authority status={auth_status} body={}",
        String::from_utf8_lossy(&auth_body)
    );
    let mw_contacts = http_get(&mw_addr, "/_contacts");
    assert!(mw_contacts.contains("\"origin_contacts\":0"));
    drop(mw);
    drop(authority);

    // Fail-closed on missing authority socket.
    let mut mw_missing = ChildGuard(
        Command::new(cleanroom_bin)
            .args([
                "serve-authority-middleware",
                "/tmp/humanymous-missing-go/decision.sock",
                &"a".repeat(64),
                abi_so.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut mw_missing_reader = BufReader::new(mw_missing.0.stdout.take().unwrap());
    let mw_missing_ready = read_line_timeout(&mut mw_missing_reader);
    let mw_missing_addr = json_str_field(&mw_missing_ready, "listen");
    let (missing_status, _) = http_post(&mw_missing_addr, "/api", b"hello");
    assert_eq!(missing_status, 503);
    assert!(http_get(&mw_missing_addr, "/_contacts").contains("\"origin_contacts\":0"));
    drop(mw_missing);

    // 4. Go net/http origin behind real humanymous-runtime Gate (ALLOW / CHALLENGE / DENY / fail-closed).
    let mut origin = ChildGuard(
        Command::new(cleanroom_bin)
            .args(["serve-origin", abi_so.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut origin_reader = BufReader::new(origin.0.stdout.take().unwrap());
    let origin_ready = read_line_timeout(&mut origin_reader);
    let origin_addr = json_str_field(&origin_ready, "listen");

    let gate_dir = TempDir::new("hm-go-gate");
    let key_dir = TempDir::new("hm-go-keys");
    #[cfg(unix)]
    let key_owner = Owner::CurrentUser;
    #[cfg(windows)]
    let key_owner = Owner::WindowsSid(
        humanymous_runtime::native_security::process::current_identity()
            .unwrap()
            .sid()
            .into(),
    );
    let mut custody = Custody::acquire(&key_dir.0, key_owner).unwrap();
    custody
        .load_or_create(b"go-cleanroom-key", || {
            KeyMaterial::new([0xbb; 32], vec![0xaa; 32], None, None)
        })
        .unwrap();
    drop(custody);

    let gate_cfg_json = format!(
        "{{\"listen\":\"127.0.0.1:0\",\"origin\":\"{origin_addr}\",\"scope\":{{\"installation\":\"install\",\"tenant\":\"tenant\",\"origin\":\"origin\",\"revision\":\"r1\",\"authority\":\"owned.test\"}},\"routes\":[{{\"method\":\"POST\",\"path\":\"/effect\",\"required\":{{\"raw_tls\":false,\"original_h2\":false,\"raw_header_order\":true,\"collector\":false,\"rit\":true}}}}],\"audit\":{{\"directory\":\"{}\",\"node_id\":\"go-cleanroom-gate\",\"keys\":{{\"directory\":\"{}\",\"passphrase\":\"go-cleanroom-key\"}},\"allow_new\":true,\"trusted_head\":null}},\"owner\":{{\"kind\":\"unix\",\"uid\":{uid}}},\"session_capacity\":16,\"session_ttl_ms\":60000,\"timeout_ms\":5000,\"rate_per_second\":100}}",
        gate_dir.0.display(),
        key_dir.0.display(),
    );
    let mut gate = ChildGuard(
        Command::new(runtime_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    gate.0
        .stdin
        .take()
        .unwrap()
        .write_all(gate_cfg_json.as_bytes())
        .unwrap();
    let mut gate_reader = BufReader::new(gate.0.stdout.take().unwrap());
    let gate_ready = read_line_timeout(&mut gate_reader);
    let gate_addr = json_str_field(&gate_ready, "listen");

    // Validate deployment contract via humanymous-adapter-go.
    let parsed_cfg: Configuration =
        humanymous_runtime::gateway::service::read_configuration_from_stdin_or_secret(
            gate_cfg_json.as_bytes(),
            Path::new("/nonexistent"),
        )
        .unwrap();
    let deployment = Deployment::new(Host::NetHttp, parsed_cfg).unwrap();
    assert_eq!(deployment.host(), Host::NetHttp);

    let verify_out = Command::new(cleanroom_bin)
        .args(["verify-gate", &gate_addr, &origin_addr])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "{label} gate verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    print!("{}", String::from_utf8_lossy(&verify_out.stdout));
    drop(gate);
    drop(origin);

    println!(
        "{{\"schema\":\"humanymous.go-cleanroom-summary/1\",\"label\":\"{label}\",\"authority_status\":{auth_status},\"fail_closed_status\":{missing_status},\"status\":\"passed\"}}"
    );
}

fn main() {
    let abi_so = Path::new("/opt/libhumanymous_native_abi_export.so");
    let authority_bin = Path::new("/opt/humanymous-authority");
    let runtime_bin = Path::new("/opt/humanymous-runtime");
    for (label, bin_dir) in [
        ("go1.24", "/opt/go124-bin"),
        ("go1.26.10", "/opt/go126-bin"),
    ] {
        let dir = Path::new(bin_dir);
        let version = std::fs::read_to_string(dir.join("go-version.txt")).unwrap();
        print!("{version}");
        verify_toolchain(
            label,
            &dir.join("go-abi-demo"),
            &dir.join("go-cleanroom"),
            abi_so,
            authority_bin,
            runtime_bin,
        );
    }
}
