//! Strict separation between Pilot qualification runs and InteractiveBrowse desktop mode.
use humanymous_browser::{browse_urls, ui::DemoPreview};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

#[derive(Clone, Debug)]
pub struct BrowseConfig {
    pub pilot_seconds: Option<u64>,
    pub initial_url: Option<String>,
    pub core_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub renderer_label: String,
    pub preview: DemoPreview,
}

#[derive(Clone, Debug)]
pub struct PilotConfig {
    pub pilot_seconds: u64,
    pub internal_probe_requested: bool,
    pub cancel_immediately: bool,
}

#[derive(Clone, Debug)]
pub enum LaunchMode {
    Pilot(PilotConfig),
    InteractiveBrowse(Box<BrowseConfig>),
}

impl LaunchMode {
    pub fn is_browse(&self) -> bool {
        matches!(self, Self::InteractiveBrowse(_))
    }

    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_args(&args)
    }

    pub fn parse_args(args: &[String]) -> Result<Self, Box<dyn std::error::Error>> {
        let is_pilot = args.iter().any(|arg| {
            arg == "--native-internal-probe"
                || arg == "--native-cancel-before-created"
                || arg == "--native-input-fixture"
                || arg == "--native-korean-ime"
                || arg == "--native-measured-hanja"
                || arg.starts_with("--native-pilot-seconds=")
        });
        if is_pilot {
            let pilot_seconds = args
                .iter()
                .find_map(|arg| arg.strip_prefix("--native-pilot-seconds="))
                .map_or(Ok(25), str::parse::<u64>)?;
            if !(5..=180).contains(&pilot_seconds) {
                return Err("native pilot duration must be 5..180".into());
            }
            return Ok(Self::Pilot(PilotConfig {
                pilot_seconds,
                internal_probe_requested: args.iter().any(|a| a == "--native-internal-probe"),
                cancel_immediately: args.iter().any(|a| a == "--native-cancel-before-created"),
            }));
        }

        let mut pilot_seconds = None;
        let mut core_addr: SocketAddr = "127.0.0.1:8080".parse()?;
        let mut admin_addr: SocketAddr = "127.0.0.1:8445".parse()?;
        let mut initial_url = None;
        let mut renderer_arg = None;

        for arg in args {
            if let Some(val) = arg.strip_prefix("--pilot-seconds=") {
                let parsed = val.parse::<u64>()?;
                if !(1..=600).contains(&parsed) {
                    return Err("browse pilot duration must be 1..600".into());
                }
                pilot_seconds = Some(parsed);
            } else if let Some(val) = arg.strip_prefix("--demo-core=") {
                core_addr = parse_loopback("--demo-core", val)?;
            } else if let Some(val) = arg.strip_prefix("--demo-admin=") {
                admin_addr = parse_loopback("--demo-admin", val)?;
            } else if let Some(val) = arg.strip_prefix("--url=") {
                let target =
                    browse_urls::classify_user_input(val).map_err(std::io::Error::other)?;
                initial_url = Some(target.url().to_owned());
            } else if let Some(val) = arg.strip_prefix("--native-renderer=") {
                renderer_arg = Some(val.to_owned());
            }
        }

        let renderer_choice = match renderer_arg.as_deref() {
            Some(raw) => {
                crate::renderer_status::parse_renderer_choice(raw, cfg!(feature = "native-gpu"))?
            }
            None => crate::renderer_status::default_renderer_choice(cfg!(feature = "native-gpu")),
        };
        let renderer_label = renderer_label(renderer_choice);
        let preview = probe_demo_preview(core_addr, admin_addr, &renderer_label);
        Ok(Self::InteractiveBrowse(Box::new(BrowseConfig {
            pilot_seconds,
            initial_url,
            core_addr,
            admin_addr,
            renderer_label,
            preview,
        })))
    }
}

fn renderer_label(choice: meari_native::infrastructure::window::WindowRendererChoice) -> String {
    use meari_native::infrastructure::window::WindowRendererChoice;
    match choice {
        WindowRendererChoice::Auto if cfg!(feature = "native-gpu") => {
            "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)".to_owned()
        }
        WindowRendererChoice::Auto => "CPU (Auto; native-gpu feature disabled)".to_owned(),
        WindowRendererChoice::Gpu => "GPU required (VelloGpu)".to_owned(),
        WindowRendererChoice::GpuAllowSoftware => {
            "GPU with software adapter allowed (diagnostic)".to_owned()
        }
        WindowRendererChoice::Cpu => "CPU (VelloCpu)".to_owned(),
    }
}

fn parse_loopback(flag: &str, raw: &str) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    let addr: SocketAddr = raw.parse()?;
    if !addr.ip().is_loopback() {
        return Err(format!("{flag} must be a loopback address (127.0.0.1 or ::1)").into());
    }
    Ok(addr)
}

fn probe_loopback_health(addr: SocketAddr, path: &str) -> (bool, String) {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) else {
        return (false, "not listening".to_owned());
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nX-Humanymous-Protocol: humanymous.browser/0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return (false, "write failed".to_owned());
    }
    let mut buf = Vec::with_capacity(512);
    let _ = stream.take(1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or("").trim();
    if status_line.is_empty() {
        (false, "empty response".to_owned())
    } else {
        (true, status_line.to_owned())
    }
}

pub fn probe_demo_preview(
    core_addr: SocketAddr,
    admin_addr: SocketAddr,
    renderer_label: &str,
) -> DemoPreview {
    let ((core_reachable, core_status), (admin_reachable, admin_raw)) =
        std::thread::scope(|scope| {
            let core = scope.spawn(|| probe_loopback_health(core_addr, "/healthz"));
            let admin =
                scope.spawn(|| probe_loopback_health(admin_addr, "/_humanymous/admin/console"));
            (
                core.join()
                    .unwrap_or_else(|_| (false, "probe failed".to_owned())),
                admin
                    .join()
                    .unwrap_or_else(|_| (false, "probe failed".to_owned())),
            )
        });
    let admin_status = if admin_reachable && admin_raw.contains("404") {
        "Listening (fail-closed · bearer token required)".to_owned()
    } else {
        admin_raw
    };
    DemoPreview {
        core_url: format!("http://{core_addr}"),
        admin_url: format!("http://{admin_addr}"),
        core_reachable,
        admin_reachable,
        core_status,
        admin_status,
        renderer_label: renderer_label.to_owned(),
    }
}

/// Live server-side scoring receipt fetched exclusively from configured loopback demo Core.
#[derive(Clone, Debug, PartialEq)]
pub struct DemoSessionReport {
    pub verdict: Option<String>,
    pub risk_score: Option<f64>,
    pub hard_rule_fired: Option<String>,
    pub policy_version: Option<String>,
    pub client_signals: usize,
    pub network_signals: usize,
}

fn read_http_json_body(raw: &[u8]) -> Option<&[u8]> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let status_line = head.lines().next()?.trim();
    if !status_line.contains(" 200 ") {
        return None;
    }
    Some(&raw[sep + 4..])
}

/// Fetch `GET /api/report/{sid}` exclusively over loopback for an active demo session.
pub fn fetch_demo_session_report(core_addr: SocketAddr, sid: &str) -> Option<DemoSessionReport> {
    if !core_addr.ip().is_loopback()
        || sid.is_empty()
        || sid.len() > 64
        || !sid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&core_addr, Duration::from_millis(80)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let request = format!(
        "GET /api/report/{sid} HTTP/1.1\r\nHost: {core_addr}\r\nCookie: hsid={sid}\r\nX-Humanymous-Protocol: humanymous.browser/0.1\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(4096);
    let _ = stream.take(64 * 1024).read_to_end(&mut buf);
    let body = read_http_json_body(&buf)?;
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let scoring = val.get("scoring")?;
    let verdict = scoring
        .get("verdict")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let risk_score = scoring.get("riskScore").and_then(|v| v.as_f64());
    let hard_rule_fired = scoring
        .get("hardRuleFired")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let policy_version = scoring
        .get("policyVersion")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let client_signals = val
        .get("client")
        .and_then(|c| c.get("signals"))
        .and_then(|s| s.as_array())
        .map_or(0, Vec::len);
    let network_signals = val
        .get("network")
        .and_then(|n| n.get("signals"))
        .and_then(|s| s.as_array())
        .map_or(0, Vec::len);
    Some(DemoSessionReport {
        verdict,
        risk_score,
        hard_rule_fired,
        policy_version,
        client_signals,
        network_signals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_flags_always_select_locked_pilot_mode() {
        let probe =
            LaunchMode::parse_args(&["--browse".to_owned(), "--native-internal-probe".to_owned()])
                .unwrap();
        assert!(!probe.is_browse());

        let cancel =
            LaunchMode::parse_args(&["--native-cancel-before-created".to_owned()]).unwrap();
        assert!(!cancel.is_browse());

        let timed = LaunchMode::parse_args(&["--native-pilot-seconds=45".to_owned()]).unwrap();
        assert!(matches!(
            timed,
            LaunchMode::Pilot(PilotConfig {
                pilot_seconds: 45,
                ..
            })
        ));
    }

    #[test]
    fn interactive_browse_rejects_non_loopback_demo_and_unsafe_startup_urls() {
        assert!(
            LaunchMode::parse_args(&["--browse".to_owned(), "--demo-core=8.8.8.8:80".to_owned()])
                .is_err()
        );
        assert!(
            LaunchMode::parse_args(&["--browse".to_owned(), "--url=file:///C:/x".to_owned()])
                .is_err()
        );
        let ok = LaunchMode::parse_args(&["--browse".to_owned(), "--url=example.org".to_owned()])
            .unwrap();
        assert!(matches!(
            ok,
            LaunchMode::InteractiveBrowse(ref cfg)
                if cfg.initial_url.as_deref() == Some("https://example.org/")
                    && cfg.pilot_seconds.is_none()
        ));
    }

    #[test]
    fn loopback_demo_report_fetch_joins_verdict_and_rejects_foreign_ip() {
        let foreign: SocketAddr = "8.8.8.8:8080".parse().unwrap();
        assert!(fetch_demo_session_report(foreign, "deadbeef").is_none());
        assert!(fetch_demo_session_report("127.0.0.1:8080".parse().unwrap(), "bad!sid").is_none());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req);
            let body = r#"{"scoring":{"verdict":"ALLOW","riskScore":14.0,"hardRuleFired":"","policyVersion":"v1"},"client":{"signals":[1,2,3]},"network":{"signals":[1]}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).unwrap();
        });
        let report = fetch_demo_session_report(addr, "deadbeef01234567").unwrap();
        server.join().unwrap();
        assert_eq!(report.verdict.as_deref(), Some("ALLOW"));
        assert_eq!(report.risk_score, Some(14.0));
        assert_eq!(report.policy_version.as_deref(), Some("v1"));
        assert_eq!(report.client_signals, 3);
        assert_eq!(report.network_signals, 1);
    }
}
