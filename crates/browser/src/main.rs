//! Native management-window pilot; connects only to explicit loopback `humanymous demo`
//! listeners and never launches or probes external targets.
#![forbid(unsafe_code)]

use humanymous_browser::ui::{DemoPreview, document_with_preview};
use meari_native::infrastructure::window::WindowRendererChoice;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn parse_loopback(flag: &str, raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid {flag} socket address: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "{flag} must be a loopback address (127.0.0.1 or ::1)"
        ));
    }
    Ok(addr)
}

fn parse_renderer(raw: &str) -> Result<(WindowRendererChoice, &'static str), String> {
    match raw {
        "auto" => Ok((
            WindowRendererChoice::Auto,
            if cfg!(feature = "native-gpu") {
                "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)"
            } else {
                "CPU (Auto; native-gpu feature disabled)"
            },
        )),
        "gpu" => Ok((WindowRendererChoice::Gpu, "GPU required (VelloGpu)")),
        "cpu" => Ok((WindowRendererChoice::Cpu, "CPU (VelloCpu)")),
        _ => Err("invalid --renderer value (expected auto|gpu|cpu)".into()),
    }
}

fn default_renderer() -> (WindowRendererChoice, &'static str) {
    if cfg!(feature = "native-gpu") {
        (
            WindowRendererChoice::Auto,
            "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)",
        )
    } else {
        (WindowRendererChoice::Cpu, "CPU (VelloCpu)")
    }
}

fn probe_loopback_health(addr: SocketAddr, path: &str) -> (bool, String) {
    let connect_timeout = Duration::from_millis(50);
    let io_timeout = Duration::from_millis(150);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return (false, "not listening".to_owned());
    };
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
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

fn main() -> Result<(), String> {
    let mut seconds: Option<u64> = None;
    let mut core_addr: SocketAddr = "127.0.0.1:8080".parse().expect("valid loopback");
    let mut admin_addr: SocketAddr = "127.0.0.1:8445".parse().expect("valid loopback");
    let (mut renderer_choice, mut renderer_label) = default_renderer();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pilot-seconds" => {
                let value = args
                    .next()
                    .ok_or("--pilot-seconds requires a value (1..600)")?;
                let parsed = value.parse::<u64>().map_err(|_| "invalid pilot duration")?;
                if !(1..=600).contains(&parsed) {
                    return Err("pilot duration must be 1..600".into());
                }
                seconds = Some(parsed);
            }
            "--demo-core" => {
                let value = args
                    .next()
                    .ok_or("--demo-core requires a loopback socket address")?;
                core_addr = parse_loopback("--demo-core", &value)?;
            }
            "--demo-admin" => {
                let value = args
                    .next()
                    .ok_or("--demo-admin requires a loopback socket address")?;
                admin_addr = parse_loopback("--demo-admin", &value)?;
            }
            "--renderer" => {
                let value = args
                    .next()
                    .ok_or("--renderer requires a value (auto|gpu|cpu)")?;
                (renderer_choice, renderer_label) = parse_renderer(&value)?;
            }
            "--help" | "-h" => {
                println!(
                    "usage: humanymous-browser [--pilot-seconds 1..600] [--demo-core 127.0.0.1:8080] [--demo-admin 127.0.0.1:8445] [--renderer auto|gpu|cpu]"
                );
                return Ok(());
            }
            _ => {
                return Err(
                    "usage: humanymous-browser [--pilot-seconds 1..600] [--demo-core 127.0.0.1:8080] [--demo-admin 127.0.0.1:8445] [--renderer auto|gpu|cpu]"
                        .into(),
                );
            }
        }
    }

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
    let preview = DemoPreview {
        core_url: format!("http://{core_addr}"),
        admin_url: format!("http://{admin_addr}"),
        core_reachable,
        admin_reachable,
        core_status,
        admin_status,
        renderer_label: renderer_label.to_owned(),
    };
    let title = if preview.core_reachable || preview.admin_reachable {
        "humanymous research browser | local demo connected"
    } else {
        "humanymous research browser | standalone preview"
    };
    meari_native::infrastructure::window::show_with_renderer(
        document_with_preview(1100, 720, &preview)?,
        seconds,
        meari_native::application::WindowOptions {
            title: title.into(),
        },
        renderer_choice,
    )
}

#[cfg(test)]
mod tests {
    use super::{WindowRendererChoice, parse_loopback, parse_renderer, probe_loopback_health};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn loopback_address_parser_refuses_non_loopback_targets() {
        assert!(parse_loopback("--demo-core", "127.0.0.1:8080").is_ok());
        assert!(parse_loopback("--demo-admin", "[::1]:8445").is_ok());
        assert!(parse_loopback("--demo-core", "8.8.8.8:80").is_err());
        assert!(parse_loopback("--demo-core", "example.com:80").is_err());
    }

    #[test]
    fn renderer_flag_parser_accepts_auto_gpu_cpu_only() {
        assert_eq!(
            parse_renderer("auto").unwrap().0,
            WindowRendererChoice::Auto
        );
        assert_eq!(parse_renderer("gpu").unwrap().0, WindowRendererChoice::Gpu);
        assert_eq!(parse_renderer("cpu").unwrap().0, WindowRendererChoice::Cpu);
        assert!(parse_renderer("vulkan").is_err());
    }

    #[test]
    fn loopback_probe_answers_live_listener_and_refuses_unbound_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let live_addr = listener.local_addr().expect("live local addr");
        let server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 256];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let (ok, status) = probe_loopback_health(live_addr, "/healthz");
        assert!(ok);
        assert!(status.contains("200 OK"), "unexpected status: {status}");
        let _ = server.join();

        let unused_listener = TcpListener::bind("127.0.0.1:0").expect("bind unused loopback port");
        let dead_addr = unused_listener.local_addr().expect("dead local addr");
        drop(unused_listener);
        let (dead_ok, dead_status) = probe_loopback_health(dead_addr, "/healthz");
        assert!(!dead_ok);
        assert_eq!(dead_status, "not listening");
    }
}
