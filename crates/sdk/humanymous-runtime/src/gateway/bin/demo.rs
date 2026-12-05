//! Local loopback-only `humanymous-demo` launcher serving Core (`/demo`,
//! `/pass`, `/api/*`, `/static/*`) and the real authenticated `AdminPlane`
//! (`/__hmn/admin/console` and `/__hmn/admin/*`).
#![forbid(unsafe_code)]

use humanymous_runtime::gateway::local_demo::{LocalDemo, LocalDemoConfig};
use std::net::SocketAddr;
use std::path::PathBuf;

fn parse_args() -> Result<(LocalDemoConfig, bool), String> {
    let mut core_addr: SocketAddr = "127.0.0.1:8080".parse().map_err(|e| format!("{e}"))?;
    let mut admin_addr: SocketAddr = "127.0.0.1:8445".parse().map_err(|e| format!("{e}"))?;
    let mut web_dir = PathBuf::from("web");
    let mut state_dir =
        std::env::temp_dir().join(format!("humanymous-demo-{}", std::process::id()));
    let mut node_id = "local-demo-1".to_owned();
    let mut print_dev_tokens = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--core-addr" => {
                let v = args
                    .next()
                    .ok_or("--core-addr requires a loopback socket address")?;
                core_addr = v.parse().map_err(|e| format!("invalid --core-addr: {e}"))?;
            }
            "--admin-addr" => {
                let v = args
                    .next()
                    .ok_or("--admin-addr requires a loopback socket address")?;
                admin_addr = v
                    .parse()
                    .map_err(|e| format!("invalid --admin-addr: {e}"))?;
            }
            "--web-dir" => {
                web_dir = PathBuf::from(args.next().ok_or("--web-dir requires a path")?);
            }
            "--state-dir" => {
                state_dir = PathBuf::from(args.next().ok_or("--state-dir requires a path")?);
            }
            "--node-id" => {
                node_id = args.next().ok_or("--node-id requires a value")?;
            }
            "--print-dev-tokens" => {
                print_dev_tokens = true;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: humanymous-demo [--core-addr 127.0.0.1:8080] [--admin-addr 127.0.0.1:8445] [--web-dir web] [--state-dir PATH] [--node-id ID] [--print-dev-tokens]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok((
        LocalDemoConfig {
            core_addr,
            admin_addr,
            web_dir,
            state_dir,
            node_id,
        },
        print_dev_tokens,
    ))
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let (config, print_dev_tokens) = match parse_args() {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    let demo = match LocalDemo::bind(config).await {
        Ok(d) => d,
        Err(err) => {
            eprintln!("humanymous-demo refused startup: {err}");
            std::process::exit(1);
        }
    };
    let readiness = match demo.readiness() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("humanymous-demo readiness unavailable: {err}");
            std::process::exit(1);
        }
    };
    if let Ok(json) = serde_json::to_string(&readiness) {
        println!("{json}");
    }
    if print_dev_tokens {
        eprintln!("operator_token={}", demo.operator_token());
        eprintln!("approver_token={}", demo.approver_token());
    }
    if let Err(err) = demo.serve(std::future::pending::<()>()).await {
        eprintln!("humanymous-demo stopped with error: {err}");
        std::process::exit(1);
    }
}
