//! Local CLI bridge for the experimental PHP PSR-7/PSR-15 adapter.
//!
//! Reads supervisor-provisioned configuration from a private file or stdin
//! bundle (never argv) and returns one fail-closed JSON verdict on stdout.
#![forbid(unsafe_code)]

use humanymous_adapter_php::{DecisionOutcome, capabilities, evaluate_json};
use serde::Deserialize;
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

const MAX_STDIN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StdinBundle {
    config: serde_json::Value,
    request: serde_json::Value,
}

fn read_bounded_stdin() -> Result<String, &'static str> {
    let mut buf = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "stdin_read_failed")?;
    if buf.len() as u64 > MAX_STDIN_BYTES {
        return Err("stdin_too_large");
    }
    String::from_utf8(buf).map_err(|_| "stdin_not_utf8")
}

fn read_private_config(path: &Path) -> Result<String, &'static str> {
    let meta = fs::symlink_metadata(path).map_err(|_| "config_missing")?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Err("config_refused");
    }
    fs::read_to_string(path).map_err(|_| "config_read_failed")
}

fn print_outcome(outcome: &DecisionOutcome) -> i32 {
    let json = serde_json::to_string(outcome).unwrap_or_else(|_| {
        r#"{"verdict":"ERROR","status":503,"allowOrigin":false,"reason":"encode_error"}"#.into()
    });
    println!("{json}");
    if outcome.verdict == "ERROR" { 2 } else { 0 }
}

fn fail_outcome(status: u16, reason: &str) -> DecisionOutcome {
    DecisionOutcome {
        verdict: "ERROR".into(),
        status,
        allow_origin: false,
        reason: reason.into(),
    }
}

async fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "capabilities" => match serde_json::to_string_pretty(&capabilities()) {
            Ok(text) => {
                println!("{text}");
                0
            }
            Err(_) => print_outcome(&fail_outcome(503, "capabilities_encode_error")),
        },
        [cmd, flag, path] if cmd == "evaluate" && flag == "--config" => {
            let Ok(config_json) = read_private_config(Path::new(path)) else {
                return print_outcome(&fail_outcome(503, "config_unavailable"));
            };
            let Ok(request_json) = read_bounded_stdin() else {
                return print_outcome(&fail_outcome(400, "invalid_request"));
            };
            let outcome = evaluate_json(&config_json, &request_json).await;
            print_outcome(&outcome)
        }
        [cmd, flag] if cmd == "evaluate" && flag == "--stdin-bundle" => {
            let Ok(raw) = read_bounded_stdin() else {
                return print_outcome(&fail_outcome(400, "invalid_bundle"));
            };
            let Ok(bundle) = serde_json::from_str::<StdinBundle>(&raw) else {
                return print_outcome(&fail_outcome(400, "invalid_bundle"));
            };
            let outcome =
                evaluate_json(&bundle.config.to_string(), &bundle.request.to_string()).await;
            print_outcome(&outcome)
        }
        _ => {
            eprintln!(
                "usage: humanymous-adapter-php-pilot capabilities | evaluate --config <path> | evaluate --stdin-bundle"
            );
            print_outcome(&fail_outcome(400, "invalid_cli_arguments"))
        }
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime unavailable");
    std::process::exit(runtime.block_on(run()));
}
