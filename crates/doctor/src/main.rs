//! CLI entrypoint for `humanymous-doctor`.
use humanymous_doctor::{SiteObservation, evaluate};
use std::{env, fs, process};

fn usage() -> &'static str {
    "usage: humanymous-doctor [--help | --version | schema | evaluate --input PATH]"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h") | None => {
            println!("{}", usage());
            Ok(())
        }
        Some("--version") => {
            println!("humanymous-doctor {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("schema") if args.len() == 1 => {
            let sample = SiteObservation::sample_hardened();
            println!(
                "{}",
                serde_json::to_string_pretty(&sample).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("evaluate") if args.len() == 3 && args[1] == "--input" => {
            let bytes = fs::read(&args[2]).map_err(|e| format!("{}: {e}", args[2]))?;
            let obs: SiteObservation =
                serde_json::from_slice(&bytes).map_err(|e| format!("invalid observation: {e}"))?;
            let report = evaluate(&obs)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        _ => Err(usage().to_owned()),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("humanymous-doctor error: {err}");
        process::exit(1);
    }
}
