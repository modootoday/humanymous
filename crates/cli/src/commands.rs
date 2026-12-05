//! Composition and strict argument handling for explicitly activated service commands.
use humanymous_cli::{
    release::{SignedRelease, parse_trust_key},
    service::{self, ServicePlan},
};
use std::{collections::BTreeMap, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn posture(arguments: Vec<String>) -> Result<()> {
    use humanymous_cli::posture::{SiteObservation, evaluate};
    let mut args = arguments.into_iter();
    match args.next().as_deref() {
        Some("schema") if args.next().is_none() => {
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": "humanymous.doctor.v1",
                    "usage": "humanymous posture evaluate --input <observation.json>",
                    "allowed_scopes": ["local_loopback", "owned_staging", "authorized_production"],
                    "required_fields": ["target_url", "scope", "observed_at_unix_s"]
                })
            );
            Ok(())
        }
        Some("evaluate") => {
            let mut input_path: Option<String> = None;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--input" if input_path.is_none() => {
                        input_path = Some(args.next().ok_or("--input requires a file path")?);
                    }
                    _ => return Err(format!("unknown or duplicate posture option: {flag}").into()),
                }
            }
            let path = input_path.ok_or("--input <path> is required")?;
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {path}: {e}"))?;
            let obs: SiteObservation = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid SiteObservation JSON: {e}"))?;
            let report = evaluate(&obs).map_err(|e| format!("evaluation failed: {e}"))?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Some("--help" | "-h") => {
            println!(
                "humanymous posture — Defense-only website automation-protection posture diagnostic\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous posture schema\n\
                 \x20 humanymous posture evaluate --input <observation.json>"
            );
            Ok(())
        }
        _ => Err("usage: humanymous posture schema | evaluate --input <observation.json>".into()),
    }
}

pub(super) fn init(arguments: Vec<String>) -> Result<()> {
    use humanymous_cli::native_init::{
        arguments::{self, Command},
        manifest, storage,
    };
    if matches!(arguments.first().map(String::as_str), Some("--help" | "-h")) {
        println!(
            "humanymous init --framework electron|tauri|winit|dotnet|qt|flutter\n\
             \x20 [--target TRIPLE] [--runtime-version VERSION]\n\
             \x20 [--workspace ABSOLUTE_LOCAL_DIRECTORY] [--output humanymous-native.json]\n\
             \x20 [--dry-run | --write]\n\
             Default: stdout dry-run, no filesystem access. --write creates one new manifest on Windows."
        );
        return Ok(());
    }
    let mut forwarded = Vec::with_capacity(arguments.len() + 1);
    forwarded.push("init".to_owned());
    forwarded.extend(arguments);
    match arguments::parse(forwarded).map_err(|e| -> Box<dyn std::error::Error> { e.into() })? {
        Command::Help => {
            println!(
                "humanymous init --framework electron|tauri|winit|dotnet|qt|flutter\n\
                 \x20 [--target TRIPLE] [--runtime-version VERSION]\n\
                 \x20 [--workspace ABSOLUTE_LOCAL_DIRECTORY] [--output humanymous-native.json]\n\
                 \x20 [--dry-run | --write]"
            );
        }
        Command::Version => println!("humanymous {}", env!("CARGO_PKG_VERSION")),
        Command::Init(init) => {
            let destination = init.workspace.as_ref().map(|root| root.join(&init.output));
            let publication = if init.write {
                eprintln!(
                    "manifest destination: {}",
                    destination
                        .as_ref()
                        .ok_or("explicit workspace required")?
                        .display()
                );
                Some(storage::publish(&init)?)
            } else {
                None
            };
            let report = serde_json::json!({
                "operation": if init.write { "manifest_written" } else { "dry_run" },
                "output": init.output,
                "destination": destination,
                "manifest": manifest::build(&init),
                "publication": publication
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
            if publication
                .as_ref()
                .is_some_and(|receipt| !receipt.cleanup_complete)
            {
                return Err("manifest written but staging cleanup incomplete".into());
            }
        }
    }
    Ok(())
}

#[cfg(feature = "runtime-service")]
pub(super) fn demo(arguments: Vec<String>) -> Result<()> {
    use humanymous_runtime::gateway::local_demo::{LocalDemo, LocalDemoConfig};
    use std::net::SocketAddr;
    use std::path::PathBuf;

    let mut core_addr: SocketAddr = "127.0.0.1:8080".parse()?;
    let mut admin_addr: SocketAddr = "127.0.0.1:8445".parse()?;
    let mut web_dir = PathBuf::from("web");
    let mut state_dir =
        std::env::temp_dir().join(format!("humanymous-demo-{}", std::process::id()));
    let mut node_id = "local-demo-1".to_owned();
    let mut print_dev_tokens = false;

    let mut args = arguments.into_iter();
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
                println!(
                    "usage: humanymous demo [--core-addr 127.0.0.1:8080] [--admin-addr 127.0.0.1:8445] [--web-dir web] [--state-dir PATH] [--node-id ID] [--print-dev-tokens]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown demo argument: {other}").into()),
        }
    }

    let config = LocalDemoConfig {
        core_addr,
        admin_addr,
        web_dir,
        state_dir,
        node_id,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let demo = LocalDemo::bind(config)
            .await
            .map_err(|e| format!("humanymous demo refused startup: {e}"))?;
        let readiness = demo
            .readiness()
            .map_err(|e| format!("humanymous demo readiness unavailable: {e}"))?;
        println!("{}", serde_json::to_string(&readiness)?);
        if print_dev_tokens {
            eprintln!("operator_token={}", demo.operator_token());
            eprintln!("approver_token={}", demo.approver_token());
        }
        demo.serve(std::future::pending::<()>())
            .await
            .map_err(|e| format!("humanymous demo stopped with error: {e}"))?;
        Ok(())
    })
}

#[cfg(feature = "runtime-service")]
pub(super) fn runtime_host(arguments: Vec<String>) -> Result<()> {
    let mut arguments = arguments.into_iter();
    let (mut plan, mut digest) = (None, None);
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--plan" if plan.is_none() => {
                plan = Some(arguments.next().ok_or("--plan value required")?)
            }
            "--plan-sha256" if digest.is_none() => {
                digest = Some(arguments.next().ok_or("--plan-sha256 value required")?)
            }
            _ => return Err("unknown or duplicate runtime-host option".into()),
        }
    }
    humanymous_cli::runtime_host::execute(
        Path::new(&plan.ok_or("--plan required")?),
        &digest.ok_or("--plan-sha256 required")?,
    )?;
    Ok(())
}

/// `humanymous custody-init --directory PATH [--owner-sid SID]`: create
/// `keys.sealed` once in an owner-only directory, reading the passphrase
/// exclusively from stdin.
#[cfg(feature = "runtime-service")]
pub(super) fn custody_init(arguments: Vec<String>) -> Result<()> {
    let mut arguments = arguments.into_iter();
    let mut directory = None;
    #[cfg(windows)]
    let mut owner_sid = None;
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--directory" if directory.is_none() => {
                directory = Some(arguments.next().ok_or("--directory value required")?)
            }
            #[cfg(windows)]
            "--owner-sid" if owner_sid.is_none() => {
                owner_sid = Some(arguments.next().ok_or("--owner-sid value required")?)
            }
            _ => return Err("unknown or duplicate custody-init option".into()),
        }
    }
    let directory = directory.ok_or("--directory required")?;
    #[cfg(unix)]
    let owner = humanymous_runtime::audit::keys::custody::Owner::CurrentUser;
    #[cfg(windows)]
    let owner = humanymous_runtime::audit::keys::custody::Owner::WindowsSid(
        owner_sid.ok_or("--owner-sid required on Windows")?,
    );
    let receipt =
        humanymous_cli::custody::init_custody(Path::new(&directory), owner, std::io::stdin())?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

/// `humanymous ip-intel update|sources|inspect`: composition only; see
/// `humanymous_cli::ip_intel` and `sot:root/ip-reputation`.
#[cfg(feature = "ip-intel")]
pub(super) fn ip_intel(arguments: Vec<String>) -> Result<()> {
    use humanymous_cli::ip_intel::{self, HttpFetch};
    let mut arguments = arguments.into_iter();
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock unavailable")?
        .as_secs();
    match arguments.next().as_deref() {
        Some("sources") if arguments.next().is_none() => {
            println!("{}", serde_json::to_string_pretty(&ip_intel::registry())?);
            Ok(())
        }
        Some("inspect") => {
            let path = arguments.next().ok_or("inspect PATH required")?;
            if arguments.next().is_some() {
                return Err("inspect takes exactly one PATH".into());
            }
            println!("{}", ip_intel::inspect(Path::new(&path), now_s)?);
            Ok(())
        }
        Some("update") => {
            let plan = update_plan(arguments)?;
            let report = ip_intel::update(&plan, &HttpFetch::default(), now_s)?;
            println!("{}", serde_json::to_string(&report)?);
            if report.partial {
                return Err("snapshot written but incomplete: see missing/invalid sources".into());
            }
            Ok(())
        }
        _ => Err("usage: humanymous ip-intel update --output PATH [--repository DIR] [--source NAME]... [--input NAME=PATH]... [--url NAME=URL]... [--offline] [--allow-unpinned-checkout] | sources | inspect PATH".into()),
    }
}

#[cfg(feature = "ip-intel")]
fn update_plan(
    mut arguments: impl Iterator<Item = String>,
) -> Result<humanymous_cli::ip_intel::UpdatePlan> {
    let mut plan = humanymous_cli::ip_intel::UpdatePlan {
        repository: ".".into(),
        ..Default::default()
    };
    let (mut output, mut repository, mut offline, mut unpinned) = (None, None, false, false);
    while let Some(flag) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .filter(|v| !v.starts_with("--"))
                .ok_or(format!("{flag} value required"))
        };
        match flag.as_str() {
            "--output" if output.is_none() => output = Some(value()?),
            "--repository" if repository.is_none() => repository = Some(value()?),
            "--offline" if !offline => offline = true,
            "--allow-unpinned-checkout" if !unpinned => unpinned = true,
            "--source" => {
                let name = value()?;
                if plan.sources.contains(&name) {
                    return Err(format!("duplicate --source {name}").into());
                }
                plan.sources.push(name);
            }
            "--input" | "--url" => {
                let pair = value()?;
                let (name, value) = pair.split_once('=').ok_or("expected NAME=VALUE")?;
                let duplicate = if flag == "--input" {
                    plan.inputs.insert(name.into(), value.into()).is_some()
                } else {
                    plan.urls.insert(name.into(), value.into()).is_some()
                };
                if duplicate {
                    return Err(format!("duplicate {flag} for {name}").into());
                }
            }
            _ => return Err(format!("unsupported or duplicate ip-intel option: {flag}").into()),
        }
    }
    plan.output = output.ok_or("--output required")?.into();
    if let Some(repository) = repository {
        plan.repository = repository.into();
    }
    plan.offline = offline;
    plan.allow_unpinned = unpinned;
    humanymous_cli::ip_intel::check_plan(&plan)?;
    Ok(plan)
}

fn options(arguments: Vec<String>) -> Result<(BTreeMap<String, String>, bool, bool)> {
    let mut values = BTreeMap::new();
    let (mut activate, mut dry) = (false, false);
    let mut args = arguments.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--activate" if !activate => activate = true,
            "--dry-run" if !dry => dry = true,
            "--manifest" | "--signature" | "--trust-key" | "--artifact" | "--destination" => {
                let value = args.next().ok_or("service option requires a value")?;
                if value.starts_with("--") || values.insert(flag, value).is_some() {
                    return Err("duplicate or missing service option".into());
                }
            }
            _ => return Err(format!("unsupported or duplicate service option: {flag}").into()),
        }
    }
    if activate && dry {
        return Err("--activate and --dry-run are mutually exclusive".into());
    }
    Ok((values, activate, dry))
}

pub(super) fn service(command: &str, arguments: Vec<String>) -> Result<()> {
    if ![
        "service-plan",
        "service-install",
        "service-upgrade",
        "service-doctor",
        "service-rollback",
        "service-remove",
    ]
    .contains(&command)
    {
        return Err("unknown service command".into());
    }
    let (mut options, activate, dry) = options(arguments)?;
    let destination = options
        .remove("--destination")
        .ok_or("--destination required")?;
    let key = parse_trust_key(
        &options
            .remove("--trust-key")
            .ok_or("--trust-key required")?,
    )?;
    let root = Path::new(&destination);
    if ["service-doctor", "service-rollback", "service-remove"].contains(&command) {
        if !options.is_empty() {
            return Err("unexpected artifact/release options for existing deployment".into());
        }
        if command == "service-doctor" {
            if activate || dry {
                return Err("service-doctor does not accept --activate or --dry-run".into());
            }
            let report = service::doctor(root, key)?;
            println!("{}", serde_json::to_string(&report)?);
            if !report.running || !report.diagnostic_ready {
                return Err("service not diagnostically ready".into());
            }
        } else if dry {
            println!("{}", service::existing_plan(root, key, command)?);
        } else if command == "service-rollback" {
            service::rollback(root, key, activate)?;
            println!("{{\"rolled_back\":true,\"product_qualified\":false}}");
        } else {
            service::remove(root, key, activate)?;
            println!("{{\"removed_owned_service\":true,\"product_qualified\":false}}");
        }
        return Ok(());
    }
    let manifest = options.remove("--manifest").ok_or("--manifest required")?;
    let signature = options
        .remove("--signature")
        .ok_or("--signature required")?;
    let artifact = options.remove("--artifact").ok_or("--artifact required")?;
    let release = SignedRelease::read(Path::new(&manifest), signature, &key)?;
    let plan = ServicePlan::inspect(root, Path::new(&artifact), release, key)?;
    if command == "service-upgrade" {
        plan.check_upgrade()?;
    }
    if command == "service-install" {
        plan.check_install()?;
    }
    if command == "service-plan" || dry {
        if activate {
            return Err("service-plan cannot activate".into());
        }
        println!("{}", plan.describe());
    } else if command == "service-install" {
        println!(
            "{{\"changed\":{},\"product_qualified\":false}}",
            plan.install(activate)?
        );
    } else {
        plan.upgrade(activate)?;
        println!("{{\"upgraded\":true,\"product_qualified\":false}}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_service_arguments_never_ignore_flags() {
        for args in [
            vec!["--activate", "--activate"],
            vec!["--activate", "--dry-run"],
            vec!["--artifact"],
            vec!["--unknown"],
            vec!["--trust-key", "a", "--trust-key", "b"],
        ] {
            assert!(options(args.into_iter().map(String::from).collect()).is_err());
        }
        assert!(options(vec!["--dry-run".into()]).unwrap().2);
    }
    #[cfg(feature = "ip-intel")]
    #[test]
    fn strict_ip_intel_update_arguments() {
        let parse = |args: &[&str]| update_plan(args.iter().map(|a| (*a).to_owned()));
        let plan = parse(&[
            "--output",
            "o.json",
            "--source",
            "aws-ip-ranges",
            "--input",
            "gcp-cloud=g.json",
            "--url",
            "azure-service-tags=https://example.test/a.json",
            "--offline",
            "--allow-unpinned-checkout",
        ])
        .unwrap();
        assert_eq!(plan.output, std::path::PathBuf::from("o.json"));
        assert_eq!(plan.repository, std::path::PathBuf::from("."));
        assert!(plan.offline && plan.allow_unpinned && plan.sources == ["aws-ip-ranges"]);
        assert!(!parse(&["--output", "o.json"]).unwrap().allow_unpinned);
        for bad in [
            &[][..],
            &["--output"],
            &["--output", "--offline"],
            &["--output", "a", "--output", "b"],
            &["--output", "a", "--input", "noequals"],
            &["--output", "a", "--url", "x=1", "--url", "x=2"],
            &["--output", "a", "--unknown"],
            &["--output", "a", "--offline", "--offline"],
            // A source named twice, an unknown source, and --url for a source
            // with a fixed or pinned endpoint are refused, never ignored.
            &[
                "--output",
                "a",
                "--source",
                "gcp-cloud",
                "--source",
                "gcp-cloud",
            ],
            &["--output", "a", "--source", "not-a-source"],
            &["--output", "a", "--input", "not-a-source=x"],
            &[
                "--output",
                "a",
                "--url",
                "not-a-source=https://example.test/",
            ],
            &[
                "--output",
                "a",
                "--url",
                "aws-ip-ranges=https://example.test/",
            ],
            &[
                "--output",
                "a",
                "--url",
                "x4bnet-datacenter=https://example.test/",
            ],
            &[
                "--output",
                "a",
                "--allow-unpinned-checkout",
                "--allow-unpinned-checkout",
            ],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
