//! Composition and strict argument handling for the unified `humanymous` CLI.
use humanymous_cli::{
    Plan,
    release::{SignedRelease, parse_trust_key},
    service::{self, ServicePlan},
};
use std::{collections::BTreeMap, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn check(arguments: Vec<String>) -> Result<()> {
    use humanymous_cli::posture::{SiteObservation, evaluate};
    let mut args = arguments.into_iter().peekable();
    match args.peek().map(String::as_str) {
        Some("--help" | "-h") | None => {
            println!(
                "humanymous check — defense-only 7-pillar website control evaluation\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous check --input <observation.json>\n\
                 \x20 humanymous check schema"
            );
            return Ok(());
        }
        Some("schema") => {
            let _ = args.next();
            if args.next().is_some() {
                return Err("check schema takes no additional arguments".into());
            }
            println!(
                "{}",
                serde_json::json!({
                    "schema_version": "humanymous.doctor.v1",
                    "usage": "humanymous check --input <observation.json>",
                    "allowed_scopes": ["local_loopback", "owned_staging", "authorized_production"],
                    "required_fields": ["target_url", "scope", "observed_at_unix_s"]
                })
            );
            return Ok(());
        }
        Some("evaluate") => {
            let _ = args.next();
        }
        _ => {}
    }

    let mut input_path: Option<String> = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--input" if input_path.is_none() => {
                input_path = Some(args.next().ok_or("--input requires a file path")?);
            }
            _ => return Err(format!("unknown or duplicate check option: {flag}").into()),
        }
    }
    let path = input_path.ok_or("--input <path> is required")?;
    let raw = std::fs::read_to_string(&path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let obs: SiteObservation =
        serde_json::from_str(&raw).map_err(|e| format!("invalid SiteObservation JSON: {e}"))?;
    let report = evaluate(&obs).map_err(|e| format!("evaluation failed: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

pub(super) fn init(arguments: Vec<String>) -> Result<()> {
    use humanymous_cli::native_init::{
        arguments::{self, Command},
        manifest, storage,
    };
    if matches!(
        arguments.first().map(String::as_str),
        Some("--help" | "-h") | None
    ) {
        println!(
            "humanymous init — generate deterministic native integration plan\n\
             \n\
             USAGE:\n\
             \x20 humanymous init --framework electron|tauri|winit|dotnet|qt|flutter\n\
             \x20   [--target TRIPLE] [--runtime-version VERSION]\n\
             \x20   [--workspace ABSOLUTE_LOCAL_DIRECTORY] [--output humanymous-native.json]\n\
             \x20   [--dry-run | --write]\n\
             \n\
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
                    "humanymous demo — launch loopback demo server and authenticated admin console\n\
                     \n\
                     USAGE:\n\
                     \x20 humanymous demo [--core-addr 127.0.0.1:8080] [--admin-addr 127.0.0.1:8445]\n\
                     \x20   [--web-dir web] [--state-dir PATH] [--node-id ID] [--print-dev-tokens]"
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
pub(super) fn serve(arguments: Vec<String>) -> Result<()> {
    match arguments.first().map(String::as_str) {
        Some("--help" | "-h") | None => {
            println!(
                "humanymous serve — run Gate/Core HTTP runtime or signed runtime host\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous serve --stdin [core | attestation-provision | attestation-answer]\n\
                 \x20 humanymous serve --plan PATH --plan-sha256 DIGEST"
            );
            Ok(())
        }
        Some("--stdin") => serve_stdin(&arguments[1..]),
        _ => runtime_host(arguments),
    }
}

#[cfg(feature = "runtime-service")]
fn serve_stdin(mode_args: &[String]) -> Result<()> {
    use humanymous_runtime::gateway::{
        attestation,
        core_server::role::{CoreService, core_tls, read_role},
        logging::{OperationalLogger, emit_gate_fatal, fatal_class},
        service::{
            CONTAINER_SECRET_CONFIG_PATH, ServiceHost, read_configuration_from_stdin_or_secret,
        },
        startup::inherited_witness,
        tls::listener,
    };
    use std::io::{self, IsTerminal, Read, Write};

    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err("private inherited configuration/readiness pipes required".into());
    }
    match mode_args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => {}
        [mode @ ("attestation-provision" | "attestation-answer")] => {
            let mut request = Vec::new();
            io::stdin()
                .lock()
                .take(8_193)
                .read_to_end(&mut request)
                .map_err(|_| "attestation request pipe")?;
            let output = match *mode {
                "attestation-provision" => attestation::provision(&request),
                _ => attestation::answer(&request),
            }
            .map_err(|refusal| refusal.code())?;
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&output)
                .and_then(|_| stdout.write_all(b"\n"))
                .and_then(|_| stdout.flush())
                .map_err(|_| "attestation output pipe")?;
            return Ok(());
        }
        ["core"] => {
            let role = read_role(io::stdin().lock()).map_err(|_| "core configuration")?;
            let mut tls = role
                .tls
                .as_ref()
                .map(listener::prepare)
                .transpose()
                .map_err(|error| error.code())?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            return runtime.block_on(async move {
                let service = CoreService::bind(
                    &role,
                    tls.as_ref().map(core_tls),
                    std::sync::Arc::new(std::time::SystemTime::now),
                )
                .await
                .map_err(|_| "core startup")?;
                let maintenance = tls
                    .as_mut()
                    .and_then(listener::PreparedTls::start_maintenance);
                {
                    let mut ready = service.readiness().clone();
                    if let Some(tls) = &tls {
                        ready["tls_mode"] = serde_json::Value::from(tls.mode());
                    }
                    let mut stdout = io::stdout().lock();
                    serde_json::to_writer(&mut stdout, &ready)?;
                    stdout.write_all(b"\n")?;
                    stdout.flush()?;
                }
                let stopped = service.run(std::future::pending()).await;
                if let Some(maintenance) = maintenance {
                    maintenance.abort();
                }
                stopped.map_err(|_| "core stopped".into())
            });
        }
        _ => {
            return Err(
                "usage: humanymous serve --stdin [core|attestation-provision|attestation-answer]"
                    .into(),
            );
        }
    }

    let since_epoch = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    };
    let mut log: Option<std::sync::Arc<std::sync::Mutex<OperationalLogger>>> = None;
    let run_gate = |log: &mut Option<std::sync::Arc<std::sync::Mutex<OperationalLogger>>>| -> std::result::Result<(), &'static str> {
        let config = read_configuration_from_stdin_or_secret(
            io::stdin().lock(),
            Path::new(CONTAINER_SECRET_CONFIG_PATH),
        )
        .map_err(|_| "configuration pipe")?;
        if let Some(logging) = &config.logging {
            let mut logger = logging
                .open(
                    env!("CARGO_PKG_VERSION"),
                    &config.audit.node_id,
                    Box::new(io::stderr()),
                )
                .map_err(|refusal| refusal.code())?;
            logging.emit_configured(&mut logger, since_epoch());
            *log = Some(std::sync::Arc::new(std::sync::Mutex::new(logger)));
        }
        let mut tls = config
            .tls
            .as_ref()
            .map(listener::prepare)
            .transpose()
            .map_err(|error| error.code())?;
        let witness = inherited_witness(&config).map_err(|_| "witness input")?;
        let shared_log = log.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| "runtime")?;
        runtime.block_on(async move {
            let host = ServiceHost::bind_with_logger(
                config,
                witness,
                tls.as_ref().map(listener::PreparedTls::server_config),
                shared_log,
            )
            .await
            .map_err(|_| "service startup")?;
            let maintenance = tls
                .as_mut()
                .and_then(listener::PreparedTls::start_maintenance);
            {
                let mut stdout = io::stdout().lock();
                match &tls {
                    Some(tls) => {
                        let mut ready =
                            serde_json::to_value(host.readiness()).map_err(|_| "readiness pipe")?;
                        ready["tls_mode"] = serde_json::Value::from(tls.mode());
                        serde_json::to_writer(&mut stdout, &ready)
                    }
                    None => serde_json::to_writer(&mut stdout, host.readiness()),
                }
                .map_err(|_| "readiness pipe")?;
                stdout
                    .write_all(b"\n")
                    .and_then(|_| stdout.flush())
                    .map_err(|_| "readiness pipe")?;
            }
            let (_sender, receiver) = tokio::sync::watch::channel(None);
            let stopped = host.run(receiver).await;
            if let Some(maintenance) = maintenance {
                maintenance.abort();
            }
            stopped.map(|_| ()).map_err(|_| "service stopped")
        })
    };

    if let Err(error) = run_gate(&mut log) {
        if let Some(logger) = log.as_ref() {
            let mut guard = logger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            emit_gate_fatal(&mut guard, since_epoch(), fatal_class(error));
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(feature = "runtime-service")]
pub(super) fn authority(arguments: Vec<String>) -> Result<()> {
    use humanymous_runtime::authority::{
        configuration::{Configuration, UnlockSource},
        decision::{ApplicationHttp, Authority},
        transport::Listener,
    };
    use std::io::{self, IsTerminal, Read, Write};

    if matches!(arguments.first().map(String::as_str), Some("--help" | "-h")) {
        println!(
            "humanymous authority — run private-pipe local adapter authority daemon\n\
             \n\
             USAGE:\n\
             \x20 humanymous authority < config.json\n\
             \n\
             Requires private inherited stdin/stdout pipes; takes no command-line secrets."
        );
        return Ok(());
    }
    if !arguments.is_empty() || io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(
            "private inherited stdin/stdout pipes required; no command-line secrets".into(),
        );
    }
    let mut input = zeroize::Zeroizing::new(Vec::new());
    io::stdin()
        .take(65_537)
        .read_to_end(&mut input)
        .map_err(|_| "configuration pipe failed")?;
    if input.len() > 65_536 {
        return Err("configuration budget exceeded".into());
    }
    let mut config: Configuration =
        serde_json::from_slice(&input).map_err(|_| "invalid configuration JSON")?;
    input.fill(0);
    config.validate().map_err(|_| "invalid configuration")?;
    let audit_source = match config.audit.keys.as_ref().map(|keys| &keys.unlock) {
        None => "inline-component-nonproduction",
        Some(UnlockSource::InheritedPrivatePipe { .. }) => {
            "sealed-inherited-private-pipe-external-provenance-required"
        }
        Some(UnlockSource::OsServiceStore { .. }) => "sealed-os-service-store",
    };
    let log =
        humanymous_runtime::authority::startup::open_audit(&mut config.audit, &config.peer, None)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(128)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = Listener::bind(&config).map_err(|_| "restricted IPC bind failed")?;
        let (capacity, rate, timeout) =
            (config.capacity, config.rate_per_second, config.timeout_ms);
        let endpoint = config.endpoint.clone();
        let profile = config.capability_manifest();
        let authority = Authority::new(config, Default::default(), Box::new(ApplicationHttp), log)
            .map_err(|_| "authority startup failed")?;
        let ready = serde_json::json!({
            "protocol": "humanymous.adapter/0.1",
            "endpoint": endpoint,
            "credential": authority.credential(),
            "qualification": "experimental-local-authority",
            "profile": profile,
            "audit_source": audit_source,
            "external_parent_attested": false
        });
        let mut stdout = io::stdout().lock();
        serde_json::to_writer(&mut stdout, &ready)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        drop(stdout);
        listener
            .serve(authority, capacity, rate, timeout)
            .await
            .map_err(|_| "IPC service stopped".into())
    })
}

#[cfg(feature = "runtime-service")]
pub(super) fn audit(arguments: Vec<String>) -> Result<()> {
    let mut args = arguments.into_iter();
    match args.next().as_deref() {
        Some("--help" | "-h") | None => {
            println!(
                "humanymous audit — supervised tamper-evident audit services\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous audit witness   Run private-pipe durable checkpoint witness\n\
                 \x20 humanymous audit retain    Run verification-only control-anchor retainer"
            );
            Ok(())
        }
        Some("witness") if args.next().is_none() => {
            #[cfg(any(unix, windows))]
            {
                humanymous_runtime::audit::checkpoint::service::serve(
                    std::io::BufReader::new(std::io::stdin().lock()),
                    std::io::stdout().lock(),
                )
                .map_err(|_| "witness service unavailable".into())
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err("witness service unsupported on this platform".into())
            }
        }
        Some("retain") if args.next().is_none() => {
            #[cfg(any(unix, windows))]
            {
                humanymous_runtime::audit::control::retention_service::serve(
                    std::io::BufReader::new(std::io::stdin().lock()),
                    std::io::stdout().lock(),
                )
                .map_err(|_| "control retention service unavailable".into())
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err("control retention service unsupported on this platform".into())
            }
        }
        _ => Err("usage: humanymous audit witness | retain".into()),
    }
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

#[cfg(feature = "runtime-service")]
pub(super) fn keys_group(arguments: Vec<String>) -> Result<()> {
    let mut args = arguments.into_iter();
    match args.next().as_deref() {
        Some("--help" | "-h") | None => {
            println!(
                "humanymous keys — manage sealed audit key custody\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous keys init --directory PATH [--owner-sid SID]\n\
                 \x20 humanymous keys inspect --directory PATH\n\
                 \x20 humanymous keys verify-passphrase --directory PATH\n\
                 \x20 humanymous keys prepare-rotation --directory PATH [--owner-sid SID]\n\
                 \n\
                 Reads passphrases exclusively from stdin (never argv or env)."
            );
            Ok(())
        }
        Some("init") => custody_init(args.collect()),
        Some("inspect") => custody_inspect(args.collect()),
        Some("verify-passphrase") => custody_verify_passphrase(args.collect()),
        Some("prepare-rotation") => custody_prepare_rotation(args.collect()),
        _ => Err("usage: humanymous keys init|inspect|verify-passphrase|prepare-rotation --directory PATH [--owner-sid SID]".into()),
    }
}

#[cfg(feature = "runtime-service")]
fn parse_directory_flag(arguments: Vec<String>) -> Result<String> {
    let mut arguments = arguments.into_iter();
    let mut directory = None;
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--directory" if directory.is_none() => {
                directory = Some(arguments.next().ok_or("--directory value required")?)
            }
            _ => return Err("unknown or duplicate keys option".into()),
        }
    }
    directory.ok_or_else(|| "--directory required".into())
}

#[cfg(feature = "runtime-service")]
fn custody_inspect(arguments: Vec<String>) -> Result<()> {
    let directory = parse_directory_flag(arguments)?;
    let inspection = humanymous_cli::custody::inspect_custody(Path::new(&directory))?;
    println!("{}", serde_json::to_string(&inspection)?);
    Ok(())
}

#[cfg(feature = "runtime-service")]
fn custody_verify_passphrase(arguments: Vec<String>) -> Result<()> {
    let directory = parse_directory_flag(arguments)?;
    let receipt =
        humanymous_cli::custody::verify_passphrase(Path::new(&directory), std::io::stdin())?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

#[cfg(feature = "runtime-service")]
fn custody_prepare_rotation(arguments: Vec<String>) -> Result<()> {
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
            _ => return Err("unknown or duplicate keys prepare-rotation option".into()),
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
        humanymous_cli::custody::prepare_rotation(Path::new(&directory), owner, std::io::stdin())?;
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

/// `humanymous keys init --directory PATH [--owner-sid SID]`: create
/// `keys.sealed` once in an owner-only directory, reading the passphrase
/// exclusively from stdin.
#[cfg(feature = "runtime-service")]
fn custody_init(arguments: Vec<String>) -> Result<()> {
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
            _ => return Err("unknown or duplicate keys init option".into()),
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

pub(super) fn artifact_group(arguments: Vec<String>) -> Result<()> {
    let mut args = arguments.into_iter();
    let Some(action) = args.next() else {
        println!(
            "humanymous artifact — manage local release artifact installation\n\
             \n\
             USAGE:\n\
             \x20 humanymous artifact verify|install|rollback --artifact PATH --destination PATH --sha256 DIGEST --local-management-verified [--dry-run]"
        );
        return Ok(());
    };
    if matches!(action.as_str(), "--help" | "-h") {
        println!(
            "humanymous artifact — manage local release artifact installation\n\
             \n\
             USAGE:\n\
             \x20 humanymous artifact verify|install|rollback --artifact PATH --destination PATH --sha256 DIGEST --local-management-verified [--dry-run]"
        );
        return Ok(());
    }
    if !["verify", "install", "rollback"].contains(&action.as_str()) {
        return Err("usage: humanymous artifact verify|install|rollback --artifact PATH --destination PATH --sha256 DIGEST --local-management-verified [--dry-run]".into());
    }
    let (mut artifact, mut destination, mut digest) = (None, None, None);
    let (mut verified, mut dry) = (false, false);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--artifact" if artifact.is_none() => {
                artifact = Some(args.next().ok_or("artifact value required")?)
            }
            "--destination" if destination.is_none() => {
                destination = Some(args.next().ok_or("destination value required")?)
            }
            "--sha256" if digest.is_none() => {
                digest = Some(args.next().ok_or("digest value required")?)
            }
            "--local-management-verified" if !verified => verified = true,
            "--dry-run" if !dry => dry = true,
            _ => return Err("unsupported or duplicate provisioning option".into()),
        }
    }
    println!(
        "os={} arch={} service=none",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let plan = Plan::inspect(
        Path::new(&artifact.ok_or("--artifact required")?),
        Path::new(&destination.ok_or("--destination required")?),
        &digest.ok_or("--sha256 required")?,
        verified,
    )?;
    println!("{}", plan.describe());
    if action == "verify" || dry {
        println!("prerequisites passed; read-only");
    } else if action == "install" {
        println!("changed={}", plan.install()?);
    } else {
        plan.rollback()?;
        println!("removed verified installation");
    }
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
        Some("--help" | "-h") | None => {
            println!(
                "humanymous ip-intel — manage IP intelligence snapshots\n\
                 \n\
                 USAGE:\n\
                 \x20 humanymous ip-intel sources\n\
                 \x20 humanymous ip-intel inspect PATH\n\
                 \x20 humanymous ip-intel update --output PATH [--repository DIR] [--source NAME]... [--input NAME=PATH]... [--url NAME=URL]... [--offline] [--allow-unpinned-checkout]"
            );
            Ok(())
        }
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

pub(super) fn service_group(arguments: Vec<String>) -> Result<()> {
    let mut args = arguments.into_iter();
    let Some(action) = args.next() else {
        println!(
            "humanymous service — manage signed OS service lifecycle\n\
             \n\
             USAGE:\n\
             \x20 humanymous service plan|install|upgrade --manifest PATH --signature HEX --trust-key HEX --artifact PATH --destination PATH [--activate | --dry-run]\n\
             \x20 humanymous service status --destination PATH --trust-key HEX\n\
             \x20 humanymous service rollback|remove --destination PATH --trust-key HEX [--activate | --dry-run]"
        );
        return Ok(());
    };
    if matches!(action.as_str(), "--help" | "-h") {
        println!(
            "humanymous service — manage signed OS service lifecycle\n\
             \n\
             USAGE:\n\
             \x20 humanymous service plan|install|upgrade --manifest PATH --signature HEX --trust-key HEX --artifact PATH --destination PATH [--activate | --dry-run]\n\
             \x20 humanymous service status --destination PATH --trust-key HEX\n\
             \x20 humanymous service rollback|remove --destination PATH --trust-key HEX [--activate | --dry-run]"
        );
        return Ok(());
    }
    let internal =
        match action.as_str() {
            "plan" => "service-plan",
            "install" => "service-install",
            "upgrade" => "service-upgrade",
            "status" => "service-doctor",
            "rollback" => "service-rollback",
            "remove" => "service-remove",
            _ => return Err(
                "unknown service subcommand (expected plan|install|upgrade|status|rollback|remove)"
                    .into(),
            ),
        };
    service(internal, args.collect())
}

fn service(command: &str, arguments: Vec<String>) -> Result<()> {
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
                return Err("service status does not accept --activate or --dry-run".into());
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
            return Err("service plan cannot activate".into());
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
