//! Local provisioning command composition root.
use humanymous_cli::Plan;
mod commands;

fn print_help() {
    println!(
        "humanymous {} — unified operator, integrator, and runtime CLI\n\
         \n\
         USAGE:\n\
         \x20 humanymous <COMMAND> [OPTIONS]\n\
         \n\
         COMMANDS:\n\
         \x20 demo          Launch local loopback demo + authenticated admin console (requires runtime-service)\n\
         \x20 posture       Evaluate website automation-protection posture (schema | evaluate --input PATH)\n\
         \x20 init          Generate deterministic native embedding plan (--framework electron|tauri|winit|dotnet|qt|flutter)\n\
         \x20 doctor        Inspect local release artifact prerequisites (read-only)\n\
         \x20 install       Install verified local release artifact\n\
         \x20 rollback      Remove verified local release installation\n\
         \x20 service-*     Manage OS service lifecycle (service-plan|install|upgrade|doctor|rollback|remove)\n\
         \x20 runtime-host  Run signed runtime service host plan (requires runtime-service)\n\
         \x20 custody-init  Initialize sealed audit key custody (requires runtime-service)\n\
         \x20 ip-intel      Manage IP intelligence snapshots (requires ip-intel)\n\
         \n\
         OPTIONS:\n\
         \x20 -h, --help     Print this help message\n\
         \x20 -V, --version  Print version information",
        env!("CARGO_PKG_VERSION")
    );
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(
        "usage: humanymous demo|posture|init|doctor|install|rollback|service-*|runtime-host|custody-init|ip-intel [--help]",
    )?;
    if matches!(command.as_str(), "--help" | "-h" | "help") {
        print_help();
        return Ok(());
    }
    if matches!(command.as_str(), "--version" | "-V") {
        println!("humanymous {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if command == "posture" {
        return commands::posture(args.collect());
    }
    if command == "init" {
        return commands::init(args.collect());
    }
    if command == "demo" {
        #[cfg(feature = "runtime-service")]
        {
            return commands::demo(args.collect());
        }
        #[cfg(not(feature = "runtime-service"))]
        {
            return Err("runtime-service feature is required".into());
        }
    }
    if command == "runtime-host" {
        #[cfg(feature = "runtime-service")]
        {
            return commands::runtime_host(args.collect());
        }
        #[cfg(not(feature = "runtime-service"))]
        {
            return Err("runtime-service feature is required".into());
        }
    }
    if command == "custody-init" {
        #[cfg(feature = "runtime-service")]
        {
            return commands::custody_init(args.collect());
        }
        #[cfg(not(feature = "runtime-service"))]
        {
            return Err("runtime-service feature is required".into());
        }
    }
    if command == "ip-intel" {
        #[cfg(feature = "ip-intel")]
        {
            return commands::ip_intel(args.collect());
        }
        #[cfg(not(feature = "ip-intel"))]
        {
            return Err("ip-intel feature is required".into());
        }
    }
    if command.starts_with("service-") {
        return commands::service(&command, args.collect());
    }
    if !["doctor", "install", "rollback"].contains(&command.as_str()) {
        return Err("unknown command".into());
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
        std::path::Path::new(&artifact.ok_or("--artifact required")?),
        std::path::Path::new(&destination.ok_or("--destination required")?),
        &digest.ok_or("--sha256 required")?,
        verified,
    )?;
    println!("{}", plan.describe());
    if command == "doctor" || dry {
        println!("prerequisites passed; read-only");
    } else if command == "install" {
        println!("changed={}", plan.install()?);
    } else {
        plan.rollback()?;
        println!("removed verified installation");
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("refused: {error}");
        std::process::exit(1);
    }
}
