//! Unified `humanymous` CLI composition root.
mod commands;

fn print_help() {
    println!(
        "humanymous {} — unified operator, integrator, and runtime CLI\n\
         \n\
         USAGE:\n\
         \x20 humanymous <COMMAND> [OPTIONS]\n\
         \n\
         GETTING STARTED:\n\
         \x20 demo        Launch local loopback demo + authenticated admin console\n\
         \x20 check       Evaluate website defense controls (--input PATH | schema)\n\
         \x20 init        Generate deterministic native integration plan (--framework ...)\n\
         \n\
         RUNTIME & DAEMONS:\n\
         \x20 serve       Run Gate/Core HTTP runtime (--stdin | --plan PATH --plan-sha256 DIGEST)\n\
         \x20 authority   Run private-pipe local adapter authority daemon\n\
         \x20 audit       Run supervised audit services (witness | retain)\n\
         \n\
         OPERATIONS:\n\
         \x20 service     Manage signed OS service lifecycle (plan|install|upgrade|status|rollback|remove)\n\
         \x20 artifact    Manage local release artifact (verify|install|rollback)\n\
         \x20 keys        Manage sealed audit key custody (init|inspect|verify-passphrase|prepare-rotation)\n\
         \x20 ip-intel    Manage IP intelligence snapshots (sources|update|inspect)\n\
         \n\
         OPTIONS:\n\
         \x20 -h, --help     Print this help message\n\
         \x20 -V, --version  Print version information\n\
         \n\
         Run `humanymous <COMMAND> --help` for subcommand details.",
        env!("CARGO_PKG_VERSION")
    );
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(
        "usage: humanymous demo|check|init|serve|authority|audit|service|artifact|keys|ip-intel [--help]",
    )?;
    match command.as_str() {
        "--help" | "-h" | "help" => {
            print_help();
            Ok(())
        }
        "--version" | "-V" => {
            println!("humanymous {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "demo" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::demo(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        "check" => commands::check(args.collect()),
        "init" => commands::init(args.collect()),
        "serve" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::serve(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        // Internal OS service-manager entrypoint kept for signed runtime-host activation.
        "runtime-host" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::runtime_host(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        "authority" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::authority(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        "audit" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::audit(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        "service" => commands::service_group(args.collect()),
        "artifact" => commands::artifact_group(args.collect()),
        "keys" => {
            #[cfg(feature = "runtime-service")]
            {
                commands::keys_group(args.collect())
            }
            #[cfg(not(feature = "runtime-service"))]
            {
                Err("runtime-service feature is required".into())
            }
        }
        "ip-intel" => {
            #[cfg(feature = "ip-intel")]
            {
                commands::ip_intel(args.collect())
            }
            #[cfg(not(feature = "ip-intel"))]
            {
                Err("ip-intel feature is required".into())
            }
        }
        _ => Err("unknown command (run `humanymous --help` for usage)".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("refused: {error}");
        std::process::exit(1);
    }
}
