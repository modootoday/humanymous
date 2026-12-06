//! Experimental sandbox-required CEF child, owned by a real Meari window.
#![deny(unsafe_code)]
#![cfg(windows)]
mod browser_controls;
mod child;
mod fixture;
mod history;
mod host;
mod local_page;
mod measured_input;
mod mode;
mod native;
mod navigation;
#[path = "../../shared/scheme.rs"]
mod owner_scheme;
#[cfg(test)]
mod pilot_assertions;
#[cfg(all(test, feature = "native-pilot-tests"))]
mod pilot_process;
mod renderer_status;
mod shell_timings;
mod tab_sessions;
mod tab_windows;
mod window_frame;
use cef::*;

wrap_app! {
    struct PilotApp;
    impl App {
        fn on_register_custom_schemes(&self, registrar: Option<&mut SchemeRegistrar>) { owner_scheme::register(registrar); }
        fn on_before_command_line_processing(&self, _process_type: Option<&CefString>, command_line: Option<&mut CommandLine>) {
            if let Some(line) = command_line {
                for switch in ["disable-extensions", "disable-background-networking", "disable-component-update", "no-first-run"] {
                    line.append_switch(Some(&CefString::from(switch)));
                }
            }
        }
    }
}
/// Browser-only ABI, called by the minimal pinned-bootstrap client DLL.
///
/// # Safety
/// The sandbox pointer is borrowed from the upstream executable and must remain
/// valid through initialize/shutdown. This function runs once on the main thread.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RunBrowserDesktop(sandbox_info: *mut u8) -> i32 {
    match std::panic::catch_unwind(|| run(sandbox_info)) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => {
            eprintln!("CEF native pilot: {error}");
            std::process::exit(78)
        }
        Err(_) => std::process::exit(101),
    }
}

fn run(sandbox_info: *mut u8) -> Result<(), Box<dyn std::error::Error>> {
    if sandbox_info.is_null() {
        return Err("sandbox bootstrap pointer absent".into());
    }
    let args = cef::args::Args::new();
    let launch_mode = mode::LaunchMode::from_env()?;
    let browse_mode = launch_mode.is_browse();
    let bundle = std::env::current_exe()?
        .parent()
        .ok_or("missing bundle")?
        .to_owned();
    // Never reuse an existing directory or read an installed/personal profile.
    let pid = std::process::id();
    let profile = bundle.join(format!("synthetic-profile-{pid}"));
    std::fs::create_dir(&profile)?;
    let log_file = bundle.join(format!("cef-debug-{pid}.log"));
    let settings = cef::Settings {
        no_sandbox: 0,
        multi_threaded_message_loop: 1,
        root_cache_path: cef::CefString::from(profile.to_string_lossy().as_ref()),
        cache_path: cef::CefString::from(profile.join("cache").to_string_lossy().as_ref()),
        log_file: cef::CefString::from(log_file.to_string_lossy().as_ref()),
        ..Default::default()
    };
    let mut app = PilotApp::new();
    if cef::initialize(
        Some(args.as_main_args()),
        Some(&settings),
        Some(&mut app),
        sandbox_info,
    ) != 1
    {
        return Err("sandbox-required CEF initialization failed".into());
    }
    if let Err(error) = local_page::register(browse_mode) {
        cef::shutdown();
        return Err(error.into());
    }
    let outcome = host::run(launch_mode);
    // Shutdown only after actual child/parent cleanup. Probe failure is distinct
    // from uncertain cleanup and must still shut down CEF before returning failure.
    match outcome {
        Ok(closed) => {
            let shutdown_guard =
                host::CloseDeadline::start_watchdog(std::time::Duration::from_secs(15), || {
                    eprintln!("native: CEF shutdown exceeded hard deadline");
                    let _ = native::terminate_owned_descendants();
                    std::process::exit(78);
                });
            cef::shutdown();
            drop(shutdown_guard);
            if let Err(error) =
                native::wait_for_no_owned_descendants(std::time::Duration::from_secs(2))
            {
                let _ = native::terminate_owned_descendants();
                return Err(error.into());
            }
            if browse_mode {
                cleanup_own_browse_ephemeral(&bundle, &profile, &log_file, pid);
            }
            if closed.probe_passed == Some(false) {
                Err("native internal probe incomplete or failed".into())
            } else {
                Ok(())
            }
        }
        Err(error) => {
            eprintln!("incomplete native cleanup: {error}");
            let _ = native::terminate_owned_descendants();
            std::process::exit(78)
        }
    }
}

fn cleanup_own_browse_ephemeral(
    bundle: &std::path::Path,
    profile: &std::path::Path,
    log_file: &std::path::Path,
    pid: u32,
) {
    let expected_profile = format!("synthetic-profile-{pid}");
    if profile.parent() == Some(bundle)
        && profile
            .file_name()
            .is_some_and(|n| n == expected_profile.as_str())
        && std::fs::symlink_metadata(profile).is_ok_and(|m| !m.file_type().is_symlink())
    {
        let _ = std::fs::remove_dir_all(profile);
    }
    let canary = bundle.join(format!("sandbox-canary-{pid}.txt"));
    if std::fs::symlink_metadata(&canary).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    {
        let _ = std::fs::remove_file(&canary);
    }
    if std::fs::symlink_metadata(log_file).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    {
        let _ = std::fs::remove_file(log_file);
    }
}
