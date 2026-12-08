//! Reproducible workspace Rust WASM collector (`crates/collector`) bridge
//! for `/static/detector.js` and `/static/detector.wasm`.
//!
//! When `web_dir` already provides `detector.wasm` / `detector.js`, the regular
//! static file handler serves them directly. Otherwise, for demo web roots in a
//! workspace checkout, this module resolves or builds the `wasm32-unknown-unknown`
//! `wasm-bindgen --target web` bundle into `<target>/wasm-collector/` and
//! validates size/header invariants before serving.
use crate::gateway::external_input::{MAX_DETECTOR_BYTES, validate_detector_bytes};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// Public static path for the `wasm-bindgen` ES module wrapper.
pub(super) const JS_PATH: &str = "/static/detector.js";

/// Upper bound on the generated `wasm-bindgen` JS glue (2 MiB).
const MAX_JS_BYTES: u64 = 2 * 1024 * 1024;
/// Exact `wasm-bindgen` CLI version pinned in `crates/collector/Cargo.toml`.
const BINDGEN_VERSION: &str = "0.2.130";
/// WebAssembly binary magic header (`\0asm`).
const WASM_MAGIC: &[u8; 4] = b"\0asm";

#[derive(Debug, Clone)]
pub(super) struct Bundle {
    pub(super) js: Vec<u8>,
    pub(super) wasm: Vec<u8>,
}

/// True when `web_dir` looks like a humanymous demo/loader web root rather
/// than a synthetic test fixture directory.
pub(super) fn is_demo_web_root(web_dir: &Path) -> bool {
    let js = web_dir.join("js");
    js.join("demo.js").is_file() || js.join("loader.js").is_file()
}

/// Whether `CoreServer::new` should eagerly warm the WASM collector bundle
/// before binding/serving so the first browser fetch never hits a socket
/// timeout during a cold `cargo build`.
pub(super) fn should_warm(web_dir: &Path) -> bool {
    if !is_demo_web_root(web_dir) {
        return false;
    }
    if web_dir.join("detector.wasm").is_file() && web_dir.join("detector.js").is_file() {
        return false;
    }
    if !running_in_test_harness() {
        return true;
    }
    is_fresh_cache_available(web_dir)
}

fn running_in_test_harness() -> bool {
    std::env::current_exe().ok().is_some_and(|exe| {
        exe.parent()
            .and_then(|p| p.file_name())
            .is_some_and(|name| name == "deps")
    })
}

fn is_fresh_cache_available(web_dir: &Path) -> bool {
    let Some(root) = find_workspace_root(web_dir) else {
        return false;
    };
    let target = target_dir(&root);
    let out_dir = target.join("wasm-collector");
    is_bundle_fresh(&out_dir, &root)
}

/// Resolve (and if needed build) the validated Rust WASM collector bundle.
pub(super) fn resolve(web_dir: &Path) -> Option<Bundle> {
    let root = find_workspace_root(web_dir)?;
    let target = target_dir(&root);
    let out_dir = target.join("wasm-collector");
    if is_bundle_fresh(&out_dir, &root)
        && let Some(bundle) = load_and_validate(&out_dir)
    {
        return Some(bundle);
    }
    build_bundle(&root, &target, &out_dir)?;
    load_and_validate(&out_dir)
}

fn find_workspace_root(web_dir: &Path) -> Option<PathBuf> {
    if let Ok(canon) = web_dir.canonicalize() {
        for ancestor in canon.ancestors() {
            if is_workspace_root(ancestor) {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3)?;
    is_workspace_root(manifest_root).then(|| manifest_root.to_path_buf())
}

fn is_workspace_root(dir: &Path) -> bool {
    dir.join("Cargo.lock").is_file()
        && dir
            .join("crates")
            .join("collector")
            .join("Cargo.toml")
            .is_file()
}

fn target_dir(workspace_root: &Path) -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                path
            } else {
                workspace_root.join(path)
            }
        }
        _ => workspace_root.join("target"),
    }
}

fn is_bundle_fresh(out_dir: &Path, workspace_root: &Path) -> bool {
    let js_path = out_dir.join("detector.js");
    let wasm_path = out_dir.join("detector_bg.wasm");
    let (Ok(js_meta), Ok(wasm_meta)) = (fs::metadata(&js_path), fs::metadata(&wasm_path)) else {
        return false;
    };
    if !js_meta.is_file() || !wasm_meta.is_file() {
        return false;
    }
    let (Ok(js_mtime), Ok(wasm_mtime)) = (js_meta.modified(), wasm_meta.modified()) else {
        return false;
    };
    let oldest_out = js_mtime.min(wasm_mtime);
    latest_source_mtime(workspace_root).is_some_and(|src_mtime| oldest_out >= src_mtime)
}

fn latest_source_mtime(workspace_root: &Path) -> Option<SystemTime> {
    let mut latest = None;
    for path in [
        workspace_root.join("Cargo.lock"),
        workspace_root.join("Cargo.toml"),
        workspace_root.join("crates/collector/Cargo.toml"),
        workspace_root.join("crates/sdk/humanymous-core/Cargo.toml"),
    ] {
        update_latest(&mut latest, &path);
    }
    for dir in [
        workspace_root.join("crates/collector/src"),
        workspace_root.join("crates/sdk/humanymous-core/src"),
    ] {
        walk_latest(&mut latest, &dir);
    }
    latest
}

fn update_latest(latest: &mut Option<SystemTime>, path: &Path) {
    if let Ok(meta) = fs::metadata(path)
        && let Ok(mtime) = meta.modified()
    {
        *latest = Some(match *latest {
            Some(prev) => prev.max(mtime),
            None => mtime,
        });
    }
}

fn walk_latest(latest: &mut Option<SystemTime>, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            walk_latest(latest, &path);
        } else if file_type.is_file() {
            update_latest(latest, &path);
        }
    }
}

fn build_bundle(workspace_root: &Path, target: &Path, out_dir: &Path) -> Option<()> {
    let staging = target.join(format!("wasm-collector-staging-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).ok()?;

    let built = build_into_staging(workspace_root, target, &staging);
    if built.is_none() {
        let _ = fs::remove_dir_all(&staging);
        return None;
    }

    if fs::create_dir_all(out_dir).is_err() {
        let _ = fs::remove_dir_all(&staging);
        return None;
    }
    let copied = fs::copy(staging.join("detector.js"), out_dir.join("detector.js")).is_ok()
        && fs::copy(
            staging.join("detector_bg.wasm"),
            out_dir.join("detector_bg.wasm"),
        )
        .is_ok();
    let _ = fs::remove_dir_all(&staging);
    copied.then_some(())
}

fn build_into_staging(workspace_root: &Path, target: &Path, staging: &Path) -> Option<()> {
    let src_mtime = latest_source_mtime(workspace_root);
    let primary_wasm = target
        .join("wasm32-unknown-unknown")
        .join("release")
        .join("humanymous_collector.wasm");
    let isolated_target = target.join("wasm-collector-build");
    let isolated_wasm = isolated_target
        .join("wasm32-unknown-unknown")
        .join("release")
        .join("humanymous_collector.wasm");

    let mut wasm_artifact = [primary_wasm, isolated_wasm].into_iter().find(|candidate| {
        fs::metadata(candidate)
            .and_then(|m| m.modified())
            .ok()
            .zip(src_mtime)
            .is_some_and(|(artifact, src)| artifact >= src)
    });

    if let Some(bindgen) = find_wasm_bindgen() {
        if wasm_artifact.is_none() {
            let cargo_target = if running_in_test_harness() {
                &isolated_target
            } else {
                target
            };
            let status = Command::new("cargo")
                .args([
                    "build",
                    "--locked",
                    "--target",
                    "wasm32-unknown-unknown",
                    "-p",
                    "humanymous-collector",
                    "--release",
                    "--target-dir",
                ])
                .arg(cargo_target)
                .current_dir(workspace_root)
                .status()
                .ok()?;
            if !status.success() {
                return None;
            }
            wasm_artifact = Some(
                cargo_target
                    .join("wasm32-unknown-unknown")
                    .join("release")
                    .join("humanymous_collector.wasm"),
            );
        }
        let wasm_artifact = wasm_artifact?;
        let status = Command::new(bindgen)
            .args(["--target", "web", "--out-dir"])
            .arg(staging)
            .args(["--out-name", "detector"])
            .arg(&wasm_artifact)
            .current_dir(workspace_root)
            .status()
            .ok()?;
        return status.success().then_some(());
    }

    // Fallback to `wasm-pack` when `wasm-bindgen` 0.2.130 is not yet cached.
    let cargo_target = if running_in_test_harness() {
        &isolated_target
    } else {
        target
    };
    let status = Command::new("wasm-pack")
        .arg("build")
        .arg(workspace_root.join("crates/collector"))
        .args(["--target", "web", "--release", "--out-dir"])
        .arg(staging)
        .args(["--out-name", "detector", "--", "--locked"])
        .env("CARGO_TARGET_DIR", cargo_target)
        .current_dir(workspace_root)
        .status()
        .ok()?;
    status.success().then_some(())
}

fn find_wasm_bindgen() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "wasm-bindgen.exe"
    } else {
        "wasm-bindgen"
    };
    if is_pinned_bindgen(Path::new(exe_name)) {
        return Some(PathBuf::from(exe_name));
    }
    for cache_root in wasm_pack_cache_roots() {
        let Ok(entries) = fs::read_dir(&cache_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let candidate = entry.path().join(exe_name);
            if candidate.is_file() && is_pinned_bindgen(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn wasm_pack_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join(".wasm-pack"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        roots.push(PathBuf::from(xdg).join(".wasm-pack"));
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home = PathBuf::from(home);
        roots.push(home.join(".cache").join(".wasm-pack"));
        roots.push(home.join("Library").join("Caches").join(".wasm-pack"));
    }
    roots
}

fn is_pinned_bindgen(bin: &Path) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| {
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .ends_with(BINDGEN_VERSION)
        })
}

/// Read and validate `detector.js` + `detector_bg.wasm` from `dir`.
pub(super) fn load_and_validate(dir: &Path) -> Option<Bundle> {
    let wasm = read_bounded(&dir.join("detector_bg.wasm"), MAX_DETECTOR_BYTES)?;
    validate_detector_bytes(&wasm).ok()?;
    if !wasm.starts_with(WASM_MAGIC) {
        return None;
    }
    let js = read_bounded(&dir.join("detector.js"), MAX_JS_BYTES)?;
    if js.is_empty() || std::str::from_utf8(&js).is_err() {
        return None;
    }
    Some(Bundle { js, wasm })
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return None;
    }
    Some(bytes)
}
