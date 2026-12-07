//! Clean-room Docker runner for Native ABI C11 & C++17 dynamic consumers.
#![forbid(unsafe_code)]

use std::{
    fs,
    path::Path,
    process::{Command, ExitCode},
};

const LIB_PATH: &str = "/opt/native-abi/lib/libhumanymous_native_abi_export.so";
const HEADER_PATH: &str = "/opt/native-abi/include/native-abi-v1.h";
const LOCK_PATH: &str = "/opt/native-abi/source-Cargo.lock";

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn non_root_uid() -> Result<u32, &'static str> {
    let status = fs::read_to_string("/proc/self/status").map_err(|_| "proc status unavailable")?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(uid_str) = rest.split_whitespace().nth(1)
        {
            let uid: u32 = uid_str.parse().map_err(|_| "invalid effective uid")?;
            if uid == 0 {
                return Err("non-root clean-room actor required");
            }
            return Ok(uid);
        }
    }
    Err("effective uid absent")
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program} spawn failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{program} {:?} exited {}: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn sha256_file(path: &str) -> Result<String, String> {
    let out = run_cmd("/usr/bin/sha256sum", &["--", path])?;
    let hex = out
        .split_whitespace()
        .next()
        .ok_or_else(|| format!("sha256 missing for {path}"))?;
    if !lower_hex(hex, 64) {
        return Err(format!("invalid sha256 for {path}"));
    }
    Ok(hex.to_owned())
}

fn verify_clang_layout(compiler: &str, lang: &str, std_flag: &str) -> Result<(), String> {
    let out = Command::new(compiler)
        .args([
            "-x",
            lang,
            std_flag,
            "-fsyntax-only",
            "-Xclang",
            "-fdump-record-layouts-complete",
            HEADER_PATH,
        ])
        .output()
        .map_err(|e| format!("{compiler} layout check spawn failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{compiler} {std_flag} syntax check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for expected in [
        "struct HumanymousNativeVersionV1",
        "struct HumanymousNativeReplyV1",
        "struct HumanymousNativeCommandV1",
        "struct HumanymousNativeResponseV1",
        "sizeof=16",
        "sizeof=88",
        "sizeof=48",
    ] {
        if !text.contains(expected) {
            return Err(format!(
                "{compiler} {std_flag} layout output missing {expected}"
            ));
        }
    }
    Ok(())
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn run() -> Result<(), String> {
    if std::env::var("HUMANYMOUS_NATIVE_ABI_OWNED_DOCKER").as_deref() != Ok("1") {
        return Err("explicit HUMANYMOUS_NATIVE_ABI_OWNED_DOCKER=1 marker required".into());
    }
    let uid = non_root_uid()?;
    let source_rev = option_env!("HUMANYMOUS_SOURCE_REV").unwrap_or("");
    let source_manifest = option_env!("HUMANYMOUS_SOURCE_MANIFEST").unwrap_or("");
    if !lower_hex(source_rev, 40) || !lower_hex(source_manifest, 64) {
        return Err("unbound build source identity".into());
    }
    if !Path::new(LIB_PATH).is_file() || !Path::new(HEADER_PATH).is_file() {
        return Err("required native ABI library or header absent".into());
    }
    let header_text = fs::read_to_string(HEADER_PATH).map_err(|e| e.to_string())?;
    if !header_text.contains("humanymous_native_abi_v1(") {
        return Err("generated header missing humanymous_native_abi_v1 declaration".into());
    }

    let gcc_ver = run_cmd("gcc", &["--version"])?
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let clang_ver = run_cmd("clang", &["--version"])?
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let cbindgen_ver = fs::read_to_string("/opt/native-abi/cbindgen.version")
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned();

    run_cmd(
        "gcc",
        &["-x", "c", "-std=c11", "-fsyntax-only", HEADER_PATH],
    )?;
    run_cmd(
        "g++",
        &["-x", "c++", "-std=c++17", "-fsyntax-only", HEADER_PATH],
    )?;
    verify_clang_layout("clang", "c", "-std=c11")?;
    verify_clang_layout("clang++", "c++", "-std=c++17")?;

    let ldd_gpp = run_cmd("ldd", &["/opt/native-abi/bin/demo_cpp17_gpp"])?;
    let ldd_clangpp = run_cmd("ldd", &["/opt/native-abi/bin/demo_cpp17_clangpp"])?;
    if !ldd_gpp.contains("libhumanymous_native_abi_export.so")
        || !ldd_clangpp.contains("libhumanymous_native_abi_export.so")
    {
        return Err(
            "C++17 binary missing dynamic link to libhumanymous_native_abi_export.so".into(),
        );
    }

    let c11_gcc = run_cmd("/opt/native-abi/bin/demo_c11_gcc", &[LIB_PATH])?;
    let c11_clang = run_cmd("/opt/native-abi/bin/demo_c11_clang", &[LIB_PATH])?;
    let cpp17_gpp = run_cmd("/opt/native-abi/bin/demo_cpp17_gpp", &[])?;
    let cpp17_clangpp = run_cmd("/opt/native-abi/bin/demo_cpp17_clangpp", &[])?;

    for (label, out, expected) in [
        ("c11_gcc", &c11_gcc, "\"status\":\"passed\""),
        ("c11_clang", &c11_clang, "\"status\":\"passed\""),
        ("cpp17_gpp", &cpp17_gpp, "\"status\":\"passed\""),
        ("cpp17_clangpp", &cpp17_clangpp, "\"status\":\"passed\""),
    ] {
        if !out.contains(expected) {
            return Err(format!("{label} did not report passed: {out}"));
        }
    }

    let so_sha256 = sha256_file(LIB_PATH)?;
    let header_sha256 = sha256_file(HEADER_PATH)?;
    let lock_sha256 = sha256_file(LOCK_PATH)?;

    println!(
        "{{\"schema\":\"humanymous.native-abi.cleanroom/0.1\",\"status\":\"passed\",\"full_product_qualified\":false,\"uid\":{},\"source_revision\":\"{}\",\"source_manifest\":\"{}\",\"cargo_lock_sha256\":\"{}\",\"abi_library_sha256\":\"{}\",\"header_sha256\":\"{}\",\"cbindgen\":\"{}\",\"gcc\":\"{}\",\"clang\":\"{}\",\"runs\":[{{\"compiler\":\"gcc-c11\",\"output\":{}}},{{\"compiler\":\"clang-c11\",\"output\":{}}},{{\"compiler\":\"g++-cpp17\",\"output\":{}}},{{\"compiler\":\"clang++-cpp17\",\"output\":{}}}]}}",
        uid,
        source_rev,
        source_manifest,
        lock_sha256,
        so_sha256,
        header_sha256,
        json_escape(&cbindgen_ver),
        json_escape(&gcc_ver),
        json_escape(&clang_ver),
        c11_gcc,
        c11_clang,
        cpp17_gpp,
        cpp17_clangpp,
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("native-abi cleanroom pilot failed: {error}");
            ExitCode::FAILURE
        }
    }
}
