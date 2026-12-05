//! Closed Native FFI 3-Tier surface gate (`humanymous-delivery -- native-surface`).
//!
//! Validates `adapters/native/pilot-contract.json`, verifies that every Tier 2A/2B
//! demo surface path exists under `adapters/native/demos/`, executes Tier 1 Rust
//! ABI negative/layout unit tests, builds the release `humanymous-native-abi-export`
//! cdylib, and verifies the centralized Tier 3 `native_ffi_surface` suite.
use crate::{Result, read_json, require, source};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

const RECEIPT_SCHEMA: &str = "humanymous.native-ffi-surface-receipt/1";
const REQUIRED_TIER2A: [&str; 4] = ["c-cpp", "dotnet", "go", "electron"];
const REQUIRED_UNQUALIFIED: [&str; 4] = [
    "android-real-device-play-integrity",
    "ios-real-device-app-attest",
    "unity-il2cpp-editor-build",
    "unreal-editor-plugin-build",
];

fn run_cargo(root: &Path, args: &[&str]) -> Result<bool> {
    Command::new("cargo")
        .args(args)
        .current_dir(root)
        .status()
        .map(|s| s.success())
        .map_err(|e| e.to_string())
}

/// Validate `adapters/native/pilot-contract.json` and demo directory layout.
pub fn verify_contract_and_layout(root: &Path) -> Result<Value> {
    let contract_path = root.join("adapters/native/pilot-contract.json");
    let contract = read_json(&contract_path)?;
    let three_tier = &contract["threeTierVerification"];
    require(
        three_tier["receiptSchema"].as_str() == Some(RECEIPT_SCHEMA),
        "pilot-contract.json missing threeTierVerification.receiptSchema",
    )?;
    require(
        three_tier["demosRoot"].as_str() == Some("adapters/native/demos"),
        "pilot-contract.json demosRoot must stay centralized at adapters/native/demos",
    )?;
    let tier2a = three_tier["tier2aDemoSurfaces"]
        .as_array()
        .ok_or("pilot-contract.json tier2aDemoSurfaces absent")?;
    for id in REQUIRED_TIER2A {
        let entry = tier2a
            .iter()
            .find(|s| s["id"].as_str() == Some(id))
            .ok_or_else(|| format!("missing Tier 2A demo surface in contract: {id}"))?;
        let rel = entry["path"]
            .as_str()
            .ok_or_else(|| format!("missing path for Tier 2A surface {id}"))?;
        require(
            root.join(rel).is_dir(),
            format!("declared Tier 2A demo surface directory missing: {rel}"),
        )?;
    }
    require(
        root.join("adapters/native/demos/mobile-contract/binding-contract.json")
            .is_file(),
        "Tier 2B mobile-contract binding-contract.json missing",
    )?;
    let unqualified = three_tier["unqualifiedSurfaces"]
        .as_array()
        .ok_or("pilot-contract.json unqualifiedSurfaces absent")?;
    for item in REQUIRED_UNQUALIFIED {
        require(
            unqualified.iter().any(|v| v.as_str() == Some(item)),
            format!("pilot-contract.json must disclose unqualified surface: {item}"),
        )?;
    }
    Ok(contract)
}

/// Execute the Native FFI 3-Tier surface gate and emit a sanitized JSON summary.
pub fn run(root: &Path) -> Result<()> {
    let _contract = verify_contract_and_layout(root)?;
    let snap = source::snapshot(root)?;
    let source_sha = snap["source_sha"]
        .as_str()
        .ok_or("source_sha absent")?
        .to_owned();

    require(
        run_cargo(
            root,
            &[
                "test",
                "--locked",
                "-p",
                "humanymous-native-abi",
                "-p",
                "humanymous-native-abi-export",
            ],
        )?,
        "Tier 1 native-abi / native-abi-export tests failed",
    )?;

    require(
        run_cargo(
            root,
            &[
                "build",
                "--locked",
                "--release",
                "-p",
                "humanymous-native-abi-export",
            ],
        )?,
        "release build of humanymous-native-abi-export failed",
    )?;

    let lib_name = if cfg!(target_os = "windows") {
        "humanymous_native_abi_export.dll"
    } else if cfg!(target_os = "macos") {
        "libhumanymous_native_abi_export.dylib"
    } else {
        "libhumanymous_native_abi_export.so"
    };
    let lib_path = root.join("target/release").join(lib_name);
    require(
        lib_path.is_file(),
        format!(
            "expected release ABI library absent: {}",
            lib_path.display()
        ),
    )?;
    let abi_library_sha256 = source::file(&lib_path)?;
    let header_sha256 = source::file(&root.join("adapters/native/cbindgen.toml"))?;

    require(
        run_cargo(
            root,
            &[
                "test",
                "--locked",
                "-p",
                "humanymous-lab-runner",
                "native_ffi_surface",
            ],
        )?,
        "Tier 3 lab-runner native_ffi_surface tests failed",
    )?;

    let summary = json!({
        "schema": RECEIPT_SCHEMA,
        "status": "passed",
        "source_sha": source_sha,
        "abi_library_sha256": abi_library_sha256,
        "header_sha256": header_sha256,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "tier1_clean_room_passed": true,
        "tier2a_contract_surfaces": REQUIRED_TIER2A,
        "unqualified_surfaces": REQUIRED_UNQUALIFIED,
        "full_product_qualified": false
    });
    println!(
        "{}",
        serde_json::to_string(&summary).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .canonicalize()
            .expect("canonical repo root")
    }

    #[test]
    fn committed_native_pilot_contract_and_demos_layout_validate() {
        let contract = verify_contract_and_layout(&repo_root())
            .expect("committed native pilot-contract.json and demos/ layout must validate");
        assert_eq!(
            contract["threeTierVerification"]["receiptSchema"],
            RECEIPT_SCHEMA
        );
    }
}
