use crate::{Options, evidence, fixture::Directory, harness};
use humanymous_platform::testing::process::capture;
use serde_json::{Value, json};
use std::{fs, io, path::Path, process::Command, time::Duration};

pub fn binary(directory: &Path, name: &str) -> std::path::PathBuf {
    directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}
fn assert(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}
fn names(path: &Path) -> io::Result<Vec<String>> {
    let mut files = fs::read_dir(path)?
        .map(|r| r.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    files.sort();
    Ok(files)
}
fn cli(options: &Options) -> io::Result<Value> {
    let fixture = Directory::new()?;
    let root = fixture.path();
    let artifact = root.join("artifact");
    fs::write(&artifact, b"owned nonexecuted native provisioning fixture")?;
    let digest = evidence::digest(&artifact)?;
    let before = names(root)?;
    let mut rows = Vec::new();
    for (action, dry, valid) in [
        ("verify", false, true),
        ("install", true, true),
        ("verify", false, false),
    ] {
        let mut command = Command::new(binary(&options.binaries, "humanymous"));
        command
            .arg("artifact")
            .arg(action)
            .arg("--artifact")
            .arg(&artifact)
            .arg("--destination")
            .arg(root.join("installed"))
            .args([
                "--sha256",
                if valid {
                    &digest
                } else {
                    "0000000000000000000000000000000000000000000000000000000000000000"
                },
                "--local-management-verified",
            ]);
        if dry {
            command.arg("--dry-run");
        }
        let output = capture(&mut command, b"", Duration::from_secs(15), 65536)?;
        assert(
            output.status.success() == valid,
            "CLI artifact verify/dry-run/digest prerequisite mismatch",
        )?;
        assert(
            names(root)? == before && evidence::digest(&artifact)? == digest,
            "read-only CLI mutated fixture",
        )?;
        rows.push(json!({"action":action,"dry_run":dry,"digest_valid":valid,"exit_code":output.status.code(),"snapshot_unchanged":true}));
    }
    Ok(json!(rows))
}
fn reject_invalid(options: &Options) -> io::Result<Value> {
    let mut rows = Vec::new();
    for name in ["humanymous-runtime", "humanymous-authority"] {
        let output = capture(
            &mut Command::new(binary(&options.binaries, name)),
            b"{}",
            Duration::from_secs(15),
            65536,
        )?;
        assert(
            !output.status.success() && output.stdout.is_empty(),
            "invalid configuration produced readiness/success",
        )?;
        rows.push(json!({"binary":name,"exit_code":output.status.code(),"readiness_bytes":output.stdout.len()}));
    }
    Ok(json!(rows))
}
fn local_only_admin(options: &Options) -> io::Result<Value> {
    let fixture = Directory::new()?;
    let root = fixture.path();
    let mut rows = Vec::new();
    for (probe, flag, addr) in [
        ("demo-admin-non-loopback", "--admin-addr", "0.0.0.0:8445"),
        ("demo-core-non-loopback", "--core-addr", "0.0.0.0:8080"),
    ] {
        let mut command = Command::new(binary(&options.binaries, "humanymous"));
        command.args([
            "demo",
            flag,
            addr,
            "--state-dir",
            &root.join("state").to_string_lossy(),
        ]);
        let output = capture(&mut command, b"", Duration::from_secs(15), 65536)?;
        assert(
            !output.status.success() && output.stdout.is_empty(),
            "non-loopback demo listener must fail closed",
        )?;
        rows.push(json!({"probe":probe,"exit_code":output.status.code(),"readiness_bytes":output.stdout.len()}));
    }
    let output = capture(
        &mut Command::new(binary(&options.binaries, "humanymous-runtime")),
        br#"{"admin":{"listen":"0.0.0.0:8445"}}"#,
        Duration::from_secs(15),
        65536,
    )?;
    assert(
        !output.status.success() && output.stdout.is_empty(),
        "non-loopback runtime admin config must fail closed",
    )?;
    rows.push(json!({"probe":"runtime-admin-non-loopback","exit_code":output.status.code(),"readiness_bytes":output.stdout.len()}));
    Ok(json!(rows))
}
fn documentation_examples(options: &Options) -> io::Result<Value> {
    let fixture = Directory::new()?;
    let root = fixture.path();
    let mut rows = Vec::new();
    let bin = binary(&options.binaries, "humanymous");

    let version_out = capture(
        Command::new(&bin).arg("--version"),
        b"",
        Duration::from_secs(15),
        65536,
    )?;
    let version_text =
        String::from_utf8(version_out.stdout).map_err(|_| io::Error::other("non-UTF8 version"))?;
    assert(
        version_out.status.success() && version_text.trim().starts_with("humanymous "),
        "documented humanymous --version failed",
    )?;
    rows.push(json!({"example":"humanymous --version","exit_code":version_out.status.code(),"stdout_bytes":version_text.len()}));

    let help_out = capture(
        Command::new(&bin).arg("--help"),
        b"",
        Duration::from_secs(15),
        65536,
    )?;
    let help_text =
        String::from_utf8(help_out.stdout).map_err(|_| io::Error::other("non-UTF8 help"))?;
    assert(
        help_out.status.success()
            && ["demo", "check", "init", "serve", "authority"]
                .iter()
                .all(|cmd| help_text.contains(cmd)),
        "documented humanymous --help missing expected subcommands",
    )?;
    rows.push(json!({"example":"humanymous --help","exit_code":help_out.status.code(),"stdout_bytes":help_text.len()}));

    let schema_out = capture(
        Command::new(&bin).args(["check", "schema"]),
        b"",
        Duration::from_secs(15),
        65536,
    )?;
    let schema_json: Value = serde_json::from_slice(&schema_out.stdout)
        .map_err(|e| io::Error::other(format!("invalid check schema JSON: {e}")))?;
    assert(
        schema_out.status.success() && schema_json["schema_version"] == "humanymous.doctor.v1",
        "documented humanymous check schema failed",
    )?;
    rows.push(json!({"example":"humanymous check schema","exit_code":schema_out.status.code(),"stdout_bytes":schema_out.stdout.len()}));

    let obs = root.join("observation.json");
    fs::write(
        &obs,
        serde_json::to_vec_pretty(&json!({
            "target_url": "http://127.0.0.1:8080",
            "scope": "loopback_or_lab",
            "tls_version": null,
            "alpn": "http/1.1",
            "status_code": 200,
            "response_headers": {"x-content-type-options": "nosniff"},
            "set_cookies": [],
            "has_humanymous_endpoints": true,
            "has_equivalent_bot_defense": false,
            "has_client_collector": true,
            "collector_integrity_bound": true,
            "has_step_up_challenge": true,
            "fail_closed_on_missing_signals": true,
            "a11y_accessible_challenge": true
        }))?,
    )?;
    let check_out = capture(
        Command::new(&bin).args(["check", "--input", &obs.to_string_lossy()]),
        b"",
        Duration::from_secs(15),
        65536,
    )?;
    let check_json: Value = serde_json::from_slice(&check_out.stdout)
        .map_err(|e| io::Error::other(format!("invalid check output JSON: {e}")))?;
    assert(
        check_out.status.success() && check_json.is_object(),
        "documented humanymous check --input failed",
    )?;
    rows.push(json!({"example":"humanymous check --input","exit_code":check_out.status.code(),"stdout_bytes":check_out.stdout.len()}));

    let init_out = capture(
        Command::new(&bin).args(["init", "--framework", "electron", "--dry-run"]),
        b"",
        Duration::from_secs(15),
        65536,
    )?;
    assert(
        init_out.status.success()
            && !init_out.stdout.is_empty()
            && names(root)? == vec!["observation.json".to_owned()],
        "documented humanymous init --dry-run failed or mutated fixture",
    )?;
    rows.push(json!({"example":"humanymous init --dry-run","exit_code":init_out.status.code(),"stdout_bytes":init_out.stdout.len()}));

    Ok(json!(rows))
}
fn validate_native_coverage(coverage: &Value) -> io::Result<(u64, u64)> {
    assert(
        coverage["complete"] == true && coverage["failures"].as_array().is_some_and(Vec::is_empty),
        "native harness coverage incomplete or reported failures",
    )?;
    let rows = coverage["harnesses"]
        .as_array()
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| io::Error::other("native harness rows absent"))?;
    let mut raw_ignored = 0u64;
    let mut unaccounted_skips = 0u64;
    for row in rows {
        let ignored = row["ignored"].as_u64().unwrap_or(0);
        raw_ignored = raw_ignored
            .checked_add(ignored)
            .ok_or_else(|| io::Error::other("native ignored count overflow"))?;
        let valid = row["validated"] == true && row["failed"] == 0 && row["exit_code"] == 0;
        if !valid {
            unaccounted_skips = unaccounted_skips
                .checked_add(ignored.max(1))
                .ok_or_else(|| io::Error::other("native skip count overflow"))?;
        }
        assert(valid, "native harness execution or accounting failed")?;
    }
    Ok((raw_ignored, unaccounted_skips))
}
pub fn run(options: &Options) -> io::Result<i32> {
    let identity = evidence::identity(options.expected_sid.as_deref())?;
    crate::fixture::actor_environment(options.expected_sid.as_deref())?;
    let source = match &options.source {
        Some(path) => serde_json::from_slice(&fs::read(path)?)?,
        None => evidence::source(false)?,
    };
    evidence::verify_snapshot(&source)?;
    let mut report = json!({"schema":1,"kind":"native","status":"blocked","qualification":"component-only","source_sha":source["source_sha"],"source":source,"documentation_review_sha256":evidence::digest(Path::new("docs/reviews.json"))?,"documentation_examples_executed":false,"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"actor":identity,"errors":0,"skips":0,"cases":[],"missing_required_cases":["local-only-admin","documentation-examples"],"unsupported":["raw-tls-h2-positive-capture","real-browser-collector","OS-service-activation","remote-machine-peer-denial"],"full_runtime_qualified":false,"full_product_qualified":false});
    report["missing_required_cases"]
        .as_array_mut()
        .unwrap()
        .extend(
            crate::service::catalog::CASES
                .iter()
                .map(|case| json!(case.id)),
        );
    let result = (|| -> io::Result<()> {
        let manifests = match &options.manifest {
            Some(path) => serde_json::from_slice(&fs::read(path)?)?,
            None => harness::prepare(
                &options.report,
                &options.binaries,
                harness::Scope::Native,
                &report["source"],
            )?,
        };
        let packages = harness::packages::Packages::load(
            &report["source"],
            &options.report,
            options.package_metadata.as_deref(),
        )?;
        for (name, role) in [
            ("humanymous", harness::packages::Role::CliBinary),
            ("humanymous-runtime", harness::packages::Role::GatewayBinary),
            (
                "humanymous-authority",
                harness::packages::Role::AuthorityBinary,
            ),
        ] {
            let path = binary(&options.binaries, name).canonicalize()?;
            let products = manifests["products"]
                .as_array()
                .ok_or_else(|| io::Error::other("compiled products absent"))?;
            let row = products
                .iter()
                .find(|r| packages.matches(r, role))
                .ok_or_else(|| io::Error::other("required compiled binary missing"))?;
            assert(
                row["executable"] == json!(path) && row["sha256"] == evidence::digest(&path)?,
                "product path/digest differs from Cargo build",
            )?;
        }
        report["manifest"] = manifests.clone();
        harness::execute(
            &manifests["harnesses"],
            &options.report,
            &mut report["coverage"],
            harness::Scope::Native,
            &packages,
        )?;
        let (raw_ignored, unaccounted_skips) = validate_native_coverage(&report["coverage"])?;
        report["raw_ignored_tests"] = json!(raw_ignored);
        report["skips"] = json!(unaccounted_skips);
        let cli = cli(options)?;
        let refusals = reject_invalid(options)?;
        let admin = local_only_admin(options)?;
        let docs = documentation_examples(options)?;
        report["documentation_examples_executed"] = json!(true);
        report["cases"] = json!([
            {"id":"startup","status":"passed","evidence":"actual gateway-native-process harness readiness assertion"},
            {"id":"configuration-invalid","status":"passed","evidence":refusals},
            {"id":"doctor","status":"passed","evidence":cli},
            {"id":"install-dry-run-no-mutation","status":"passed","evidence":"CLI process snapshots and artifact bytes unchanged"},
            {"id":"local-only-admin","status":"passed","evidence":admin},
            {"id":"restart-replay","status":"passed","evidence":"gateway-native-process and authority-native-process harness replay and restart assertions"},
            {"id":"storage-failure-closed","status":"passed","evidence":"authority concurrent_nonce_reservation_and_durable_failure actual-process assertion"},
            {"id":"documentation-examples","status":"passed","evidence":docs},
            {"id":"capture-prerequisite-refusal","status":"passed","evidence":"authority real_ipc_auth_replay_body_scope_capture_and_restart_epoch actual-process assertion"}
        ]);
        evidence::verify_snapshot(&report["source"])?;
        assert(
            unaccounted_skips == 0,
            "unaccounted skipped tests cannot qualify full product",
        )?;
        report["status"] = "passed".into();
        report["qualification"] = "full-product".into();
        report["full_product_qualified"] = json!(true);
        report["missing_required_cases"] = json!([]);
        Ok(())
    })();
    if let Err(error) = result {
        report["status"] = "failed".into();
        report["errors"] = 1.into();
        report["error"] = error.to_string().into();
        report["full_product_qualified"] = json!(false);
    }
    evidence::write(&options.report, &report)?;
    Ok(if report["status"] == "passed" {
        0
    } else if report["errors"] == 0 {
        2
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_native_coverage_separates_accounted_ignored_from_skips() {
        let good = json!({
            "complete": true,
            "failures": [],
            "harnesses": [
                {"target": "humanymous_runtime", "validated": true, "failed": 0, "exit_code": 0, "ignored": 2},
                {"target": "service_process", "validated": true, "failed": 0, "exit_code": 0, "ignored": 1}
            ]
        });
        assert_eq!(validate_native_coverage(&good).unwrap(), (3, 0));

        let mut incomplete = good.clone();
        incomplete["complete"] = json!(false);
        assert!(validate_native_coverage(&incomplete).is_err());

        let mut with_failures = good.clone();
        with_failures["failures"] = json!([{"code": "coverage-accounting"}]);
        assert!(validate_native_coverage(&with_failures).is_err());

        let mut unvalidated = good.clone();
        unvalidated["harnesses"][1]["validated"] = json!(false);
        assert!(validate_native_coverage(&unvalidated).is_err());

        let mut failed_test = good;
        failed_test["harnesses"][0]["failed"] = json!(1);
        assert!(validate_native_coverage(&failed_test).is_err());
    }
}
