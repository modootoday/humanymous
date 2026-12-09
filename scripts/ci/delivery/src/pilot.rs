//! Integrates owning Rust runners; component success cannot qualify a product.
use crate::{Result, command, evidence, read_json, require, source, write_json};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};
pub fn required(kind: &str) -> Result<&'static [&'static str]> {
    match kind {
        "native" => Ok(&[
            "startup",
            "configuration-invalid",
            "doctor",
            "install-dry-run-no-mutation",
            "local-only-admin",
            "restart-replay",
            "storage-failure-closed",
            "documentation-examples",
        ]),
        "browser" | "browser-product" => Ok(&[
            "collector-parity",
            "challenge-keyboard",
            "challenge-assistive",
            "missing-signals-closed",
            "human-control",
            "coherent-browser-ceiling",
            "documentation-examples",
        ]),
        "docker" => Ok(&[
            "attack-catalog",
            "gate",
            "pass",
            "swarm",
            "deployment",
            "human-control",
            "raw-tls-h2",
            "audit-restart",
            "origin-isolation",
            "documentation-examples",
        ]),
        _ => Err("unknown pilot kind".into()),
    }
}
fn validate_images(report: &Value) -> Result<()> {
    require(
        report["images"].as_array().is_some_and(|images| {
            !images.is_empty()
                && images.iter().all(|image| {
                    image.as_str().is_some_and(|image| {
                        image.strip_prefix("sha256:").is_some_and(|digest| {
                            digest.len() == 64
                                && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                    })
                })
        }),
        "immutable Docker image identities required",
    )
}
pub fn check_attestation(root: &Path) -> Result<Option<(Value, String)>> {
    let path = root.join("scripts/ci/human-gate-attestation.json");
    if !path.is_file() {
        return Ok(None);
    }
    let attestation = read_json(&path)?;
    let expected_version = crate::registry::version(root)?;
    let evidence_sha = verify_attestation_metadata(root, &attestation, &expected_version)?;
    Ok(Some((attestation, evidence_sha)))
}
fn verify_attestation_metadata(
    root: &Path,
    attestation: &Value,
    expected_version: &str,
) -> Result<String> {
    require(
        attestation["schema"] == "humanymous.owner-human-gate-attestation/1",
        "owner human-gate attestation schema mismatch",
    )?;
    require(
        attestation["version"] == expected_version,
        "owner human-gate attestation version mismatch",
    )?;
    require(
        attestation["owner"]
            .as_str()
            .is_some_and(|owner| !owner.trim().is_empty()),
        "owner human-gate attestation owner missing",
    )?;
    let evidence = attestation["evidence"]
        .as_str()
        .ok_or("owner human-gate attestation evidence path missing")?;
    require(
        source::safe_relative(evidence)
            && evidence.starts_with(".spec/evidence/")
            && root.join(evidence).is_file(),
        "owner human-gate attestation evidence must exist under .spec/evidence/",
    )?;
    let actual_evidence_sha = source::file(&root.join(evidence))?;
    require(
        attestation["evidence_sha256"] == actual_evidence_sha,
        "owner human-gate attestation evidence digest stale",
    )?;
    let pilots = attestation["pilots"]
        .as_object()
        .ok_or("owner human-gate attestation pilots missing")?;
    let expected_kinds: BTreeSet<&str> = ["docker", "browser", "browser-product"].into();
    let actual_kinds: BTreeSet<&str> = pilots.keys().map(String::as_str).collect();
    require(
        actual_kinds == expected_kinds,
        "owner human-gate attestation must cover exact docker/browser/browser-product pilots only",
    )?;
    for (kind, entry) in pilots {
        let _ = parse_allowed_blocked(kind, entry)?;
    }
    Ok(actual_evidence_sha)
}
fn parse_allowed_blocked<'a>(kind: &str, entry: &'a Value) -> Result<BTreeSet<&'a str>> {
    let valid: BTreeSet<&str> = required(kind)?.iter().copied().collect();
    let raw = entry["allowed_blocked_cases"]
        .as_array()
        .ok_or_else(|| format!("allowed_blocked_cases missing for {kind}"))?;
    let mut allowed = BTreeSet::new();
    for item in raw {
        let id = item
            .as_str()
            .ok_or_else(|| format!("non-string blocked case in {kind}"))?;
        require(
            valid.contains(id) && allowed.insert(id),
            format!("invalid or duplicate allowed_blocked_case `{id}` for {kind}"),
        )?;
    }
    require(
        !allowed.is_empty() && allowed.len() < valid.len(),
        format!("allowed_blocked_cases for {kind} must leave at least one automated passing case"),
    )?;
    Ok(allowed)
}
pub fn validate_attested(
    report: &Value,
    kind: &str,
    head: &str,
    review: &str,
    attestation: &Value,
    expected_version: &str,
    actual_evidence_sha: &str,
) -> Result<()> {
    require(
        matches!(kind, "docker" | "browser" | "browser-product"),
        "owner human-gate attestation applies only to docker/browser pilots",
    )?;
    require(
        attestation["schema"] == "humanymous.owner-human-gate-attestation/1"
            && attestation["version"] == expected_version
            && attestation["evidence_sha256"] == actual_evidence_sha,
        "owner human-gate attestation metadata/digest/version mismatch",
    )?;
    let allowed = parse_allowed_blocked(kind, &attestation["pilots"][kind])?;
    require(
        report["schema"] == 1 && report["kind"] == kind,
        "pilot schema/kind mismatch",
    )?;
    require(
        report["source_sha"] == head && report["documentation_review_sha256"] == review,
        "pilot source/documentation digest stale",
    )?;
    require(
        report["source_changed_during_execution"] == false,
        "source changed during attested pilot execution",
    )?;
    require(
        report["engine_venue"]["qualifying_venue"] != false,
        "an explicit cloud-container venue cannot pass attested pilot",
    )?;
    require(
        report["status"] == "blocked"
            && report["qualification"] == "component-only"
            && report["full_product_qualified"] == false,
        "attested component pilot must remain honest about component-only qualification",
    )?;
    require(
        report["errors"].as_u64() == Some(0),
        "attested pilot execution errors are not allowed",
    )?;
    require(
        report["isolation"] == "docker" && report["runtime"] == "rust",
        "only isolated Rust Docker is authoritative",
    )?;
    validate_images(report)?;
    let cases = report["cases"].as_array().ok_or("pilot cases absent")?;
    let ids: BTreeSet<_> = cases
        .iter()
        .filter_map(|case| case["id"].as_str())
        .collect();
    require(
        ids.len() == cases.len() && required(kind)?.iter().all(|id| ids.contains(id)),
        "duplicate/missing required pilot cases",
    )?;
    let mut passed_count = 0usize;
    for case in cases {
        let id = case["id"].as_str().ok_or("pilot case id missing")?;
        require(
            case["evidence"].as_str().is_some_and(|s| !s.is_empty()),
            "unreferenced pilot case",
        )?;
        match case["status"].as_str() {
            Some("passed") => passed_count += 1,
            Some("blocked") => require(
                allowed.contains(id),
                format!("unattested blocked pilot case `{id}` for {kind}"),
            )?,
            other => {
                return Err(format!(
                    "non-passing pilot case `{id}` ({}) refused under attestation",
                    other.unwrap_or("missing")
                ));
            }
        }
    }
    require(
        passed_count > 0,
        "attested pilot must have at least one passing case",
    )?;
    let components = report["components"]
        .as_array()
        .ok_or("pilot components absent")?;
    require(!components.is_empty(), "pilot components empty")?;
    for component in components {
        require(
            component["status"] != "failed"
                && component["report"]["status"] != "failed"
                && component["public_receipt_valid"] != false
                && component["exit_code"]
                    .as_i64()
                    .is_some_and(|code| code == 0 || code == 2),
            "attested pilot component failed or invalid receipt",
        )?;
        if let Some(subcases) = component["report"]["cases"].as_array() {
            require(
                !subcases.is_empty()
                    && subcases.iter().all(|sub| sub["status"] != "failed")
                    && subcases.iter().any(|sub| sub["status"] == "passed"),
                "attested pilot component assertions failed or had zero passes",
            )?;
        }
    }
    crate::merge_ready::classify(&public_summary(report), head)?;
    Ok(())
}
pub fn validate(report: &Value, kind: &str, head: &str, review: &str) -> Result<()> {
    require(
        report["schema"] == 1 && report["kind"] == kind,
        "pilot schema/kind mismatch",
    )?;
    require(
        report["source_sha"] == head && report["documentation_review_sha256"] == review,
        "pilot source/documentation digest stale",
    )?;
    require(
        report["status"] == "passed" && report["qualification"] == "full-product",
        "component/blocked pilot cannot qualify full product",
    )?;
    // A missing `engine_venue` is Null, not false, so it still validates: pilot
    // reports written before decision #152-1 carry no such field, and their
    // engine was the rule 96 affinity venue. This pilot always writes the
    // field now, with `qualifying_venue: false` for the cloud-container venue.
    require(
        report["engine_venue"]["qualifying_venue"] != false,
        "an explicit cloud-container venue cannot qualify full product",
    )?;
    require(
        report["errors"].as_u64() == Some(0) && report["skips"].as_u64() == Some(0),
        "pilot execution errors/skips are not success",
    )?;
    let cases = report["cases"].as_array().ok_or("pilot cases absent")?;
    let ids: BTreeSet<_> = cases
        .iter()
        .filter_map(|case| case["id"].as_str())
        .collect();
    require(
        ids.len() == cases.len() && required(kind)?.iter().all(|id| ids.contains(id)),
        "duplicate/missing required pilot cases",
    )?;
    require(
        cases.iter().all(|case| {
            case["status"] == "passed" && case["evidence"].as_str().is_some_and(|s| !s.is_empty())
        }),
        "non-passing or unreferenced pilot case",
    )?;
    if kind == "docker" {
        require(
            report["isolation"] == "docker" && report["runtime"] == "rust",
            "only isolated Rust Docker is authoritative",
        )?;
    }
    if kind != "native" {
        validate_images(report)?;
    }
    Ok(())
}
pub fn run(root: &Path, kind: &str, options: &[String]) -> Result<()> {
    let ids = required(kind)?;
    let venue = venue(kind, options)?;
    let before = source::snapshot(root)?;
    let head = before["source_sha"].as_str().ok_or("source SHA missing")?;
    let review = source::file(&root.join("docs/reviews.json"))?;
    let dir = evidence::bundle(root)?;
    write_json(&dir.join("delivery-source-before.json"), &before)?;
    let owner_report = dir.join("owner-report.json");
    let output = owner_report.to_str().ok_or("non-UTF8 report destination")?;
    let mut components = Vec::new();
    if kind == "native" {
        let manifest = root.join("scripts/ci/windows-native-runner/Cargo.toml");
        if manifest.is_file() {
            // The owning runner compiles exact artifacts and verifies their
            // Cargo JSON hashes. Do not repeat its build/accounting authority.
            let binary_dir = root.join("target/release");
            let actor_mode =
                if cfg!(windows) && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
                    "standard-user"
                } else {
                    "native"
                };
            let code = command::log(
                root,
                "cargo",
                &[
                    "run",
                    "--locked",
                    "--manifest-path",
                    "scripts/ci/windows-native-runner/Cargo.toml",
                    "--",
                    actor_mode,
                    "--report",
                    output,
                    "--binaries",
                    binary_dir.to_str().ok_or("non-UTF8 binary directory")?,
                ],
                &dir.join("native-owner.log"),
            )?;
            let report = if owner_report.is_file() {
                read_json(&owner_report)?
            } else {
                json!({"status":"failed","reason":"owner runner produced no report"})
            };
            components.push(json!({"owner":"native-runner","exit_code":code,"report":report}));
        } else {
            components.push(json!({"owner":"native-runner","status":"blocked","reason":"owning Rust native runner not delivered"}));
        }
    } else {
        // Compose/testlab owns orchestration, topology and actual sandbox use.
        // Do not clone that runner into CI or launch a host loopback substitute.
        let manifest = root.join("test/lab/runner/Cargo.toml");
        if manifest.is_file() {
            let mut args = vec![
                "run",
                "--locked",
                "--manifest-path",
                "test/lab/runner/Cargo.toml",
                "--",
                "run",
                "--evidence",
                dir.to_str().ok_or("non-UTF8 evidence directory")?,
            ];
            if let Some(profile) = lab_profile(kind) {
                args.push(profile);
            }
            // The lab owns the venue preflight; the pilot only forwards the
            // explicitly named venue and its engine ID.
            args.extend(venue.iter().map(String::as_str));
            args.push("--require-full");
            let code = command::log(root, "cargo", &args, &dir.join("lab-owner.log"))?;
            let report = if dir.join("lab-report.json").is_file() {
                read_json(&dir.join("lab-report.json"))?
            } else {
                json!({"status":"failed","reason":"owner produced no lab report"})
            };
            write_json(&owner_report, &report)?;
            let manifest = if dir.join("source-manifest.json").is_file() {
                read_json(&dir.join("source-manifest.json"))?
            } else {
                Value::Null
            };
            let manifest_hash = if dir.join("source-manifest.json").is_file() {
                source::file(&dir.join("source-manifest.json"))?
            } else {
                String::new()
            };
            let raw_binding = report["public_receipts"].get("wargame").is_none()
                || source::file(&dir.join("wargame-report.raw.json"))
                    .is_ok_and(|hash| report["public_receipts"]["wargame"]["raw_sha256"] == hash);
            let receipt_valid =
                raw_binding && crate::lab_receipts::validate(&report, head, &manifest_hash).is_ok();
            let public_receipt = if raw_binding {
                crate::lab_receipts::public(&report, head, &manifest_hash)
            } else {
                json!({"status":"rejected","error_code":"invalid_lab_public_receipt"})
            };
            components.push(
                json!({"owner":"lab-runner","exit_code":code,"report":report,"source":manifest,"public_receipt":public_receipt,"public_receipt_valid":receipt_valid}),
            );
        } else {
            components.push(json!({"owner":"lab-runner","status":"blocked","reason":"owning Rust Docker orchestration not delivered"}));
        }
    }
    let after = source::snapshot(root)?;
    let changed = before["manifest_sha256"] != after["manifest_sha256"]
        || before["source_sha"] != after["source_sha"];
    write_json(&dir.join("delivery-source-after.json"), &after)?;
    if !owner_report.is_file() {
        write_json(
            &owner_report,
            &json!({"status":"blocked","reason":"required owning execution/report was not available","components":components}),
        )?;
    }
    let owner = components
        .iter()
        .find(|component| component.get("report").is_some())
        .map(|component| &component["report"])
        .unwrap_or(&Value::Null);
    let cases:Vec<_>=ids.iter().map(|id| {
        let actual=owner["cases"].as_array().into_iter().flatten().find(|case|case["id"]==*id);
        match actual { Some(case)=>json!({"id":id,"status":case["status"],"evidence":"owner-report.json","detail":case["detail"]}),None=>json!({"id":id,"status":"blocked","evidence":"owner-report.json","detail":"complete product case is not yet qualified by the owning runner"}) }
    }).collect();
    let errors = usize::from(changed)
        + components
            .iter()
            .filter(|component| {
                component["status"] == "failed"
                    || component["report"]["status"] == "failed"
                    || crate::lab_diagnostics::validate(&component["report"]).is_err()
                    || component["public_receipt_valid"] == false
                    || component["exit_code"]
                        .as_i64()
                        .is_some_and(|code| code != 0 && code != 2)
            })
            .count();
    let counters: Vec<_> = components
        .iter()
        .filter(|component| component.get("report").is_some())
        .map(|component| component["report"]["skips"].as_u64())
        .collect();
    let skips = if counters.is_empty() {
        None
    } else {
        counters.into_iter().try_fold(0u64, |sum, value| {
            value.and_then(|value| sum.checked_add(value))
        })
    };
    // An explicit cloud-container venue is never a qualifying venue.
    let qualifying_venue = venue.is_empty();
    let full = qualifying_venue
        && !changed
        && errors == 0
        && components
            .iter()
            .filter(|component| component.get("report").is_some())
            .all(|component| component["exit_code"] == 0)
        && owner["qualification"] == "full-product"
        && owner["errors"].as_u64() == Some(0)
        && owner["skips"].as_u64() == Some(0)
        && owner["full_product_qualified"] == true
        && owner["source_sha"] == head
        && owner["documentation_review_sha256"] == review
        && cases.iter().all(|case| case["status"] == "passed");
    let mut images = Vec::new();
    for filename in [
        "runtime-image.json",
        "collector-image.json",
        "browser-product-image.json",
        "controls-image.json",
    ] {
        let path = dir.join(filename);
        if path.is_file() {
            let image = read_json(&path)?;
            if let Some(id) = image["Id"].as_str() {
                images.push(id.to_owned());
            }
        }
    }
    let report = json!({"schema":1,"kind":kind,"source_sha":head,"source":before,"documentation_review_sha256":review,"status":if full{"passed"}else if errors>0{"failed"}else{"blocked"},"qualification":if full{"full-product"}else{"component-only"},"full_product_qualified":full,"release_ready":full,"errors":errors,"skips":skips,"cases":cases,"components":components,"source_changed_during_execution":changed,"engine_venue":if qualifying_venue{json!({"venue":"rule-96-affinity","qualifying_venue":true})}else{json!({"venue":"cloud-container","bound_engine_id":venue[3],"authenticated_provenance":false,"qualifying_venue":false})},"isolation":if kind=="native"{"native"}else{"docker"},"runtime":"rust","images":images,"private_evidence":dir.strip_prefix(root).map_err(|e|e.to_string())?.to_string_lossy().replace('\\',"/")});
    write_json(&dir.join("delivery-pilot.json"), &report)?;
    evidence::register(&dir, "Source-bound delivery pilot")?;
    let destination = root
        .join("target/delivery-evidence")
        .join(format!("{kind}-{}.json", std::env::consts::OS));
    let mut summary = public_summary(&report);
    summary["private_report_sha256"] = json!(source::file(&dir.join("delivery-pilot.json"))?);
    write_json(&destination, &summary)?;
    // Public CI gets only the same allowlisted summary, never the private bundle.
    evidence::emit_public_summary(&format!("Source-bound {kind} pilot"), &summary)?;
    println!("pilot evidence: {}", destination.display());
    validate(&report, kind, head, &review).or_else(|full_err| {
        if matches!(kind, "docker" | "browser" | "browser-product")
            && let Some((attestation, evidence_sha)) = check_attestation(root)?
        {
            let expected_version = crate::registry::version(root)?;
            validate_attested(
                &report,
                kind,
                head,
                &review,
                &attestation,
                &expected_version,
                &evidence_sha,
            )?;
            println!(
                "owner human-gate attestation verified for {kind} (v{expected_version}, full_product_qualified=false, evidence_sha256={evidence_sha})"
            );
            return Ok(());
        }
        Err(full_err)
    })
}
/// Pilot options: nothing, or exactly `--venue cloud-container --engine-id ID`
/// for a Docker-backed kind. The lab runner checks the engine against the ID;
/// the venue is never inferred and never qualifies a product.
fn venue(kind: &str, options: &[String]) -> Result<Vec<String>> {
    match options {
        [] => Ok(Vec::new()),
        [flag, name, id_flag, id]
            if kind != "native"
                && flag == "--venue"
                && name == "cloud-container"
                && id_flag == "--engine-id"
                && !id.is_empty()
                && id.len() <= 256
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-:".contains(&b)) =>
        {
            Ok(options.to_vec())
        }
        _ => Err("pilot options: none, or --venue cloud-container --engine-id ID for a Docker-backed kind".into()),
    }
}
fn lab_profile(kind: &str) -> Option<&'static str> {
    match kind {
        "browser" => Some("--collector"),
        "browser-product" => Some("--browser-product"),
        _ => None,
    }
}
fn public_summary(report: &Value) -> Value {
    let mut summary = json!({});
    for key in [
        "schema",
        "kind",
        "source_sha",
        "documentation_review_sha256",
        "status",
        "qualification",
        "full_product_qualified",
        "release_ready",
        "errors",
        "skips",
        "source_changed_during_execution",
        "engine_venue",
        "isolation",
        "runtime",
        "images",
    ] {
        summary[key] = report[key].clone();
    }
    summary["source_manifest_sha256"] = report["source"]["manifest_sha256"].clone();
    summary["canonical_git_tree_sha256"] = report["source"]["canonical_git_tree_sha256"].clone();
    summary["cases"]=json!(report["cases"].as_array().into_iter().flatten().map(|case|json!({"id":case["id"],"status":case["status"],"evidence":"private source-bound owning report"})).collect::<Vec<_>>());
    summary["components"] = json!(
        report["components"]
            .as_array()
            .into_iter()
            .flatten()
            .map(component_summary)
            .collect::<Vec<_>>()
    );
    summary
}
fn component_summary(component: &Value) -> Value {
    let report = &component["report"];
    let counts = report["cases"].as_array().map(|cases| json!({
        "total":cases.len(),
        "passed":cases.iter().filter(|case| case["status"] == "passed").count(),
        "failed":cases.iter().filter(|case| case["status"] == "failed").count(),
        "other":cases.iter().filter(|case| case["status"] != "passed" && case["status"] != "failed").count()
    }));
    // Assertions are the owner's case denominator, never a Rust test count.
    json!({"owner":component["owner"],"exit_code":component["exit_code"],
        "status":report["status"],"qualification":report["qualification"],
        "schema":report["schema"],"full_product_qualified":report["full_product_qualified"],
        "assertions":counts,"required_unavailable_count":report["required_unavailable"].as_array().map(Vec::len),
        "safe_diagnostics":crate::lab_diagnostics::public(report),
        "public_receipt":component.get("public_receipt").cloned().unwrap_or(Value::Null)})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn product_browser_and_component_profiles_are_separate() {
        assert_eq!(lab_profile("browser"), Some("--collector"));
        assert_eq!(lab_profile("browser-product"), Some("--browser-product"));
        assert_eq!(lab_profile("docker"), None);
        assert_eq!(
            required("browser").unwrap(),
            required("browser-product").unwrap()
        );
    }
    #[test]
    fn cloud_container_venue_is_explicit_and_never_qualifies() {
        let options = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(venue("docker", &[]).unwrap().is_empty());
        let named = options(&["--venue", "cloud-container", "--engine-id", "c7f5a196-202c"]);
        assert_eq!(venue("docker", &named).unwrap(), named);
        assert!(venue("native", &named).is_err());
        for wrong in [
            options(&["--venue", "cloud-container"]),
            options(&["--venue", "github-hosted", "--engine-id", "x"]),
            options(&["--venue", "cloud-container", "--engine-id", ""]),
            options(&["--engine-id", "x", "--venue", "cloud-container"]),
            options(&[
                "--venue",
                "cloud-container",
                "--engine-id",
                "x",
                "--require-full",
            ]),
        ] {
            assert!(venue("docker", &wrong).is_err(), "{wrong:?}");
        }
        let cases: Vec<_> = required("docker")
            .unwrap()
            .iter()
            .map(|id| json!({"id":id,"status":"passed","evidence":"e"}))
            .collect();
        let mut report = json!({"schema":1,"kind":"docker","source_sha":"a","documentation_review_sha256":"b","qualification":"full-product","status":"passed","errors":0,"skips":0,"cases":cases,"isolation":"docker","runtime":"rust","images":[format!("sha256:{}", "0".repeat(64))]});
        assert!(validate(&report, "docker", "a", "b").is_ok());
        report["engine_venue"] = json!({"venue":"cloud-container","qualifying_venue":false});
        assert!(validate(&report, "docker", "a", "b").is_err());
    }
    #[test]
    fn component_and_stale_reports_cannot_pass() {
        for qualification in ["component-only", "unsupported", ""] {
            let value = json!({"schema":1,"kind":"native","source_sha":"a","documentation_review_sha256":"b","qualification":qualification,"status":"passed","errors":0,"skips":0});
            assert!(validate(&value, "native", "a", "b").is_err());
        }
    }
    #[test]
    fn empty_case_success_is_not_success() {
        let value = json!({"schema":1,"kind":"native","source_sha":"a","documentation_review_sha256":"b","qualification":"full-product","status":"passed","errors":0,"skips":0,"cases":[]});
        assert!(validate(&value, "native", "a", "b").is_err());
    }
    #[test]
    fn errors_are_integer_zero_not_boolean() {
        let value = json!({"schema":1,"kind":"native","source_sha":"a","documentation_review_sha256":"b","qualification":"full-product","status":"passed","errors":false,"skips":false});
        assert!(validate(&value, "native", "a", "b").is_err());
    }
    #[test]
    fn uploaded_summary_does_not_copy_actor_or_raw_trace_fields() {
        let raw = json!({"source_sha":"commit","source":{"manifest_sha256":"digest"},"cases":[{"id":"startup","status":"passed","detail":{"cookie":"private-canary"}}],"components":[{"owner":"native","exit_code":2,"report":{"schema":1,"status":"blocked","actor":{"sid":"private-canary"},"raw_body":"private-canary"}}]});
        let summary = public_summary(&raw);
        assert!(!summary.to_string().contains("private-canary"));
        assert_eq!(summary["source_sha"], "commit");
        assert_eq!(summary["components"][0]["exit_code"], 2);
    }
    #[test]
    fn owner_assertion_counts_are_explicit_and_unknown_is_not_zero() {
        let absent = component_summary(&json!({"report":{}}));
        assert!(absent["assertions"].is_null());
        let actual = component_summary(
            &json!({"exit_code":2,"report":{"schema":"humanymous.product-lab/2","cases":[{"status":"passed","detail":"private-canary"},{"status":"failed"},{"status":"blocked"}]}}),
        );
        assert_eq!(
            actual["assertions"],
            json!({"total":3,"passed":1,"failed":1,"other":1})
        );
        assert!(!actual.to_string().contains("private-canary"));
        assert_eq!(actual["exit_code"], 2);
    }

    fn attested_report(kind: &str, blocked: &[&str]) -> Value {
        let blocked_set: BTreeSet<&str> = blocked.iter().copied().collect();
        let cases: Vec<_> = required(kind)
            .unwrap()
            .iter()
            .map(|id| {
                json!({
                    "id": id,
                    "status": if blocked_set.contains(id) { "blocked" } else { "passed" },
                    "evidence": "owner-report.json"
                })
            })
            .collect();
        json!({
            "schema": 1,
            "kind": kind,
            "source_sha": "head123",
            "source": {"manifest_sha256": "m123", "canonical_git_tree_sha256": "t123"},
            "documentation_review_sha256": "rev123",
            "status": "blocked",
            "qualification": "component-only",
            "full_product_qualified": false,
            "release_ready": false,
            "errors": 0,
            "skips": 2,
            "source_changed_during_execution": false,
            "engine_venue": {"venue": "rule-96-affinity", "qualifying_venue": true},
            "isolation": "docker",
            "runtime": "rust",
            "images": [format!("sha256:{}", "a".repeat(64))],
            "cases": cases,
            "components": [{
                "owner": "lab-runner",
                "exit_code": 2,
                "public_receipt_valid": true,
                "report": {
                    "schema": "humanymous.product-lab/2",
                    "status": "blocked",
                    "qualification": "component-only",
                    "full_product_qualified": false,
                    "cases": [{"status": "passed"}, {"status": "blocked"}]
                }
            }]
        })
    }

    #[test]
    fn repo_owner_human_gate_attestation_is_consistent_and_digest_bound() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let (attestation, sha) = check_attestation(&root)
            .unwrap()
            .expect("human-gate-attestation.json must exist and verify");
        let version = crate::registry::version(&root).unwrap();
        for (kind, blocked) in [
            ("docker", &["swarm", "human-control"][..]),
            (
                "browser",
                &[
                    "collector-parity",
                    "missing-signals-closed",
                    "challenge-keyboard",
                    "challenge-assistive",
                    "human-control",
                    "coherent-browser-ceiling",
                ][..],
            ),
            (
                "browser-product",
                &[
                    "documentation-examples",
                    "challenge-keyboard",
                    "challenge-assistive",
                    "human-control",
                    "coherent-browser-ceiling",
                ][..],
            ),
        ] {
            let report = attested_report(kind, blocked);
            validate_attested(
                &report,
                kind,
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha,
            )
            .unwrap_or_else(|e| panic!("{kind} should pass attested validation: {e}"));
        }
    }

    #[test]
    fn attested_validation_fails_closed_on_regressions_stale_digest_or_cloud_venue() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let (attestation, sha) = check_attestation(&root).unwrap().unwrap();
        let version = crate::registry::version(&root).unwrap();

        let base = attested_report("docker", &["swarm", "human-control"]);
        assert!(
            validate_attested(
                &base,
                "native",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );
        assert!(
            validate_attested(
                &base,
                "docker",
                "head123",
                "rev123",
                &attestation,
                "9.9.9",
                &sha
            )
            .is_err()
        );
        assert!(
            validate_attested(
                &base,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                "deadbeef"
            )
            .is_err()
        );

        let mut bad_venue = base.clone();
        bad_venue["engine_venue"] = json!({"venue": "cloud-container", "qualifying_venue": false});
        assert!(
            validate_attested(
                &bad_venue,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut unallowed_blocked = attested_report("docker", &["swarm", "human-control", "gate"]);
        unallowed_blocked["cases"][1]["status"] = json!("blocked");
        assert!(
            validate_attested(
                &unallowed_blocked,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut failed_case = base.clone();
        failed_case["cases"][0]["status"] = json!("failed");
        assert!(
            validate_attested(
                &failed_case,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut failed_component = base.clone();
        failed_component["components"][0]["report"]["cases"][0]["status"] = json!("failed");
        assert!(
            validate_attested(
                &failed_component,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut has_error = base.clone();
        has_error["errors"] = json!(1);
        assert!(
            validate_attested(
                &has_error,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut mutated = base.clone();
        mutated["source_changed_during_execution"] = json!(true);
        assert!(
            validate_attested(
                &mutated,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );

        let mut no_images = base;
        no_images["images"] = json!([]);
        assert!(
            validate_attested(
                &no_images,
                "docker",
                "head123",
                "rev123",
                &attestation,
                &version,
                &sha
            )
            .is_err()
        );
    }
}
