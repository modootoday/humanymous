//! Pure Rust release supply-chain bundle helpers (CycloneDX SBOM, SHA256SUMS, channel readiness).
use crate::{Result, command, policy, read_json, registry, require, source, write_json};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const OWNER_HUMAN_GATES: &[&str] = &[
    "docker:swarm",
    "docker:human-control",
    "browser:human-control",
    "browser:challenge-keyboard",
    "browser:challenge-assistive",
    "browser:coherent-browser-ceiling (C9)",
];

fn build_sbom_value(version: &str, head: &str, packages: &[Value]) -> Result<Value> {
    let mut unique: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    for pkg in packages {
        let name = pkg["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("cargo metadata package missing name")?
            .to_owned();
        let pkg_version = pkg["version"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("cargo metadata package missing version")?
            .to_owned();
        let license = pkg["license"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        unique.entry((name, pkg_version)).or_insert(license);
    }
    let components: Vec<Value> = unique
        .into_iter()
        .map(|((name, pkg_version), license)| {
            let purl = format!("pkg:cargo/{name}@{pkg_version}");
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("library"));
            obj.insert("name".into(), json!(name));
            obj.insert("version".into(), json!(pkg_version));
            obj.insert("purl".into(), json!(purl));
            if let Some(license) = license {
                obj.insert(
                    "licenses".into(),
                    json!([{"license": {"expression": license}}]),
                );
            }
            Value::Object(obj)
        })
        .collect();
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "humanymous",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [{"name": "humanymous:source_sha", "value": head}]
            }
        },
        "components": components
    }))
}

pub fn sbom(root: &Path, output: &Path) -> Result<()> {
    let raw = command::text(
        root,
        "cargo",
        &["metadata", "--locked", "--format-version", "1"],
    )?;
    let meta: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let packages = meta["packages"]
        .as_array()
        .ok_or("cargo metadata packages absent")?;
    let version = registry::version(root)?;
    let head = source::head(root)?;
    let bom = build_sbom_value(&version, &head, packages)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    write_json(output, &bom)
}

fn is_release_bundle_artifact(filename: &str) -> bool {
    filename != "SHA256SUMS"
        && (filename.ends_with(".tar.gz")
            || filename.ends_with(".zip")
            || filename.ends_with(".sbom.json"))
}

pub fn checksums(dir: &Path) -> Result<()> {
    require(
        dir.is_dir(),
        format!("checksum directory missing: {}", dir.display()),
    )?;
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        require(
            !meta.file_type().is_symlink(),
            format!("refusing symlink in release bundle: {}", path.display()),
        )?;
        if meta.is_file() {
            let filename = entry.file_name().to_string_lossy().into_owned();
            if is_release_bundle_artifact(&filename) {
                names.insert(filename);
            }
        }
    }
    require(
        !names.is_empty(),
        "no release artifacts found for SHA256SUMS",
    )?;
    let mut lines = String::new();
    for name in names {
        let digest = source::file(&dir.join(&name))?;
        lines.push_str(&format!("{digest}  {name}\n"));
    }
    fs::write(dir.join("SHA256SUMS"), lines).map_err(|e| e.to_string())
}

pub fn build_channel_readiness(root: &Path) -> Result<Value> {
    let version = registry::version(root)?;
    let prereq = read_json(&root.join("scripts/ci/registry-prerequisites.json"))?;
    let workflows_catalog = read_json(&root.join("scripts/ci/workflows.json"))?;
    let image_candidates = read_json(&root.join("build/rust/image-candidates.json"))?;
    let node_pkg = read_json(&root.join("adapters/node/package.json"))?;
    let release_yaml = fs::read_to_string(root.join(".github/workflows/release.yml"))
        .map_err(|e| e.to_string())?;
    let release = policy::yaml(&release_yaml)?;

    let gh_steps = release["jobs"]["gh-release"]["steps"]
        .as_array()
        .ok_or("release.yml gh-release steps absent")?;
    let has_sbom = gh_steps.iter().any(|s| {
        s["run"]
            .as_str()
            .is_some_and(|r| r.contains("delivery/Cargo.toml -- sbom "))
    });
    let has_checksums = gh_steps.iter().any(|s| {
        s["run"]
            .as_str()
            .is_some_and(|r| r.contains("delivery/Cargo.toml -- checksums "))
    });
    let has_attest = gh_steps.iter().any(|s| {
        s["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("actions/attest-build-provenance@"))
    });
    let is_draft_release = gh_steps.iter().any(|s| {
        s["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("softprops/action-gh-release@"))
            && s["with"]["draft"] == true
    });
    let github_release_ready = has_sbom && has_checksums && has_attest && is_draft_release;

    let runtime_candidate = image_candidates["candidates"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|row| row["role"] == "runtime-private-pipes")
        })
        .ok_or("runtime-private-pipes candidate absent")?;
    let platforms: BTreeSet<&str> = runtime_candidate["qualified_platforms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let ghcr_ready = runtime_candidate["full_product_qualified"] == true
        && platforms.contains("linux/amd64")
        && platforms.contains("linux/arm64");

    let crates_record = &prereq["crates_io"];
    let crates_ev = crates_record["evidence"].as_str().unwrap_or("");
    let crates_ready = crates_record["verified"] == true
        && source::safe_relative(crates_ev)
        && crates_ev.starts_with(".spec/evidence/")
        && root.join(crates_ev).is_file()
        && source::file(&root.join(crates_ev))
            .is_ok_and(|sha| json!(sha) == crates_record["evidence_sha256"]);

    let npm_record = &prereq["npm"];
    let npm_pkg_name = node_pkg["name"]
        .as_str()
        .unwrap_or("@modootoday/humanymous");
    let npm_ready = npm_record["verified"] == true && npm_record["direct_publish_allowed"] == true;
    let pypi_record = &prereq["pypi"];
    let pypi_pkg_name = pypi_record["package_name"].as_str().unwrap_or("humanymous");
    let pypi_ready =
        pypi_record["verified"] == true && pypi_record["direct_publish_allowed"] == true;
    let rubygems_record = &prereq["rubygems"];
    let rubygems_pkg_name = rubygems_record["package_name"]
        .as_str()
        .unwrap_or("humanymous");
    let rubygems_ready =
        rubygems_record["verified"] == true && rubygems_record["direct_publish_allowed"] == true;
    let nuget_state = workflows_catalog["publisher_candidates"]["nuget"]["state"]
        .as_str()
        .unwrap_or("research_only")
        .replace('-', "_");

    Ok(json!({
        "schema": "humanymous.release-channel-readiness/1",
        "version": version,
        "tag_candidate": format!("v{version}"),
        "channels": {
            "github-release": {
                "status": if github_release_ready { "ready" } else { "blocked" },
                "draft": is_draft_release,
                "sbom": has_sbom,
                "checksums": has_checksums,
                "provenance_attestation": has_attest,
                "environment": "release"
            },
            "ghcr": {
                "status": if ghcr_ready { "ready" } else { "blocked" },
                "image": "ghcr.io/modootoday/humanymous",
                "platforms": ["linux/amd64", "linux/arm64"],
                "environment": "release"
            },
            "crates_io": {
                "status": if crates_ready { "ready" } else { "blocked" },
                "verified": crates_record["verified"],
                "environment": crates_record["environment"]
            },
            "npm": {
                "status": if npm_ready { "ready" } else { "owner_action_required" },
                "package": npm_pkg_name,
                "verified": npm_record["verified"],
                "direct_publish_allowed": npm_record["direct_publish_allowed"],
                "environment": npm_record["environment"],
                "requirement": format!("Configure Trusted Publisher OIDC binding for {npm_pkg_name} (workflow: release.yml, environment: npm) and add canonical .spec/evidence/ proof")
            },
            "pypi": {
                "status": if pypi_ready { "ready" } else { "owner_action_required" },
                "package": pypi_pkg_name,
                "verified": pypi_record["verified"],
                "direct_publish_allowed": pypi_record["direct_publish_allowed"],
                "environment": pypi_record["environment"],
                "requirement": format!("Configure Trusted Publisher OIDC binding for {pypi_pkg_name} (workflow: release.yml, environment: pypi) and add canonical .spec/evidence/ proof")
            },
            "rubygems": {
                "status": if rubygems_ready { "ready" } else { "owner_action_required" },
                "package": rubygems_pkg_name,
                "owner": rubygems_record["owner"],
                "verified": rubygems_record["verified"],
                "direct_publish_allowed": rubygems_record["direct_publish_allowed"],
                "environment": rubygems_record["environment"],
                "requirement": format!("Configure Trusted Publisher OIDC binding for {rubygems_pkg_name} (owner: 255203, workflow: release.yml, environment: rubygems) and add canonical .spec/evidence/ proof")
            },
            "nuget": {
                "status": nuget_state
            }
        },
        "owner_human_gates": OWNER_HUMAN_GATES
    }))
}

pub fn channel_readiness(root: &Path, markdown: bool) -> Result<()> {
    let report = build_channel_readiness(root)?;
    if markdown {
        let channels = report["channels"]
            .as_object()
            .ok_or("channels object missing")?;
        println!(
            "## Release Channel Readiness (`{}`)\n",
            report["tag_candidate"].as_str().unwrap_or("")
        );
        println!("| Channel | Status | Environment | Notes |");
        println!("| :--- | :--- | :--- | :--- |");
        for (name, details) in channels {
            let status = details["status"].as_str().unwrap_or("unknown");
            let env = details["environment"].as_str().unwrap_or("-");
            let note = details["requirement"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    details["platforms"].as_array().map(|p| {
                        let list: Vec<_> = p.iter().filter_map(Value::as_str).collect();
                        format!("platforms: {}", list.join(", "))
                    })
                })
                .unwrap_or_else(|| "-".to_owned());
            println!("| `{name}` | `{status}` | `{env}` | {note} |");
        }
        println!("\n### Owner & Human Product Gates (Do Not Automate / Do Not Fake)");
        for gate in report["owner_human_gates"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            println!("- `{gate}`");
        }
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sbom_is_deterministic_and_excludes_host_paths() {
        let packages = vec![
            json!({"name": "zlib", "version": "1.2.3", "license": "MIT", "manifest_path": "/secret/host/path/Cargo.toml"}),
            json!({"name": "alpha", "version": "0.1.0", "license": "Apache-2.0", "manifest_path": "C:\\Users\\owner\\Cargo.toml"}),
            json!({"name": "alpha", "version": "0.1.0", "license": "Apache-2.0", "manifest_path": "C:\\Users\\owner\\Cargo.toml"}),
        ];
        let a = build_sbom_value("0.1.0", "deadbeef", &packages).unwrap();
        let b = build_sbom_value("0.1.0", "deadbeef", &packages).unwrap();
        assert_eq!(a, b);
        assert_eq!(a["bomFormat"], "CycloneDX");
        assert_eq!(a["specVersion"], "1.5");
        let components = a["components"].as_array().unwrap();
        assert_eq!(components.len(), 2);
        assert_eq!(components[0]["name"], "alpha");
        assert_eq!(components[1]["name"], "zlib");
        let serialized = serde_json::to_string(&a).unwrap();
        assert!(!serialized.contains("manifest_path"));
        assert!(!serialized.contains("/secret/host"));
        assert!(!serialized.contains("C:\\Users"));
    }

    #[test]
    fn checksums_writes_sorted_sha256sums_and_rejects_empty_dir() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hm-checksums-test-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        assert!(checksums(&dir).is_err());

        fs::write(dir.join("z-last.tar.gz"), b"last").unwrap();
        fs::write(dir.join("a-first.sbom.json"), b"first").unwrap();
        fs::write(dir.join("ignored.txt"), b"ignore").unwrap();
        checksums(&dir).unwrap();

        let content = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        assert!(!content.contains("\r\n"));
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("  a-first.sbom.json"));
        assert!(lines[1].ends_with("  z-last.tar.gz"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn channel_readiness_reports_honest_current_repo_statuses() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let report = build_channel_readiness(&root).unwrap();
        assert_eq!(report["schema"], "humanymous.release-channel-readiness/1");
        let channels = &report["channels"];
        assert_eq!(channels["github-release"]["status"], "ready");
        assert_eq!(channels["ghcr"]["status"], "ready");
        assert_eq!(channels["crates_io"]["status"], "ready");
        assert_eq!(channels["npm"]["status"], "owner_action_required");
        assert_eq!(channels["pypi"]["status"], "owner_action_required");
        assert_eq!(channels["rubygems"]["status"], "owner_action_required");
        assert_eq!(channels["nuget"]["status"], "research_only");
    }
}
