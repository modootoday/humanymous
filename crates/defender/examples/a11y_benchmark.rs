//! Run the offline human & assistive-technology FP benchmark against initialized
//! Tier 1 pinned submodules under `third_party/a11y-research/*` and any locally
//! cached, SHA-256 verified Tier 2 PhysioNet archives under
//! `third_party/a11y-research/.cache/`.
//!
//! Usage:
//!   cargo run --locked -p humanymous-defender --example a11y_benchmark

use humanymous_defender::a11y_benchmark::{
    BenchmarkCohort, evaluate_behavior,
    parsers::{
        parse_balabit_session, parse_delbot_session, parse_neuroqwerty_csv,
        parse_tappy_keystroke_log, parse_tappy_user_metadata, parse_ucsf_raw_dataset,
        single_switch_mouse_summary, synthetic_browser_bot_summary, zero_motor_summary,
    },
    sources::{
        RESEARCH_SUBMODULES, load_non_git_manifest, verify_cached_archive, verify_submodule,
    },
    summarize,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn find_spec(
    name: &str,
) -> &'static humanymous_defender::a11y_benchmark::sources::ResearchSubmoduleSpec {
    RESEARCH_SUBMODULES
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("missing spec {name}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let balabit = verify_submodule(&repo_root, find_spec("balabit-mouse"))?;
    let ucsf = verify_submodule(&repo_root, find_spec("ucsf-parkinsons-input"))?;
    let delbot = verify_submodule(&repo_root, find_spec("delbot-mouse"))?;
    let _single_switch = verify_submodule(&repo_root, find_spec("single-switch-mouse"))?;

    let mut outcomes = Vec::new();
    let mut datasets = Vec::new();
    let mut per_dataset: BTreeMap<String, Vec<humanymous_defender::a11y_benchmark::SampleOutcome>> =
        BTreeMap::new();

    // 1. Balabit Mouse Dynamics Challenge (training_files + test_files).
    let balabit_tag = format!("balabit-mouse@{}", &balabit.commit[..12]);
    let mut balabit_files = Vec::new();
    collect_files(
        &balabit.directory.join("training_files"),
        &mut balabit_files,
    );
    collect_files(&balabit.directory.join("test_files"), &mut balabit_files);
    for file in &balabit_files {
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        let Ok(behavior) = parse_balabit_session(&text) else {
            continue;
        };
        let rel = file
            .strip_prefix(&balabit.directory)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        let out = evaluate_behavior(rel, &balabit_tag, BenchmarkCohort::Pointer, behavior)?;
        per_dataset
            .entry(balabit_tag.clone())
            .or_default()
            .push(out.clone());
        outcomes.push(out);
    }
    datasets.push(balabit_tag);

    // 2. UCSF Parkinson's remote assessment dataset.
    let ucsf_tag = format!("ucsf-parkinsons-input@{}", &ucsf.commit[..12]);
    let ucsf_csv = fs::read_to_string(ucsf.directory.join("dataset/01_raw_dataset.csv"))?;
    for session in parse_ucsf_raw_dataset(&ucsf_csv)? {
        let out = evaluate_behavior(
            format!("{}:{}", session.status, session.session_id),
            &ucsf_tag,
            session.cohort,
            session.behavior,
        )?;
        per_dataset
            .entry(ucsf_tag.clone())
            .or_default()
            .push(out.clone());
        outcomes.push(out);
    }
    datasets.push(ucsf_tag);

    // 3. DELBOT-Mouse (extract dataset.tar.gz to a temporary dir without touching submodule).
    let delbot_tag = format!("delbot-mouse@{}", &delbot.commit[..12]);
    let temp_delbot =
        std::env::temp_dir().join(format!("humanymous-delbot-extract-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_delbot);
    fs::create_dir_all(&temp_delbot)?;
    let status = Command::new("tar")
        .args([
            "-xzf",
            delbot
                .directory
                .join("python/dataset.tar.gz")
                .to_str()
                .ok_or("non-utf8 path")?,
            "-C",
            temp_delbot.to_str().ok_or("non-utf8 temp path")?,
        ])
        .status()?;
    if status.success() {
        let mut delbot_files = Vec::new();
        collect_files(&temp_delbot, &mut delbot_files);
        for file in &delbot_files {
            if file.extension().and_then(|s| s.to_str()) != Some("txt") {
                continue;
            }
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            let Ok(behavior) = parse_delbot_session(&text) else {
                continue;
            };
            let rel = file
                .strip_prefix(&temp_delbot)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");
            let cohort = if rel.starts_with("circles_bot_") {
                BenchmarkCohort::BotSynthetic
            } else {
                BenchmarkCohort::Pointer
            };
            let out = evaluate_behavior(rel, &delbot_tag, cohort, behavior)?;
            per_dataset
                .entry(delbot_tag.clone())
                .or_default()
                .push(out.clone());
            outcomes.push(out);
        }
        datasets.push(delbot_tag);
    }
    let _ = fs::remove_dir_all(&temp_delbot);

    // 4. Optional Tier 2 cached PhysioNet archives (verified strictly by pinned SHA-256).
    let manifest = load_non_git_manifest(&repo_root)?;
    let cache_root = repo_root.join(&manifest.local_cache_dir);

    // 4a. PhysioNet neuroQWERTY MIT-CSXPD (MIT-CS1PD + MIT-CS2PD).
    if let Some(entry) = manifest
        .datasets
        .iter()
        .find(|d| d.id == "physionet-neuroqwerty-mit-csxpd")
    {
        let zip_path = cache_root.join(&entry.cache_path);
        let unpacked = cache_root.join("neuroqwerty-mit-csxpd-1.0.0/unpacked");
        if zip_path.is_file() && unpacked.is_dir() {
            let _verified = verify_cached_archive(&zip_path, entry.sha256.as_deref())?;
            let nq_tag = format!("{}@{}", entry.id, entry.version);
            for (gt_rel, data_dir_rel) in [
                (
                    "MIT-CS1PD/GT_DataPD_MIT-CS1PD.csv",
                    "MIT-CS1PD/data_MIT-CS1PD",
                ),
                (
                    "MIT-CS2PD/GT_DataPD_MIT-CS2PD.csv",
                    "MIT-CS2PD/data_MIT-CS2PD",
                ),
            ] {
                let gt_path = unpacked.join(gt_rel);
                if !gt_path.is_file() {
                    continue;
                }
                let gt_csv = fs::read_to_string(&gt_path)?;
                let mut lines = gt_csv.lines();
                let Some(header) = lines.next() else {
                    continue;
                };
                let cols: Vec<&str> = header.split(',').map(str::trim).collect();
                let gt_idx = cols.iter().position(|c| *c == "gt").unwrap_or(1);
                let f1_idx = cols.iter().position(|c| *c == "file_1");
                let f2_idx = cols.iter().position(|c| *c == "file_2");
                for row in lines {
                    let fields: Vec<&str> = row.split(',').map(str::trim).collect();
                    if fields.len() <= gt_idx {
                        continue;
                    }
                    let is_pd = fields[gt_idx].eq_ignore_ascii_case("true");
                    let cohort = if is_pd {
                        BenchmarkCohort::AtypicalMotor
                    } else {
                        BenchmarkCohort::Keyboard
                    };
                    for idx in [f1_idx, f2_idx].into_iter().flatten() {
                        let Some(fname) = fields.get(idx).copied().filter(|s| !s.is_empty()) else {
                            continue;
                        };
                        let data_path = unpacked.join(data_dir_rel).join(fname);
                        let Ok(csv_text) = fs::read_to_string(&data_path) else {
                            continue;
                        };
                        let Ok(behavior) = parse_neuroqwerty_csv(&csv_text) else {
                            continue;
                        };
                        let out = evaluate_behavior(
                            format!("{}:{}", if is_pd { "pd" } else { "ctrl" }, fname),
                            &nq_tag,
                            cohort,
                            behavior,
                        )?;
                        per_dataset
                            .entry(nq_tag.clone())
                            .or_default()
                            .push(out.clone());
                        outcomes.push(out);
                    }
                }
            }
            datasets.push(nq_tag);
        }
    }

    // 4b. PhysioNet Tappy Keystroke Data (227 users / 622 logs).
    if let (Some(u_entry), Some(d_entry)) = (
        manifest
            .datasets
            .iter()
            .find(|d| d.id == "physionet-tappy-users"),
        manifest
            .datasets
            .iter()
            .find(|d| d.id == "physionet-tappy-keystroke"),
    ) {
        let u_zip = cache_root.join(&u_entry.cache_path);
        let d_zip = cache_root.join(&d_entry.cache_path);
        let u_dir = cache_root.join("tappy-keystroke-1.0.0/unpacked-users");
        let d_dir = cache_root.join("tappy-keystroke-1.0.0/unpacked-data");
        if u_zip.is_file() && d_zip.is_file() && u_dir.is_dir() && d_dir.is_dir() {
            let _v1 = verify_cached_archive(&u_zip, u_entry.sha256.as_deref())?;
            let _v2 = verify_cached_archive(&d_zip, d_entry.sha256.as_deref())?;
            let tappy_tag = format!("{}@{}", d_entry.id, d_entry.version);

            let mut user_cohorts: BTreeMap<String, BenchmarkCohort> = BTreeMap::new();
            let mut u_files = Vec::new();
            collect_files(&u_dir, &mut u_files);
            for uf in u_files {
                let Some(stem) = uf.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let user_id = stem.strip_prefix("User_").unwrap_or(stem).to_owned();
                if let Ok(text) = fs::read_to_string(&uf) {
                    user_cohorts.insert(user_id, parse_tappy_user_metadata(&text).cohort());
                }
            }

            let mut d_files = Vec::new();
            collect_files(&d_dir, &mut d_files);
            for df in d_files {
                let Some(fname) = df.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let user_id = fname.split('_').next().unwrap_or("");
                let Some(&cohort) = user_cohorts.get(user_id) else {
                    continue;
                };
                let Ok(text) = fs::read_to_string(&df) else {
                    continue;
                };
                let Ok(behavior) = parse_tappy_keystroke_log(&text) else {
                    continue;
                };
                let out = evaluate_behavior(fname, &tappy_tag, cohort, behavior)?;
                per_dataset
                    .entry(tappy_tag.clone())
                    .or_default()
                    .push(out.clone());
                outcomes.push(out);
            }
            datasets.push(tappy_tag);
        }
    }

    // 5. Assistive controls: Single-Switch Mouse hardware model + Zero-Motor + Synthetic Bot.
    let switch_out = evaluate_behavior(
        "single-switch-mouse-arduino",
        "control:single-switch-mouse",
        BenchmarkCohort::AtypicalMotor,
        single_switch_mouse_summary()?,
    )?;
    per_dataset
        .entry("control:single-switch-mouse".into())
        .or_default()
        .push(switch_out.clone());
    outcomes.push(switch_out);
    datasets.push("control:single-switch-mouse".into());

    for secs in [0.5_f64, 2.0, 5.0, 30.0] {
        let out = evaluate_behavior(
            format!("zero-motor-{secs}s"),
            "control:zero-motor",
            BenchmarkCohort::ZeroMotor,
            zero_motor_summary(secs)?,
        )?;
        per_dataset
            .entry("control:zero-motor".into())
            .or_default()
            .push(out.clone());
        outcomes.push(out);
    }
    datasets.push("control:zero-motor".into());

    let bot_out = evaluate_behavior(
        "synthetic-browser-bot",
        "control:bot-synthetic",
        BenchmarkCohort::BotSynthetic,
        synthetic_browser_bot_summary()?,
    )?;
    per_dataset
        .entry("control:bot-synthetic".into())
        .or_default()
        .push(bot_out.clone());
    outcomes.push(bot_out);
    datasets.push("control:bot-synthetic".into());

    let aggregate = summarize(datasets, &outcomes);
    let mut by_dataset = BTreeMap::new();
    for (ds, rows) in per_dataset {
        by_dataset.insert(ds.clone(), summarize(vec![ds], &rows));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "aggregate": aggregate,
            "by_dataset": by_dataset,
        }))?
    );
    Ok(())
}
