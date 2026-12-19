//! Run the offline human & assistive-technology FP benchmark against initialized
//! Tier 1 pinned submodules under `third_party/a11y-research/*`.
//!
//! Usage:
//!   cargo run --locked -p humanymous-defender --example a11y_benchmark

use humanymous_defender::a11y_benchmark::{
    BenchmarkCohort, evaluate_behavior,
    parsers::{
        parse_balabit_session, parse_ucsf_raw_dataset, synthetic_browser_bot_summary,
        zero_motor_summary,
    },
    sources::{RESEARCH_SUBMODULES, verify_submodule},
    summarize,
};
use std::{
    fs,
    path::{Path, PathBuf},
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let balabit_spec = RESEARCH_SUBMODULES
        .iter()
        .find(|s| s.name == "balabit-mouse")
        .expect("balabit-mouse in registry");
    let ucsf_spec = RESEARCH_SUBMODULES
        .iter()
        .find(|s| s.name == "ucsf-parkinsons-input")
        .expect("ucsf-parkinsons-input in registry");

    let balabit = verify_submodule(&repo_root, balabit_spec)?;
    let ucsf = verify_submodule(&repo_root, ucsf_spec)?;

    let mut outcomes = Vec::new();
    let mut datasets = Vec::new();

    // 1. Balabit Mouse Dynamics Challenge (training_files + test_files: all real human RDP sessions).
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
        outcomes.push(evaluate_behavior(
            rel,
            format!("balabit-mouse@{}", &balabit.commit[..12]),
            BenchmarkCohort::Pointer,
            behavior,
        )?);
    }
    datasets.push(format!("balabit-mouse@{}", &balabit.commit[..12]));

    // 2. UCSF Parkinson's remote assessment dataset (pd + suspectedpd -> atypical_motor; nonpd -> keyboard).
    let ucsf_csv = fs::read_to_string(ucsf.directory.join("dataset/01_raw_dataset.csv"))?;
    let ucsf_sessions = parse_ucsf_raw_dataset(&ucsf_csv)?;
    for session in ucsf_sessions {
        outcomes.push(evaluate_behavior(
            format!("{}:{}", session.status, session.session_id),
            format!("ucsf-parkinsons-input@{}", &ucsf.commit[..12]),
            session.cohort,
            session.behavior,
        )?);
    }
    datasets.push(format!("ucsf-parkinsons-input@{}", &ucsf.commit[..12]));

    // 3. Zero-motor assistive control samples (0.5s, 2.0s, 5.0s, 30.0s).
    for secs in [0.5_f64, 2.0, 5.0, 30.0] {
        outcomes.push(evaluate_behavior(
            format!("zero-motor-{secs}s"),
            "control:zero-motor",
            BenchmarkCohort::ZeroMotor,
            zero_motor_summary(secs)?,
        )?);
    }
    datasets.push("control:zero-motor".into());

    // 4. Positive synthetic bot sanity control.
    outcomes.push(evaluate_behavior(
        "synthetic-browser-bot",
        "control:bot-synthetic",
        BenchmarkCohort::BotSynthetic,
        synthetic_browser_bot_summary()?,
    )?);
    datasets.push("control:bot-synthetic".into());

    let report = summarize(datasets, &outcomes);
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
