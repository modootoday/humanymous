//! Offline human and assistive-technology false-positive benchmark contract tests.
//!
//! Runs 100% offline against Tier 3 synthetic Apache-2.0 fixtures and verifies
//! Tier 1 `.gitmodules` alignment, Tier 2 manifest integrity, and fail-closed
//! submodule/checksum refusals without requiring initialized submodules in CI.

use humanymous_defender::a11y_benchmark::{
    BenchmarkCohort, CLAIM_SCOPE, EVIDENCE_CLASS, evaluate_behavior,
    parsers::{
        parse_balabit_session, parse_physionet_keystroke, parse_sapimouse_raw_session,
        parse_ucsf_raw_dataset, synthetic_browser_bot_summary, zero_motor_summary,
    },
    sources::{
        RESEARCH_SUBMODULES, SUBMODULE_ROOT, SourceError, load_non_git_manifest,
        verify_cached_archive, verify_submodule,
    },
    summarize,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(name: &str) -> String {
    fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/a11y_benchmark")
            .join(name),
    )
    .expect("read synthetic a11y benchmark fixture")
}

fn a11y_gitmodules(root: &Path) -> BTreeMap<String, (String, bool)> {
    let text = fs::read_to_string(root.join(".gitmodules")).expect("read .gitmodules");
    let mut result = BTreeMap::new();
    let mut path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut shallow = false;

    let flush = |result: &mut BTreeMap<String, (String, bool)>,
                 path: &mut Option<String>,
                 url: &mut Option<String>,
                 shallow: &mut bool| {
        if let (Some(p), Some(u)) = (path.take(), url.take())
            && p.starts_with(&format!("{SUBMODULE_ROOT}/"))
        {
            result.insert(p, (u, *shallow));
        }
        *shallow = false;
    };

    for line in text.lines().map(str::trim) {
        if line.starts_with("[submodule ") {
            flush(&mut result, &mut path, &mut url, &mut shallow);
        } else if let Some(v) = line.strip_prefix("path = ") {
            path = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("url = ") {
            url = Some(v.to_owned());
        } else if line == "shallow = true" {
            shallow = true;
        }
    }
    flush(&mut result, &mut path, &mut url, &mut shallow);
    result
}

#[test]
fn gitmodules_match_a11y_research_registry_exactly() {
    let expected: BTreeMap<_, _> = RESEARCH_SUBMODULES
        .iter()
        .map(|spec| (spec.submodule_path(), (spec.repository.to_owned(), true)))
        .collect();
    assert_eq!(a11y_gitmodules(&repo_root()), expected);
}

#[test]
fn non_git_manifest_validates_schema_and_entries() {
    let manifest = load_non_git_manifest(&repo_root()).expect("valid non-git manifest");
    assert_eq!(manifest.canon, "sot:root/a11y-offline-benchmark");
    assert!(
        manifest
            .datasets
            .iter()
            .any(|d| d.id == "physionet-neuroqwerty-mit-csxpd")
    );
    assert!(
        manifest
            .datasets
            .iter()
            .any(|d| d.id == "physionet-tappy-keystroke")
    );
    assert!(manifest.datasets.iter().any(|d| d.id == "sapimouse-raw"));
}

#[test]
fn submodule_and_archive_verification_fail_closed() {
    let temp =
        std::env::temp_dir().join(format!("humanymous-a11y-bench-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).unwrap();

    let err = verify_submodule(&temp, &RESEARCH_SUBMODULES[0]).unwrap_err();
    assert_eq!(err.reason_code(), "submodule_not_initialized");

    let archive = temp.join("sample.csv");
    fs::write(&archive, b"hold_ms,flight_ms\n100,200\n").unwrap();
    let mismatch = verify_cached_archive(&archive, Some(&"0".repeat(64))).unwrap_err();
    assert!(matches!(
        mismatch,
        SourceError::ArchiveSha256Mismatch { .. }
    ));
    assert_eq!(mismatch.reason_code(), "archive_sha256_mismatch");

    let _ = fs::remove_dir_all(&temp);
}

#[test]
fn synthetic_fixtures_preserve_a11y_invariants_and_flag_bot() {
    let mut outcomes = Vec::new();

    // 1. Balabit human pointer fixture -> ALLOW, zero coalesced false trigger.
    let balabit = parse_balabit_session(&fixture("balabit_human_session.csv")).unwrap();
    assert_eq!(balabit.mouse.coalesced_ratio, 0.0);
    let balabit_out = evaluate_behavior(
        "fixture-balabit-1",
        "fixture:balabit",
        BenchmarkCohort::Pointer,
        balabit,
    )
    .unwrap();
    assert_eq!(balabit_out.verdict, "ALLOW");
    assert_eq!(balabit_out.core_cohort, "pointer");
    assert!(balabit_out.feature_vector_finite);
    outcomes.push(balabit_out);

    // 2. SapiMouse raw human pointer fixture -> ALLOW.
    let sapimouse = parse_sapimouse_raw_session(&fixture("sapimouse_raw_session.csv")).unwrap();
    let sapimouse_out = evaluate_behavior(
        "fixture-sapimouse-1",
        "fixture:sapimouse_raw",
        BenchmarkCohort::Pointer,
        sapimouse,
    )
    .unwrap();
    assert_eq!(sapimouse_out.verdict, "ALLOW");
    outcomes.push(sapimouse_out);

    // 3. UCSF Parkinson's + suspectedpd + nonpd rows -> no DENY on any human participant.
    let ucsf_rows = parse_ucsf_raw_dataset(&fixture("ucsf_remote_assessment.csv")).unwrap();
    assert_eq!(ucsf_rows.len(), 3);
    for row in ucsf_rows {
        let out =
            evaluate_behavior(row.session_id, "fixture:ucsf", row.cohort, row.behavior).unwrap();
        assert_ne!(
            out.verdict, "DENY",
            "human participant must never receive DENY: {out:?}"
        );
        assert_eq!(out.core_cohort, "keyboard");
        assert!(out.feature_vector_finite);
        outcomes.push(out);
    }

    // 4. PhysioNet hold+flight PD and Control fixtures -> ALLOW with zero false positives.
    let pd_keys = parse_physionet_keystroke(&fixture("physionet_keystroke_pd.csv")).unwrap();
    let pd_out = evaluate_behavior(
        "fixture-physionet-pd",
        "fixture:physionet_keystroke",
        BenchmarkCohort::AtypicalMotor,
        pd_keys,
    )
    .unwrap();
    assert_eq!(pd_out.verdict, "ALLOW");
    assert_eq!(pd_out.core_cohort, "keyboard");
    outcomes.push(pd_out);

    let ctrl_keys = parse_physionet_keystroke(&fixture("physionet_keystroke_control.csv")).unwrap();
    let ctrl_out = evaluate_behavior(
        "fixture-physionet-ctrl",
        "fixture:physionet_keystroke",
        BenchmarkCohort::Keyboard,
        ctrl_keys,
    )
    .unwrap();
    assert_eq!(ctrl_out.verdict, "ALLOW");
    outcomes.push(ctrl_out);

    // 5. Zero-motor assistive session (AX-01 / AX-04): must never be DENY.
    let zero_motor = zero_motor_summary(5.0).unwrap();
    let zm_out = evaluate_behavior(
        "fixture-zero-motor-5s",
        "fixture:zero_motor",
        BenchmarkCohort::ZeroMotor,
        zero_motor,
    )
    .unwrap();
    assert_ne!(zm_out.verdict, "DENY");
    assert_eq!(zm_out.core_cohort, "default");
    outcomes.push(zm_out);

    // 6. Synthetic browser bot sanity control -> must trigger behavioral L4 signals.
    let bot = synthetic_browser_bot_summary().unwrap();
    let bot_out = evaluate_behavior(
        "fixture-bot-straight",
        "fixture:bot_synthetic",
        BenchmarkCohort::BotSynthetic,
        bot,
    )
    .unwrap();
    assert!(
        !bot_out.fired_l4_signals.is_empty(),
        "synthetic bot must fire frozen L4 signals"
    );
    assert!(
        bot_out.risk_score > 0.0,
        "synthetic bot must accrue positive risk score"
    );
    outcomes.push(bot_out);

    let report = summarize(
        vec![
            "fixture:balabit".into(),
            "fixture:sapimouse_raw".into(),
            "fixture:ucsf".into(),
            "fixture:physionet_keystroke".into(),
            "fixture:zero_motor".into(),
            "fixture:bot_synthetic".into(),
        ],
        &outcomes,
    );
    assert_eq!(report.evidence_class, EVIDENCE_CLASS);
    assert_eq!(report.scope, CLAIM_SCOPE);
    assert_eq!(report.total_samples, outcomes.len());
    for (cohort, stats) in &report.cohorts {
        if cohort != "bot_synthetic" {
            assert_eq!(stats.deny, 0, "human cohort {cohort} had unexpected DENY");
        }
    }
}
