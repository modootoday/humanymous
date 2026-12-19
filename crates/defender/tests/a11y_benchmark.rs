//! Offline human and assistive-technology false-positive benchmark contract tests.
//!
//! Runs 100% offline against Tier 3 synthetic Apache-2.0 fixtures and verifies
//! Tier 1 `.gitmodules` alignment (all 15 pinned submodules), Tier 2 manifest
//! SHA-256 pins, and fail-closed submodule/checksum refusals without requiring
//! initialized submodules in CI.

use humanymous_defender::a11y_benchmark::{
    BenchmarkCohort, CLAIM_SCOPE, EVIDENCE_CLASS, evaluate_behavior,
    parsers::{
        parse_aalto_keystroke_tsv, parse_balabit_session, parse_delbot_session,
        parse_neuroqwerty_csv, parse_physionet_keystroke, parse_sapimouse_raw_session,
        parse_tappy_keystroke_log, parse_tappy_user_metadata, parse_ucsf_raw_dataset,
        single_switch_mouse_summary, synthetic_browser_bot_summary, zero_motor_summary,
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
    assert_eq!(RESEARCH_SUBMODULES.len(), 22);
    let expected: BTreeMap<_, _> = RESEARCH_SUBMODULES
        .iter()
        .map(|spec| (spec.submodule_path(), (spec.repository.to_owned(), true)))
        .collect();
    assert_eq!(a11y_gitmodules(&repo_root()), expected);
}

#[test]
fn non_git_manifest_validates_schema_and_official_physionet_sha256_pins() {
    let manifest = load_non_git_manifest(&repo_root()).expect("valid non-git manifest");
    assert_eq!(manifest.canon, "sot:root/a11y-offline-benchmark");
    for (id, expected_sha) in [
        (
            "physionet-neuroqwerty-mit-csxpd",
            "c13c920c6d728cfdc04d548ff166ca16145e1c0db2c7a53fbe6717d589fc883d",
        ),
        (
            "physionet-tappy-users",
            "a15f5eeac9004aaba0aa3c31b81d791256b6012bc8ae64f6fc556cd607df77fd",
        ),
        (
            "physionet-tappy-keystroke",
            "d5fb550625211deed5a712705316bb4c79593d752f8403d9dc25e58c8230e580",
        ),
    ] {
        let entry = manifest
            .datasets
            .iter()
            .find(|d| d.id == id)
            .unwrap_or_else(|| panic!("missing manifest entry {id}"));
        assert_eq!(entry.sha256.as_deref(), Some(expected_sha));
    }
    assert!(manifest.datasets.iter().any(|d| d.id == "sapimouse-raw"));
    assert!(
        manifest
            .datasets
            .iter()
            .any(|d| d.id == "zenodo-web-robot-server-logs")
    );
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

    // 3. DELBOT-Mouse human vs straight-line bot fixtures.
    let delbot_human = parse_delbot_session(&fixture("delbot_human_session.txt")).unwrap();
    let delbot_human_out = evaluate_behavior(
        "fixture-delbot-human",
        "fixture:delbot",
        BenchmarkCohort::Pointer,
        delbot_human,
    )
    .unwrap();
    assert_eq!(delbot_human_out.verdict, "ALLOW");
    outcomes.push(delbot_human_out);

    let delbot_bot = parse_delbot_session(&fixture("delbot_bot_gan_session.txt")).unwrap();
    let delbot_bot_out = evaluate_behavior(
        "fixture-delbot-bot",
        "fixture:delbot",
        BenchmarkCohort::BotSynthetic,
        delbot_bot,
    )
    .unwrap();
    assert!(
        !delbot_bot_out.fired_l4_signals.is_empty(),
        "straight-line DELBOT bot fixture must fire frozen L4 signals"
    );
    outcomes.push(delbot_bot_out);

    // 4. UCSF Parkinson's + suspectedpd + nonpd rows -> no DENY on any human participant.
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

    // 5. PhysioNet neuroQWERTY PD CSV -> ALLOW, mouse_left token skipped, real dwell/flight preserved.
    let nq_pd = parse_neuroqwerty_csv(&fixture("neuroqwerty_pd_sample.csv")).unwrap();
    assert_eq!(nq_pd.key.keystrokes, 9);
    assert!(nq_pd.key.mean_dwell_ms > 100.0);
    let nq_out = evaluate_behavior(
        "fixture-neuroqwerty-pd",
        "fixture:neuroqwerty",
        BenchmarkCohort::AtypicalMotor,
        nq_pd,
    )
    .unwrap();
    assert_eq!(nq_out.verdict, "ALLOW");
    outcomes.push(nq_out);

    // 6. PhysioNet Tappy metadata + tab-delimited keystroke log -> AtypicalMotor, ALLOW.
    let tappy_meta = parse_tappy_user_metadata(&fixture("tappy_user_pd.txt"));
    assert!(tappy_meta.parkinsons && tappy_meta.tremors);
    assert_eq!(tappy_meta.cohort(), BenchmarkCohort::AtypicalMotor);
    let tappy_pd = parse_tappy_keystroke_log(&fixture("tappy_pd_sample.txt")).unwrap();
    assert_eq!(tappy_pd.key.keystrokes, 8);
    let tappy_out = evaluate_behavior(
        "fixture-tappy-pd",
        "fixture:tappy",
        tappy_meta.cohort(),
        tappy_pd,
    )
    .unwrap();
    assert_eq!(tappy_out.verdict, "ALLOW");
    outcomes.push(tappy_out);

    // 7. Generic PhysioNet hold+flight PD and Control fixtures -> ALLOW.
    let pd_keys = parse_physionet_keystroke(&fixture("physionet_keystroke_pd.csv")).unwrap();
    let pd_out = evaluate_behavior(
        "fixture-physionet-pd",
        "fixture:physionet_keystroke",
        BenchmarkCohort::AtypicalMotor,
        pd_keys,
    )
    .unwrap();
    assert_eq!(pd_out.verdict, "ALLOW");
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

    // 7b. Aalto 136M Keystrokes TSV fixture -> Keyboard cohort, ALLOW.
    let aalto_keys = parse_aalto_keystroke_tsv(&fixture("aalto_keystrokes_sample.tsv")).unwrap();
    assert_eq!(aalto_keys.key.keystrokes, 11);
    let aalto_out = evaluate_behavior(
        "fixture-aalto-keys",
        "fixture:aalto_136m",
        BenchmarkCohort::Keyboard,
        aalto_keys,
    )
    .unwrap();
    assert_eq!(aalto_out.verdict, "ALLOW");
    assert_eq!(aalto_out.core_cohort, "keyboard");
    outcomes.push(aalto_out);

    // 8. Single-switch assistive pointer hardware model (AX-04): must never be DENY.
    let switch_mouse = single_switch_mouse_summary().unwrap();
    let switch_out = evaluate_behavior(
        "fixture-single-switch-mouse",
        "fixture:single_switch_mouse",
        BenchmarkCohort::AtypicalMotor,
        switch_mouse,
    )
    .unwrap();
    assert_ne!(
        switch_out.verdict, "DENY",
        "single-switch assistive pointer must never receive DENY"
    );
    outcomes.push(switch_out);

    // 9. Zero-motor assistive session (AX-01 / AX-04): must never be DENY.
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

    // 10. Synthetic browser bot sanity control -> must trigger behavioral L4 signals.
    let bot = synthetic_browser_bot_summary().unwrap();
    let bot_out = evaluate_behavior(
        "fixture-bot-straight",
        "fixture:bot_synthetic",
        BenchmarkCohort::BotSynthetic,
        bot,
    )
    .unwrap();
    assert!(!bot_out.fired_l4_signals.is_empty());
    assert!(bot_out.risk_score > 0.0);
    outcomes.push(bot_out);

    let report = summarize(
        vec![
            "fixture:balabit".into(),
            "fixture:sapimouse_raw".into(),
            "fixture:delbot".into(),
            "fixture:ucsf".into(),
            "fixture:neuroqwerty".into(),
            "fixture:tappy".into(),
            "fixture:physionet_keystroke".into(),
            "fixture:single_switch_mouse".into(),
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
