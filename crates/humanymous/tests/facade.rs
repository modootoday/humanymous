//! Unified Rust SDK facade re-export check under `--features full`.
#![cfg(feature = "full")]

#[test]
fn facade_exposes_core_runtime_collector_and_go_adapter() {
    let mut report = humanymous::core::signals::report::SessionReport::default();
    let result = humanymous::core::scoring::engine::Engine::default()
        .score(&mut report)
        .unwrap();
    assert_eq!(result.verdict, "CHALLENGE");
    assert_eq!(humanymous::adapters::go::CASES.len(), 8);
    let _collector_detect = humanymous::collector::detection::detect;
    let _runtime_demo_cfg =
        std::any::type_name::<humanymous::runtime::gateway::local_demo::LocalDemoConfig>();
}
