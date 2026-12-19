//! Verification suite for owner-approved `v0.1.1` detection-freeze refinements
//! (`sot:root/detection-freeze-v011-refinements`).
use humanymous_core::scoring::{engine::Engine, policy::Policy};
use humanymous_core::signals::{
    observation::{Signal, Source, Verdict},
    report::SessionReport,
};
use serde_json::json;

fn server_sig(id: &str, verdict: Verdict) -> Signal {
    Signal::new(id, json!(true), verdict, 1.0, Source::Server, "")
}

fn clean_browser_report() -> SessionReport {
    serde_json::from_value(json!({
        "client": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
            "uaClientHints": {"platform": "Windows", "brands": [{"brand":"Chromium","version":"126"}]},
            "environment": {"probed": true},
            "behavior": {"durationS": 4.0, "mouse": {"samples": 20, "velocityStdDev": 0.4, "straightLineFrac": 0.2}, "events": {"totalEvents": 25, "untrustedFrac": 0.0}}
        },
        "network": {"ja4Engine": "chrome", "h2Engine": "chrome", "secFetchPresent": true, "secChUaPresent": true}
    }))
    .unwrap()
}

#[test]
fn v011_pass_upgrade_unlocks_recoverable_challenge_rules_and_never_unlocks_deny_or_hr17() {
    let v011 = Engine::v011();
    assert_eq!(v011.policy.version, Policy::V011_VERSION);

    // 1. HR-12 (no interaction) -> CHALLENGE before Pass, ALLOW with Pass-upgrade after Pass.
    let mut hr12: SessionReport = serde_json::from_value(json!({
        "client": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0",
            "environment": {"probed": true},
            "signals": [{"id": "l2.env.adblock", "value": true, "verdict": "OK", "confidence": 1.0, "collected": "js"}],
            "behavior": {"durationS": 5.0, "mouse": {"samples": 0}, "key": {"keystrokes": 0}, "events": {"totalEvents": 0}}
        },
        "network": {"ja4Engine": "chrome", "h2Engine": "chrome"}
    }))
    .unwrap();
    let before = v011.score(&mut hr12).unwrap();
    assert_eq!(
        (before.verdict.as_str(), before.hard_rule_fired.as_str()),
        ("CHALLENGE", "HR-12")
    );

    // Automated PoW alone still cannot override HR-12.
    let mut hr12_pow = hr12.clone();
    hr12_pow.network.signals = Some(vec![server_sig("l7.pow.solved", Verdict::Ok)]);
    assert_eq!(v011.score(&mut hr12_pow).unwrap().verdict, "CHALLENGE");

    // Verified server-side Pass unlocks HR-12.
    hr12.network.signals = Some(vec![server_sig("l7.pass.solved", Verdict::Ok)]);
    let after = v011.score(&mut hr12).unwrap();
    assert_eq!(
        (after.verdict.as_str(), after.hard_rule_fired.as_str()),
        ("ALLOW", "Pass-upgrade")
    );

    // 2. HR-11 (datacenter ASN) & HR-24 (proxy/VPN residual) are also unlocked by Pass.
    for (sig_id, verdict, expected_rule) in [
        ("l5.ip.datacenter_asn", Verdict::Suspicious, "HR-11"),
        ("l5.header.proxy_hop", Verdict::Bot, "HR-24"),
    ] {
        let mut r = clean_browser_report();
        r.network.signals = Some(vec![server_sig(sig_id, verdict)]);
        let pre = v011.score(&mut r).unwrap();
        assert_eq!(
            (pre.verdict.as_str(), pre.hard_rule_fired.as_str()),
            ("CHALLENGE", expected_rule)
        );

        r.network
            .signals
            .as_mut()
            .unwrap()
            .push(server_sig("l7.pass.solved", Verdict::Ok));
        let post = v011.score(&mut r).unwrap();
        assert_eq!(
            (post.verdict.as_str(), post.hard_rule_fired.as_str()),
            ("ALLOW", "Pass-upgrade")
        );
    }

    // 3. DENY (HR-1) and RIT-absent integrity rule (HR-17) are NEVER unlocked by Pass.
    for (sig_id, expected_rule, expected_verdict) in [
        ("l1.artifact.selenium", "HR-1", "DENY"),
        ("l5.rit.absent", "HR-17", "CHALLENGE"),
    ] {
        let mut r = clean_browser_report();
        r.network.signals = Some(vec![
            server_sig(sig_id, Verdict::Bot),
            server_sig("l7.pass.solved", Verdict::Ok),
        ]);
        let res = v011.score(&mut r).unwrap();
        assert_eq!(
            (res.verdict.as_str(), res.hard_rule_fired.as_str()),
            (expected_verdict, expected_rule)
        );
    }
}

#[test]
fn v011_eliminates_mobile_touch_keyboard_at_firefox_rdp_gpc_hybrid_gpu_and_noscript_fps() {
    let legacy = Engine::default();
    let v011 = Engine::v011();

    // 1. Mobile touch user tapping links + coalesced_ratio=1.0 (legacy triggered HR-20 DENY!).
    let mut mobile: SessionReport = serde_json::from_value(json!({
        "client": {
            "userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
            "environment": {"probed": true, "gpc": true},
            "advanced": {"probed": true, "mobileUa": true, "maxTouchPoints": 5, "pointerCoarse": true, "voiceCount": 12, "mediaDeviceCount": 2},
            "behavior": {
                "durationS": 3.0,
                "mouse": {"samples": 12, "coalescedRatio": 1.0, "velocityStdDev": 0.3, "straightLineFrac": 0.1},
                "events": {"totalEvents": 20, "clickCount": 5, "noMoveClicks": 5, "untrustedFrac": 0.0}
            }
        },
        "network": {"ja4Engine": "safari", "h2Engine": "safari"}
    }))
    .unwrap();
    assert_eq!(legacy.score(&mut mobile.clone()).unwrap().verdict, "DENY");
    assert_eq!(v011.score(&mut mobile).unwrap().verdict, "ALLOW");

    // 2. Keyboard-only assistive-technology user clicking via Enter/Space (zero mouse samples).
    let mut kb_at: SessionReport = serde_json::from_value(json!({
        "client": {
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
            "environment": {"probed": true, "doNotTrack": "1"},
            "behavior": {
                "durationS": 6.0,
                "mouse": {"samples": 0},
                "key": {"keystrokes": 18, "meanFlightMs": 140.0, "dwellStdDevMs": 22.0, "flightStdDev": 45.0},
                "events": {"totalEvents": 22, "clickCount": 4, "noMoveClicks": 4, "untrustedFrac": 0.0}
            }
        },
        "network": {"ja4Engine": "firefox", "h2Engine": "firefox"}
    }))
    .unwrap();
    let kb_res = v011.score(&mut kb_at).unwrap();
    assert_eq!(kb_res.verdict, "ALLOW");
    assert!(kb_res.risk_score < 5.0);

    // 3. Hybrid-GPU laptop (Intel WebGL + NVIDIA WebGPU) -> ALLOW (no HR-22),
    // while SwiftShader spoof STILL triggers HR-22 CHALLENGE!
    let mut hybrid = clean_browser_report();
    hybrid.client.advanced.probed = true;
    hybrid.client.advanced.voice_count = 10;
    hybrid.client.advanced.media_device_count = 2;
    hybrid.client.advanced.widevine_supported = true;
    hybrid.client.advanced.web_gpu_present = true;
    hybrid.client.advanced.web_gl_vendor = "Intel Inc.".into();
    hybrid.client.advanced.web_gpu_vendor = "NVIDIA Corporation".into();
    assert_eq!(
        legacy.score(&mut hybrid.clone()).unwrap().hard_rule_fired,
        "HR-22"
    );
    assert_eq!(v011.score(&mut hybrid).unwrap().verdict, "ALLOW");

    let mut spoof_gpu = clean_browser_report();
    spoof_gpu.client.advanced.probed = true;
    spoof_gpu.client.advanced.voice_count = 10;
    spoof_gpu.client.advanced.media_device_count = 2;
    spoof_gpu.client.advanced.widevine_supported = true;
    spoof_gpu.client.advanced.web_gpu_present = true;
    spoof_gpu.client.advanced.web_gl_vendor = "Google SwiftShader".into();
    spoof_gpu.client.advanced.web_gpu_vendor = "NVIDIA Corporation".into();
    assert_eq!(v011.score(&mut spoof_gpu).unwrap().hard_rule_fired, "HR-22");

    // 4. HR-18 (browser UA without JS) demotes from DENY to CHALLENGE in v011.
    let mut noscript: SessionReport = serde_json::from_value(json!({
        "client": {"userAgent": ""},
        "network": {
            "ja4Engine": "firefox",
            "h2Engine": "firefox",
            "header": {"userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"}
        }
    }))
    .unwrap();
    let noscript_v011 = v011.score(&mut noscript).unwrap();
    assert_eq!(noscript_v011.verdict, "CHALLENGE");

    // 5. Real desktop AI agent (teleport click + machine-speed typing, non-touch) STILL triggers HR-20 DENY!
    let mut ai_agent = clean_browser_report();
    ai_agent.client.behavior.mouse.samples = 2;
    ai_agent.client.behavior.events.click_count = 5;
    ai_agent.client.behavior.key.keystrokes = 6;
    ai_agent.client.behavior.key.mean_flight_ms = 10.0;
    let agent_res = v011.score(&mut ai_agent).unwrap();
    assert_eq!(
        (
            agent_res.verdict.as_str(),
            agent_res.hard_rule_fired.as_str()
        ),
        ("DENY", "HR-20")
    );
}
