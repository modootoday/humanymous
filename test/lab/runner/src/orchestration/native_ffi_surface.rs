//! Centralized Tier 3 Native FFI 3-Tier verification & Red vs Blue receipt validator.
//!
//! Validates `adapters/native/pilot-contract.json` against measured Tier 1
//! Clean Room, Tier 2A Demo Surface (`c-cpp`, `dotnet`, `go`, `electron`), and
//! Tier 3 Red vs Blue boundary outcomes under `humanymous.native-ffi-surface-receipt/1`.
#![allow(dead_code)]
use serde_json::Value;

/// Public receipt schema for Native FFI 3-Tier verification.
pub const RECEIPT_SCHEMA: &str = "humanymous.native-ffi-surface-receipt/1";

/// Required Tier 2A Demo Surface identifiers.
pub const REQUIRED_TIER2A_SURFACES: [&str; 4] = ["c-cpp", "dotnet", "go", "electron"];

/// Required Tier 3 Red vs Blue scenarios evaluated per surface.
pub const REQUIRED_TIER3_SCENARIOS: [&str; 5] = [
    "positive_control_allow_and_exact_bytes",
    "a11y_motor_free_non_blocking",
    "envelope_and_attestation_tamper_deny",
    "replay_and_sign_count_monotonic_deny",
    "authority_unreachable_fail_closed",
];

/// Targets that must remain explicitly disclosed in `unqualified_surfaces`.
pub const MANDATORY_UNQUALIFIED_SURFACES: [&str; 4] = [
    "android-real-device-play-integrity",
    "ios-real-device-app-attest",
    "unity-il2cpp-editor-build",
    "unreal-editor-plugin-build",
];

fn is_lower_hex(value: Option<&str>, len: usize) -> bool {
    value.is_some_and(|s| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Validate that a `humanymous.native-ffi-surface-receipt/1` JSON value satisfies
/// all Tier 1, Tier 2A, Tier 3, A11y, and honesty invariants fail-closed.
pub fn validate_receipt(receipt: &Value) -> Result<(), String> {
    if receipt["schema"].as_str() != Some(RECEIPT_SCHEMA) {
        return Err(format!("receipt schema mismatch: {}", receipt["schema"]));
    }
    if !is_lower_hex(receipt["source_sha"].as_str(), 40)
        || !is_lower_hex(receipt["abi_library_sha256"].as_str(), 64)
        || !is_lower_hex(receipt["header_sha256"].as_str(), 64)
    {
        return Err(
            "receipt requires canonical 40-char source_sha and 64-char artifact SHA-256 digests"
                .to_owned(),
        );
    }
    if receipt["full_product_qualified"].as_bool() != Some(false) {
        return Err("native FFI surface receipt must set full_product_qualified=false".to_owned());
    }
    if receipt["tier1_clean_room_passed"].as_bool() != Some(true) {
        return Err("tier 1 clean room ABI proof did not pass".to_owned());
    }
    let surfaces = receipt["tier2a_surfaces"]
        .as_array()
        .ok_or("tier2a_surfaces array absent")?;
    for required in REQUIRED_TIER2A_SURFACES {
        let Some(surface) = surfaces.iter().find(|s| s["id"].as_str() == Some(required)) else {
            return Err(format!("missing required Tier 2A demo surface: {required}"));
        };
        if surface["status"].as_str() != Some("passed")
            || surface["cases_passed"].as_u64().unwrap_or(0) == 0
            || surface["cases_failed"].as_u64() != Some(0)
            || surface["a11y_preserved"].as_bool() != Some(true)
            || surface["negative_origin_contacts"].as_u64() != Some(0)
        {
            return Err(format!(
                "Tier 2A demo surface '{required}' failed fail-closed or a11y invariants"
            ));
        }
    }
    let scenarios = receipt["tier3_red_blue_scenarios"]
        .as_array()
        .ok_or("tier3_red_blue_scenarios array absent")?;
    for scenario in REQUIRED_TIER3_SCENARIOS {
        if !scenarios.iter().any(|s| s.as_str() == Some(scenario)) {
            return Err(format!(
                "missing required Tier 3 Red vs Blue scenario: {scenario}"
            ));
        }
    }
    let qualified = receipt["qualified_surfaces"]
        .as_array()
        .ok_or("qualified_surfaces array absent")?;
    let unqualified = receipt["unqualified_surfaces"]
        .as_array()
        .ok_or("unqualified_surfaces array absent")?;
    for must_stay_unqualified in MANDATORY_UNQUALIFIED_SURFACES {
        if qualified
            .iter()
            .any(|q| q.as_str() == Some(must_stay_unqualified))
        {
            return Err(format!(
                "honesty violation: {must_stay_unqualified} cannot be claimed in qualified_surfaces"
            ));
        }
        if !unqualified
            .iter()
            .any(|u| u.as_str() == Some(must_stay_unqualified))
        {
            return Err(format!(
                "missing mandatory unqualified_surfaces disclosure: {must_stay_unqualified}"
            ));
        }
    }
    Ok(())
}

/// Verify that `adapters/native/pilot-contract.json` declares the same 3-Tier contract.
pub fn contract_matches_code() -> Result<(), String> {
    let raw: Value = serde_json::from_str(include_str!(
        "../../../../../adapters/native/pilot-contract.json"
    ))
    .map_err(|e| format!("invalid pilot-contract.json: {e}"))?;
    let three_tier = &raw["threeTierVerification"];
    if three_tier["receiptSchema"].as_str() != Some(RECEIPT_SCHEMA) {
        return Err("pilot-contract.json receiptSchema mismatch".to_owned());
    }
    let surfaces = three_tier["tier2aDemoSurfaces"]
        .as_array()
        .ok_or("tier2aDemoSurfaces absent")?;
    for required in REQUIRED_TIER2A_SURFACES {
        if !surfaces.iter().any(|s| s["id"].as_str() == Some(required)) {
            return Err(format!(
                "pilot-contract.json missing tier2aDemoSurfaces entry: {required}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_valid_receipt() -> Value {
        json!({
            "schema": RECEIPT_SCHEMA,
            "source_sha": "a".repeat(40),
            "abi_library_sha256": "b".repeat(64),
            "header_sha256": "c".repeat(64),
            "venue": "local-windows-x64-and-docker-desktop",
            "tier1_clean_room_passed": true,
            "tier2a_surfaces": REQUIRED_TIER2A_SURFACES.iter().map(|id| json!({
                "id": id,
                "status": "passed",
                "cases_passed": 5,
                "cases_failed": 0,
                "a11y_preserved": true,
                "negative_origin_contacts": 0
            })).collect::<Vec<_>>(),
            "tier3_red_blue_scenarios": REQUIRED_TIER3_SCENARIOS,
            "qualified_surfaces": REQUIRED_TIER2A_SURFACES,
            "unqualified_surfaces": MANDATORY_UNQUALIFIED_SURFACES,
            "full_product_qualified": false
        })
    }

    #[test]
    fn pilot_contract_json_matches_centralized_3tier_code() {
        assert_eq!(contract_matches_code(), Ok(()));
    }

    #[test]
    fn valid_3tier_receipt_passes_validation() {
        assert_eq!(validate_receipt(&sample_valid_receipt()), Ok(()));
    }

    #[test]
    fn a11y_regression_or_fail_open_origin_contact_is_refused() {
        let mut bad_a11y = sample_valid_receipt();
        bad_a11y["tier2a_surfaces"][0]["a11y_preserved"] = json!(false);
        assert!(validate_receipt(&bad_a11y).is_err());

        let mut fail_open = sample_valid_receipt();
        fail_open["tier2a_surfaces"][1]["negative_origin_contacts"] = json!(1);
        assert!(validate_receipt(&fail_open).is_err());
    }

    #[test]
    fn claiming_unqualified_mobile_or_game_engine_is_refused() {
        let mut dishonest = sample_valid_receipt();
        dishonest["qualified_surfaces"]
            .as_array_mut()
            .unwrap()
            .push(json!("android-real-device-play-integrity"));
        assert!(validate_receipt(&dishonest).is_err());
    }
}
