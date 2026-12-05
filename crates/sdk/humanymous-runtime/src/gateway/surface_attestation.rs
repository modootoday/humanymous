//! Multi-platform hardware and dual-process attestation verification boundary
//! (`plan:root/20261205074700`).
//!
//! Pure, fail-closed, zero-network-I/O verification for Android Play Integrity,
//! Apple App Attest, and Electron Main+Renderer dual attestation. Never alters
//! frozen `humanymous-core` scoring weights or thresholds, and never blocks on
//! `accessibility_active` (AGENTS.md Hard Constraint #3).
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum accepted attestation token size (bytes).
pub const MAX_TOKEN_BYTES: usize = 8192;
/// Maximum tracked App Attest key IDs in one bounded replay ledger.
pub const MAX_ATTEST_KEYS: usize = 16_384;
/// Maximum timestamp skew accepted for Play Integrity verdicts (ms).
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Fail-closed refusal reasons for platform attestation verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// Oversize, empty, or structurally malformed envelope/token.
    MalformedToken,
    /// Cryptographic signature verification failed or verifier absent.
    InvalidSignature,
    /// Challenge nonce does not match the server-issued session nonce.
    NonceMismatch,
    /// Package name, app ID, or certificate digest is not in the allowlist.
    IdentityMismatch,
    /// Play Integrity timestamp is outside the freshness window.
    Expired,
    /// Device/app integrity verdict does not meet the required floor.
    IntegrityFloorUnmet,
    /// App Attest `sign_count` did not strictly advance (replay detected).
    ReplayDetected,
    /// Bounded replay ledger capacity reached (fail-closed).
    LedgerSaturated,
    /// Electron Main signature does not bind the presented Renderer session.
    DualBindingMismatch,
}

/// Non-blocking observational metadata carried alongside an attestation.
///
/// `accessibility_active` MUST NEVER cause refusal (A11y invariant).
/// `imu_stationary` is strictly observational for server-side cohort analysis
/// and never blocks solo users (`Physical-T4` / mounted-device honesty).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObservationalTelemetry {
    /// Whether an OS accessibility service (Android Accessibility / VoiceOver / Narrator) is active.
    pub accessibility_active: bool,
    /// Whether IMU variance was near-zero (mounted device or robotic rig).
    pub imu_stationary: bool,
}

/// Verified attestation summary returned to the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAttestation {
    /// Verified platform identity (package name, Apple App ID, or Electron app ID).
    pub app_id: String,
    /// Verified attestation class label.
    pub kind: &'static str,
    /// Non-blocking observational telemetry.
    pub telemetry: ObservationalTelemetry,
}

/// Pluggable cryptographic signature verifier (offline keyset / HSM / test stub).
pub trait SignatureVerifier {
    /// Verify `signature` over `signing_input`. Must fail closed (`false`) on error.
    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> bool;
}

/// Allowlist policy for Android Play Integrity verification.
#[derive(Clone, Debug, Default)]
pub struct PlayIntegrityPolicy {
    /// Allowed Android package names.
    pub allowed_packages: BTreeSet<String>,
    /// Allowed signing certificate SHA-256 digests (lowercase hex or base64url).
    pub allowed_cert_digests: BTreeSet<String>,
    /// Require `MEETS_STRONG_INTEGRITY` instead of `MEETS_DEVICE_INTEGRITY`.
    pub require_strong_integrity: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayIntegrityPayload {
    request_details: PlayRequestDetails,
    app_integrity: PlayAppIntegrity,
    device_integrity: PlayDeviceIntegrity,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayRequestDetails {
    request_package_name: String,
    nonce: String,
    timestamp_millis: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayAppIntegrity {
    app_recognition_verdict: String,
    certificate_sha256_digest: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlayDeviceIntegrity {
    #[serde(default)]
    device_recognition_verdict: Vec<String>,
}

/// Verify an Android Play Integrity compact JWS token fail-closed.
pub fn verify_play_integrity(
    jws: &str,
    expected_nonce: &str,
    now_ms: u64,
    policy: &PlayIntegrityPolicy,
    verifier: &dyn SignatureVerifier,
    telemetry: ObservationalTelemetry,
) -> Result<VerifiedAttestation, RefusalReason> {
    if jws.is_empty() || jws.len() > MAX_TOKEN_BYTES || expected_nonce.is_empty() {
        return Err(RefusalReason::MalformedToken);
    }
    let mut parts = jws.split('.');
    let (Some(header), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(RefusalReason::MalformedToken);
    };
    let signing_input = format!("{header}.{payload_b64}");
    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| RefusalReason::MalformedToken)?;
    if !verifier.verify(signing_input.as_bytes(), &signature) {
        return Err(RefusalReason::InvalidSignature);
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| RefusalReason::MalformedToken)?;
    let payload: PlayIntegrityPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| RefusalReason::MalformedToken)?;
    if payload.request_details.nonce != expected_nonce {
        return Err(RefusalReason::NonceMismatch);
    }
    let delta = now_ms.abs_diff(payload.request_details.timestamp_millis);
    if delta > MAX_CLOCK_SKEW_MS {
        return Err(RefusalReason::Expired);
    }
    if !policy
        .allowed_packages
        .contains(&payload.request_details.request_package_name)
    {
        return Err(RefusalReason::IdentityMismatch);
    }
    let cert_ok = payload
        .app_integrity
        .certificate_sha256_digest
        .iter()
        .any(|digest| policy.allowed_cert_digests.contains(digest));
    if !cert_ok || payload.app_integrity.app_recognition_verdict != "PLAY_RECOGNIZED" {
        return Err(RefusalReason::IntegrityFloorUnmet);
    }
    let verdicts = &payload.device_integrity.device_recognition_verdict;
    let device_ok = if policy.require_strong_integrity {
        verdicts.iter().any(|v| v == "MEETS_STRONG_INTEGRITY")
    } else {
        verdicts
            .iter()
            .any(|v| v == "MEETS_STRONG_INTEGRITY" || v == "MEETS_DEVICE_INTEGRITY")
    };
    if !device_ok {
        return Err(RefusalReason::IntegrityFloorUnmet);
    }
    Ok(VerifiedAttestation {
        app_id: payload.request_details.request_package_name,
        kind: "play_integrity",
        telemetry,
    })
}

/// Bounded monotonic `sign_count` ledger for Apple App Attest replay defense.
#[derive(Default)]
pub struct SignCountLedger {
    counts: BTreeMap<String, u32>,
}

impl SignCountLedger {
    /// Advance `key_id` strictly to `sign_count`, failing closed on replay or saturation.
    pub fn advance(&mut self, key_id: &str, sign_count: u32) -> Result<(), RefusalReason> {
        if key_id.is_empty() || key_id.len() > 128 {
            return Err(RefusalReason::MalformedToken);
        }
        if let Some(&prev) = self.counts.get(key_id) {
            if sign_count <= prev {
                return Err(RefusalReason::ReplayDetected);
            }
            self.counts.insert(key_id.to_owned(), sign_count);
            return Ok(());
        }
        if self.counts.len() >= MAX_ATTEST_KEYS {
            return Err(RefusalReason::LedgerSaturated);
        }
        if sign_count == 0 {
            return Err(RefusalReason::ReplayDetected);
        }
        self.counts.insert(key_id.to_owned(), sign_count);
        Ok(())
    }
}

/// Parsed Apple App Attest assertion envelope.
#[derive(Clone, Debug)]
pub struct AppAttestAssertion<'a> {
    /// Hardware-bound App Attest key identifier.
    pub key_id: &'a str,
    /// TeamID.BundleID identifier.
    pub app_id: &'a str,
    /// Server-issued challenge nonce bound into clientDataHash.
    pub nonce: &'a str,
    /// Strictly monotonic hardware sign counter.
    pub sign_count: u32,
    /// Raw signature bytes over canonical assertion payload.
    pub signature: &'a [u8],
}

/// Verify an Apple App Attest assertion fail-closed with monotonic replay defense.
pub fn verify_app_attest(
    assertion: &AppAttestAssertion<'_>,
    expected_nonce: &str,
    allowed_app_ids: &BTreeSet<String>,
    ledger: &mut SignCountLedger,
    verifier: &dyn SignatureVerifier,
    telemetry: ObservationalTelemetry,
) -> Result<VerifiedAttestation, RefusalReason> {
    if expected_nonce.is_empty()
        || assertion.key_id.is_empty()
        || assertion.app_id.is_empty()
        || assertion.signature.is_empty()
        || assertion.signature.len() > MAX_TOKEN_BYTES
    {
        return Err(RefusalReason::MalformedToken);
    }
    if assertion.nonce != expected_nonce {
        return Err(RefusalReason::NonceMismatch);
    }
    if !allowed_app_ids.contains(assertion.app_id) {
        return Err(RefusalReason::IdentityMismatch);
    }
    let signing_input = format!(
        "app_attest|{}|{}|{}|{}",
        assertion.key_id, assertion.app_id, assertion.nonce, assertion.sign_count
    );
    if !verifier.verify(signing_input.as_bytes(), assertion.signature) {
        return Err(RefusalReason::InvalidSignature);
    }
    ledger.advance(assertion.key_id, assertion.sign_count)?;
    Ok(VerifiedAttestation {
        app_id: assertion.app_id.to_owned(),
        kind: "app_attest",
        telemetry,
    })
}

/// Electron Main + Renderer dual-attestation proof.
#[derive(Clone, Debug)]
pub struct ElectronDualProof<'a> {
    /// Application identifier.
    pub app_id: &'a str,
    /// Nonce signed by the Electron Main native addon (`node-adapter`).
    pub main_nonce: &'a str,
    /// Session ID issued to the Electron Renderer WASM collector.
    pub renderer_session_id: &'a str,
    /// Signature produced by Main process binding `(app_id, main_nonce, renderer_session_id)`.
    pub main_signature: &'a [u8],
}

/// Verify Electron Main+Renderer dual-attestation binding fail-closed.
pub fn verify_electron_dual(
    proof: &ElectronDualProof<'_>,
    expected_nonce: &str,
    expected_renderer_session: &str,
    allowed_app_ids: &BTreeSet<String>,
    verifier: &dyn SignatureVerifier,
    telemetry: ObservationalTelemetry,
) -> Result<VerifiedAttestation, RefusalReason> {
    if proof.app_id.is_empty()
        || proof.main_nonce.is_empty()
        || proof.renderer_session_id.is_empty()
        || proof.main_signature.is_empty()
    {
        return Err(RefusalReason::MalformedToken);
    }
    if !allowed_app_ids.contains(proof.app_id) {
        return Err(RefusalReason::IdentityMismatch);
    }
    if proof.main_nonce != expected_nonce {
        return Err(RefusalReason::NonceMismatch);
    }
    if proof.renderer_session_id != expected_renderer_session {
        return Err(RefusalReason::DualBindingMismatch);
    }
    let signing_input = format!(
        "electron_dual|{}|{}|{}",
        proof.app_id, proof.main_nonce, proof.renderer_session_id
    );
    if !verifier.verify(signing_input.as_bytes(), proof.main_signature) {
        return Err(RefusalReason::InvalidSignature);
    }
    Ok(VerifiedAttestation {
        app_id: proof.app_id.to_owned(),
        kind: "electron_dual",
        telemetry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    struct Sha256StubVerifier;
    impl SignatureVerifier for Sha256StubVerifier {
        fn verify(&self, signing_input: &[u8], signature: &[u8]) -> bool {
            let expected = Sha256::digest(signing_input);
            signature == expected.as_slice()
        }
    }

    fn sign(input: &[u8]) -> Vec<u8> {
        Sha256::digest(input).to_vec()
    }

    fn make_play_jws(payload_json: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let signing_input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(sign(signing_input.as_bytes()));
        format!("{signing_input}.{sig}")
    }

    #[test]
    fn play_integrity_verifies_valid_and_preserves_a11y_and_rejects_tamper() {
        let mut policy = PlayIntegrityPolicy::default();
        policy.allowed_packages.insert("com.example.mobile".into());
        policy.allowed_cert_digests.insert("cert-sha256-ok".into());
        let now = 1_796_000_000_000_u64;
        let payload = serde_json::json!({
            "requestDetails": {
                "requestPackageName": "com.example.mobile",
                "nonce": "nonce-mobile-1234",
                "timestampMillis": now
            },
            "appIntegrity": {
                "appRecognitionVerdict": "PLAY_RECOGNIZED",
                "certificateSha256Digest": ["cert-sha256-ok"]
            },
            "deviceIntegrity": {
                "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]
            }
        })
        .to_string();
        let jws = make_play_jws(&payload);

        // A11y AccessibilityService active + mounted stationary device MUST still succeed.
        let a11y = ObservationalTelemetry {
            accessibility_active: true,
            imu_stationary: true,
        };
        let verified = verify_play_integrity(
            &jws,
            "nonce-mobile-1234",
            now,
            &policy,
            &Sha256StubVerifier,
            a11y,
        )
        .unwrap();
        assert_eq!(verified.app_id, "com.example.mobile");
        assert!(verified.telemetry.accessibility_active);

        // Nonce mismatch fails closed.
        assert_eq!(
            verify_play_integrity(&jws, "wrong-nonce", now, &policy, &Sha256StubVerifier, a11y),
            Err(RefusalReason::NonceMismatch)
        );
        // Expired timestamp fails closed.
        assert_eq!(
            verify_play_integrity(
                &jws,
                "nonce-mobile-1234",
                now + MAX_CLOCK_SKEW_MS + 1,
                &policy,
                &Sha256StubVerifier,
                a11y
            ),
            Err(RefusalReason::Expired)
        );
        // Strong integrity floor rejects device-only verdict.
        policy.require_strong_integrity = true;
        assert_eq!(
            verify_play_integrity(
                &jws,
                "nonce-mobile-1234",
                now,
                &policy,
                &Sha256StubVerifier,
                a11y
            ),
            Err(RefusalReason::IntegrityFloorUnmet)
        );
    }

    #[test]
    fn app_attest_enforces_strictly_monotonic_sign_count_against_replay() {
        let mut allowed = BTreeSet::new();
        allowed.insert("TEAM123.com.example.ios".into());
        let mut ledger = SignCountLedger::default();
        let sig1 = sign(b"app_attest|key-1|TEAM123.com.example.ios|nonce-ios-1|1");
        let a1 = AppAttestAssertion {
            key_id: "key-1",
            app_id: "TEAM123.com.example.ios",
            nonce: "nonce-ios-1",
            sign_count: 1,
            signature: &sig1,
        };
        assert!(
            verify_app_attest(
                &a1,
                "nonce-ios-1",
                &allowed,
                &mut ledger,
                &Sha256StubVerifier,
                ObservationalTelemetry {
                    accessibility_active: true,
                    imu_stationary: false,
                },
            )
            .is_ok()
        );
        // Replaying sign_count=1 is refused.
        assert_eq!(
            verify_app_attest(
                &a1,
                "nonce-ios-1",
                &allowed,
                &mut ledger,
                &Sha256StubVerifier,
                ObservationalTelemetry::default(),
            ),
            Err(RefusalReason::ReplayDetected)
        );
    }

    #[test]
    fn electron_dual_attestation_blocks_unpaired_headless_renderer() {
        let mut allowed = BTreeSet::new();
        allowed.insert("com.example.desktop".into());
        let sig = sign(b"electron_dual|com.example.desktop|main-nonce-9|renderer-sid-7");
        let proof = ElectronDualProof {
            app_id: "com.example.desktop",
            main_nonce: "main-nonce-9",
            renderer_session_id: "renderer-sid-7",
            main_signature: &sig,
        };
        assert!(
            verify_electron_dual(
                &proof,
                "main-nonce-9",
                "renderer-sid-7",
                &allowed,
                &Sha256StubVerifier,
                ObservationalTelemetry::default(),
            )
            .is_ok()
        );
        // External headless renderer with a different session ID fails closed.
        assert_eq!(
            verify_electron_dual(
                &proof,
                "main-nonce-9",
                "hijacked-renderer-sid",
                &allowed,
                &Sha256StubVerifier,
                ObservationalTelemetry::default(),
            ),
            Err(RefusalReason::DualBindingMismatch)
        );
    }
}
