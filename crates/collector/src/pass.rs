//! Pure-Rust gateway Pass protocol helpers shared between host tests and the
//! `wasm32` browser collector transport (`/_humanymous/pass/{new,pow,attest,solve}`).
use humanymous_core::challenge::proof_of_work;
use zeroize::Zeroizing;

/// Reserved gateway Pass route: issue a new Pass challenge for the RIT session.
pub const PASS_NEW_PATH: &str = "/_humanymous/pass/new";
/// Reserved gateway Pass route: submit a proof-of-work solution.
pub const PASS_POW_PATH: &str = "/_humanymous/pass/pow";
/// Reserved gateway Pass route: submit an attestation payload.
pub const PASS_ATTEST_PATH: &str = "/_humanymous/pass/attest";
/// Reserved gateway Pass route: submit a Pass solve to record step-up proof.
pub const PASS_SOLVE_PATH: &str = "/_humanymous/pass/solve";

/// Maximum accepted JSON payload size for Pass POST requests (matches gateway
/// body budget).
pub const MAX_PASS_BODY_BYTES: usize = 65_536;
/// Maximum proof-of-work difficulty solved in-browser without hanging the tab.
pub const MAX_BROWSER_POW_DIFFICULTY: i32 = 24;
/// Upper bound on browser proof-of-work iterations per call.
pub const MAX_BROWSER_POW_ITERATIONS: u32 = 20_000_000;

/// Validate that a Pass POST body is a bounded JSON object before signing.
pub fn validate_pass_json_body(body_json: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if body_json.is_empty() || body_json.len() > MAX_PASS_BODY_BYTES {
        return Err("pass request body exceeds bounds");
    }
    let parsed: serde_json::Value =
        serde_json::from_str(body_json).map_err(|_| "invalid pass json body")?;
    if !parsed.is_object() {
        return Err("pass request body must be a JSON object");
    }
    Ok(Zeroizing::new(body_json.as_bytes().to_vec()))
}

/// Solve a gateway Pass proof-of-work challenge using the frozen core verifier's
/// solver. Returns `None` if parameters are out of bounds or no solution is
/// found within `max_iterations`.
pub fn solve_pow(seed_hex: &str, difficulty: i32, max_iterations: u32) -> Option<String> {
    if !(0..=MAX_BROWSER_POW_DIFFICULTY).contains(&difficulty)
        || max_iterations == 0
        || max_iterations > MAX_BROWSER_POW_ITERATIONS
        || seed_hex.is_empty()
        || seed_hex.len() > 128
        || !seed_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    proof_of_work::solve(seed_hex, difficulty, i64::from(max_iterations))
}

/// Detect whether a gateway response requires an interactive Pass step-up
/// before retrying an `attested` route (owner decision #4 option 1: 401 on
/// unproven ALLOW under `gate.attest_floor`).
pub fn requires_step_up(status: u16, body: &[u8]) -> bool {
    if status != 401 || body.is_empty() || body.len() > MAX_PASS_BODY_BYTES {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|value| {
        value.get("step_up").and_then(serde_json::Value::as_str) == Some("required")
            || matches!(
                value.get("reason").and_then(serde_json::Value::as_str),
                Some("attestation_required" | "gate.attest_floor")
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use humanymous_core::integrity::request::browser::validate_target;

    #[test]
    fn gateway_pass_paths_satisfy_browser_rit_target_validation() {
        for path in [
            PASS_NEW_PATH,
            PASS_POW_PATH,
            PASS_ATTEST_PATH,
            PASS_SOLVE_PATH,
        ] {
            assert!(
                validate_target(path).is_ok(),
                "gateway pass path rejected: {path}"
            );
        }
    }

    #[test]
    fn pass_json_body_validation_is_fail_closed() {
        assert!(validate_pass_json_body(r#"{"nonce":"abc"}"#).is_ok());
        assert!(validate_pass_json_body("").is_err());
        assert!(validate_pass_json_body("null").is_err());
        assert!(validate_pass_json_body("[]").is_err());
        assert!(validate_pass_json_body("not-json").is_err());
        let oversized = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_PASS_BODY_BYTES));
        assert!(validate_pass_json_body(&oversized).is_err());
    }

    #[test]
    fn pass_solve_pow_solves_and_verifies_against_core() {
        let challenge = proof_of_work::issue(b"test-master-key-32-bytes-long!!!", "sid-1", 8, 42);
        let solution =
            solve_pow(&challenge.seed, 8, 100_000).expect("difficulty-8 challenge must solve");
        assert!(proof_of_work::verify(
            b"test-master-key-32-bytes-long!!!",
            "sid-1",
            8,
            42,
            42,
            &solution,
        ));
        assert!(solve_pow(&challenge.seed, -1, 100).is_none());
        assert!(solve_pow(&challenge.seed, 25, 100).is_none());
        assert!(solve_pow(&challenge.seed, 8, 0).is_none());
        assert!(solve_pow("not-hex!", 8, 100).is_none());
    }

    #[test]
    fn step_up_detection_matches_attestation_floor_401() {
        assert!(requires_step_up(
            401,
            br#"{"verdict":"ALLOW","step_up":"required"}"#
        ));
        assert!(requires_step_up(
            401,
            br#"{"reason":"attestation_required"}"#
        ));
        assert!(requires_step_up(401, br#"{"reason":"gate.attest_floor"}"#));
        assert!(!requires_step_up(401, br#"{"error":"session"}"#));
        assert!(!requires_step_up(401, br#"{"reason":"session_expired"}"#));
        assert!(!requires_step_up(401, b""));
        assert!(!requires_step_up(401, b"{not-json"));
        assert!(!requires_step_up(200, b""));
        assert!(!requires_step_up(403, b""));
    }
}
