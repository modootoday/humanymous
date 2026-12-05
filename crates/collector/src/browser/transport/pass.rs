//! RIT-authenticated browser collector client for gateway Pass routes
//! (`/_humanymous/pass/{new,pow,attest,solve}`, plan:root/20261123121500).
//!
//! Each call signs an explicit same-origin, cookie-free Fetch request under the
//! caller's active [`BrowserSession`]. No cookies, automatic retries, or motor
//! gating are introduced; accessibility remains non-gating (keyboard/assistive
//! solves are first-class).
use super::{BrowserResponse, BrowserSession, error, failure};
use crate::pass::{
    PASS_ATTEST_PATH, PASS_NEW_PATH, PASS_POW_PATH, PASS_SOLVE_PATH, requires_step_up, solve_pow,
    validate_pass_json_body,
};
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};
use zeroize::Zeroizing;

/// JSON header array passed to [`BrowserSession::fetch_inner`] for Pass POSTs.
const JSON_HEADERS: &str = r#"[["content-type","application/json"]]"#;

/// Solve a gateway Pass proof-of-work challenge in WASM using the frozen core
/// verifier's solver. Returns `None` if parameters are out of bounds or no
/// solution is found within `max_iterations`.
#[wasm_bindgen]
pub fn pass_solve_pow(seed_hex: &str, difficulty: i32, max_iterations: u32) -> Option<String> {
    solve_pow(seed_hex, difficulty, max_iterations)
}

/// Detect whether a gateway response requires an interactive Pass step-up
/// before retrying an `attested` route (owner decision #4 option 1: 401 on
/// unproven ALLOW under `gate.attest_floor`).
#[wasm_bindgen]
pub fn pass_requires_step_up(status: u16, body: &[u8]) -> bool {
    requires_step_up(status, body)
}

#[wasm_bindgen]
impl BrowserSession {
    /// Request a new Pass challenge on `/_humanymous/pass/new` under this RIT
    /// session.
    pub async fn pass_new(&self) -> Result<BrowserResponse, JsValue> {
        self.fetch_inner("GET", PASS_NEW_PATH, "[]", Zeroizing::new(Vec::new()))
            .await
            .map_err(failure)
    }

    /// Submit a proof-of-work payload on `/_humanymous/pass/pow` under this RIT
    /// session.
    pub async fn pass_pow(&self, body_json: &str) -> Result<BrowserResponse, JsValue> {
        let body = validate_pass_json_body(body_json).map_err(error)?;
        self.fetch_inner("POST", PASS_POW_PATH, JSON_HEADERS, body)
            .await
            .map_err(failure)
    }

    /// Submit an attestation payload on `/_humanymous/pass/attest` under this
    /// RIT session.
    pub async fn pass_attest(&self, body_json: &str) -> Result<BrowserResponse, JsValue> {
        let body = validate_pass_json_body(body_json).map_err(error)?;
        self.fetch_inner("POST", PASS_ATTEST_PATH, JSON_HEADERS, body)
            .await
            .map_err(failure)
    }

    /// Submit a Pass solve payload on `/_humanymous/pass/solve` under this RIT
    /// session. On HTTP 200 solved, the gateway records a server-side sticky
    /// step-up proof for this session.
    pub async fn pass_solve(&self, body_json: &str) -> Result<BrowserResponse, JsValue> {
        let body = validate_pass_json_body(body_json).map_err(error)?;
        self.fetch_inner("POST", PASS_SOLVE_PATH, JSON_HEADERS, body)
            .await
            .map_err(failure)
    }
}
