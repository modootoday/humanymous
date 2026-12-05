//! Roadmap 2e Pass recovery: the shipped runtime binary in this network-none
//! container serves an `attested` route (`preset: "attested"`) plus the
//! gateway Pass surface (`/_humanymous/pass/{new,pow,solve}`); a Rust HTTP/1.1
//! client in the same container is challenged on `/attested`, obtains a Pass
//! instance, pays the proof of work, solves from the public scene on the
//! keyboard lane (no wire receipt; server-side sticky step-up proof bound to
//! the session's client fingerprint) and is admitted to the protected route.
//! Every refusal is asserted on the wire and on the owned origin's contact
//! counter.
//!
//! The client submits no motor trace (keyboard lane); nothing here gates on or
//! fabricates human timing. Keyboard and assistive human runs stay
//! human-attested and are out of this automated case.
use crate::{
    client::{request, sign, wire},
    installation::Installation,
    process,
};
use humanymous_core::challenge::{pass, proof_of_work};
use humanymous_runtime::gateway::{configuration::Configuration, http::Request};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Report schema read by the lab runner.
pub const SCHEMA: &str = "humanymous.pass-recovery-lab/1";
/// The attestation-floor route.
pub const ATTESTED: &str = "/attested";
/// Recovery rows, in execution order.
pub const RECOVERY: &[&str] = &[
    "attested-route-challenged",
    "pass-instance-issued",
    "proof-of-work-accepted",
    "solve-accepted-without-wire-receipt",
    "recovered-session-admitted",
    "positive-control-after-negatives",
];
/// Refusal rows.
pub const REFUSED: &[&str] = &[
    "unsigned-pass-refused",
    "missing-pow-refused",
    "wrong-offsets-refused",
    "replayed-solve-refused",
    "lifted-proof-refused",
    "wrong-session-proof-refused",
    "scoring-challenge-not-overridden",
];

/// The pilot's private gateway document: the installation's routes plus one
/// `attested` route, and the gateway Pass surface enabled.
pub fn configuration(mut base: Value) -> Value {
    if let Some(routes) = base["routes"].as_array_mut() {
        routes.push(json!({
            "method": "POST",
            "path": ATTESTED,
            "preset": "attested",
            "required": {
                "raw_tls": false,
                "original_h2": false,
                "raw_header_order": true,
                "collector": false,
                "rit": true
            }
        }));
    }
    base["pass"] = json!({});
    base["session_capacity"] = json!(32);
    base
}

struct Reply {
    status: Option<u16>,
    body: Value,
}

fn exchange(address: SocketAddr, bytes: &[u8]) -> Reply {
    let result = (|| -> Result<Vec<u8>> {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(bytes)?;
        let mut out = Vec::new();
        stream.take(1 << 20).read_to_end(&mut out)?;
        Ok(out)
    })();
    let Ok(bytes) = result else {
        return Reply {
            status: None,
            body: Value::Null,
        };
    };
    let end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(bytes.len());
    let head = String::from_utf8_lossy(&bytes[..end]);
    Reply {
        status: head.get(9..12).and_then(|code| code.parse().ok()),
        body: serde_json::from_slice(bytes.get(end + 4..).unwrap_or_default())
            .unwrap_or(Value::Null),
    }
}

fn row(id: &str, passed: bool, observed: Value) -> Value {
    json!({"id": id, "status": if passed { "passed" } else { "failed" }, "observed": observed})
}

/// One RIT-authenticated HTTP/1.1 client session.
struct Session {
    issued: Value,
    counter: u64,
}

impl Session {
    fn start(address: SocketAddr, config: &Configuration, bot_signals: bool) -> Result<Self> {
        let issued_reply = exchange(address, &wire(&request("/_humanymous/session", Vec::new())));
        if issued_reply.status != Some(200) {
            return Err(format!("session issue failed: {:?}", issued_reply.status).into());
        }
        let issued = issued_reply.body;
        let report_body = if bot_signals {
            serde_json::to_vec(&json!({
                "sessionId": issued["session"],
                "userAgent": "HeadlessChrome/126",
                "environment": {"probed": true},
                "behavior": {"mouse": {"samples": 0}, "events": {"totalEvents": 0}},
                "signals": [
                    {"id": "l1.navigator.webdriver", "value": true, "verdict": "BOT", "confidence": 0.95, "collected": "wasm"},
                    {"id": "l1.ua.headless_token", "value": true, "verdict": "BOT", "confidence": 0.95, "collected": "wasm"}
                ]
            }))?
        } else {
            crate::client::report(&issued)
        };
        let mut collect = request("/_humanymous/collect", report_body);
        sign(config, &mut collect, &issued, 1);
        let collected = exchange(address, &wire(&collect));
        if collected.status != Some(200) {
            return Err(format!("collect failed: {:?}", collected.status).into());
        }
        Ok(Self { issued, counter: 1 })
    }

    fn send(
        &mut self,
        address: SocketAddr,
        config: &Configuration,
        method: &str,
        target: &str,
        body: Vec<u8>,
        edit: impl FnOnce(&mut Request),
    ) -> Reply {
        self.counter += 1;
        let mut req = request(target, body);
        req.method = method.to_owned();
        edit(&mut req);
        sign(config, &mut req, &self.issued, self.counter);
        exchange(address, &wire(&req))
    }

    fn effect(&mut self, address: SocketAddr, config: &Configuration) -> Reply {
        self.send(
            address,
            config,
            "POST",
            ATTESTED,
            b"effect".to_vec(),
            |_| {},
        )
    }

    fn pass_new(&mut self, address: SocketAddr, config: &Configuration) -> Reply {
        self.send(
            address,
            config,
            "GET",
            "/_humanymous/pass/new",
            Vec::new(),
            |_| {},
        )
    }

    fn pass_pow(
        &mut self,
        address: SocketAddr,
        config: &Configuration,
        issued: &Value,
    ) -> Result<Reply> {
        let pow = &issued["preflight"]["pow"];
        let seed = pow["seed"]
            .as_str()
            .ok_or_else(|| format!("pow seed missing in {issued}"))?;
        let difficulty = i32::try_from(pow["difficulty"].as_i64().ok_or("pow difficulty")?)?;
        let nonce = proof_of_work::solve(seed, difficulty, 1 << 26).ok_or("pow solve")?;
        let body = serde_json::to_vec(&json!({
            "bucket": pow["bucket"],
            "nonce": nonce,
            "challengeNonce": issued["challengeNonce"],
        }))?;
        Ok(self.send(
            address,
            config,
            "POST",
            "/_humanymous/pass/pow",
            body,
            |_| {},
        ))
    }

    fn pass_solve(
        &mut self,
        address: SocketAddr,
        config: &Configuration,
        issued: &Value,
        wrong_offsets: bool,
        key_durs: &[u64],
    ) -> Result<Reply> {
        let scene: pass::Challenge = serde_json::from_value(issued["challenge"].clone())?;
        let offsets: Vec<i64> = scene
            .rows
            .iter()
            .map(|row| {
                let correct =
                    (scene.center as i64 - row.key_index as i64).rem_euclid(scene.n as i64);
                if wrong_offsets {
                    (correct + 1).rem_euclid(scene.n as i64)
                } else {
                    correct
                }
            })
            .collect();
        let body = serde_json::to_vec(&json!({
            "challengeNonce": issued["challengeNonce"],
            "offsets": offsets,
            "trusted": true,
            "keys": 3,
            "keyDurs": key_durs,
        }))?;
        Ok(self.send(
            address,
            config,
            "POST",
            "/_humanymous/pass/solve",
            body,
            |_| {},
        ))
    }

    fn solve_full(
        &mut self,
        address: SocketAddr,
        config: &Configuration,
        key_durs: &[u64],
    ) -> Result<(Reply, Reply, Reply)> {
        let issued = self.pass_new(address, config);
        if issued.status != Some(200) {
            return Err(format!("pass/new failed: {:?}", issued.status).into());
        }
        let paid = self.pass_pow(address, config, &issued.body)?;
        let solved = self.pass_solve(address, config, &issued.body, false, key_durs)?;
        Ok((issued, paid, solved))
    }
}

/// Evaluate every recovery and refusal row against a live serving gateway.
pub fn evaluate(
    address: SocketAddr,
    config: &Configuration,
    contacts: &dyn Fn() -> usize,
) -> Result<Value> {
    let mut rows = Vec::new();

    // 1. Primary recovery flow on an attested route.
    let mut primary = Session::start(address, config, false)?;
    let before = contacts();
    let held = primary.effect(address, config);
    let held_ok = held.status == Some(401)
        && held.body == json!({"verdict": "ALLOW", "step_up": "required"})
        && contacts() == before;
    rows.push(row(
        "attested-route-challenged",
        held_ok,
        json!({"status": held.status, "body": held.body, "origin_delta": contacts() - before}),
    ));

    let issued = primary.pass_new(address, config);
    let issued_ok = issued.status == Some(200)
        && issued.body["challengeNonce"].is_string()
        && issued.body["preflight"]["pow"]["seed"].is_string()
        && issued.body["challenge"]["rows"].is_array();
    rows.push(row(
        "pass-instance-issued",
        issued_ok,
        json!({"status": issued.status, "has_nonce": issued.body["challengeNonce"].is_string()}),
    ));

    let paid = primary.pass_pow(address, config, &issued.body)?;
    let paid_ok = paid.status == Some(200) && paid.body == json!({"ok": true});
    rows.push(row(
        "proof-of-work-accepted",
        paid_ok,
        json!({"status": paid.status, "body": paid.body}),
    ));

    let solved = primary.pass_solve(address, config, &issued.body, false, &[120, 140, 130, 150])?;
    let solved_ok = solved.status == Some(200)
        && solved.body["ok"] == json!(true)
        && solved.body.get("stepUpReceipt").is_none();
    rows.push(row(
        "solve-accepted-without-wire-receipt",
        solved_ok,
        json!({"status": solved.status, "ok": solved.body["ok"], "wire_receipt_absent": solved.body.get("stepUpReceipt").is_none()}),
    ));

    let before_admit = contacts();
    let admitted = primary.effect(address, config);
    let admitted_ok = admitted.status == Some(200) && contacts() == before_admit + 1;
    rows.push(row(
        "recovered-session-admitted",
        admitted_ok,
        json!({"status": admitted.status, "origin_delta": contacts() - before_admit}),
    ));

    // 2. Refusal and forgery rows: none may contact the origin.
    let before_unsigned = contacts();
    let mut unsigned_req = request("/_humanymous/pass/new", Vec::new());
    unsigned_req.method = "GET".into();
    let unsigned_reply = exchange(address, &wire(&unsigned_req));
    let unsigned_ok =
        unsigned_reply.status.is_some_and(|s| s != 200) && contacts() == before_unsigned;
    rows.push(row(
        "unsigned-pass-refused",
        unsigned_ok,
        json!({"status": unsigned_reply.status, "origin_delta": contacts() - before_unsigned}),
    ));

    let before_missing_pow = contacts();
    let mut no_pow = Session::start(address, config, false)?;
    let no_pow_issued = no_pow.pass_new(address, config);
    let no_pow_solve = no_pow.pass_solve(
        address,
        config,
        &no_pow_issued.body,
        false,
        &[115, 135, 125, 145],
    )?;
    let no_pow_effect = no_pow.effect(address, config);
    let no_pow_ok = no_pow_solve.body["ok"] != json!(true)
        && no_pow_effect.status == Some(401)
        && contacts() == before_missing_pow;
    rows.push(row(
        "missing-pow-refused",
        no_pow_ok,
        json!({"solve_status": no_pow_solve.status, "solve_ok": no_pow_solve.body["ok"], "effect_status": no_pow_effect.status, "origin_delta": contacts() - before_missing_pow}),
    ));

    let before_wrong = contacts();
    let mut wrong = Session::start(address, config, false)?;
    let wrong_issued = wrong.pass_new(address, config);
    let _ = wrong.pass_pow(address, config, &wrong_issued.body)?;
    let wrong_solve = wrong.pass_solve(
        address,
        config,
        &wrong_issued.body,
        true,
        &[125, 145, 135, 155],
    )?;
    let wrong_effect = wrong.effect(address, config);
    let wrong_ok = wrong_solve.body["ok"] != json!(true)
        && wrong_effect.status == Some(401)
        && contacts() == before_wrong;
    rows.push(row(
        "wrong-offsets-refused",
        wrong_ok,
        json!({"solve_status": wrong_solve.status, "solve_ok": wrong_solve.body["ok"], "effect_status": wrong_effect.status, "origin_delta": contacts() - before_wrong}),
    ));

    let before_replay = contacts();
    let mut replayer = Session::start(address, config, false)?;
    let replayed =
        replayer.pass_solve(address, config, &issued.body, false, &[120, 140, 130, 150])?;
    let replayer_effect = replayer.effect(address, config);
    let replay_ok = replayed.body["ok"] != json!(true)
        && replayer_effect.status == Some(401)
        && contacts() == before_replay;
    rows.push(row(
        "replayed-solve-refused",
        replay_ok,
        json!({"solve_status": replayed.status, "solve_ok": replayed.body["ok"], "effect_status": replayer_effect.status, "origin_delta": contacts() - before_replay}),
    ));

    let before_lifted = contacts();
    let lifted = primary.send(
        address,
        config,
        "POST",
        ATTESTED,
        b"effect".to_vec(),
        |req| {
            for (name, value) in &mut req.headers {
                if name.eq_ignore_ascii_case("user-agent") {
                    *value = "Mozilla/5.0 Firefox/130.0".into();
                }
            }
        },
    );
    let lifted_ok = lifted.status == Some(401) && contacts() == before_lifted;
    rows.push(row(
        "lifted-proof-refused",
        lifted_ok,
        json!({"status": lifted.status, "body": lifted.body, "origin_delta": contacts() - before_lifted}),
    ));

    let before_wrong_session = contacts();
    let mut bystander = Session::start(address, config, false)?;
    let bystander_effect = bystander.effect(address, config);
    let bystander_ok = bystander_effect.status == Some(401) && contacts() == before_wrong_session;
    rows.push(row(
        "wrong-session-proof-refused",
        bystander_ok,
        json!({"status": bystander_effect.status, "origin_delta": contacts() - before_wrong_session}),
    ));

    let before_bot = contacts();
    let mut bot = Session::start(address, config, true)?;
    let (_, _, bot_solved) = bot.solve_full(address, config, &[110, 152, 128, 164])?;
    let bot_effect = bot.effect(address, config);
    let bot_ok = bot_solved.status == Some(200)
        && bot_solved.body["ok"] == json!(true)
        && bot_effect.status.is_some_and(|s| s != 200)
        && contacts() == before_bot;
    rows.push(row(
        "scoring-challenge-not-overridden",
        bot_ok,
        json!({"solve_ok": bot_solved.body["ok"], "effect_status": bot_effect.status, "body": bot_effect.body, "origin_delta": contacts() - before_bot}),
    ));

    // 3. Positive control after all negative rows.
    let before_control = contacts();
    let mut control = Session::start(address, config, false)?;
    let (_, _, control_solved) = control.solve_full(address, config, &[134, 118, 156, 142])?;
    let control_effect = control.effect(address, config);
    let control_ok = control_solved.status == Some(200)
        && control_solved.body["ok"] == json!(true)
        && control_effect.status == Some(200)
        && contacts() == before_control + 1;
    rows.push(row(
        "positive-control-after-negatives",
        control_ok,
        json!({"status": control_effect.status, "origin_delta": contacts() - before_control}),
    ));

    let complete = rows.len() == RECOVERY.len() + REFUSED.len()
        && RECOVERY
            .iter()
            .chain(REFUSED)
            .all(|id| rows.iter().filter(|r| r["id"] == *id).count() == 1);
    let all_passed = complete && rows.iter().all(|r| r["status"] == "passed");
    Ok(json!({
        "schema": SCHEMA,
        "status": if all_passed { "passed" } else { "failed" },
        "cases": rows,
        "origin_contacts": contacts(),
        "full_product_qualified": false,
    }))
}

pub fn run() {
    let report = (|| -> Result<Value> {
        let installation = Installation::new(false)?;
        let raw = configuration(installation.config.clone());
        let parsed: Configuration = serde_json::from_value(raw.clone())?;
        let (_child, address) = process::Runtime::start(&raw);
        evaluate(address, &parsed, &|| installation.origin.effects())
    })();
    match report {
        Ok(value) => {
            println!("{value}");
            if value["status"] != "passed" {
                std::process::exit(1);
            }
        }
        Err(error) => {
            println!(
                "{}",
                json!({
                    "schema": SCHEMA,
                    "status": "failed",
                    "error": error.to_string(),
                    "cases": [],
                    "full_product_qualified": false,
                })
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humanymous_runtime::gateway::service::{ServiceHost, ShutdownRequest, read_configuration};
    use std::{os::unix::fs::MetadataExt, sync::mpsc};

    #[test]
    fn pass_recovery_and_refusal_rows_pass_over_loopback() {
        let installation = Installation::new(false).expect("installation");
        let mut raw = configuration(installation.config.clone());
        let uid = std::fs::metadata(&installation.directory)
            .expect("dir metadata")
            .uid();
        raw["owner"]["uid"] = json!(uid);
        let parsed: Configuration = serde_json::from_value(raw.clone()).expect("config");
        let bytes = serde_json::to_vec(&raw).expect("serialize");
        let loaded = read_configuration(&bytes[..]).expect("read_configuration");
        let (ready_tx, ready_rx) = mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(None::<ShutdownRequest>);
        let server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let host = ServiceHost::bind(loaded).await.expect("bind");
                ready_tx.send(host.readiness().listen).expect("send listen");
                host.run(stop_rx).await.expect("run");
            });
        });
        let listen: SocketAddr = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("listen addr");
        let report =
            evaluate(listen, &parsed, &|| installation.origin.effects()).expect("evaluate");
        let _ = stop_tx.send(Some(ShutdownRequest::new(200).unwrap()));
        server.join().expect("server thread");
        assert_eq!(report["status"], "passed", "{report}");
        assert_eq!(report["origin_contacts"], 2, "{report}");
        let ids: Vec<&str> = report["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        for expected in RECOVERY.iter().chain(REFUSED.iter()) {
            assert!(ids.contains(expected), "missing row {expected}: {ids:?}");
        }
        assert_eq!(ids.len(), RECOVERY.len() + REFUSED.len());
    }
}
