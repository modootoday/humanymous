//! Actual Fetch against the separate owned runtime lab, never a Fetch fixture.
//! The lab coordinator must independently prove proxy hits, namespace isolation,
//! no origin bypass, no egress, audit/witness outcomes and process cleanup.
use super::*;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test(async)]
async fn actual_runtime_session_report_and_required_capability_fail_closed() {
    let global: JsValue = js_sys::global().into();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../pilot/fixture.json")).unwrap();
    let scope: Scope = serde_json::from_value(fixture["scope"].clone()).unwrap();
    let authority = io::text(
        &get(&get(&global, "location").unwrap(), "host").unwrap(),
        1024,
    )
    .unwrap();
    assert_eq!(authority, scope.authority, "owned lab origin required");
    let mut document = SensitiveDocument::enter(&global).expect("owned sensitive document fixture");
    let routes = &fixture["routes"];
    let session = BrowserSession::connect_with(global.clone(), scope.clone(), 15_000)
        .await
        .expect("actual runtime bootstrap");
    let headers = r#"[["content-type","application/octet-stream"],["authorization","Bearer owned-browser-fixture"]]"#;
    let response = session
        .fetch(
            "POST",
            routes["effect"].as_str().unwrap(),
            headers,
            b"effect".to_vec(),
        )
        .await
        .expect("actual consumed request must have a valid acknowledgement");
    assert_eq!(response.status(), 403);
    let body: serde_json::Value = serde_json::from_slice(&response.bytes()).unwrap();
    assert_eq!(body["verdict"], "CHALLENGE");
    assert!(!session.is_closed());
    let exposed: Vec<[String; 2]> = serde_json::from_str(&response.headers_json()).unwrap();
    assert!(
        exposed
            .iter()
            .all(|[name, _]| !name.to_ascii_lowercase().starts_with("x-humanymous-"))
    );

    // Oversized requests fail locally before a counter or network operation.
    // This does not observe a server413 or poison a valid current epoch.
    assert!(
        session
            .fetch(
                "POST",
                routes["effect"].as_str().unwrap(),
                headers,
                vec![b'x'; 65537],
            )
            .await
            .is_err()
    );
    assert!(!session.is_closed());

    // The largest supported body must traverse actual Fetch and validate its
    // consumed ACK. The lab separately checks exactly two effect proxy hits.
    let largest = session
        .fetch(
            "POST",
            routes["effect"].as_str().unwrap(),
            headers,
            vec![b'x'; 65536],
        )
        .await
        .expect("maximum supported body must receive a consumed acknowledgement");
    assert_eq!(
        u64::from(largest.status()),
        fixture["expected"]["before_report_status"]
            .as_u64()
            .unwrap()
    );
    let body: serde_json::Value = serde_json::from_slice(&largest.bytes()).unwrap();
    assert_eq!(
        body["verdict"],
        fixture["expected"]["before_report_verdict"]
    );
    assert!(!session.is_closed());

    // Stripped epoch: actual observations plus Go loader planes, hooks off.
    // Never fabricate a benign report or treat ingestion as human attestation.
    let mut collector = crate::BrowserCollector::new().unwrap();
    let report = collector.report().unwrap().await.unwrap();
    collector.stop().unwrap();
    let collected = session
        .fetch(
            "POST",
            routes["collect"].as_str().unwrap(),
            r#"[["content-type","application/json"]]"#,
            report.into_bytes(),
        )
        .await
        .expect("actual report ingestion must acknowledge consumed counter");
    assert_eq!(collected.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(&collected.bytes()).unwrap();
    assert_eq!(body["verdict"], "COLLECTED");
    assert!(!session.is_closed());

    // Missing required fresh provenance fails before counter consumption. No
    // ACK is issued, so the transport must poison this ambiguous client epoch.
    assert!(
        session
            .fetch(
                "POST",
                routes["required_collector"].as_str().unwrap(),
                headers,
                b"effect".to_vec()
            )
            .await
            .is_err()
    );
    assert!(session.is_closed());
    session.close().unwrap();
    assert!(
        session
            .fetch(
                "POST",
                routes["effect"].as_str().unwrap(),
                headers,
                b"must-not-be-sent".to_vec()
            )
            .await
            .is_err()
    );

    // Complete epoch: a new session whose page explicitly opts in to the guard
    // hooks before collecting (never a collector default). Its report has fresh
    // provenance, so the required route consumes a decision and returns an ACK.
    let complete = BrowserSession::connect_with(global.clone(), scope.clone(), 15_000)
        .await
        .expect("complete epoch runtime bootstrap");
    let mut collector = crate::BrowserCollector::new().unwrap();
    collector.enable_guard_hooks().unwrap();
    let report = collector.report().unwrap().await.unwrap();
    collector.stop().unwrap();
    let collected = complete
        .fetch(
            "POST",
            routes["collect"].as_str().unwrap(),
            r#"[["content-type","application/json"]]"#,
            report.into_bytes(),
        )
        .await
        .expect("complete report ingestion must acknowledge consumed counter");
    assert_eq!(collected.status(), 200);
    let body: serde_json::Value = serde_json::from_slice(&collected.bytes()).unwrap();
    assert_eq!(body["verdict"], "COLLECTED");
    assert!(!complete.is_closed());
    let admitted = complete
        .fetch(
            "POST",
            routes["required_collector"].as_str().unwrap(),
            headers,
            b"effect".to_vec(),
        )
        .await
        .expect("admitted required collector must acknowledge consumed decision");
    let expected = &fixture["expected"];
    assert_eq!(
        u64::from(admitted.status()),
        expected["complete_required_collector_status"]
            .as_u64()
            .unwrap()
    );
    let body: serde_json::Value = serde_json::from_slice(&admitted.bytes()).unwrap();
    assert_eq!(
        body["verdict"],
        expected["complete_required_collector_verdict"]
    );
    assert!(!complete.is_closed());
    complete.close().unwrap();

    // Ceiling epoch (T4): a third session from the same real browser and
    // collector, guard hooks opted in like the complete epoch, paced by the
    // fixture's declared dwell and think times. Its decision is observed by
    // the lab and never asserted here: ALLOW, DENY, CHALLENGE or a missing
    // ACK all finish this test, so no verdict is pinned by the actor.
    let pace = &fixture["ceiling"];
    let ceiling = BrowserSession::connect_with(global.clone(), scope, 15_000)
        .await
        .expect("ceiling epoch runtime bootstrap");
    let mut collector = crate::BrowserCollector::new().unwrap();
    collector.enable_guard_hooks().unwrap();
    pause(&global, &pace["dwell_ms"]).await;
    let report = collector.report().unwrap().await.unwrap();
    collector.stop().unwrap();
    let collected = ceiling
        .fetch(
            "POST",
            routes["collect"].as_str().unwrap(),
            r#"[["content-type","application/json"]]"#,
            report.into_bytes(),
        )
        .await
        .expect("ceiling report ingestion must acknowledge consumed counter");
    assert_eq!(collected.status(), 200);
    pause(&global, &pace["think_ms"]).await;
    let observed = ceiling
        .fetch(
            "POST",
            routes["required_collector"].as_str().unwrap(),
            headers,
            b"effect".to_vec(),
        )
        .await;
    drop(observed);
    ceiling.close().unwrap();
    document.restore().expect("restore owned document history");
}

/// Wait the fixture-declared milliseconds on the page's own timer.
async fn pause(global: &JsValue, millis: &serde_json::Value) {
    let millis = u32::try_from(millis.as_u64().unwrap()).unwrap();
    let timer = Timer::start(global, millis).unwrap();
    wasm_bindgen_futures::JsFuture::from(timer.promise.clone())
        .await
        .unwrap();
}

/// Keep the actual network pilot under a sensitive same-origin document URL.
struct SensitiveDocument {
    history: JsValue,
    state: JsValue,
    url: JsValue,
    restored: bool,
}

impl SensitiveDocument {
    fn enter(global: &JsValue) -> Result<Self, JsValue> {
        let history = get(global, "history")?;
        let mut document = Self {
            state: get(&history, "state")?,
            url: get(&get(global, "location")?, "href")?,
            history,
            restored: false,
        };
        call(
            &document.history,
            "replaceState",
            &[
                JsValue::NULL,
                "".into(),
                "/private-document/path?private-query=fixture#private-fragment".into(),
            ],
        )?;
        let location = get(global, "location")?;
        if get(&location, "pathname")?.as_string().as_deref() != Some("/private-document/path")
            || get(&location, "search")?.as_string().as_deref() != Some("?private-query=fixture")
            || get(&location, "hash")?.as_string().as_deref() != Some("#private-fragment")
        {
            document.restore()?;
            return Err("sensitive document fixture mismatch".into());
        }
        Ok(document)
    }

    fn restore(&mut self) -> Result<(), JsValue> {
        call(
            &self.history,
            "replaceState",
            &[self.state.clone(), "".into(), self.url.clone()],
        )?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for SensitiveDocument {
    fn drop(&mut self) {
        if !self.restored {
            // Best effort on early failure; successful pilots require restore above.
            let _ = self.restore();
        }
    }
}
