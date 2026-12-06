//! Independent private-report checks for provisioned hosted CEF process tests.
//! Synthetic tests below validate this protocol only; they never qualify a browser.
use humanymous_browser::navigation::ProbeLedger;
use serde_json::Value;

#[derive(Clone, Copy, Debug)]
pub(super) enum Case {
    Positive,
    Cancelled,
}
#[derive(Debug, serde::Serialize)]
pub(super) struct Summary {
    summary_schema: u64,
    case: &'static str,
    host_pid: u32,
    observed: usize,
    joined_renderer_probes: usize,
    full_runtime_qualified: bool,
}
fn flag(report: &Value, key: &str, expected: bool) -> Result<(), &'static str> {
    if report.get(key).and_then(Value::as_bool) == Some(expected) {
        Ok(())
    } else {
        Err("missing or mismatched native flag")
    }
}
fn number(report: &Value, key: &str) -> Result<u64, &'static str> {
    report
        .get(key)
        .and_then(Value::as_u64)
        .ok_or("missing or invalid native count")
}
fn probe_inventory(report: &Value, schema: u64) -> Result<&[Value], &'static str> {
    if number(report, "renderer_file_probe_schema")? != schema {
        return Err("unsupported file probe schema");
    }
    let probes = report
        .get("renderer_file_probes")
        .and_then(Value::as_array)
        .ok_or("canary observations missing")?;
    if probes.len() > 32 {
        return Err("native observation budget exceeded");
    }
    Ok(probes)
}
fn joined_canaries(probes: &[Value]) -> Result<usize, &'static str> {
    if probes.iter().any(|probe| {
        probe.get("read_os_error").and_then(Value::as_i64) == Some(0)
            || probe.get("create_os_error").and_then(Value::as_i64) == Some(0)
    }) {
        return Err("renderer canary observed unexpected file access success");
    }
    let mut seen = std::collections::BTreeSet::new();
    let count = probes
        .iter()
        .filter(|probe| {
            let Some(pid) = probe
                .get("pid")
                .and_then(Value::as_u64)
                .filter(|pid| *pid > 0 && u32::try_from(*pid).is_ok())
            else {
                return false;
            };
            seen.insert(pid)
                && probe.get("read_os_error").and_then(Value::as_i64) == Some(5)
                && probe.get("create_os_error").and_then(Value::as_i64) == Some(5)
                && probe.get("os_token_status").and_then(Value::as_str) == Some("observed")
                && probe.get("os_token_error") == Some(&Value::Null)
                && probe.get("os_token").is_some_and(|token| {
                    token.get("pid").and_then(Value::as_u64) == Some(pid)
                        && token.get("role").and_then(Value::as_str) == Some("renderer")
                        && token.get("restricted").and_then(Value::as_bool) == Some(true)
                        && token.get("integrity_rid").and_then(Value::as_u64) == Some(0)
                })
        })
        .count();
    if count == 0 {
        Err("renderer canary lacks a matching restricted OS observation")
    } else {
        Ok(count)
    }
}
fn cancelled_navigation(report: &Value) -> Result<(), &'static str> {
    let events = report
        .get("navigation_receipts")
        .and_then(Value::as_array)
        .ok_or("cancelled navigation receipts missing")?;
    if events.is_empty()
        || events.len() > 128
        || number(report, "navigation_receipts_dropped")? != 0
    {
        return Err("cancelled navigation inventory incomplete");
    }
    let initial = &events[0];
    let generation = number(initial, "generation")?;
    if generation == 0
        || initial.get("phase").and_then(Value::as_str) != Some("creation_requested")
        || initial.get("route").and_then(Value::as_str) != Some(ProbeLedger::ROUTES[0].url())
    {
        return Err("cancelled navigation lacks initial creation request");
    }
    for event in &events[1..] {
        if number(event, "generation")? != generation
            || event.get("route") != initial.get("route")
            || !matches!(
                event.get("phase").and_then(Value::as_str),
                Some(
                    "committed"
                        | "open_continued"
                        | "load_end"
                        | "content_observed"
                        | "revoked"
                        | "load_error"
                        | "load_status_rejected"
                        | "frame_unavailable"
                        | "source_budget_exceeded"
                )
            )
        {
            return Err("cancelled navigation contains unexpected transaction");
        }
    }
    Ok(())
}
fn ordered_receipts(report: &Value) -> Result<(), &'static str> {
    let events = report
        .get("navigation_receipts")
        .and_then(Value::as_array)
        .ok_or("native receipts missing")?;
    if events.len() > 128 {
        return Err("native receipt budget exceeded");
    }
    if events.iter().any(|event| {
        !matches!(
            event.get("phase").and_then(Value::as_str),
            Some(
                "creation_requested"
                    | "request_accepted"
                    | "open_continued"
                    | "committed"
                    | "load_end"
                    | "content_observed"
            )
        )
    }) {
        return Err("positive native receipts contain failure or unknown phases");
    }
    let content: Vec<_> = events
        .iter()
        .filter(|event| event.get("phase").and_then(Value::as_str) == Some("content_observed"))
        .collect();
    if content.len() != ProbeLedger::ROUTES.len() {
        return Err("native content denominator mismatch");
    }
    let mut previous = 0;
    for (event, route) in content.into_iter().zip(ProbeLedger::ROUTES) {
        let generation = number(event, "generation")?;
        if generation <= previous
            || event.get("route").and_then(Value::as_str) != Some(route.url())
            || event.get("identity").and_then(Value::as_bool) != Some(true)
            || !(1..=8 * 1024 * 1024).contains(&number(event, "bytes")?)
        {
            return Err("native content identity/order mismatch");
        }
        let index = events
            .iter()
            .position(|candidate| std::ptr::eq(candidate, event))
            .ok_or("native event identity missing")?;
        let commit = events[..index].iter().position(|candidate| {
            candidate.get("generation").and_then(Value::as_u64) == Some(generation)
                && candidate.get("route").and_then(Value::as_str) == Some(route.url())
                && candidate.get("phase").and_then(Value::as_str) == Some("committed")
        });
        let Some(commit) = commit else {
            return Err("native content lacks commit receipt");
        };
        let expected_request = if previous == 0 {
            "creation_requested"
        } else {
            "request_accepted"
        };
        if !events[..commit].iter().any(|candidate| {
            candidate.get("generation").and_then(Value::as_u64) == Some(generation)
                && candidate.get("route").and_then(Value::as_str) == Some(route.url())
                && candidate.get("phase").and_then(Value::as_str) == Some(expected_request)
        }) {
            return Err("native commit lacks matching request receipt");
        }
        if !events[commit + 1..index].iter().any(|candidate| {
            candidate.get("generation").and_then(Value::as_u64) == Some(generation)
                && candidate.get("route").and_then(Value::as_str) == Some(route.url())
                && candidate.get("phase").and_then(Value::as_str) == Some("load_end")
                && candidate.get("code").and_then(Value::as_i64) == Some(200)
        }) {
            return Err("native content lacks successful load receipt");
        }
        previous = generation;
    }
    Ok(())
}
pub(super) fn verify(
    report: &Value,
    pid: u32,
    exit: Option<i32>,
    case: Case,
) -> Result<Summary, &'static str> {
    let contract: Value = serde_json::from_str(include_str!("../pilot-contract.json"))
        .map_err(|_| "native pilot contract invalid")?;
    let label = match case {
        Case::Positive => "positive",
        Case::Cancelled => "cancelled",
    };
    let expected = &contract["cases"][label];
    if exit.map(i64::from) != expected["exit_code"].as_i64() {
        return Err("native process exit differs from case contract");
    }
    if pid == 0 || number(report, "host_pid")? != u64::from(pid) {
        return Err("native report belongs to another process");
    }
    if number(report, "navigation_schema")? != number(&contract, "navigation_schema")? {
        return Err("native report revision unsupported");
    }
    flag(report, "internal_probe_requested", true)?;
    flag(report, "before_close", true)?;
    flag(report, "host_closed", true)?;
    flag(report, "target_navigation_enabled", false)?;
    let observed = number(report, "internal_probe_observed")?;
    if observed != number(expected, "observed")? {
        return Err("native probe count differs from case contract");
    }
    let probes = probe_inventory(report, number(&contract, "renderer_file_probe_schema")?)?;
    let (label, joined) = match case {
        Case::Positive => {
            flag(report, "internal_probe_finished", true)?;
            flag(report, "cancellation_requested", false)?;
            flag(report, "internal_probe_passed", true)?;
            flag(report, "cef_child_created", true)?;
            flag(report, "actual_parent_matched", true)?;
            flag(report, "renderer_restricted_token_observed", true)?;
            if observed != ProbeLedger::ROUTES.len() as u64
                || number(report, "navigation_receipts_dropped")? != 0
                || number(report, "resize_readbacks")? == 0
            {
                return Err("native probe proof incomplete or truncated");
            }
            ordered_receipts(report)?;
            ("positive", joined_canaries(probes)?)
        }
        Case::Cancelled => {
            flag(report, "cancellation_requested", true)?;
            flag(report, "internal_probe_passed", false)?;
            if probes.len() as u64 != number(expected, "renderer_file_probes")? {
                return Err("cancelled report contains unexpected renderer observations");
            }
            cancelled_navigation(report)?;
            ("cancelled", probes.len())
        }
    };
    if !(number(expected, "joined_renderer_probes_min")?
        ..=number(expected, "joined_renderer_probes_max")?)
        .contains(&(joined as u64))
    {
        return Err("native canary count differs from case contract");
    }
    Ok(Summary {
        summary_schema: number(&contract, "summary_schema")?,
        case: label,
        host_pid: pid,
        observed: observed as usize,
        joined_renderer_probes: joined,
        full_runtime_qualified: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> Value {
        let mut events = Vec::new();
        for (index, route) in ProbeLedger::ROUTES.into_iter().enumerate() {
            let request = if index == 0 {
                "creation_requested"
            } else {
                "request_accepted"
            };
            events.push(json!({"generation":index+1,"route":route.url(),"phase":request}));
            for phase in ["committed", "load_end", "content_observed"] {
                events.push(json!({"generation":index+1,"route":route.url(),"phase":phase,"code":200,"identity":true,"bytes":100}));
            }
        }
        json!({"host_pid":100,"navigation_schema":2,"internal_probe_requested":true,
            "internal_probe_finished":true,"internal_probe_passed":true,"internal_probe_observed":7,
            "navigation_receipts_dropped":0,"before_close":true,"host_closed":true,
            "target_navigation_enabled":false,"cef_child_created":true,"actual_parent_matched":true,
            "renderer_restricted_token_observed":true,"resize_readbacks":1,"cancellation_requested":false,
            "renderer_file_probe_schema":2,
            "navigation_receipts":events,"renderer_file_probes":[{"pid":200,"read_os_error":5,"create_os_error":5,
                "os_token_status":"observed","os_token_error":null,
                "os_token":{"pid":200,"role":"renderer","restricted":true,"integrity_rid":0}}],
            "process_tokens":[{"pid":200,"role":"renderer","restricted":true,"integrity_rid":0}],
            "private_field":"private data must never enter the sanitized summary"})
    }
    #[test]
    fn protocol_fixture_accepts_complete_shape_without_exporting_private_fields() {
        let summary = verify(&fixture(), 100, Some(0), Case::Positive).unwrap();
        let summary = serde_json::to_value(summary).unwrap();
        assert_eq!(summary["observed"], 7);
        assert_eq!(summary["full_runtime_qualified"], false);
        assert!(summary.get("private_field").is_none());
    }
    #[test]
    fn protocol_rejects_stale_missing_truncated_and_unjoined_success_claims() {
        assert!(verify(&fixture(), 101, Some(0), Case::Positive).is_err());
        for key in [
            "host_pid",
            "navigation_schema",
            "navigation_receipts",
            "before_close",
        ] {
            let mut report = fixture();
            report.as_object_mut().unwrap().remove(key);
            assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        }
        let mut report = fixture();
        report["navigation_receipts_dropped"] = json!(1);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["renderer_file_probes"][0]["os_token"]["pid"] = json!(201);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["renderer_file_probes"][0]["os_token_status"] = json!("owned_pid_not_observed");
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["navigation_receipts"][0]["phase"] = json!("load_error");
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["navigation_receipts"][3]["identity"] = json!(false);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["navigation_receipts"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        let mut report = fixture();
        report["cancellation_requested"] = json!(true);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
        // A sandbox breach (0) in any probe must fail even when another probe returned 5.
        let mut report = fixture();
        report["renderer_file_probes"] = json!([
            {"pid":200,"read_os_error":0,"create_os_error":5,"os_token_status":"observed","os_token_error":null,
             "os_token":{"pid":200,"role":"renderer","restricted":true,"integrity_rid":0}},
            {"pid":201,"read_os_error":5,"create_os_error":5,"os_token_status":"observed","os_token_error":null,
             "os_token":{"pid":201,"role":"renderer","restricted":true,"integrity_rid":0}}
        ]);
        assert!(verify(&report, 100, Some(0), Case::Positive).is_err());
    }
    #[test]
    fn canceled_protocol_fixture_requires_real_cleanup_and_explicit_cancellation() {
        let mut report = cancelled_fixture();
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_ok());
        report["internal_probe_observed"] = json!(1);
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
        report["internal_probe_observed"] = json!(0);
        report["before_close"] = json!(false);
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
    }
    fn cancelled_fixture() -> Value {
        json!({"host_pid":100,"navigation_schema":2,"renderer_file_probe_schema":2,
            "internal_probe_requested":true,"internal_probe_passed":false,"internal_probe_observed":0,
            "cancellation_requested":true,"before_close":true,"host_closed":true,
            "target_navigation_enabled":false,"navigation_receipts_dropped":0,
            "renderer_file_probes":[],"navigation_receipts":[
                {"generation":1,"route":ProbeLedger::ROUTES[0].url(),"phase":"creation_requested"},
                {"generation":1,"route":ProbeLedger::ROUTES[0].url(),"phase":"revoked"}]})
    }
    #[test]
    fn cancellation_rejects_retained_probes_missing_schema_and_stale_transactions() {
        let mut report = cancelled_fixture();
        report["renderer_file_probes"] = fixture()["renderer_file_probes"].clone();
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
        for key in [
            "renderer_file_probe_schema",
            "renderer_file_probes",
            "navigation_receipts",
        ] {
            let mut report = cancelled_fixture();
            report.as_object_mut().unwrap().remove(key);
            assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
        }
        let mut report = cancelled_fixture();
        report["renderer_file_probe_schema"] = json!(1);
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
        let mut report = cancelled_fixture();
        report["navigation_receipts"] = fixture()["navigation_receipts"].clone();
        assert!(verify(&report, 100, Some(78), Case::Cancelled).is_err());
    }
}
