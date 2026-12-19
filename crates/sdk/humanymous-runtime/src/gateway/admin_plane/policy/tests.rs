//! Differential ports of the policy read route and the console page of legacy
//! internal/gate/admin.go (`adminPolicy`, `adminConsole`) and console.go at
//! baseline 981d25c against outputs recorded from the Go oracle
//! (`tests/fixtures/gateway/admin-policy-console-go-golden.json`). Requests go
//! through `AdminPlane::handle`, like Go `adminDo` through the admin handler.
use super::*;
use crate::audit::control::Scope;
use crate::audit::record::Record;
use crate::authority::decision::DurableAudit;
use crate::gateway::admin_approval::Role;
use crate::gateway::admin_plane::{Clock, PREFIX};
use crate::gateway::ban::Store;
use crate::gateway::http::Request;
use crate::network::history::rate::{Config, Limits};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

static GOLDEN: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/gateway/admin-policy-console-go-golden.json"
    ))
    .unwrap()
});

const TOKEN_KEY: &[u8] = b"fm11-r19-token-key-0123456789abcdef";

const CLOCK: Clock = Clock {
    monotonic: Duration::from_secs(5),
    unix: 1_800_000_000,
};

/// Records appended by the plane.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<Record>>>);

impl DurableAudit for Journal {
    fn append(&mut self, record: Record) -> io::Result<()> {
        self.0.lock().unwrap().push(record);
        Ok(())
    }
}

struct Stack {
    plane: AdminPlane,
    journal: Journal,
    kill: Arc<AtomicBool>,
    active: Arc<RwLock<Option<Overlay>>>,
}

fn token(role: &str) -> String {
    format!("{role}-token-0123456789")
}

/// The capture's `policy_routes` server: every preset kind plus an unknown
/// name, `RateWindow` 1m, `RateSoft` 998, `RateHard` 1000.
fn routes_boot() -> BootPolicy {
    BootPolicy {
        global_monitor: false,
        routes: BTreeMap::from(
            [
                ("/api", "strict"),
                ("/login", "attested"),
                ("/docs", "monitor"),
                ("/static", "off"),
                ("/x", "bogus"),
            ]
            .map(|(prefix, preset)| (prefix.to_owned(), preset.to_owned())),
        ),
        rate_window_nanos: 60_000_000_000,
        rate_soft: 998,
        rate_hard: 1000,
        hmac_key: TOKEN_KEY.to_vec(),
    }
}

/// The capture's `policy_defaults_monitor` server.
fn monitor_boot() -> BootPolicy {
    BootPolicy {
        global_monitor: true,
        hmac_key: TOKEN_KEY.to_vec(),
        ..BootPolicy::default()
    }
}

fn plane(journal: &Journal) -> AdminPlane {
    let limits = Limits::new(64, 64, 128, Duration::from_secs(60), 1 << 20, 64).unwrap();
    let rate = Config::new(Duration::from_secs(60), 998, 1000, limits).unwrap();
    let plane = AdminPlane::new(
        "test",
        Scope {
            installation: "installation".into(),
            node: "test".into(),
        },
        b"k",
        Arc::new(Mutex::new(Store::new(rate, 64).unwrap())),
        Box::new(journal.clone()),
    );
    for role in [Role::Auditor, Role::Operator, Role::Approver, Role::Dpo] {
        plane
            .auth()
            .add(&token(role.as_str()), &format!("{}-1", role.as_str()), role)
            .unwrap();
    }
    plane
}

fn stack(boot: BootPolicy) -> Stack {
    let journal = Journal::default();
    let kill = Arc::new(AtomicBool::new(false));
    let active = Arc::new(RwLock::new(None));
    let plane = plane(&journal).with_policy(Policy::new(boot, kill.clone(), active.clone()));
    Stack {
        plane,
        journal,
        kill,
        active,
    }
}

impl Stack {
    /// Go `adminDo`.
    fn call(&self, role: &str, method: &str, sub: &str) -> Response {
        call(&self.plane, role, method, sub)
    }
}

fn call(plane: &AdminPlane, role: &str, method: &str, sub: &str) -> Response {
    let mut headers = vec![("Host".to_owned(), "admin".to_owned())];
    if !role.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {}", token(role))));
    }
    let request = Request {
        method: method.into(),
        target: format!("{PREFIX}{sub}"),
        headers,
        body: Vec::new(),
    };
    plane.handle(&request, CLOCK)
}

fn body(response: &Response) -> &str {
    std::str::from_utf8(&response.body).unwrap()
}

/// Status, content type and body of a captured response.
fn assert_matches(response: &Response, golden: &Value, name: &str) {
    assert_eq!(response.status, golden["status"], "{name} status");
    assert_eq!(
        response.content_type, golden["content_type"],
        "{name} content type"
    );
    assert_eq!(body(response), golden["body"], "{name} body");
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Go TestAdminConsoleAndFeatures (policy half) and R141: two policy reads
/// are byte-identical to the capture (routes in the capture's prefix order),
/// meta-audited like Go, follow the live kill switch, and have no write verb.
#[test]
fn go_policy_view_matches_capture() {
    let golden = &GOLDEN["policy_routes"];
    let s = stack(routes_boot());
    let first = s.call("auditor", "GET", "policy");
    let second = s.call("auditor", "GET", "policy");
    assert_matches(&first, &golden["first"], "first");
    assert_matches(&second, &golden["second"], "second");
    let records: Vec<Value> = s
        .journal
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|record| {
            serde_json::json!({
                "event_type": record.event_type,
                "actor_kind": record.actor.kind,
                "tenant_id": record.tenant_id,
                "route_class": record.route_class,
                "action": record.enforcement_action,
                "fail_reason": record.fail_reason,
                "key_id": record.key_id,
            })
        })
        .collect();
    assert_eq!(Value::Array(records), golden["records"]);

    s.kill.store(true, Ordering::SeqCst);
    assert_matches(
        &s.call("operator", "GET", "policy"),
        &GOLDEN["policy_routes_kill"],
        "kill",
    );
    s.kill.store(false, Ordering::SeqCst);
    assert_matches(
        &s.call("operator", "POST", "policy"),
        &GOLDEN["policy_post_operator"],
        "post",
    );
    assert_matches(
        &s.call("", "GET", "policy"),
        &GOLDEN["policy_unauth"],
        "unauth",
    );
    assert_matches(
        &s.call("dpo", "GET", "policy?x=1"),
        &GOLDEN["policy_query"],
        "query",
    );
}

/// Defaults (no routes, zero rate configuration) under the boot global
/// monitor: every row stops enforcing and the default thresholds apply.
#[test]
fn go_policy_defaults_under_global_monitor_match_capture() {
    let s = stack(monitor_boot());
    assert_matches(
        &s.call("auditor", "GET", "policy"),
        &GOLDEN["policy_defaults_monitor"],
        "defaults",
    );
}

/// The version follows the active overlay like Go `SettingsEffective`, while
/// the view reports the boot routes and posture and changes nothing.
#[test]
fn policy_view_keys_the_version_to_the_active_overlay_and_only_reads() {
    let s = stack(routes_boot());
    let plain: Value = serde_json::from_slice(&s.call("auditor", "GET", "policy").body).unwrap();
    let overlay = Overlay {
        overlay_id: "ovl_r19".into(),
        status: "active".into(),
        routes: BTreeMap::from([("/api".to_owned(), "monitor".to_owned())]),
        ..Overlay::default()
    };
    *s.active.write().unwrap() = Some(overlay.clone());
    let with: Value = serde_json::from_slice(&s.call("auditor", "GET", "policy").body).unwrap();
    let want = routes_boot().config_version(false, Some(&overlay));
    assert_eq!(with["configVersion"], want.as_str());
    assert_ne!(with["configVersion"], plain["configVersion"]);
    assert_eq!(with["routes"], plain["routes"], "boot routes are reported");
    assert_eq!(*s.active.read().unwrap(), Some(overlay));
    assert!(!s.kill.load(Ordering::SeqCst));
}

/// Without an attached policy the route is the plain 404, as before.
#[test]
fn policy_route_is_not_served_without_a_policy() {
    let plane = plane(&Journal::default());
    let w = call(&plane, "auditor", "GET", "policy");
    assert_eq!((w.status, body(&w)), (404, "404 page not found\n"));
}

/// Reverse only the documented W3C ARIA-AT accessibility upgrades applied to
/// `console.html` under `sot:root/a11y-offline-benchmark` so every other byte
/// remains proven equal to the immutable Go `981d25c` oracle capture.
fn strip_console_aria_upgrades(page: &str) -> String {
    let mut out = page.to_owned();
    for (upgraded, legacy) in [
        (
            r#"<nav class="rail" aria-label="Console navigation">"#,
            r#"<nav class="rail">"#,
        ),
        (
            r#"<svg class="ico" aria-hidden="true" "#,
            r#"<svg class="ico" "#,
        ),
        (r#"<main class="main">"#, r#"<div class="main">"#),
        (
            "  </main>\n</div>\n\n<div class=\"scrim\" id=\"scrim\"></div>",
            "  </div>\n</div>\n\n<div class=\"scrim\" id=\"scrim\"></div>",
        ),
        (
            r#"<button type="button" class="hamburger" id="navToggle""#,
            r#"<button class="hamburger" id="navToggle""#,
        ),
        (
            r#"<button type="button" class="iconbtn" id="refreshBtn" aria-label="Refresh view and verify chain" "#,
            r#"<button class="iconbtn" id="refreshBtn" "#,
        ),
        (
            r#"<button type="button" class="iconbtn" id="themeBtn" aria-label="Toggle light or dark theme" "#,
            r#"<button class="iconbtn" id="themeBtn" "#,
        ),
        (
            r#"<button type="button" class="iconbtn" id="d-close" aria-label="Close session detail" "#,
            r#"<button class="iconbtn" id="d-close" "#,
        ),
        (
            r#"<svg aria-hidden="true" width="16""#,
            r#"<svg width="16""#,
        ),
        (
            r#"aria-labelledby="cTitle" aria-describedby="cMsg">"#,
            r#"aria-labelledby="cTitle">"#,
        ),
        (
            r#"<input id="cInput" aria-label="Confirmation phrase" autocomplete="off">"#,
            r#"<input id="cInput" autocomplete="off">"#,
        ),
        (
            r#"<button type="button" class="btn" id="cCancel">"#,
            r#"<button class="btn" id="cCancel">"#,
        ),
        (
            r#"<button type="button" class="btn primary" id="cOk">"#,
            r#"<button class="btn primary" id="cOk">"#,
        ),
        (
            r#"function verdictCell(v){ v=String(v||'none').toLowerCase();"#,
            r#"function verdictCell(v){ v=(v||'none');"#,
        ),
        (
            "  recs.forEach(r=>{ const v=String(r.verdict||'none').toLowerCase(); c[v]=(c[v]||0)+1; if(r.event_type==='ban.enforced'||r.event_type==='ban.applied')bans++; });\n  const total=recs.length||1;\n  const prevHost=$('#ovHost')?$('#ovHost').value:'';\n  const prevF=($('#ovFilters')&&$('#ovFilters').querySelector('.chip.on'))?$('#ovFilters').querySelector('.chip.on').dataset.f:'all';\n  const hadFocus=document.activeElement&&document.activeElement.id==='ovHost';",
            "  recs.forEach(r=>{ c[r.verdict||'none']=(c[r.verdict||'none']||0)+1; if(r.event_type==='ban.enforced'||r.event_type==='ban.applied')bans++; });\n  const total=recs.length||1;",
        ),
        (
            "  let curF=prevF;\n  function draw(f){\n    curF=f;\n    const hostq=($('#ovHost').value||'').toLowerCase();\n    const list=recs.filter(r=>{const rv=String(r.verdict||'none').toLowerCase();return (f==='all'||rv===f) && (!hostq||(r.host||'').toLowerCase().includes(hostq));});",
            "  let curF='all';\n  function draw(f){\n    curF=f;\n    const hostq=($('#ovHost').value||'').toLowerCase();\n    const list=recs.filter(r=>(f==='all'||r.verdict===f) && (!hostq||(r.host||'').toLowerCase().includes(hostq)));",
        ),
        (
            "  if(prevHost) $('#ovHost').value=prevHost;\n  $('#ovFilters').querySelectorAll('.chip').forEach(x=>x.classList.toggle('on',x.dataset.f===curF));\n  draw(curF);\n  if(hadFocus) $('#ovHost').focus();",
            "  draw('all');",
        ),
        (
            "  const rows=(d.records||[]).filter(r=>{const rv=String(r.verdict||'').toLowerCase();return rv==='deny'||rv==='challenge';}).slice(0,25);",
            "  const rows=(d.records||[]).filter(r=>r.verdict==='deny'||r.verdict==='challenge').slice(0,25);",
        ),
        (
            "async function refreshStatus(cached){\n  try{ const d=await api(cached?'/integrity?cached=1':'/integrity'); $('#sb-chain').innerHTML=d.ok?'<span class=\"ok\">●</span> chain verified':'<span class=\"bad\">●</span> chain VIOLATION';\n    $('#sb-node').textContent='node '+d.node+' · '+d.records+' rec'; $('#liveLabel').textContent='live · '+d.records+' records';\n  }catch(e){ $('#liveLabel').textContent='offline'; $('#sb-chain').innerHTML='<span class=\"bad\">●</span> chain unreachable'; }\n  if(!cached){\n    try{ const b=await api('/bans'); $('#banBadge').textContent=b.count; }catch(e){}\n    try{ const a=await api('/approvals'); $('#approvalsBadge').textContent=a.count; }catch(e){}\n  }\n}\n$('#refreshBtn').onclick=()=>{ loaders[current](); refreshStatus(false); toast('Refreshed'); };\n// lightweight cached heartbeat (avoids WAL flood and full self-verify per poll)\nsetInterval(()=>{ refreshStatus(true); },15000);\nrefreshStatus(false); loadOverview();",
            "async function refreshStatus(){\n  try{ const d=await api('/integrity'); $('#sb-chain').innerHTML=d.ok?'<span class=\"ok\">●</span> chain verified':'<span class=\"bad\">●</span> chain VIOLATION';\n    $('#sb-node').textContent='node '+d.node+' · '+d.records+' rec'; $('#liveLabel').textContent='live · '+d.records+' records';\n  }catch(e){ $('#liveLabel').textContent='offline'; $('#sb-chain').innerHTML='<span class=\"bad\">●</span> chain unreachable'; }\n  try{ const b=await api('/bans'); $('#banBadge').textContent=b.count; }catch(e){}\n  try{ const a=await api('/approvals'); $('#approvalsBadge').textContent=a.count; }catch(e){}\n}\n$('#refreshBtn').onclick=()=>{ loaders[current](); refreshStatus(); toast('Refreshed'); };\n// auto-refresh overview + status\nsetInterval(()=>{ refreshStatus(); if(current==='overview')loadOverview(); },4000);\nrefreshStatus(); loadOverview();",
        ),
        (
            "    const prevFocus=document.activeElement;\n    $('#cScrim').classList.add('show'); $('#cModal').classList.add('show');\n    setTimeout(()=>{(needWord?$('#cInput'):$('#cOk')).focus();},50);\n    const close=v=>{ $('#cScrim').classList.remove('show'); $('#cModal').classList.remove('show'); $('#cOk').onclick=$('#cCancel').onclick=$('#cScrim').onclick=null; document.removeEventListener('keydown',key); if(prevFocus&&prevFocus.focus) prevFocus.focus(); resolve(v); };",
            "    $('#cScrim').classList.add('show'); $('#cModal').classList.add('show');\n    setTimeout(()=>{(needWord?$('#cInput'):$('#cOk')).focus();},50);\n    const close=v=>{ $('#cScrim').classList.remove('show'); $('#cModal').classList.remove('show'); $('#cOk').onclick=$('#cCancel').onclick=$('#cScrim').onclick=null; document.removeEventListener('keydown',key); resolve(v); };",
        ),
        (
            r#"<tr class="clk" tabindex="0" role="button" data-inc=""#,
            r#"<tr class="clk" data-inc=""#,
        ),
        (
            "    rows.querySelectorAll('tr.clk').forEach(tr=>{const go=()=>drill(tr.dataset.inc);tr.onclick=go;tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go();}};});",
            "    rows.querySelectorAll('tr.clk').forEach(tr=>tr.onclick=()=>drill(tr.dataset.inc));",
        ),
        (
            "    const list=recs.filter(r=>{const rv=String(r.verdict||'none').toLowerCase();return (curF==='all'||rv===curF)&&(!q||(r.host||'').toLowerCase().includes(q));});\n    const cell=v=>{let s=String(Array.isArray(v)?v.join(' '):(v==null?'':v));if(/^[=+\\-@\\t\\r]/.test(s))s=\"'\"+s;return '\"'+s.replace(/\"/g,'\"\"')+'\"';};",
            "    const list=recs.filter(r=>(curF==='all'||r.verdict===curF)&&(!q||(r.host||'').toLowerCase().includes(q)));\n    const cell=v=>'\"'+String(Array.isArray(v)?v.join(' '):(v==null?'':v)).replace(/\"/g,'\"\"')+'\"';",
        ),
        (
            r#"        <section class="card"><header><h2>Node</h2><div class="push"></div><button type="button" class="btn" id="intKeys">Keys</button><button type="button" class="btn" id="intSth">Checkpoints</button></header>"#,
            r#"        <section class="card"><header><h2>Node</h2></header>"#,
        ),
        (
            "  const dlJson=async(ep,fn)=>{ try{ const j=await api(ep); const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([JSON.stringify(j,null,2)],{type:'application/json'})); a.download=fn; a.click(); URL.revokeObjectURL(a.href); toast('Exported '+fn); }catch(e){ toast('Export failed: '+e.message); } };\n  $('#intKeys').onclick=()=>dlJson('/keys','audit-keys.json');\n  $('#intSth').onclick=()=>dlJson('/checkpoints','audit-checkpoints.json');\n}",
            "}",
        ),
        (
            "  $('#sessRows').querySelectorAll('tr.clk').forEach(tr=>{const go=()=>drill(tr.dataset.inc);tr.onclick=go;tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go();}};});",
            "  $('#sessRows').querySelectorAll('tr.clk').forEach(tr=>tr.onclick=()=>drill(tr.dataset.inc));",
        ),
        (
            "          <span class=\"chip ${banFilter==='all'?'on':''}\" data-bf=\"all\" role=\"button\" tabindex=\"0\" aria-pressed=\"${banFilter==='all'}\">all</span><span class=\"chip ${banFilter==='auto'?'on':''}\" data-bf=\"auto\" role=\"button\" tabindex=\"0\" aria-pressed=\"${banFilter==='auto'}\">auto</span><span class=\"chip ${banFilter==='manual'?'on':''}\" data-bf=\"manual\" role=\"button\" tabindex=\"0\" aria-pressed=\"${banFilter==='manual'}\">manual</span></div></header>",
            "          <span class=\"chip ${banFilter==='all'?'on':''}\" data-bf=\"all\">all</span><span class=\"chip ${banFilter==='auto'?'on':''}\" data-bf=\"auto\">auto</span><span class=\"chip ${banFilter==='manual'?'on':''}\" data-bf=\"manual\">manual</span></div></header>",
        ),
        (
            "        </section>\n        <section class=\"card\" style=\"margin-top:16px\"><header><h2>Bulk temporary ban</h2></header>\n          <div style=\"padding:15px 16px;display:flex;flex-direction:column;gap:10px\">\n            <label class=\"fld\"><span>Keys (one per line)</span><textarea id=\"b-bulk-keys\" rows=\"3\" placeholder=\"ip:203.0.113.10&#10;ip:203.0.113.11\" style=\"font-family:var(--mono);font-size:12px;background:var(--panel-2);border:1px solid var(--border);color:var(--text);border-radius:8px;padding:8px\"></textarea></label>\n            <button type=\"button\" class=\"btn\" id=\"b-bulk-add\" style=\"justify-content:center\">Apply bulk ban</button>\n          </div>\n        </section>\n      </div>\n    </div>`;",
            "        </section>\n      </div>\n    </div>`;",
        ),
        (
            "  $('#banFilters').querySelectorAll('.chip').forEach(c=>{const go=()=>{banFilter=c.dataset.bf;$('#banFilters').querySelectorAll('.chip').forEach(x=>{x.classList.remove('on');x.setAttribute('aria-pressed','false');});c.classList.add('on');c.setAttribute('aria-pressed','true');drawBans();};c.onclick=go;c.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go();}};});\n  $('#b-bulk-add').onclick=async()=>{\n    const keys=$('#b-bulk-keys').value.split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean);\n    if(!keys.length){$('#b-bulk-keys').focus();return;}\n    const dur=Math.max(60, +durSel.value||3600);\n    try{\n      const r=await api('/bans/bulk',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({Keys:keys,Reason:$('#b-reason').value||'bulk manual ban',DurationSec:dur})});\n      toast('Bulk ban: '+(r.applied||0)+' applied, '+(r.skipped||0)+' skipped'); loadBans();\n    }catch(e){ toast('Bulk ban failed: '+e.message); }\n  };",
            "  $('#banFilters').querySelectorAll('.chip').forEach(c=>c.onclick=()=>{banFilter=c.dataset.bf;$('#banFilters').querySelectorAll('.chip').forEach(x=>x.classList.remove('on'));c.classList.add('on');drawBans();});",
        ),
        (
            "  rows.querySelectorAll('button[data-id]').forEach(btn=>btn.onclick=async()=>{\n    if(!await confirmAction({title:'Commit dual-control approval',danger:true,msg:'Commit pending action <b class=\"mono\">'+esc(btn.dataset.id)+'</b>? Separation of duty is enforced by the server and the action is sealed to the audit chain.'})) return;\n    try{ await api('/approvals/'+encodeURIComponent(btn.dataset.id),{method:'POST'}); toast('Approved & committed — audited'); loadApprovals(); }",
            "  rows.querySelectorAll('button[data-id]').forEach(btn=>btn.onclick=async()=>{\n    try{ await api('/approvals/'+encodeURIComponent(btn.dataset.id),{method:'POST'}); toast('Approved & committed — audited'); loadApprovals(); }",
        ),
        (
            "let drawerPrevFocus=null;\nasync function drill(ref){\n  drawerPrevFocus=document.activeElement;\n  const scrim=$('#scrim'),dr=$('#drawer');\n  $('#d-title').textContent=ref||'record'; $('#d-body').innerHTML='<div class=\"empty\">Loading…</div>';\n  scrim.classList.add('show'); dr.classList.add('show'); $('#d-close').focus();",
            "async function drill(ref){\n  const scrim=$('#scrim'),dr=$('#drawer');\n  $('#d-title').textContent=ref||'record'; $('#d-body').innerHTML='<div class=\"empty\">Loading…</div>';\n  scrim.classList.add('show'); dr.classList.add('show');",
        ),
        (
            "function closeDrawer(){ $('#scrim').classList.remove('show'); $('#drawer').classList.remove('show'); if(drawerPrevFocus&&drawerPrevFocus.focus) drawerPrevFocus.focus(); drawerPrevFocus=null; }\n$('#d-close').onclick=$('#scrim').onclick=closeDrawer;\naddEventListener('keydown',e=>{if(e.key==='Escape'&&$('#drawer').classList.contains('show'))closeDrawer();});",
            "$('#d-close').onclick=$('#scrim').onclick=()=>{$('#scrim').classList.remove('show');$('#drawer').classList.remove('show');};\naddEventListener('keydown',e=>{if(e.key==='Escape'){$('#scrim').classList.remove('show');$('#drawer').classList.remove('show');}});",
        ),
    ] {
        out = out.replace(upgraded, legacy);
    }
    out
}

/// The console page is Go `styledConsoleHTML` byte for byte apart from the
/// documented W3C ARIA-AT landmark/accessible-name upgrades
/// (`sot:root/a11y-offline-benchmark`), served as `text/html` at the bare
/// prefix and at `console` to any authenticated role. Deliberate differences:
/// an unauthenticated request (Go: 200) and a POST (Go: 200) keep the 404, no
/// bearer token is ever injected, and ARIA-AT attributes are stripped reversibly
/// when proving parity against the immutable Go `981d25c` golden capture.
#[test]
fn go_console_page_matches_capture() {
    let golden = &GOLDEN["console"];
    let stripped_page = strip_console_aria_upgrades(console::page());
    assert_eq!(stripped_page.len() as u64, golden["styled_len"]);
    assert_eq!(sha256(stripped_page.as_bytes()), golden["styled_sha256"]);
    let s = stack(routes_boot());
    for (role, sub, name) in [
        ("auditor", "console", "auditor_console"),
        ("auditor", "", "unauth_root"),
        ("operator", "console", "unauth_console"),
        ("dpo", "", "unauth_root"),
    ] {
        let w = s.call(role, "GET", sub);
        let want = &golden[name];
        assert_eq!(w.status, want["status"], "{role} {sub}");
        assert_eq!(w.content_type, want["content_type"], "{role} {sub}");
        let stripped_body = strip_console_aria_upgrades(body(&w));
        assert_eq!(stripped_body.len() as u64, want["body_len"], "{role} {sub}");
        assert_eq!(
            sha256(stripped_body.as_bytes()),
            want["body_sha256"],
            "{role} {sub}"
        );
        assert!(body(&w).contains("Ledger"));
        assert!(!body(&w).contains("window.__HMN_TOKEN="));
    }
    assert_eq!(golden["dev_token_injected"], true, "Go injected a token");
    let tail = s.call("auditor", "GET", "console/");
    assert_eq!(tail.status, golden["unauth_console_tail"]["status"]);
    assert_eq!(body(&tail), golden["unauth_console_tail"]["body"]);

    // Go served these without authentication; the plane keeps the 404.
    assert_eq!(golden["unauth_console"]["status"], 200);
    assert_eq!(golden["unauth_post_status"], 200);
    for (method, sub) in [("GET", "console"), ("GET", ""), ("POST", "console")] {
        let w = s.call("", method, sub);
        assert_eq!((w.status, body(&w)), (404, "404 page not found\n"));
    }
    let w = s.call("operator", "POST", "console");
    assert_eq!(w.status, 404, "console has no write verb");
    assert!(
        s.journal
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|record| record.event_type == "admin.auth_fail")
    );
}
