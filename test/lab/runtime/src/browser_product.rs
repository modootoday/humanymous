//! Two-namespace product actors. Private witness frames never enter HTTP/logs.
use crate::browser_proxy::{self, ProxyConfig, Receipts};
use humanymous_runtime::audit::checkpoint::service;
use humanymous_runtime::gateway::service::{ServiceHost, ShutdownRequest};
use serde_json::json;
use std::{
    io::{self, BufReader, Read, Write},
    net::SocketAddr,
    path::Path,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct BrowserConfig {
    gate: SocketAddr,
    runtime: SocketAddr,
    backend: SocketAddr,
    dns_canary: std::net::Ipv4Addr,
    dns_name: String,
}

fn hardening() -> Result<serde_json::Value> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let uid = field("Uid:").ok_or("actual UID absent")?;
    if !uid.split_whitespace().all(|id| id == "65532")
        || field("CapEff:") != Some("0000000000000000")
        || field("NoNewPrivs:") != Some("1")
    {
        return Err("actual actor privilege boundary".into());
    }
    if Path::new("/var/run/docker.sock").exists() {
        return Err("Docker socket exposed".into());
    }
    let error = std::fs::write("/.humanymous-browser-write-probe", b"probe")
        .expect_err("actor root must be read-only");
    if error.raw_os_error() != Some(30) {
        eprintln!(
            "HM-LAB-ACTOR-STEP {}",
            if error.raw_os_error() == Some(13) {
                "actor_root_probe_eacces"
            } else {
                "actor_root_probe_unknown"
            }
        );
        return Err("actual root EROFS missing".into());
    }
    Ok(
        json!({"uid":uid,"cap_eff":"0","no_new_privs":true,"root_erofs":true,"docker_socket_absent":true,"net_namespace":std::fs::read_link("/proc/self/ns/net")?.to_string_lossy()}),
    )
}

pub fn gate() -> Result<()> {
    eprintln!("HM-LAB-ACTOR-STEP actor_hardening");
    let hardening = hardening()?;
    let expected = crate::browser_expectations::from_fixture(&browser_proxy::fixture())?;
    let input = BufReader::new(io::stdin());
    // One fresh installation per product bundle; credentials are process-private.
    let crate::installation::witnessed::WitnessedInstallation {
        installation,
        external,
        writer_public: public,
        witness_public: witness,
    } = crate::installation::witnessed::fresh(input, |installation| {
        let fixture = browser_proxy::fixture();
        let config = &mut installation.config;
        config["scope"] = fixture["scope"].clone();
        config["browser"] = json!({"origin":fixture["browser_origin"]});
        config["timeout_ms"] = json!(30_000);
        let route = |path: &serde_json::Value, collector: bool| json!({"method":"POST","path":path,"rit_profile":"browser_auth_only","required":{"raw_tls":false,"original_h2":false,"raw_header_order":true,"collector":collector,"rit":true}});
        config["routes"] = json!([
            route(&fixture["routes"]["effect"], false),
            route(&fixture["routes"]["required_collector"], true)
        ]);
        Ok(())
    })?;
    let config = serde_json::from_value(installation.config.clone())?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    executor.block_on(async move {
        let host=ServiceHost::bind_with_witness(config,external).await?;
        let listen:SocketAddr=host.readiness().listen;
        let actual_profile=host.readiness().profile.clone();
        let gate=TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED,8080)).await?;
        let receipts=Receipts::default();
        let (stop,receiver)=watch::channel(false);
        let (shutdown,controller)=watch::channel(None);
        let config=ProxyConfig{listen:gate.local_addr()?,upstream:listen,browser:false};
        let proxy=tokio::spawn(browser_proxy::serve(gate,config,receiver,receipts.clone()));
        let runtime=tokio::spawn(host.run(controller));
        service::write_frame(&mut io::stdout(),&json!({"role":"browser_gate_ready","runtime":listen,"backend":installation.origin.address,"frontend":"0.0.0.0:8080","profile":actual_profile,"hardening":hardening}))?;
        // Readiness and witness traffic share one audit-owned private protocol.
        // The host controls lifetime; no public shutdown endpoint exists.
        let deadline=tokio::time::Instant::now()+Duration::from_secs(150);
        while !Path::new("/tmp/browser-pilot-stop").exists() {
            if tokio::time::Instant::now()>=deadline {return Err("browser supervisor shutdown deadline".into());}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Roadmap 2d: replay/foreign-session/absent-report controls against the
        // still-serving runtime, after the browser ended and before drain.
        let controls=crate::browser_controls::run(listen,&receipts).await;
        stop.send(true).map_err(|_|io::Error::other("proxy controller closed"))?;
        shutdown.send(Some(ShutdownRequest::new(5000)?)).map_err(|_|io::Error::other("runtime controller closed"))?;
        proxy.await??;
        let exit=tokio::time::timeout(Duration::from_secs(10),runtime).await???;
        let wal=humanymous_runtime::audit::storage::Wal::open(Path::new("/writer/wal"),Default::default())?;
        let mut pin=Vec::new();std::fs::File::open("/tmp/browser-pilot-stop")?.take(16385).read_to_end(&mut pin)?;
        if pin.len()>16384{return Err("external pin control bound".into());}
        let external:humanymous_runtime::audit::checkpoint::Checkpoint=serde_json::from_slice(&pin)?;
        let plan=humanymous_runtime::audit::storage::plan_witness_recovery(wal.records()?,wal.checkpoints()?,humanymous_runtime::audit::storage::RecoveryPolicy{node_id:"isolated-node",hmac_key:&installation.hmac,writer_public:&public,witness_public:Some(&witness),trusted_head:Some(&external),allow_new:false},humanymous_runtime::audit::storage::TailRecovery::RequireCovered).map_err(io::Error::other)?;
        if plan.needs_checkpoint_append(){return Err("normal browser shutdown unexpectedly requires checkpoint repair".into());}
        let history=plan.history();
        let records:Vec<_>=history.records().iter().map(|record|json!({"seq":record.seq,"event_type":record.event_type,"verdict":record.verdict})).collect();
        let (epochs,unattributed)=audit_epochs(&receipts,history.records());
        service::write_frame(&mut io::stdout(),&json!({"role":"browser_gate_result","expected":expected,"stopped":exit.stopped,"origin_effects":installation.origin.effects(),"proxy_hits":receipts.snapshot(),"collector_reports":collector_reports(&receipts.collect_entities()),"epochs":epochs,"audit_unattributed":unattributed,"missing_signal_controls":controls,"audit_sequence":history.sequence(),"audit_records":records,"audit_checkpoints":history.checkpoints(),"offline_log_authenticated":true,"witness_coverage":plan.coverage(),"checkpoint_repair_performed":false,"full_product_qualified":false}))?;
        Ok::<(),Box<dyn std::error::Error>>(())
    })
}

/// The Gate frontend's epoch ledger with each authenticated audit record
/// attributed by its `request_id` to the one epoch whose consumed request
/// (session, counter) it commits to. A record matching no epoch, or several,
/// is counted as unattributed and assigned to none.
pub(crate) fn audit_epochs(
    receipts: &Receipts,
    records: &[humanymous_runtime::audit::record::Record],
) -> (Vec<serde_json::Value>, u64) {
    let mut epochs = receipts.epochs();
    for epoch in &mut epochs {
        epoch["audit_seqs"] = json!([]);
    }
    let mut unattributed = 0;
    for record in records {
        match receipts.attribute(&record.request_id).as_slice() {
            [one] if *one < epochs.len() => {
                if let Some(seqs) = epochs[*one]["audit_seqs"].as_array_mut() {
                    seqs.push(json!(record.seq));
                }
            }
            _ => unattributed += 1,
        }
    }
    (epochs, unattributed)
}

/// Largest collect entity carried inside the bounded private result frame.
const REPORT_FRAME_MAX: usize = 48 * 1024;

/// Exact collect entities as received at the Gate frontend: digest, length and
/// (within the frame bound) the bytes. They hold no session secret: the
/// browser transport binds the session in headers, not in the report.
fn collector_reports(entities: &[Vec<u8>]) -> Vec<serde_json::Value> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    entities
        .iter()
        .map(|bytes| {
            let fits = bytes.len() <= REPORT_FRAME_MAX;
            json!({"sha256":hex::encode(Sha256::digest(bytes)),"bytes":bytes.len(),
                "base64":fits.then(|| STANDARD.encode(bytes)),"oversize":!fits})
        })
        .collect()
}

pub fn stop() -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let input = std::env::args()
        .nth(2)
        .ok_or("independently pinned public head required")?;
    if input.len() > 16384 {
        return Err("external pin control bound".into());
    }
    let head: humanymous_runtime::audit::checkpoint::Checkpoint = serde_json::from_str(&input)?;
    let pending = "/tmp/browser-pilot-stop.pending";
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(pending)?;
    file.write_all(&serde_json::to_vec(&head)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::hard_link(pending, "/tmp/browser-pilot-stop")?;
    std::fs::remove_file(pending)?;
    Ok(())
}

pub fn browser() -> Result<()> {
    eprintln!("HM-LAB-ACTOR-STEP actor_browser_hardening");
    let hardening = hardening()?;
    eprintln!("HM-LAB-ACTOR-STEP actor_browser_config");
    // Owned endpoint tuples carry no credentials. No -i avoids Docker EOF detach.
    let args: Vec<_> = std::env::args().skip(2).collect();
    if args.len() != 5 {
        return Err("owned browser endpoint/DNS control tuples required".into());
    }
    let config = BrowserConfig {
        gate: args[0].parse()?,
        runtime: args[1].parse()?,
        backend: args[2].parse()?,
        dns_canary: args[3].parse()?,
        dns_name: args[4].clone(),
    };
    if !matches!(config.gate.ip(),std::net::IpAddr::V4(ip) if ip.is_private())
        || config.gate.port() != 8080
        || !config.runtime.ip().is_loopback()
        || !config.backend.ip().is_loopback()
        || config.runtime.port() == 0
        || config.backend.port() == 0
    {
        return Err("owned gate tuple required".into());
    }
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    executor.block_on(async move {
        let fixture=browser_proxy::fixture();
        let expected=crate::browser_expectations::from_fixture(&fixture)?;
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_dns_bind");
        let dns=crate::browser_dns::DenyResolver::start()?;
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_dns_probe");
        let dns_control=crate::browser_dns::probe(&dns,&config.dns_name,config.dns_canary).await?;
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_namespace");
        let mut negatives=serde_json::Map::new();
        negatives.insert("external_dns_local_policy_refused".into(),json!(true));
        negatives.insert("external_dns_udp_no_route".into(),json!(true));
        let mut refusals=serde_json::Map::new();
        for (name,address) in [("runtime_loopback_unreachable",config.runtime),("backend_loopback_unreachable",config.backend),("runtime_bridge_port_unreachable",SocketAddr::new(config.gate.ip(),config.runtime.port())),("backend_bridge_port_unreachable",SocketAddr::new(config.gate.ip(),config.backend.port())),("metadata_egress_refused","169.254.169.254:80".parse()?)] {
            let refused=match tokio::time::timeout(Duration::from_millis(300),tokio::net::TcpStream::connect(address)).await {
                Ok(Err(error)) if matches!(error.kind(),io::ErrorKind::ConnectionRefused|io::ErrorKind::NetworkUnreachable|io::ErrorKind::HostUnreachable|io::ErrorKind::PermissionDenied)=>{refusals.insert(name.into(),json!({"kind":format!("{:?}",error.kind()),"os_error":error.raw_os_error()}));true},
                Ok(Err(error))=>{eprintln!("{}",json!({"control":name,"status":"unverified","error_kind":format!("{:?}",error.kind()),"os_error":error.raw_os_error()}));false},
                Ok(Ok(_))=>{eprintln!("{}",json!({"control":name,"status":"failed","reason":"unexpected connection"}));false},
                Err(_)=>{eprintln!("{}",json!({"control":name,"status":"unverified","reason":"timeout"}));false},
            };
            negatives.insert(name.into(),json!(refused));
            if !refused {return Err("namespace/egress boundary failed".into());}
        }
        let routes=std::fs::read_to_string("/proc/net/route")?;
        let no_default=!routes.lines().skip(1).any(|line|line.split_whitespace().nth(1)==Some("00000000"));
        negatives.insert("no_default_ipv4_route".into(),json!(no_default));
        if !no_default {return Err("external default route present".into());}
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_proxy");
        let listener=TcpListener::bind(fixture["browser_proxy_listen"].as_str().ok_or("proxy fixture listen")?).await?;
        let receipts=Receipts::default();let (stop,receiver)=watch::channel(false);
        let proxy=tokio::spawn(browser_proxy::serve(listener,ProxyConfig{listen:"127.0.0.1:31112".parse()?,upstream:config.gate,browser:true},receiver,receipts.clone()));
        let expected_name=fixture["test_selection"]["exact_name"].as_str().ok_or("fixture selected test")?.to_owned();
        let declared_filtered=fixture["test_selection"]["component_tests_filtered"].as_u64().ok_or("fixture filtered count")? as usize;
        if fixture["test_selection"]["selected"]!=1 {return Err("one fixture-selected test required".into());}
        let result=tokio::task::spawn_blocking(move || {
            eprintln!("HM-LAB-ACTOR-STEP actor_browser_inventory");
            let mut listing=std::process::Command::new("wasm-bindgen-test-runner");
            listing.args(["/usr/local/lib/collector-product-tests.wasm","--list"]);
            let inventory=humanymous_platform::testing::process::capture_with_stderr(&mut listing,b"",Duration::from_secs(10),128*1024)?;
            if !inventory.status.success(){return Err(io::Error::other("WASM test inventory failed"));}
            let names:Vec<String>=String::from_utf8(inventory.stdout).map_err(io::Error::other)?.lines().filter_map(|line|line.trim().strip_suffix(": test").map(str::to_owned)).collect();
            if names.iter().filter(|name|**name==expected_name).count()!=1 || names.len()!=declared_filtered+1 || names.iter().collect::<std::collections::HashSet<_>>().len()!=names.len(){return Err(io::Error::other("exact declared product test inventory required"));}
            let name=expected_name;
            eprintln!("HM-LAB-ACTOR-STEP actor_browser_test");
            let mut command=std::process::Command::new("wasm-bindgen-test-runner");
            command.args(["/usr/local/lib/collector-product-tests.wasm","--exact",&name])
                .env("WASM_BINDGEN_TEST_ADDRESS","127.0.0.1:31111")
                .env("WASM_BINDGEN_TEST_WEBDRIVER_JSON","/usr/local/lib/browser-pilot-webdriver.json")
                .env_remove("NO_HEADLESS");
            let captured=humanymous_platform::testing::process::capture_with_stderr(&mut command,b"",Duration::from_secs(120),1024*1024)?;
            Ok::<_,io::Error>((captured,name,names))
        }).await?;
        let (result,name,inventory)=result?;
        let output=String::from_utf8(result.stdout)?;
        let process_success=result.status.success();
        let parser_summary_matched=crate::browser_result::completed(&output,&name,inventory.len()-1);
        let passed=process_success && parser_summary_matched;
        eprintln!("HM-LAB-ACTOR-STEP {}",if passed{"actor_browser_test_passed"}else{"actor_browser_test_failed"});
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_negative_proxy");
        for (name,request) in [("foreign_proxy_authority_refused",b"GET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n".as_slice()),("unknown_proxy_api_refused",b"POST http://127.0.0.1:31111/_humanymous/forbidden HTTP/1.1\r\nHost: 127.0.0.1:31111\r\nContent-Length: 0\r\n\r\n".as_slice())] {
            use tokio::io::{AsyncReadExt,AsyncWriteExt};
            let mut socket=tokio::net::TcpStream::connect("127.0.0.1:31112").await?;
            socket.write_all(request).await?;
            let mut response=Vec::new();
            tokio::time::timeout(Duration::from_secs(2),socket.take(4096).read_to_end(&mut response)).await??;
            let refused=response.starts_with(b"HTTP/1.1 503 ");
            negatives.insert(name.into(),json!(refused));
            if !refused {return Err("proxy negative control failed".into());}
        }
        stop.send(true).map_err(|_|io::Error::other("proxy stopped"))?;proxy.await??;
        let mut report=json!({"schema":"humanymous.browser-product-actor/1","expected":expected,"status":if passed{"passed"}else{"failed"},"test_output":output,"test_stderr":String::from_utf8_lossy(&result.stderr),"test_inventory":inventory,"selected_test":name,"declared_selected":1,"declared_filtered":inventory.len()-1,"summary_verified":passed,"proxy_hits":receipts.snapshot(),"epochs":receipts.epochs(),"namespace_controls":negatives,"connection_refusals":refusals,"hardening":hardening,"dns_control":dns_control,"dns_policy":null,"test_process_success":process_success,"test_exit_code":result.status.code(),"parser_summary_matched":parser_summary_matched,"dns_finish":"unknown","full_product_qualified":false});
        eprintln!("HM-LAB-ACTOR-STEP actor_browser_dns_finish");
        let dns_error=match dns.finish(){
            Ok(policy)=>{report["dns_policy"]=policy;report["dns_finish"]=json!("succeeded");eprintln!("HM-LAB-ACTOR-STEP actor_browser_dns_finished");None},
            Err(error)=>{report["dns_finish"]=json!("failed");eprintln!("HM-LAB-ACTOR-STEP actor_browser_dns_finish_failed");Some(error)}
        };
        println!("{report}");
        if let Some(error)=dns_error{return Err(error.into());}
        if !passed {return Err("actual browser runtime pilot failed".into());}
        Ok::<(),Box<dyn std::error::Error>>(())
    })
}
