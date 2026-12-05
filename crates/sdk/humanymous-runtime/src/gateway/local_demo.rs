//! Local loopback-only composition wiring Core (`/demo`, `/pass`, `/api/*`,
//! `/static/*`) and the real authenticated `AdminPlane` (`/__hmn/admin/console`
//! and all `/__hmn/admin/*` APIs) into one runnable developer/operator lab.
//!
//! Security and governance invariants:
//! - Strictly loopback-only (`127.0.0.1` / `[::1]`); any non-loopback address
//!   is refused fail-closed before binding.
//! - Uses the frozen default scoring engine (`Engine::default()`).
//! - Mounts Pass exclusively with `MotorEvidence::Off` (accessibility hard rule).
//! - Generates fresh per-process CSPRNG keys and distinct Operator/Approver
//!   bearer tokens; never embeds hardcoded credentials.
//! - Component/lab composition only; never claims full-product or production
//!   qualification.
use crate::audit::checkpoint::Witness;
use crate::audit::log::{Config as LogConfig, Log};
use crate::audit::record::{Actor, Record};
use crate::audit::storage::{Wal, WalOptions};
use crate::authority::decision::DurableAudit;
use crate::gateway::admin_approval::Role;
use crate::gateway::admin_plane::chain::{Chain, INCIDENT_HARD, INCIDENT_WINDOW};
use crate::gateway::admin_plane::policy::Policy;
use crate::gateway::admin_plane::settings::Settings;
use crate::gateway::admin_plane::{AdminPlane, Clock as AdminClock};
use crate::gateway::ban::Store as BanStore;
use crate::gateway::connection_cap::ConnectionCap;
use crate::gateway::core_server::{
    self, Config as CoreConfig, CoreServer, Limits as CoreLimits, serve as core_serve,
};
use crate::gateway::service::ShutdownRequest;
use crate::gateway::settings::configsign::BootPolicy;
use crate::gateway::settings::overlay::{Overlay, OverlayFileStore};
use crate::gateway::token::TokenKey;
use crate::network::correlation;
use crate::network::history::{
    anomaly,
    rate::{self, Config as RateConfig, Limits as RateLimits},
};
use crate::network::traffic;
use ed25519_dalek::SigningKey;
use humanymous_core::watermark::frame;
use humanymous_core::watermark::issuance::Fallback;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Loopback configuration for the local demo + admin console composition.
#[derive(Debug, Clone)]
pub struct LocalDemoConfig {
    /// Loopback bind address for Core (`/demo`, `/pass`, `/api/*`, `/static/*`).
    pub core_addr: SocketAddr,
    /// Loopback bind address for the authenticated AdminPlane (`/__hmn/admin/*`).
    pub admin_addr: SocketAddr,
    /// Directory containing `demo.html`, `pass.html`, `index.html`, and static assets.
    pub web_dir: PathBuf,
    /// Directory for local WAL audit log and overlay settings state.
    pub state_dir: PathBuf,
    /// Node identifier reported in audit records and Ledger Console.
    pub node_id: String,
}

/// Bound listeners and per-run credentials for an active local demo instance.
pub struct LocalDemo {
    core: Arc<CoreServer>,
    core_listener: TcpListener,
    admin: Arc<AdminPlane>,
    admin_listener: TcpListener,
    epoch: Instant,
    operator_token: Zeroizing<String>,
    approver_token: Zeroizing<String>,
}

/// Non-secret readiness metadata printed on startup.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalDemoReadiness {
    /// Schema identifier.
    pub schema: &'static str,
    /// Bound Core loopback address.
    pub core_addr: String,
    /// Bound AdminPlane loopback address.
    pub admin_addr: String,
    /// Demo page URL.
    pub demo_url: String,
    /// Pass challenge URL.
    pub pass_url: String,
    /// Ledger Console URL (requires `Authorization: Bearer <operator_token>`).
    pub console_url: String,
    /// Explicit qualification boundary.
    pub qualification: &'static str,
}

struct SharedLog(Arc<Mutex<Log>>);

impl DurableAudit for SharedLog {
    fn append(&mut self, record: Record) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("audit log lock poisoned"))?
            .append(record)
            .map(|_| ())
    }
}

fn random_bytes(len: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; len]);
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("CSPRNG entropy unavailable"))?;
    Ok(buf)
}

fn random_hex_token() -> io::Result<Zeroizing<String>> {
    let raw = random_bytes(32)?;
    Ok(Zeroizing::new(hex::encode(raw.as_slice())))
}

fn ensure_loopback(addr: SocketAddr, label: &str) -> io::Result<()> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} binds loopback only"),
        ));
    }
    Ok(())
}

impl LocalDemo {
    /// Bind both loopback listeners and initialize the CoreServer (with Pass
    /// `MotorEvidence::Off`) and real AdminPlane (with hash-chained WAL, local
    /// witness, Policy, and Settings).
    pub async fn bind(config: LocalDemoConfig) -> io::Result<Self> {
        ensure_loopback(config.core_addr, "core_addr")?;
        ensure_loopback(config.admin_addr, "admin_addr")?;
        if !config.web_dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "web_dir does not exist or is not a directory",
            ));
        }

        let wal_dir = config.state_dir.join("audit");
        let settings_dir = config.state_dir.join("settings");
        std::fs::create_dir_all(&wal_dir)?;
        std::fs::create_dir_all(&settings_dir)?;

        let master_key = random_bytes(32)?;
        let step_up_raw = random_bytes(32)?;
        let admin_hmac = random_bytes(32)?;
        let incident_raw = random_bytes(32)?;
        let writer_seed_raw = random_bytes(32)?;
        let witness_seed_raw = random_bytes(32)?;

        let mut writer_seed = [0u8; 32];
        writer_seed.copy_from_slice(&writer_seed_raw);
        let mut witness_seed = [0u8; 32];
        witness_seed.copy_from_slice(&witness_seed_raw);

        let writer_public = SigningKey::from_bytes(&writer_seed)
            .verifying_key()
            .to_bytes();

        let log = Log::open(
            Wal::open(&wal_dir, WalOptions::default())?,
            LogConfig {
                node_id: config.node_id.clone(),
                hmac_key: admin_hmac.to_vec(),
                signing_seed: writer_seed,
                checkpoint_every: 1,
                witness: Some(Witness::from_seed(
                    &witness_seed,
                    writer_public,
                    config.node_id.clone(),
                )),
            },
            None,
            true,
        )?;
        let log = Arc::new(Mutex::new(log));

        // Append one startup record so the signed hash chain and local witness
        // checkpoint are immediately verifiable (`integrity.ok == true`).
        {
            let mut startup_record = Record {
                event_type: "system.startup".into(),
                actor: Actor {
                    kind: "system".into(),
                    id_pseudonym: "local-demo".into(),
                },
                verdict: "allow".into(),
                ..Record::default()
            };
            startup_record.node_id = config.node_id.clone();
            log.lock()
                .map_err(|_| io::Error::other("audit log lock poisoned"))?
                .append(startup_record)?;
        }

        let core_limits = CoreLimits {
            traffic: traffic::Limits::new(4096, 4096, 4096, 64 << 20)
                .map_err(|_| io::Error::other("traffic limits"))?,
            correlation: correlation::Limits::new(4096, 4096, 256, 4096, 64 << 20)
                .map_err(|_| io::Error::other("correlation limits"))?,
            correlation_population: anomaly::Limits::new(16, 256, 256, 1_000_000)
                .map_err(|_| io::Error::other("anomaly limits"))?,
            rate: rate::Limits::new(4096, 4096, 4096, Duration::from_secs(60), 64 << 20, 4096)
                .map_err(|_| io::Error::other("core rate limits"))?,
            watermark_capacity: 4096,
            watermark_codec: frame::Limits::new(1 << 20, 2 << 20, 8)
                .map_err(|_| io::Error::other("watermark codec limits"))?,
            fingerprint_sessions: 4096,
        };
        let core_config = CoreConfig {
            master_key: master_key.clone(),
            web_dir: config.web_dir.to_string_lossy().into_owned(),
            rit_enabled: false,
            ops_token: String::new(),
            trusted_proxies: Vec::new(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            watermark_fallback: Fallback::OpaqueTrailer,
            limits: core_limits,
        };
        let step_up_key = TokenKey::new(step_up_raw.to_vec())
            .map_err(|_| io::Error::other("step-up key rejected"))?;
        let core_clock: core_server::Clock = Arc::new(SystemTime::now);
        let core = CoreServer::new(core_config, core_clock)
            .map_err(|e| io::Error::other(format!("CoreServer refused: {e:?}")))?
            .with_pass_flow(Some(step_up_key))
            .map_err(|e| io::Error::other(format!("PassMount refused: {e:?}")))?;

        let rate_limits = RateLimits::new(256, INCIDENT_HARD, 128, INCIDENT_WINDOW, 1 << 20, 64)
            .map_err(|_| io::Error::other("admin rate limits rejected"))?;
        let ban_rate = RateConfig::new(Duration::from_secs(60), 150, 300, rate_limits)
            .map_err(|_| io::Error::other("ban rate config rejected"))?;
        let bans = Arc::new(Mutex::new(
            BanStore::new(ban_rate, 1024).map_err(|_| io::Error::other("ban store rejected"))?,
        ));
        let incident_key = TokenKey::new(incident_raw.to_vec())
            .map_err(|_| io::Error::other("incident key rejected"))?;
        let chain = Chain::new(log.clone(), incident_key, rate_limits)
            .map_err(|_| io::Error::other("admin chain rejected"))?;

        let scope = crate::audit::control::Scope {
            installation: "local-demo".into(),
            node: config.node_id.clone(),
        };
        let mut plane = AdminPlane::new(
            &config.node_id,
            scope,
            admin_hmac.as_slice(),
            bans,
            Box::new(SharedLog(log)),
        )
        .with_chain(chain);

        let operator_token = random_hex_token()?;
        let approver_token = random_hex_token()?;
        plane
            .auth()
            .add(operator_token.as_str(), "local-operator", Role::Operator)
            .map_err(|_| io::Error::other("operator registration refused"))?;
        plane
            .auth()
            .add(approver_token.as_str(), "local-approver", Role::Approver)
            .map_err(|_| io::Error::other("approver registration refused"))?;

        let epoch = Instant::now();
        let boot = BootPolicy {
            global_monitor: false,
            routes: BTreeMap::new(),
            rate_window_nanos: 60_000_000_000,
            rate_soft: 150,
            rate_hard: 300,
            hmac_key: admin_hmac.to_vec(),
        };
        let kill_switch = Arc::new(AtomicBool::new(false));
        let active: Arc<RwLock<Option<Overlay>>> = Arc::new(RwLock::new(None));
        let store = OverlayFileStore::open(&settings_dir)
            .map_err(|_| io::Error::other("settings store open failed"))?;
        let settings = Settings::new(boot.boot_input(false), kill_switch.clone(), store)
            .with_active_slot(active.clone());
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        plane = plane
            .with_settings(
                settings,
                AdminClock {
                    monotonic: epoch.elapsed(),
                    unix: now_unix,
                },
            )
            .map_err(|_| io::Error::other("admin settings refused"))?
            .with_policy(Policy::new(boot, kill_switch, active));
        plane.refresh_integrity_metrics();

        let core_listener = core_serve::bind(config.core_addr).await?;
        let admin_listener = TcpListener::bind(config.admin_addr).await?;

        Ok(Self {
            core: Arc::new(core),
            core_listener,
            admin: Arc::new(plane),
            admin_listener,
            epoch,
            operator_token,
            approver_token,
        })
    }

    /// Bound Core loopback address.
    pub fn core_addr(&self) -> io::Result<SocketAddr> {
        self.core_listener.local_addr()
    }

    /// Bound AdminPlane loopback address.
    pub fn admin_addr(&self) -> io::Result<SocketAddr> {
        self.admin_listener.local_addr()
    }

    /// Per-run Operator bearer token (loopback local demo only).
    pub fn operator_token(&self) -> &str {
        self.operator_token.as_str()
    }

    /// Per-run Approver bearer token (distinct principal for dual control).
    pub fn approver_token(&self) -> &str {
        self.approver_token.as_str()
    }

    /// Non-secret readiness metadata.
    pub fn readiness(&self) -> io::Result<LocalDemoReadiness> {
        let core = self.core_addr()?;
        let admin = self.admin_addr()?;
        Ok(LocalDemoReadiness {
            schema: "humanymous.local-demo-ready/1",
            core_addr: core.to_string(),
            admin_addr: admin.to_string(),
            demo_url: format!("http://{core}/demo"),
            pass_url: format!("http://{core}/pass"),
            console_url: format!("http://{admin}/_humanymous/admin/console"),
            qualification: "local-loopback-demo-only",
        })
    }

    /// Serve both Core and AdminPlane concurrently until `shutdown` resolves.
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        let (tx, rx) = watch::channel(None::<ShutdownRequest>);
        let core_options = core_serve::Options {
            tls: None,
            budget: Duration::from_secs(15),
            cap: ConnectionCap::new(64).map_err(|_| io::Error::other("connection cap"))?,
            public: false,
        };
        let mut core_shutdown = rx.clone();
        let core_fut = core_serve::serve(self.core, self.core_listener, core_options, async move {
            let _ = core_shutdown.changed().await;
        });
        let admin_fut = self.admin.serve_from(self.admin_listener, rx, self.epoch);
        let drain = ShutdownRequest::new(1_000)?;
        tokio::spawn(async move {
            shutdown.await;
            let _ = tx.send(Some(drain));
        });
        let (core_res, admin_res) = tokio::join!(core_fut, admin_fut);
        core_res?;
        admin_res
    }
}
