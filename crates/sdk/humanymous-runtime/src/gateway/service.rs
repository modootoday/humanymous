//! OS-independent lifecycle. The caller owns platform signals and private input.
use crate::authority::decision::DurableAudit;
use crate::gateway::{
    application::Application,
    configuration::Configuration,
    management::{Management, ManagementPolicy},
    settings::{SettingsPolicy, SettingsStore},
    startup::{ExternalWitness, SealedAudit},
};
use crate::network::intel::store::IntelStore;
use serde::Serialize;
use std::{
    io::{self, Read},
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{net::TcpListener, sync::watch};
use zeroize::Zeroizing;
mod admin;
mod authorization;
mod credentials;
mod lifecycle;
mod observed;
mod outcome;
mod readiness;
mod shutdown;
// Private S1 model only: no production activation or observer proof exists yet.
#[cfg(test)]
mod epoch;
pub use authorization::{AuthorizationData, AuthorizationDataError};
pub use outcome::{ExitFailure, ExitReport, ExitStage};
pub use readiness::standalone_profile;
pub use shutdown::{ShutdownRequest, StopBudget};

/// Read one private document. Validating the opened input's provenance is the
/// caller's responsibility; this helper does not certify an arbitrary file.
/// Fixed non-configurable secret path used only when stdin reaches immediate
/// EOF (0 bytes) under unattended container orchestration (roadmap 2j).
pub const CONTAINER_SECRET_CONFIG_PATH: &str = "/run/secrets/humanymous_runtime_config";

/// Read and validate one private configuration document (<= 64 KiB) from `input`.
pub fn read_configuration(input: impl Read) -> io::Result<Configuration> {
    let mut bytes = Zeroizing::new(Vec::new());
    input.take(65_537).read_to_end(&mut bytes)?;
    decode_configuration_bytes(&bytes)
}

fn decode_configuration_bytes(bytes: &[u8]) -> io::Result<Configuration> {
    if bytes.is_empty() {
        return Err(io::Error::other("configuration empty"));
    }
    if bytes.len() > 65_536 {
        return Err(io::Error::other("configuration budget"));
    }
    let configuration: Configuration =
        serde_json::from_slice(bytes).map_err(|_| io::Error::other("configuration JSON"))?;
    configuration
        .validate()
        .map_err(|_| io::Error::other("configuration invalid"))?;
    Ok(configuration)
}

/// Read private configuration from `input` (stdin); if and only if `input`
/// yields zero bytes (immediate EOF), read from the fixed owner-only regular
/// file `secret_path` on Unix (roadmap 2j). Any non-empty invalid/truncated/
/// oversized `input` fails closed without consulting `secret_path`.
pub fn read_configuration_from_stdin_or_secret(
    input: impl Read,
    secret_path: &std::path::Path,
) -> io::Result<Configuration> {
    let mut bytes = Zeroizing::new(Vec::new());
    input.take(65_537).read_to_end(&mut bytes)?;
    if !bytes.is_empty() {
        return decode_configuration_bytes(&bytes);
    }
    read_private_secret_configuration(secret_path)
}

#[cfg(unix)]
fn read_private_secret_configuration(path: &std::path::Path) -> io::Result<Configuration> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let lmeta = std::fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration secret must be a regular file",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_nofollow())
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration secret must be a regular file",
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configuration secret must not be group- or world-accessible",
        ));
    }
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configuration secret owner mismatch",
        ));
    }
    read_configuration(file)
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits() as i32
}

#[cfg(not(unix))]
fn read_private_secret_configuration(_path: &std::path::Path) -> io::Result<Configuration> {
    Err(io::Error::other("configuration empty"))
}

/// How often the snapshot file is checked for an operator update.
const INTEL_RELOAD_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Wall clock in Unix seconds for the IP reputation store. An unavailable clock
/// reads as zero, which refuses every snapshot visibly instead of trusting it.
/// The signed effective-policy version source of a service without an admin
/// listener (owner decision #8).
fn standalone_signed_policy() -> io::Result<crate::gateway::settings::configsign::SignedPolicy> {
    use crate::gateway::settings::configsign::{BootPolicy, SignedPolicy};
    let mut key = zeroize::Zeroizing::new(vec![0u8; 32]);
    getrandom::fill(&mut key).map_err(|_| io::Error::other("policy key entropy unavailable"))?;
    let boot = BootPolicy {
        hmac_key: key.to_vec(),
        ..BootPolicy::default()
    };
    Ok(SignedPolicy::new(
        boot,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        Arc::new(std::sync::RwLock::new(None)),
    ))
}

pub(in crate::gateway) fn intel_now_s() -> u64 {
    crate::authority::now_ms().map_or(0, |ms| ms / 1000)
}

/// Pick up snapshots the operator updater replaced atomically. Parsing runs on
/// the blocking pool; a refused file keeps the previous snapshot and is reported.
async fn reload_intel(store: Arc<IntelStore>) {
    let mut interval = tokio::time::interval(INTEL_RELOAD_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    loop {
        interval.tick().await;
        let store = store.clone();
        let _ = tokio::task::spawn_blocking(move || store.reload_if_changed(intel_now_s())).await;
    }
}

pub(in crate::gateway) struct SharedAudit(pub(in crate::gateway) Arc<Mutex<SealedAudit>>);
impl DurableAudit for SharedAudit {
    fn append(&mut self, record: crate::audit::record::Record) -> io::Result<()> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("audit poisoned"))?
            .append(record)
    }
}

/// Readiness is available only after custody recovery and listener bind.
#[derive(Serialize)]
pub struct Readiness {
    /// Actual bound endpoint, including an assigned ephemeral port. Loopback
    /// unless the configuration opted into a public TLS edge.
    pub listen: SocketAddr,
    /// Actual bound loopback admin endpoint, when an admin listener is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_listen: Option<SocketAddr>,
    /// Existing capability manifest; absent producers remain unavailable.
    pub profile: serde_json::Value,
}

/// Holds sealed custody through listener work and the final synchronous flush.
/// Blocking custody/WAL I/O requires an external process supervisor deadline.
pub struct ServiceHost {
    application: Application,
    listener: TcpListener,
    audit: Arc<Mutex<SealedAudit>>,
    readiness: Readiness,
    management: Option<Management>,
    admin: Option<admin::AdminService>,
    tls: Option<Arc<rustls::ServerConfig>>,
    intel: Option<Arc<IntelStore>>,
}
impl ServiceHost {
    /// Authenticate existing credentials before exposing a ready listener.
    pub async fn bind(configuration: Configuration) -> io::Result<Self> {
        Self::bind_inner(configuration, None, None, None, None, None, None, None).await
    }

    /// Bind the gateway with optional witness, TLS config, and shared
    /// operational logger (exposed on the admin listener's Prometheus metrics
    /// when configured).
    pub async fn bind_with_logger(
        configuration: Configuration,
        witness: Option<ExternalWitness>,
        tls: Option<Arc<rustls::ServerConfig>>,
        operational_log: Option<Arc<Mutex<crate::gateway::logging::OperationalLogger>>>,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            witness,
            None,
            None,
            None,
            tls,
            None,
            operational_log,
        )
        .await
    }

    /// Consume a pinned external client. No witness failure permits fallback.
    pub async fn bind_with_witness(
        configuration: Configuration,
        witness: ExternalWitness,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            Some(witness),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// Bind a separately authorized native management service in the same custody
    /// lifetime. Provision its new credential privately before starting run.
    pub async fn bind_with_management(
        configuration: Configuration,
        witness: Option<ExternalWitness>,
        policy: ManagementPolicy,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            witness,
            Some(policy),
            None,
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// Explicit operator recovery with an independently pinned head and witness.
    /// It never retries a prior request or implies its origin effect completed.
    pub async fn bind_recovered(
        configuration: Configuration,
        witness: ExternalWitness,
        tail: crate::audit::storage::TailRecovery,
        management: Option<ManagementPolicy>,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            Some(witness),
            management,
            Some(tail),
            None,
            None,
            None,
            None,
        )
        .await
    }

    /// Restore or explicitly provision witnessed private operational state before
    /// listener readiness. Management writes remain separately authorized.
    pub async fn bind_with_settings(
        configuration: Configuration,
        witness: ExternalWitness,
        management: Option<ManagementPolicy>,
        settings: SettingsPolicy,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            Some(witness),
            management,
            None,
            Some(settings),
            None,
            None,
            None,
        )
        .await
    }

    /// Combine explicit witnessed WAL recovery with authenticated settings
    /// recovery. Unwitnessed operational commits remain refused.
    pub async fn bind_recovered_with_settings(
        configuration: Configuration,
        witness: ExternalWitness,
        tail: crate::audit::storage::TailRecovery,
        management: Option<ManagementPolicy>,
        settings: SettingsPolicy,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            Some(witness),
            management,
            Some(tail),
            Some(settings),
            None,
            None,
            None,
        )
        .await
    }

    /// Explicit native buffered TLS/H1 ingress with the same custody lifetime.
    /// Server keys/configuration arrive from the trusted installation owner.
    pub async fn bind_tls(
        configuration: Configuration,
        witness: Option<ExternalWitness>,
        management: Option<ManagementPolicy>,
        recovery: Option<crate::audit::storage::TailRecovery>,
        settings: Option<SettingsPolicy>,
        tls: Arc<rustls::ServerConfig>,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            witness,
            management,
            recovery,
            settings,
            Some(tls),
            None,
            None,
        )
        .await
    }

    /// Enable resource-only writes using an independently provisioned operator.
    /// Destructive controls and detection policy remain unavailable here.
    pub async fn bind_with_operator(
        configuration: Configuration,
        witness: ExternalWitness,
        management: ManagementPolicy,
        operator: crate::gateway::management::OperatorPolicy,
        settings: SettingsPolicy,
        recovery: Option<crate::audit::storage::TailRecovery>,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> io::Result<Self> {
        Self::bind_inner(
            configuration,
            Some(witness),
            Some(management),
            recovery,
            Some(settings),
            tls,
            Some(operator),
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn bind_inner(
        mut configuration: Configuration,
        witness: Option<ExternalWitness>,
        management_policy: Option<ManagementPolicy>,
        recovery: Option<crate::audit::storage::TailRecovery>,
        settings_policy: Option<SettingsPolicy>,
        tls: Option<Arc<rustls::ServerConfig>>,
        operator: Option<crate::gateway::management::OperatorPolicy>,
        operational_log: Option<Arc<Mutex<crate::gateway::logging::OperationalLogger>>>,
    ) -> io::Result<Self> {
        configuration
            .validate()
            .map_err(|_| io::Error::other("configuration invalid"))?;
        if let Some(tls) = &tls {
            crate::gateway::tls::validate_configuration(&configuration, tls)?;
        } else if configuration.tls.is_some() {
            // A requested TLS listener never degrades to plaintext.
            return Err(io::Error::other(
                "TLS listener requested without a certificate configuration",
            ));
        }
        if operator.is_some()
            && (management_policy.is_none() || settings_policy.is_none() || witness.is_none())
        {
            return Err(io::Error::other(
                "operator requires management and witnessed durable settings",
            ));
        }
        if let (Some(operator), Some(policy)) = (&operator, &management_policy) {
            operator.validate_observer(&policy.credential)?;
        }
        let witness_durability = witness.as_ref().map(ExternalWitness::durability_name);
        let mut sealed = match (witness, recovery) {
            (Some(witness), Some(tail)) => crate::gateway::startup::recover_audit_with_witness(
                &mut configuration,
                witness,
                tail,
            ),
            (Some(witness), None) => {
                crate::gateway::startup::open_audit_with_witness(&mut configuration, witness)
            }
            (None, None) => crate::gateway::startup::open_audit(&mut configuration),
            (None, Some(_)) => return Err(io::Error::other("recovery requires external witness")),
        }
        .map_err(io::Error::other)?;
        let settings = if let Some(policy) = settings_policy {
            let owner = crate::gateway::startup::native_owner(&configuration.owner)
                .map_err(io::Error::other)?;
            let store = SettingsStore::open(policy, owner, &configuration, &mut sealed)?;
            store
                .restore_configuration(&mut configuration)
                .map_err(|_| io::Error::other("operational restore failed"))?;
            Some(store)
        } else {
            None
        };
        let recovery=sealed.recovery_coverage().map(|coverage|serde_json::json!({
            "durable_sequence":coverage.durable_sequence,"witnessed_through":coverage.witnessed_through,
            "ambiguous_tail_len":coverage.ambiguous_tail_len,"fully_witnessed":coverage.fully_witnessed,
            "authentication":coverage.authentication,
        }));
        let audit = Arc::new(Mutex::new(sealed));
        let listener = TcpListener::bind(configuration.listen).await?;
        let mut profile = readiness::profile(
            &configuration,
            witness_durability,
            recovery,
            management_policy.is_some(),
            settings.as_ref().map(|store| store.snapshot().revision()),
        );
        if let Some(tls) = &tls {
            readiness::tls_listener(&mut profile, &configuration, tls);
        }
        // A missing or refused snapshot never blocks startup; its state is
        // reported here and live in the management status.
        let intel = configuration
            .ip_reputation
            .as_ref()
            .map(|policy| Arc::new(IntelStore::open(policy.store_policy(), intel_now_s())));
        if let Some(store) = &intel {
            readiness::ip_reputation(&mut profile, &store.status(intel_now_s()));
        }
        // Owner decision B01 #1: the admin plane on its own loopback TCP
        // listener, bound before readiness, sharing the sealed audit sink.
        // The serving engine; the admin model lifecycle shares its inference
        // runtime, so only an approved promote changes what it reads.
        let engine = humanymous_core::scoring::engine::Engine::default();
        let admin = match &configuration.admin {
            Some(config) => Some(
                admin::AdminService::bind(
                    config,
                    &configuration,
                    audit.clone(),
                    &engine.model,
                    operational_log,
                )
                .await?,
            ),
            None => None,
        };
        // Present only when the admin listener is configured, so the
        // standalone profile shape is unchanged without it.
        if let Some(admin) = &admin {
            profile["admin_listener"] = admin.readiness()?;
        }
        // Credential trust anchors (shipping row B25): read and parsed before
        // readiness; a refused file stops startup, as Go's did.
        let credentials = configuration
            .credentials
            .as_ref()
            .map(credentials::load)
            .transpose()?;
        if let Some(credentials) = &credentials {
            profile["credentials"] = credentials.facts();
        }
        // Owner decision #2: the sweep gate only when configured; its bounds
        // were validated with the configuration.
        let sweep = match &configuration.recon_sweep {
            Some(config) => {
                profile["recon_sweep"] = config.readiness();
                let detector = config
                    .detector()
                    .ok_or_else(|| io::Error::other("recon sweep bounds refused"))?;
                Some((detector, config.mode))
            }
            None => None,
        };
        // Owner decision #4 (option 1): the verdict fast path only when configured.
        let fast_path = configuration.verdict_fast_path.clone();
        if let Some(fast) = &fast_path {
            profile["verdict_fast_path"] = fast.readiness();
        }
        // Owner decision #4: the gateway Pass (step-up proof) only when configured.
        if let Some(pass) = &configuration.pass {
            profile["pass"] = pass.readiness();
        }
        // Owner decision #7: injection only when configured.
        if let Some(inject) = &configuration.inject {
            profile["inject"] = inject.readiness();
        }
        // Conditional deception (`sot:root/conditional-deception`) only when configured.
        if let Some(deception) = &configuration.deception {
            profile["deception"] = deception.readiness();
        }
        profile["administration_writable"] = serde_json::json!(operator.is_some());
        let profile_shared = Arc::new(std::sync::RwLock::new(profile.clone()));
        let (operator, commands) = if let Some(operator) = operator {
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            (Some((operator, sender)), Some(receiver))
        } else {
            (None, None)
        };
        let management = management_policy
            .map(|policy| {
                Management::bind(
                    policy,
                    &configuration,
                    profile_shared.clone(),
                    operator,
                    intel.clone(),
                )
            })
            .transpose()?;
        let mut application =
            Application::new(configuration, engine, Box::new(SharedAudit(audit.clone())))
                .map_err(|_| io::Error::other("application startup"))?;
        if let Some(settings) = settings {
            application.install_settings(settings, audit.clone(), profile_shared, commands);
        }
        if let Some(store) = &intel {
            application.install_intel(store.clone());
        }
        if let Some(credentials) = credentials {
            credentials.install(&mut application)?;
        }
        if let Some((detector, mode)) = sweep {
            application.install_sweep(detector, mode);
        }
        if let Some(fast) = fast_path {
            application.install_verdict_fast_path(
                std::time::Duration::from_millis(fast.ttl_ms),
                fast.max_sessions,
                fast.mode,
            );
        }
        if let Some(admin) = &admin {
            // The edge ban gate consults the store the plane writes. A gate that
            // enforces needs a trusted client address; otherwise startup is
            // refused rather than serving bans that are never enforced.
            let (bans, epoch) = admin.bans();
            application
                .install_bans(bans, epoch)
                .map_err(|_| io::Error::other("admin ban store needs a client address source"))?;
            // Owner decision #8: records carry the version the admin `policy`
            // view reports, in place of `scope.revision`.
            application.install_signed_policy(admin.signed_policy());
            // Shared lock-free SRE telemetry counters for admin `/metrics`.
            application.install_telemetry(admin.telemetry());
            // Owner decision #3: the settings overlay's explicit gate modes
            // override the configured boot modes on the request path.
            if let Some(slot) = admin.gate_overlay() {
                application.install_gate_overlay(slot);
            }
        } else {
            // Owner decision #8 without an admin listener: Go always stamped
            // `Server.configVersion()`. The boot slice has no route presets,
            // global monitor and kill switch off, no overlay and the legacy
            // rate defaults; the key is random per process, as Go's was
            // without `HMN_TOKEN_KEY`.
            application.install_signed_policy(standalone_signed_policy()?);
        }
        if let Some(tls) = &tls {
            application.validate_tls_h1(tls)?;
        }
        let readiness = Readiness {
            listen: listener.local_addr()?,
            admin_listen: admin
                .as_ref()
                .map(admin::AdminService::local_addr)
                .transpose()?,
            profile,
        };
        Ok(Self {
            application,
            listener,
            audit,
            readiness,
            management,
            admin,
            tls,
            intel,
        })
    }
    /// `config_version` a record written now carries.
    #[cfg(all(test, unix))]
    pub(in crate::gateway) fn config_version(&self) -> String {
        self.application.config_version()
    }

    /// No raw credentials or audit material are included.
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }
    /// Live fail-closed latch for a supervisor's readiness probe. It turns false
    /// after an audit append failure (including a lost required witness) has
    /// poisoned the serving epoch; it never turns true again in this process.
    pub fn epoch_health(&self) -> crate::gateway::session::EpochHealth {
        self.application.epoch_health()
    }
    /// Authenticated persisted operational revision, absent when not configured.
    pub fn operational_revision(&self) -> Option<u64> {
        self.application.operational_revision()
    }

    /// Separate management capability for the trusted broker's private channel.
    /// It is deliberately absent from the serializable readiness document.
    pub fn management_credential_for_private_provisioning(&self) -> Option<&str> {
        self.management
            .as_ref()
            .map(Management::credential_for_private_provisioning)
    }
    /// Independent resource operator capability for the trusted private broker.
    pub fn operator_credential_for_private_provisioning(&self) -> Option<&str> {
        self.management
            .as_ref()
            .and_then(Management::operator_credential_for_private_provisioning)
    }

    /// A closed controller or incomplete drain is an error, never Stopped.
    pub async fn run(
        self,
        shutdown: watch::Receiver<Option<ShutdownRequest>>,
    ) -> io::Result<ExitReport> {
        self.run_report(shutdown).await.map_err(io::Error::other)
    }

    /// Preserve both shutdown phases. A flush is attempted after failed drain,
    /// but neither failure can be reported as a successful Stopped transition.
    pub async fn run_report(
        mut self,
        shutdown: watch::Receiver<Option<ShutdownRequest>>,
    ) -> Result<ExitReport, ExitFailure> {
        let reloader = self
            .intel
            .take()
            .map(|store| tokio::spawn(reload_intel(store)));
        let drained = if self.management.is_some() || self.admin.is_some() {
            lifecycle::run(
                &mut self.application,
                self.listener,
                lifecycle::Siblings {
                    management: self.management,
                    admin: self.admin,
                },
                shutdown,
                self.tls,
            )
            .await
        } else if let Some(tls) = self.tls {
            self.application
                .serve_tls_until(self.listener, tls, shutdown)
                .await
        } else {
            self.application.serve_until(self.listener, shutdown).await
        };
        if let Some(reloader) = reloader {
            reloader.abort();
        }
        let flushed = self
            .audit
            .lock()
            .map_err(|_| io::Error::other("audit poisoned"))
            .and_then(|mut audit| audit.flush());
        outcome::finish(drained, flushed)
    }
}
