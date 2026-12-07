//! Native address/home/reload intents. Target documents never own these controls.
use crate::child::{SandboxDenialVerdict, Shared};
use humanymous_browser::{
    browse_urls::{self, BrowseTarget},
    internal_urls,
    passive_inspector::{self, ServerJoinObservation},
    tabs::Command,
    ui::DemoPreview,
    ui_navigation::{self, ImeGuard, Intent},
};
use meari_native::infrastructure::native_host::NativeDocumentHandle;
use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use winit::{
    event::{ElementState, Ime, WindowEvent},
    keyboard::{Key, ModifiersState, NamedKey},
};
#[path = "internal_probe.rs"]
mod probe;

pub struct Controls {
    document: NativeDocumentHandle,
    state: Shared,
    browse_mode: bool,
    core_addr: Option<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    renderer_label: String,
    preview: Option<DemoPreview>,
    cursor: usize,
    ime: ImeGuard,
    modifiers: ModifiersState,
    committed: u64,
    notice: Option<&'static str>,
    last_url: String,
    last_badge: String,
    last_metadata_epoch: u64,
    last_report_poll: Option<Instant>,
    last_report_verdict_seen: bool,
    force_refresh: bool,
    last_sanitized_json: String,
    controls: Option<humanymous_browser::history::Controls>,
    probe: Option<probe::Probe>,
}
impl Controls {
    pub fn bind(&mut self, state: Shared) {
        self.state = state;
        self.ime = ImeGuard::default();
        self.modifiers = ModifiersState::default();
        self.committed = 0;
        self.notice = None;
        self.last_url.clear();
        self.last_badge.clear();
        self.last_metadata_epoch = 0;
        self.last_report_poll = None;
        self.last_report_verdict_seen = false;
        self.force_refresh = true;
        self.last_sanitized_json.clear();
        self.controls = None;
    }
    pub fn new(
        document: NativeDocumentHandle,
        state: Shared,
        browse_mode: bool,
        browse_cfg: Option<&crate::mode::BrowseConfig>,
    ) -> Self {
        let probe_enabled =
            !browse_mode && std::env::args().any(|a| a == "--native-internal-probe");
        Self {
            document,
            state,
            browse_mode,
            core_addr: browse_cfg.map(|c| c.core_addr),
            admin_addr: browse_cfg.map(|c| c.admin_addr),
            renderer_label: browse_cfg
                .map(|c| c.renderer_label.clone())
                .unwrap_or_default(),
            preview: browse_cfg.map(|c| c.preview.clone()),
            cursor: 0,
            ime: ImeGuard::default(),
            modifiers: ModifiersState::default(),
            committed: 0,
            notice: None,
            last_url: String::new(),
            last_badge: String::new(),
            last_metadata_epoch: 0,
            last_report_poll: None,
            last_report_verdict_seen: false,
            force_refresh: true,
            last_sanitized_json: passive_inspector::serialize_sanitized_posture(
                &passive_inspector::PageObservationInput::default(),
            ),
            controls: None,
            probe: probe_enabled.then(probe::Probe::default),
        }
    }
    pub fn event(&mut self, event: &WindowEvent) -> io::Result<()> {
        match event {
            WindowEvent::ModifiersChanged(modifiers) => self.modifiers = modifiers.state(),
            WindowEvent::Ime(Ime::Preedit(text, _)) => self.ime.preedit(!text.is_empty()),
            WindowEvent::Ime(Ime::Commit(_)) => self.ime.commit(),
            WindowEvent::Ime(Ime::Disabled) | WindowEvent::Focused(false) => {
                self.ime.cancel();
                self.modifiers = ModifiersState::default();
            }
            WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                let vk = match &event.logical_key {
                    Key::Named(NamedKey::Tab) => 0x09,
                    Key::Named(NamedKey::F5) => 0x74,
                    Key::Named(NamedKey::ArrowLeft) => 0x25,
                    Key::Named(NamedKey::ArrowRight) => 0x27,
                    Key::Character(text) if text.len() == 1 => {
                        u32::from(text.as_bytes()[0].to_ascii_uppercase())
                    }
                    _ => 0,
                };
                if let Some(command) = humanymous_browser::tabs::shortcut(
                    vk,
                    self.modifiers.control_key(),
                    self.modifiers.alt_key(),
                    self.modifiers.shift_key(),
                    self.modifiers.meta_key(),
                    event.repeat,
                ) {
                    crate::tab_sessions::enqueue_window(&self.state, command)?;
                    return Ok(());
                }
                if event.logical_key == Key::Named(NamedKey::Enter) {
                    let focused = self
                        .document
                        .try_with(ui_navigation::address_focused)
                        .map_err(io::Error::other)?;
                    if self.ime.enter(focused, event.repeat) {
                        let address = self
                            .document
                            .try_with(ui_navigation::address)
                            .map_err(io::Error::other)?;
                        if let Some(address) = address {
                            self.dispatch(Intent::Open(address))?;
                        }
                    }
                } else {
                    self.ime.ordinary_key();
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn dispatch(&mut self, intent: Intent) -> io::Result<()> {
        let command = match intent {
            Intent::Tab(command) => command,
            Intent::Back => Command::Back,
            Intent::Forward => Command::Forward,
            Intent::Stop => Command::Stop,
            Intent::Home => Command::Home,
            Intent::Reload => Command::Reload,
            Intent::RefreshInspector => {
                if let (Some(core), Some(admin)) = (self.core_addr, self.admin_addr) {
                    self.preview = Some(crate::mode::probe_demo_preview(
                        core,
                        admin,
                        &self.renderer_label,
                    ));
                }
                self.last_report_poll = None;
                self.force_refresh = true;
                return Ok(());
            }
            Intent::CopySanitizedJson => {
                let json = self.last_sanitized_json.clone();
                let copied = self
                    .document
                    .try_with(|doc| ui_navigation::copy_to_clipboard(doc, &json))
                    .map_err(io::Error::other)?;
                let status_msg = if copied {
                    "Copied sanitized JSON (RSRCH-12)"
                } else {
                    "Clipboard unavailable"
                };
                let stamp = self.document.stamp().map_err(io::Error::other)?;
                self.document
                    .try_reproject(&stamp, |doc| {
                        ui_navigation::set_export_status(doc, status_msg).map_err(io::Error::other)
                    })
                    .map_err(io::Error::other)?;
                return Ok(());
            }
            Intent::Open(address) if self.browse_mode => {
                match browse_urls::classify_user_input(&address) {
                    Ok(BrowseTarget::Internal(route)) => Command::Open(route),
                    Ok(BrowseTarget::Web(url)) => Command::OpenUrl(url),
                    Err(err) => {
                        let mut state = self
                            .state
                            .lock()
                            .map_err(|_| io::Error::other("state poisoned"))?;
                        state.browse_notice = Some(format!("Blocked: {err}"));
                        state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                        return Ok(());
                    }
                }
            }
            Intent::Open(address) => match internal_urls::classify(&address) {
                Ok(route) => Command::Open(route),
                Err(_) => {
                    self.state
                        .lock()
                        .map_err(|_| io::Error::other("state poisoned"))?
                        .navigation
                        .notice = Some("Only local newtab and permitted diagnostics are available");
                    return Ok(());
                }
            },
        };
        crate::tab_sessions::enqueue_window(&self.state, command)
    }
    pub fn poll(&mut self) -> io::Result<()> {
        let (cursor, intents) = self
            .document
            .try_with(|doc| ui_navigation::intents_since(doc, self.cursor))
            .map_err(io::Error::other)?;
        if cursor > 4096 {
            return Err(io::Error::other("navigation intent budget exceeded"));
        }
        self.cursor = cursor;
        for intent in intents {
            self.dispatch(intent)?;
        }
        if let Some(probe) = &mut self.probe {
            probe.tick(&self.state)?;
        }
        if self.browse_mode {
            return self.poll_browse();
        }
        let (committed, notice, controls) = {
            let state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("state poisoned"))?;
            let mut controls = state.navigation.controls;
            controls.loading |= state.navigation.transaction.pending().is_some();
            controls.back &= !controls.loading;
            controls.forward &= !controls.loading;
            (
                state.navigation.committed(),
                state
                    .navigation
                    .notice
                    .or(controls.loading.then_some("Loading local page")),
                controls,
            )
        };
        if self.controls != Some(controls) {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::controls(doc, controls).map_err(io::Error::other)?;
                    Ok::<_, io::Error>(())
                })
                .map_err(io::Error::other)?;
            self.controls = Some(controls);
        }
        if let Some((generation, route)) = committed
            && generation != self.committed
        {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::committed(doc, route).map_err(io::Error::other)
                })
                .map_err(io::Error::other)?;
            self.committed = generation;
        }
        if notice != self.notice {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::notice(doc, notice.unwrap_or("LOCAL ONLY"));
                    Ok::<_, io::Error>(())
                })
                .map_err(io::Error::other)?;
            self.notice = notice;
        }
        Ok(())
    }
    fn poll_browse(&mut self) -> io::Result<()> {
        let (
            controls,
            live_url,
            active_target,
            page_title,
            http_status,
            browse_notice,
            epoch,
            probe_count,
            denial_observed,
            devtools_attached,
            mut observation,
            demo_sid,
        ) = {
            let state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("state poisoned"))?;
            let mut controls = state.navigation.controls;
            controls.loading |= state.loading_web;
            let denial = state
                .file_probes
                .iter()
                .any(|p| p.denial_verdict == SandboxDenialVerdict::AccessDenied);
            (
                controls,
                state.live_url.clone(),
                state.active_target.clone(),
                state.page_title.clone(),
                state.last_http_status,
                state.browse_notice.clone(),
                state.metadata_epoch,
                state.file_probes.len(),
                denial,
                state.observer.is_some(),
                state.observation.clone(),
                state.demo_session_id.clone(),
            )
        };
        if self.controls != Some(controls) {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::controls(doc, controls).map_err(io::Error::other)?;
                    Ok::<_, io::Error>(())
                })
                .map_err(io::Error::other)?;
            self.controls = Some(controls);
        }
        if !live_url.is_empty() && live_url != self.last_url {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::committed_url(doc, &live_url).map_err(io::Error::other)
                })
                .map_err(io::Error::other)?;
            self.last_url = live_url.clone();
        }
        let badge = if let Some(msg) = &browse_notice {
            if msg.starts_with("Blocked") {
                "BLOCKED".to_owned()
            } else {
                "LOAD ERROR".to_owned()
            }
        } else if controls.loading {
            "LOADING".to_owned()
        } else {
            match &active_target {
                Some(BrowseTarget::Internal(_)) => "LOCAL ROUTE".to_owned(),
                Some(t) if t.is_loopback_http() => "LOOPBACK".to_owned(),
                Some(BrowseTarget::Web(_)) => "HTTPS".to_owned(),
                None => "CEF SANDBOXED".to_owned(),
            }
        };
        if badge != self.last_badge {
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::notice(doc, &badge);
                    Ok::<_, io::Error>(())
                })
                .map_err(io::Error::other)?;
            self.last_badge = badge;
        }
        let target_url = if live_url.is_empty() {
            active_target
                .as_ref()
                .map_or("humanymous://newtab/", BrowseTarget::url)
        } else {
            live_url.as_str()
        };
        let on_loopback_demo = self
            .core_addr
            .is_some_and(|addr| passive_inspector::url_matches_socket_addr(target_url, addr));
        let periodic_demo_poll = on_loopback_demo
            && !self.last_report_verdict_seen
            && self
                .last_report_poll
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(1500));

        if epoch != self.last_metadata_epoch || self.force_refresh || periodic_demo_poll {
            if observation.url.is_empty() {
                if let Some(target) = &active_target {
                    observation.url = target.url().to_owned();
                    observation.origin = target.origin_label();
                    observation.is_internal = matches!(target, BrowseTarget::Internal(_));
                    observation.is_https = target.url().starts_with("https://");
                    observation.is_loopback_http = target.is_loopback_http();
                } else {
                    observation.url = target_url.to_owned();
                    observation.origin = "humanymous://newtab".to_owned();
                    observation.is_internal = true;
                }
            }
            observation.loading = controls.loading;
            observation.browse_notice = browse_notice;
            observation.page_title = page_title;
            if observation.http_status.is_none() {
                observation.http_status = http_status;
            }
            observation.sandbox_probes = probe_count;
            observation.sandbox_access_denied = denial_observed;
            observation.observer_active = true;
            observation.devtools_process_observer = devtools_attached;

            let demo_core_url = self.preview.as_ref().map_or_else(
                || "http://127.0.0.1:8080".to_owned(),
                |p| p.core_url.clone(),
            );
            let demo_core_reachable = self.preview.as_ref().is_some_and(|p| p.core_reachable);
            let demo_core_status = self
                .preview
                .as_ref()
                .map_or_else(|| "not checked".to_owned(), |p| p.core_status.clone());
            let demo_admin_url = self.preview.as_ref().map_or_else(
                || "http://127.0.0.1:8445".to_owned(),
                |p| p.admin_url.clone(),
            );
            let demo_admin_reachable = self.preview.as_ref().is_some_and(|p| p.admin_reachable);
            let demo_admin_status = self
                .preview
                .as_ref()
                .map_or_else(|| "not checked".to_owned(), |p| p.admin_status.clone());

            observation.server_join = if on_loopback_demo {
                self.last_report_poll = Some(Instant::now());
                let report = demo_sid.as_deref().and_then(|sid| {
                    self.core_addr
                        .and_then(|addr| crate::mode::fetch_demo_session_report(addr, sid))
                });
                let verdict_present = report.as_ref().is_some_and(|r| r.verdict.is_some());
                self.last_report_verdict_seen = verdict_present;
                let default_stage = if demo_sid.is_some() {
                    passive_inspector::LoopbackSessionStage::SessionIssued
                } else {
                    passive_inspector::LoopbackSessionStage::AwaitingSession
                };
                ServerJoinObservation::LoopbackDemo {
                    core_url: demo_core_url,
                    core_status: demo_core_status,
                    admin_url: demo_admin_url,
                    admin_status: demo_admin_status,
                    session_masked: demo_sid.as_deref().map(passive_inspector::mask_session_id),
                    verdict: report.as_ref().and_then(|r| r.verdict.clone()),
                    risk_score: report.as_ref().and_then(|r| r.risk_score),
                    hard_rule_fired: report.as_ref().and_then(|r| r.hard_rule_fired.clone()),
                    policy_version: report.as_ref().and_then(|r| r.policy_version.clone()),
                    client_signals: report.as_ref().map_or(0, |r| r.client_signals),
                    network_signals: report.as_ref().map_or(0, |r| r.network_signals),
                    top_contributors: report
                        .as_ref()
                        .map_or_else(Vec::new, |r| r.top_contributors.clone()),
                    crosschecks: report
                        .as_ref()
                        .map_or_else(Vec::new, |r| r.crosschecks.clone()),
                    layer_coverage: report
                        .as_ref()
                        .map_or_else(Default::default, |r| r.layer_coverage.clone()),
                    session_stage: report.as_ref().map_or(default_stage, |r| r.session_stage),
                }
            } else if observation.headers.humanymous_protocol.is_some()
                || observation.headers.humanymous_verdict.is_some()
                || observation.headers.humanymous_request_id.is_some()
            {
                self.last_report_verdict_seen = false;
                ServerJoinObservation::HeaderReceipt {
                    protocol: observation.headers.humanymous_protocol.clone(),
                    verdict: observation.headers.humanymous_verdict.clone(),
                    request_id: observation.headers.humanymous_request_id.clone(),
                    policy: observation.headers.humanymous_policy.clone(),
                    demo_summary: format!(
                        "Core ({demo_core_url}): {demo_core_status} · Admin ({demo_admin_url}): {demo_admin_status}"
                    ),
                }
            } else {
                self.last_report_verdict_seen = false;
                ServerJoinObservation::NotIntegrated {
                    demo_core_url,
                    demo_core_reachable,
                    demo_core_status,
                    demo_admin_url,
                    demo_admin_reachable,
                    demo_admin_status,
                }
            };

            let vm = passive_inspector::evaluate_passive(&observation);
            self.last_sanitized_json = vm.sanitized_json.clone();
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::update_inspector_view(doc, &vm).map_err(io::Error::other)
                })
                .map_err(io::Error::other)?;
            self.last_metadata_epoch = epoch;
            self.force_refresh = false;
        }
        Ok(())
    }
}
