//! Native address/home/reload intents. Target documents never own these controls.
use crate::child::{SandboxDenialVerdict, Shared};
use humanymous_browser::{
    browse_urls::{self, BrowseTarget},
    internal_urls,
    tabs::Command,
    ui::DemoPreview,
    ui_navigation::{self, ImeGuard, InspectorSnapshot, Intent},
};
use meari_native::infrastructure::native_host::NativeDocumentHandle;
use std::io;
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
    preview: Option<DemoPreview>,
    cursor: usize,
    ime: ImeGuard,
    modifiers: ModifiersState,
    committed: u64,
    notice: Option<&'static str>,
    last_url: String,
    last_badge: String,
    last_metadata_epoch: u64,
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
        self.controls = None;
    }
    pub fn new(
        document: NativeDocumentHandle,
        state: Shared,
        browse_mode: bool,
        preview: Option<DemoPreview>,
    ) -> Self {
        let probe_enabled =
            !browse_mode && std::env::args().any(|a| a == "--native-internal-probe");
        Self {
            document,
            state,
            browse_mode,
            preview,
            cursor: 0,
            ime: ImeGuard::default(),
            modifiers: ModifiersState::default(),
            committed: 0,
            notice: None,
            last_url: String::new(),
            last_badge: String::new(),
            last_metadata_epoch: 0,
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
        if epoch != self.last_metadata_epoch {
            let target_url = if live_url.is_empty() {
                active_target
                    .as_ref()
                    .map_or("humanymous://newtab/", BrowseTarget::url)
            } else {
                live_url.as_str()
            };
            let status_text = http_status
                .map(|code| format!("HTTP {code}"))
                .unwrap_or_else(|| {
                    if controls.loading {
                        "loading".to_owned()
                    } else {
                        "committed".to_owned()
                    }
                });
            let engine_summary = if let Some(msg) = &browse_notice {
                format!("{msg} · Active URL: {target_url}")
            } else if page_title.is_empty() {
                format!("URL: {target_url} ({status_text})")
            } else {
                format!("{page_title} · {target_url} ({status_text})")
            };
            let sandbox_summary = if denial_observed {
                format!(
                    "Sandbox: no_sandbox=0; renderer file probe ACCESS_DENIED ({probe_count} probe(s))."
                )
            } else {
                format!("Sandbox: no_sandbox=0; renderer file probes observed: {probe_count}.")
            };
            let demo_suffix = match &self.preview {
                Some(p) if p.core_reachable || p.admin_reachable => format!(
                    "Loopback demo connected · Core ({}): {} · AdminPlane ({}): {}",
                    p.core_url, p.core_status, p.admin_url, p.admin_status
                ),
                Some(p) => format!("Loopback demo offline ({} / {}).", p.core_url, p.admin_url),
                None => "Loopback demo offline.".to_owned(),
            };
            let (exposure_summary, server_summary) = match &active_target {
                Some(BrowseTarget::Internal(route)) => (
                    format!(
                        "Internal read-only page ({}). Zero external network subresources allowed.",
                        route.url()
                    ),
                    format!("not_integrated (local route) · {demo_suffix}"),
                ),
                Some(t) => (
                    format!(
                        "Untrusted site origin: {}. Zero filesystem, download, or native IPC privilege.",
                        t.origin_label()
                    ),
                    format!(
                        "not_integrated (no verified server receipt for {}) · {demo_suffix}",
                        t.origin_label()
                    ),
                ),
                None => (
                    "No active page exposure receipt.".to_owned(),
                    format!("not_integrated · {demo_suffix}"),
                ),
            };
            let stamp = self.document.stamp().map_err(io::Error::other)?;
            self.document
                .try_reproject(&stamp, |doc| {
                    ui_navigation::update_inspector(
                        doc,
                        &InspectorSnapshot {
                            engine: &engine_summary,
                            sandbox: &sandbox_summary,
                            exposure: &exposure_summary,
                            server: &server_summary,
                        },
                    )
                    .map_err(io::Error::other)
                })
                .map_err(io::Error::other)?;
            self.last_metadata_epoch = epoch;
        }
        Ok(())
    }
}
