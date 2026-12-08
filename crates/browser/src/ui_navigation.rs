//! Native chrome intents and receipt projection, separate from CEF page authority.
use meari::domain::{Node, NodeKind, Value};
use meari_native::infrastructure::document::InteractiveDocument;

/// User request; the native adapter must classify it before CEF task creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Window-level tab or address command, guarded by the native host.
    Tab(crate::tabs::Command),
    /// Traverse the actual engine history to its previous entry.
    Back,
    /// Traverse the actual engine history to its next entry.
    Forward,
    /// Cancel loading and pending verification.
    Stop,
    /// Open the explicitly edited address.
    Open(String),
    /// Return the current real tab to the owner landing page.
    Home,
    /// Reload the current committed typed route.
    Reload,
    /// Manually re-probe Inspector and loopback demo server receipt state.
    RefreshInspector,
    /// Copy the current `RSRCH-12` sanitized posture JSON to the native clipboard.
    CopySanitizedJson,
}

fn path(doc: &InteractiveDocument, id: &str) -> Option<String> {
    let node = doc.renderer.document.get_element_by_id(id)?;
    doc.renderer
        .document
        .get_node(node)?
        .attr("data-bridge-path".into())
        .map(str::to_owned)
}
/// Current edited address; no synthetic navigation side effect.
pub fn address(doc: &InteractiveDocument) -> Option<String> {
    let path = path(doc, "address")?;
    if let Some(value) = doc.input_values.get(&path) {
        return Some(value.clone());
    }
    let id = doc.renderer.document.get_element_by_id("address")?;
    doc.renderer
        .document
        .get_node(id)?
        .attr("value".into())
        .map(str::to_owned)
}
/// Whether the actual native address input owns focus.
pub fn address_focused(doc: &InteractiveDocument) -> bool {
    doc.renderer
        .document
        .get_element_by_id("address")
        .is_some_and(|id| doc.renderer.document.get_focussed_node_id() == Some(id))
}
/// Read only exact local control requests. No target page path can issue them.
pub fn intents_since(doc: &InteractiveDocument, after: usize) -> (usize, Vec<Intent>) {
    let go = path(doc, "nav-go");
    let home = path(doc, "nav-home");
    let reload = path(doc, "nav-reload");
    let back = path(doc, "nav-back");
    let forward = path(doc, "nav-forward");
    let stop = path(doc, "nav-stop");
    let refresh_insp = path(doc, "inspector-refresh");
    let copy_json = path(doc, "inspector-copy-json");
    let tabs = crate::tabs_ui::commands(doc);
    let intents = doc
        .activation_requests
        .iter()
        .skip(after)
        .take(16)
        .filter_map(|request| {
            if let Some((_, command)) = tabs.iter().find(|(path, _)| path == request) {
                Some(Intent::Tab(command.clone()))
            } else if Some(request) == back.as_ref() {
                Some(Intent::Back)
            } else if Some(request) == forward.as_ref() {
                Some(Intent::Forward)
            } else if Some(request) == stop.as_ref() {
                Some(Intent::Stop)
            } else if Some(request) == go.as_ref() {
                address(doc).map(Intent::Open)
            } else if Some(request) == home.as_ref() {
                Some(Intent::Home)
            } else if Some(request) == reload.as_ref() {
                Some(Intent::Reload)
            } else if Some(request) == refresh_insp.as_ref() {
                Some(Intent::RefreshInspector)
            } else if Some(request) == copy_json.as_ref() {
                Some(Intent::CopySanitizedJson)
            } else {
                None
            }
        })
        .collect();
    (doc.activation_requests.len(), intents)
}
pub(crate) fn text(doc: &mut InteractiveDocument, id: &str, value: &str) {
    fn source(node: &mut Node, id: &str, value: &str) {
        if let NodeKind::Element {
            attributes,
            children,
            ..
        } = &mut node.kind
        {
            if attributes
                .iter()
                .any(|a| a.name == "id" && a.value == Value::String(id.into()))
            {
                if let Some(Node {
                    kind: NodeKind::Text(current),
                    ..
                }) = children.first_mut()
                {
                    *current = Value::String(value.into());
                }
            } else {
                for child in children {
                    source(child, id, value);
                }
            }
        }
    }
    source(&mut doc.source.root, id, value);
    if let Some(node) = doc.renderer.document.get_element_by_id(id)
        && let Some(child) = doc
            .renderer
            .document
            .get_node(node)
            .and_then(|n| n.children.first().copied())
    {
        doc.renderer.document.mutate().set_node_text(child, value);
    }
}
/// Apply an actual main-frame commit receipt, not a merely accepted request.
pub fn committed(
    doc: &mut InteractiveDocument,
    route: crate::internal_urls::Route,
) -> Result<(), String> {
    committed_url(doc, route.url())
}
/// Apply a sanitized live URL update emitted by the attached browser engine.
pub fn committed_url(doc: &mut InteractiveDocument, url: &str) -> Result<(), String> {
    let address = path(doc, "address").ok_or("native address missing")?;
    doc.set_input_value(&address, url)?;
    Ok(())
}
/// Live inspector text projection owned by the host shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorSnapshot<'a> {
    /// Engine telemetry and loaded-document summary.
    pub engine: &'a str,
    /// Sandbox summary line.
    pub sandbox: &'a str,
    /// Page-exposure isolation summary.
    pub exposure: &'a str,
    /// Server receipt / `not_integrated` / loopback demo status summary.
    pub server: &'a str,
}
/// Update the unified Inspector summaries and commit through retained scene projection.
pub fn update_inspector(
    doc: &mut InteractiveDocument,
    snapshot: &InspectorSnapshot<'_>,
) -> Result<(), String> {
    for (id, value) in [
        ("inspector-engine-summary", snapshot.engine),
        ("inspector-engine-sandbox", snapshot.sandbox),
        ("inspector-exposure-summary", snapshot.exposure),
        ("inspector-server-summary", snapshot.server),
    ] {
        text(doc, id, value);
        attribute(doc, id, "aria-label", Some(value));
    }
    crate::scene_projection::commit(doc)
}
/// Present a bounded application notice; the caller supplies a fixed safe message.
pub fn notice(doc: &mut InteractiveDocument, message: &str) {
    if message.len() <= 160 {
        text(doc, "navigation-status", message);
    }
}

/// Project engine availability to real disabled attributes and accessibility state.
pub fn controls(
    doc: &mut InteractiveDocument,
    state: crate::history::Controls,
) -> Result<(), String> {
    fn source(node: &mut Node, id: &str, enabled: bool) {
        if let NodeKind::Element {
            attributes,
            children,
            ..
        } = &mut node.kind
        {
            if attributes
                .iter()
                .any(|a| a.name == "id" && a.value == Value::String(id.into()))
            {
                attributes.retain(|a| a.name != "disabled" && a.name != "aria-disabled");
                attributes.push(meari::domain::Attribute {
                    name: "aria-disabled".into(),
                    value: Value::String((!enabled).to_string()),
                });
                if !enabled {
                    attributes.push(meari::domain::Attribute {
                        name: "disabled".into(),
                        value: Value::Bool(true),
                    });
                }
            } else {
                for child in children {
                    source(child, id, enabled);
                }
            }
        }
    }
    for (id, enabled) in [
        ("nav-back", state.back),
        ("nav-forward", state.forward),
        ("nav-stop", state.loading),
        ("nav-reload", !state.loading),
    ] {
        source(&mut doc.source.root, id, enabled);
        if let Some(node) = doc.renderer.document.get_element_by_id(id) {
            let mut mutation = doc.renderer.document.mutate();
            let name = html5ever::QualName::new(None, "".into(), "disabled".into());
            if enabled {
                mutation.clear_attribute(node, name);
            } else {
                mutation.set_attribute(node, name, "");
            }
            mutation.set_attribute(
                node,
                html5ever::QualName::new(None, "".into(), "aria-disabled".into()),
                if enabled { "false" } else { "true" },
            );
        }
    }
    crate::scene_projection::commit(doc)
}
fn update_row(
    doc: &mut InteractiveDocument,
    pill_id: &str,
    text_id: &str,
    row: &crate::passive_inspector::InspectorRow,
) {
    text(doc, pill_id, &row.badge);
    attribute(doc, pill_id, "aria-label", Some(&row.badge));
    attribute(doc, pill_id, "className", Some(row.tone.class_name()));
    attribute(doc, pill_id, "class", Some(row.tone.class_name()));
    text(doc, text_id, &row.detail);
    attribute(doc, text_id, "aria-label", Some(&row.detail));
}
fn update_text_field(doc: &mut InteractiveDocument, id: &str, value: &str) {
    text(doc, id, value);
    attribute(doc, id, "aria-label", Some(value));
}

/// Copy sanitized text to the native shell clipboard without telemetry logging (`RSRCH-12`).
pub fn copy_to_clipboard(doc: &InteractiveDocument, text: &str) -> bool {
    doc.renderer
        .document
        .shell_provider
        .set_clipboard_text(text.to_owned())
        .is_ok()
}

/// Update the Inspector export status line and commit retained scene projection.
pub fn set_export_status(doc: &mut InteractiveDocument, message: &str) -> Result<(), String> {
    update_text_field(doc, "insp-export-status", message);
    crate::scene_projection::commit(doc)
}

/// Project the complete structured 3-plane Inspector view model into the retained Meari DOM.
pub fn update_inspector_view(
    doc: &mut InteractiveDocument,
    vm: &crate::passive_inspector::InspectorViewModel,
) -> Result<(), String> {
    update_text_field(doc, "inspector-engine-summary", &vm.engine_summary);
    update_row(doc, "insp-tls-pill", "insp-tls-text", &vm.tls_row);
    for (idx, row) in vm.header_rows.iter().enumerate() {
        let pill_id = format!("insp-hdr-{idx}-pill");
        let text_id = format!("insp-hdr-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    update_row(doc, "insp-ch-pill", "insp-ch-text", &vm.ch_row);
    update_row(doc, "insp-vary-pill", "insp-vary-text", &vm.vary_row);
    update_row(doc, "insp-perm-pill", "insp-perm-text", &vm.permissions_row);
    update_row(doc, "insp-corp-pill", "insp-corp-text", &vm.corp_row);
    update_row(
        doc,
        "insp-edge-pill",
        "insp-edge-text",
        &vm.edge_headers_row,
    );
    update_row(
        doc,
        "insp-cookies-pill",
        "insp-cookies-text",
        &vm.cookies_row,
    );
    update_text_field(doc, "insp-timeline-summary", &vm.timeline_summary);
    for (idx, row) in vm.timeline_rows.iter().enumerate() {
        let pill_id = format!("insp-tl-{idx}-pill");
        let text_id = format!("insp-tl-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    update_text_field(doc, "insp-audit-text", &vm.audit_detail);
    update_text_field(doc, "inspector-engine-sandbox", &vm.sandbox_detail);
    update_text_field(doc, "insp-observer-disclosure", &vm.observer_disclosure);
    update_text_field(doc, "insp-wire-limit", &vm.wire_limit_note);

    update_row(
        doc,
        "insp-prot-pill",
        "inspector-exposure-summary",
        &vm.protection_row,
    );
    for (idx, row) in vm.pillar_rows.iter().enumerate() {
        let pill_id = format!("insp-pil-{idx}-pill");
        let text_id = format!("insp-pil-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    for (idx, row) in vm.finding_rows.iter().enumerate() {
        let pill_id = format!("insp-find-{idx}-pill");
        let text_id = format!("insp-find-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    update_text_field(doc, "insp-surface-text", &vm.surface_note);
    update_text_field(doc, "insp-next-summary", &vm.next_step_summary);
    update_text_field(doc, "insp-next-cmd-1", &vm.next_step_cmd_1);
    update_text_field(doc, "insp-next-cmd-2", &vm.next_step_cmd_2);

    update_row(
        doc,
        "insp-srv-pill",
        "inspector-server-summary",
        &vm.server_status_row,
    );
    update_text_field(doc, "insp-srv-verdict", &vm.verdict_detail);
    update_text_field(doc, "insp-srv-signals", &vm.signals_detail);
    update_text_field(doc, "insp-srv-stage", &vm.session_stage_detail);
    update_text_field(doc, "insp-srv-demo", &vm.demo_detail);
    for (idx, row) in vm.layer_rows.iter().enumerate() {
        let pill_id = format!("insp-layer-{idx}-pill");
        let text_id = format!("insp-layer-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    for (idx, row) in vm.contributor_rows.iter().enumerate() {
        let pill_id = format!("insp-contrib-{idx}-pill");
        let text_id = format!("insp-contrib-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    for (idx, row) in vm.crosscheck_rows.iter().enumerate() {
        let pill_id = format!("insp-xcheck-{idx}-pill");
        let text_id = format!("insp-xcheck-{idx}-text");
        update_row(doc, &pill_id, &text_id, row);
    }
    update_text_field(doc, "inspector-server-note", &vm.server_boundary_note);

    crate::scene_projection::commit(doc)
}

/// Mutate one fixed shell attribute in both source and rendered scene.
pub(crate) fn attribute(doc: &mut InteractiveDocument, id: &str, name: &str, value: Option<&str>) {
    fn source(node: &mut Node, id: &str, name: &str, value: Option<&str>) {
        if let NodeKind::Element {
            attributes,
            children,
            ..
        } = &mut node.kind
        {
            if attributes
                .iter()
                .any(|a| a.name == "id" && a.value == Value::String(id.into()))
            {
                attributes.retain(|a| a.name != name);
                if let Some(value) = value {
                    attributes.push(meari::domain::Attribute {
                        name: name.into(),
                        value: if name == "disabled" {
                            Value::Bool(true)
                        } else {
                            Value::String(value.into())
                        },
                    });
                }
            } else {
                for child in children {
                    source(child, id, name, value);
                }
            }
        }
    }
    source(&mut doc.source.root, id, name, value);
    if let Some(node) = doc.renderer.document.get_element_by_id(id) {
        let mut mutation = doc.renderer.document.mutate();
        let name = html5ever::QualName::new(None, "".into(), name.into());
        if let Some(value) = value {
            mutation.set_attribute(node, name, value);
        } else {
            mutation.clear_attribute(node, name);
        }
    }
}

/// Whether new activation requests exist after `after`.
pub fn has_intents_since(doc: &InteractiveDocument, after: usize) -> bool {
    !intents_since(doc, after).1.is_empty()
}

/// Pure composition guard; retained here as a compatible public re-export.
pub use crate::input::ImeGuard;

/// Per-tab standalone preview state (no attached CEF engine).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandaloneTab {
    /// Session-local tab identity.
    pub id: crate::tabs::Id,
    /// Displayed tab label.
    pub title: &'static str,
    /// Edited or classified address string for this tab.
    pub address: String,
    /// Last classified local route, if valid.
    pub route: Option<crate::internal_urls::Route>,
    /// Honest standalone status note for this tab.
    pub notice: String,
}

/// Result of applying standalone shell intents to a native document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct StandaloneOutcome {
    /// True when at least one shell intent was processed.
    pub handled: bool,
    /// True when closing the final open tab should close the host window.
    pub close_window: bool,
}

/// Stateful standalone browser shell controller for `+`, switch, close, and address submit.
pub struct StandaloneShell {
    tabs: crate::tabs::Tabs,
    entries: std::collections::BTreeMap<crate::tabs::Id, StandaloneTab>,
    cursor: usize,
}

impl StandaloneShell {
    /// Construct initial single-tab state matching the initial standalone preview document.
    pub fn new(preview: Option<&crate::ui::DemoPreview>) -> Self {
        let demo_live = preview.is_some_and(|p| p.core_reachable || p.admin_reachable);
        let initial_address = if let Some(p) = preview.filter(|p| p.core_reachable) {
            format!("{}/demo", p.core_url)
        } else {
            "about:blank".to_owned()
        };
        let initial_notice = if demo_live {
            "Demo listener connected — tabs and local route classification active (no CEF target surface attached).".to_owned()
        } else {
            "Standalone shell active — use +, tab switch/close, or enter a local route (humanymous://newtab/ or chrome://version/).".to_owned()
        };
        let mut entries = std::collections::BTreeMap::new();
        entries.insert(
            0,
            StandaloneTab {
                id: 0,
                title: "New tab",
                address: initial_address,
                route: None,
                notice: initial_notice,
            },
        );
        Self {
            tabs: crate::tabs::Tabs::default(),
            entries,
            cursor: 0,
        }
    }

    /// Current activation cursor consumed from `InteractiveDocument`.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Open tab identities in display order.
    pub fn open_ids(&self) -> Vec<crate::tabs::Id> {
        self.tabs.open_ids()
    }

    /// Currently active tab identity, if any tab remains open.
    pub fn active_id(&self) -> Option<crate::tabs::Id> {
        self.tabs.active()
    }

    /// Currently active tab snapshot.
    pub fn active_tab(&self) -> Option<&StandaloneTab> {
        self.tabs.active().and_then(|id| self.entries.get(&id))
    }

    /// Project open tabs into `tabs_ui::View` items.
    pub fn views(&self) -> Vec<crate::tabs_ui::View> {
        let active = self.tabs.active();
        self.tabs
            .open_ids()
            .into_iter()
            .map(|id| crate::tabs_ui::View {
                id,
                title: self
                    .entries
                    .get(&id)
                    .map_or("New tab", |tab| tab.title)
                    .to_owned(),
                selected: active == Some(id),
            })
            .collect()
    }

    fn stage_route(&mut self, route: crate::internal_urls::Route) -> Option<(String, String)> {
        let active = self.tabs.active()?;
        let tab = self.entries.get_mut(&active)?;
        tab.route = Some(route);
        tab.title = route.title();
        tab.address = route.url().to_owned();
        tab.notice = format!(
            "Staged local route {} (standalone preview — no CEF target surface attached).",
            route.url()
        );
        Some((tab.address.clone(), tab.notice.clone()))
    }

    /// Drain pending document intents plus `extra` keyboard/submit intents and update the DOM.
    pub fn apply_document(
        &mut self,
        doc: &mut InteractiveDocument,
        extra: &[Intent],
    ) -> Result<StandaloneOutcome, String> {
        let (next_cursor, mut intents) = intents_since(doc, self.cursor);
        self.cursor = next_cursor;
        intents.extend(extra.iter().cloned());
        if intents.is_empty() {
            return Ok(StandaloneOutcome::default());
        }
        if let Some(active) = self.tabs.active()
            && let Some(current_addr) = address(doc)
            && let Some(tab) = self.entries.get_mut(&active)
        {
            tab.address = current_addr;
        }
        let mut tabs_changed = false;
        let mut address_sync: Option<String> = None;
        let mut notice_sync: Option<String> = None;
        let mut focus_address = false;
        let mut close_window = false;
        let mut handled = false;
        for intent in intents {
            match intent {
                Intent::Tab(crate::tabs::Command::New) => {
                    handled = true;
                    match self.tabs.create() {
                        Ok(id) => {
                            let notice = "Opened standalone tab (no CEF target surface attached)."
                                .to_owned();
                            self.entries.insert(
                                id,
                                StandaloneTab {
                                    id,
                                    title: "New tab",
                                    address: crate::internal_urls::NEW_TAB_URL.to_owned(),
                                    route: Some(crate::internal_urls::Route::NewTab),
                                    notice: notice.clone(),
                                },
                            );
                            tabs_changed = true;
                            address_sync = Some(crate::internal_urls::NEW_TAB_URL.to_owned());
                            notice_sync = Some(notice);
                            focus_address = true;
                        }
                        Err(err) => {
                            let notice = format!("Cannot open tab: {err}.");
                            if let Some(tab) =
                                self.tabs.active().and_then(|id| self.entries.get_mut(&id))
                            {
                                tab.notice = notice.clone();
                            }
                            notice_sync = Some(notice);
                        }
                    }
                }
                Intent::Tab(crate::tabs::Command::Select(id)) => {
                    handled = true;
                    if self.tabs.select(id) {
                        tabs_changed = true;
                        if let Some(tab) = self.entries.get(&id) {
                            address_sync = Some(tab.address.clone());
                            notice_sync = Some(tab.notice.clone());
                        }
                    }
                }
                Intent::Tab(crate::tabs::Command::Cycle(reverse)) => {
                    handled = true;
                    let before = self.tabs.active();
                    self.tabs.cycle(reverse);
                    if self.tabs.active() != before {
                        tabs_changed = true;
                        if let Some(tab) = self.active_tab() {
                            address_sync = Some(tab.address.clone());
                            notice_sync = Some(tab.notice.clone());
                        }
                    }
                }
                Intent::Tab(crate::tabs::Command::Close | crate::tabs::Command::CloseId(_)) => {
                    handled = true;
                    let target = match intent {
                        Intent::Tab(crate::tabs::Command::CloseId(id)) => Some(id),
                        _ => self.tabs.active(),
                    };
                    if let Some(id) = target
                        && self.tabs.close(id)
                    {
                        self.tabs.acknowledge_closed(id);
                        self.entries.remove(&id);
                        tabs_changed = true;
                        if let Some(tab) = self.active_tab() {
                            address_sync = Some(tab.address.clone());
                            notice_sync = Some(tab.notice.clone());
                        } else {
                            close_window = true;
                        }
                    }
                }
                Intent::Tab(crate::tabs::Command::Address) => {
                    handled = true;
                    focus_address = true;
                }
                Intent::Home | Intent::Tab(crate::tabs::Command::Home) => {
                    handled = true;
                    if let Some((addr, notice)) =
                        self.stage_route(crate::internal_urls::Route::NewTab)
                    {
                        tabs_changed = true;
                        address_sync = Some(addr);
                        notice_sync = Some(notice);
                    }
                }
                Intent::Open(raw) => {
                    handled = true;
                    match crate::internal_urls::classify(raw.trim()) {
                        Ok(route) => {
                            if let Some((addr, notice)) = self.stage_route(route) {
                                tabs_changed = true;
                                address_sync = Some(addr);
                                notice_sync = Some(notice);
                            }
                        }
                        Err(err) => {
                            if let Some(active) = self.tabs.active()
                                && let Some(tab) = self.entries.get_mut(&active)
                            {
                                tab.address = raw;
                                tab.notice =
                                    format!("Navigation blocked in standalone preview: {err}.");
                                notice_sync = Some(tab.notice.clone());
                            }
                        }
                    }
                }
                Intent::Tab(crate::tabs::Command::Open(route)) => {
                    handled = true;
                    if let Some((addr, notice)) = self.stage_route(route) {
                        tabs_changed = true;
                        address_sync = Some(addr);
                        notice_sync = Some(notice);
                    }
                }
                Intent::CopySanitizedJson => {
                    handled = true;
                    let mut obs = crate::passive_inspector::PageObservationInput::default();
                    let route_url = self
                        .active_tab()
                        .and_then(|t| t.route)
                        .map_or(crate::internal_urls::NEW_TAB_URL, |r| r.url());
                    obs.reset_for_navigation(route_url, "humanymous://newtab", true, false, false);
                    let json = crate::passive_inspector::serialize_sanitized_posture(&obs);
                    let copied = copy_to_clipboard(doc, &json);
                    let status_msg = if copied {
                        "Copied sanitized JSON (RSRCH-12)"
                    } else {
                        "Clipboard unavailable in standalone test host"
                    };
                    set_export_status(doc, status_msg)?;
                }
                Intent::Back
                | Intent::Forward
                | Intent::Stop
                | Intent::Reload
                | Intent::RefreshInspector
                | Intent::Tab(
                    crate::tabs::Command::Back
                    | crate::tabs::Command::Forward
                    | crate::tabs::Command::Stop
                    | crate::tabs::Command::Reload
                    | crate::tabs::Command::OpenUrl(_),
                ) => {}
            }
        }
        if let Some(note) = &notice_sync {
            text(doc, "standalone-route-note", note);
        }
        if tabs_changed {
            let views = self.views();
            crate::tabs_ui::project(doc, &views)?;
        } else if notice_sync.is_some() {
            crate::scene_projection::commit(doc)?;
        }
        if let Some(addr) = &address_sync
            && let Some(addr_path) = path(doc, "address")
        {
            doc.set_input_value(&addr_path, addr)?;
        }
        if focus_address && let Some(addr_path) = path(doc, "address") {
            doc.focus_path(&addr_path)?;
        }
        Ok(StandaloneOutcome {
            handled,
            close_window,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_controls_project_disabled_state_and_native_actions() {
        let mut doc = InteractiveDocument::new(
            crate::ui::component_with_window_controls(true),
            crate::ui::management_styles(),
            meari_native::domain::Viewport {
                width: 1100,
                height: 720,
                dark: true,
            },
        )
        .unwrap();
        let input = doc.renderer.document.get_element_by_id("address").unwrap();
        let input_path = path(&doc, "address").unwrap();
        doc.set_input_value(&input_path, "chrome://gpu/").unwrap();
        doc.focus_path(&input_path).unwrap();
        controls(
            &mut doc,
            crate::history::Controls {
                back: true,
                forward: false,
                loading: false,
            },
        )
        .unwrap();
        assert_eq!(
            doc.renderer.document.get_element_by_id("address"),
            Some(input)
        );
        assert_eq!(doc.renderer.document.get_focussed_node_id(), Some(input));
        assert_eq!(address(&doc).as_deref(), Some("chrome://gpu/"));
        assert_eq!(
            doc.component_state().unwrap().values["browserReady"],
            meari::domain::component_state::StateValue::Bool(false)
        );
        for (id, disabled) in [
            ("nav-back", false),
            ("nav-forward", true),
            ("nav-stop", true),
            ("nav-reload", false),
        ] {
            let node = doc.renderer.document.get_element_by_id(id).unwrap();
            assert_eq!(
                doc.renderer
                    .document
                    .get_node(node)
                    .unwrap()
                    .attr("disabled".into())
                    .is_some(),
                disabled
            );
        }
        let back = doc.renderer.document.get_element_by_id("nav-back").unwrap();
        let forward = doc
            .renderer
            .document
            .get_element_by_id("nav-forward")
            .unwrap();
        assert!(
            meari_native::infrastructure::accessibility::act(
                &mut doc,
                &accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: accesskit::NodeId(forward.as_u64()),
                    data: None,
                }
            )
            .is_err()
        );
        meari_native::infrastructure::accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(back.as_u64()),
                data: None,
            },
        )
        .unwrap();
        let (cursor, intents) = intents_since(&doc, 0);
        assert_eq!(intents, vec![Intent::Back]);
        controls(
            &mut doc,
            crate::history::Controls {
                loading: true,
                ..Default::default()
            },
        )
        .unwrap();
        let stop = doc.renderer.document.get_element_by_id("nav-stop").unwrap();
        meari_native::infrastructure::accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(stop.as_u64()),
                data: None,
            },
        )
        .unwrap();
        assert_eq!(intents_since(&doc, cursor).1, vec![Intent::Stop]);
    }
    #[test]
    fn go_and_commit_are_distinct_real_document_operations() {
        let mut doc = InteractiveDocument::new(
            crate::ui::component_with_window_controls(true),
            crate::ui::management_styles(),
            meari_native::domain::Viewport {
                width: 1100,
                height: 720,
                dark: true,
            },
        )
        .unwrap();
        let go = doc.renderer.document.get_element_by_id("nav-go").unwrap();
        meari_native::infrastructure::accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(go.as_u64()),
                data: None,
            },
        )
        .unwrap();
        let (cursor, intents) = intents_since(&doc, 0);
        assert_eq!(intents.len(), 1);
        assert!(matches!(intents[0], Intent::Open(_)));
        assert!(intents_since(&doc, cursor).1.is_empty());
        committed(
            &mut doc,
            crate::internal_urls::Route::Internal(crate::internal_urls::InternalPage::Gpu),
        )
        .unwrap();
        assert_eq!(address(&doc).as_deref(), Some("chrome://gpu/"));
        assert!(doc.file_requests.is_empty());
        assert!(doc.callback_scope().is_none());
    }

    #[test]
    fn standalone_shell_supports_new_tab_switch_close_and_address_submit() {
        let mut doc = crate::ui::document(1280, 800).unwrap();
        let mut shell = StandaloneShell::new(None);
        assert_eq!(shell.open_ids(), vec![0]);
        assert_eq!(shell.active_id(), Some(0));

        let click = |doc: &mut InteractiveDocument, id: &str| {
            let node = doc.renderer.document.get_element_by_id(id).unwrap();
            meari_native::infrastructure::accessibility::act(
                doc,
                &accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: accesskit::NodeId(node.as_u64()),
                    data: None,
                },
            )
            .unwrap();
        };

        // 1. Standalone `+` creates tab 1, switches to it, sets address and focuses it.
        click(&mut doc, "tab-new");
        let outcome = shell.apply_document(&mut doc, &[]).unwrap();
        assert!(outcome.handled && !outcome.close_window);
        assert_eq!(shell.open_ids(), vec![0, 1]);
        assert_eq!(shell.active_id(), Some(1));
        assert_eq!(
            address(&doc).as_deref(),
            Some(crate::internal_urls::NEW_TAB_URL)
        );
        assert!(address_focused(&doc));
        let close1 = doc
            .renderer
            .document
            .get_element_by_id("tab-close-1")
            .unwrap();
        let close1_size = doc
            .renderer
            .document
            .get_node(close1)
            .unwrap()
            .final_layout()
            .size;
        assert!(close1_size.width >= 28.0 && close1_size.height >= 28.0);

        // 2. Address bar edit + Go updates tab title, address, and route note without faking browserReady.
        let addr_node = doc.renderer.document.get_element_by_id("address").unwrap();
        meari_native::infrastructure::accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::SetValue,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(addr_node.as_u64()),
                data: Some(accesskit::ActionData::Value("chrome://version".into())),
            },
        )
        .unwrap();
        click(&mut doc, "nav-go");
        shell.apply_document(&mut doc, &[]).unwrap();
        assert_eq!(address(&doc).as_deref(), Some("chrome://version/"));
        assert_eq!(shell.active_tab().unwrap().title, "Version");
        let note = doc
            .renderer
            .document
            .get_element_by_id("standalone-route-note")
            .unwrap();
        assert!(
            doc.renderer
                .document
                .get_node(note)
                .unwrap()
                .text_content()
                .contains("chrome://version/")
        );
        assert_eq!(
            doc.component_state().unwrap().values["browserReady"],
            meari::domain::component_state::StateValue::Bool(false)
        );

        // 3. External/non-admitted address is honestly blocked while preserving draft text.
        meari_native::infrastructure::accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::SetValue,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(addr_node.as_u64()),
                data: Some(accesskit::ActionData::Value("https://example.com".into())),
            },
        )
        .unwrap();
        click(&mut doc, "nav-go");
        shell.apply_document(&mut doc, &[]).unwrap();
        assert!(
            doc.renderer
                .document
                .get_node(note)
                .unwrap()
                .text_content()
                .contains("Navigation blocked")
        );

        // 4. Switching tabs preserves per-tab address state.
        click(&mut doc, "tab-select-0");
        shell.apply_document(&mut doc, &[]).unwrap();
        assert_eq!(shell.active_id(), Some(0));
        assert_eq!(address(&doc).as_deref(), Some("about:blank"));

        click(&mut doc, "tab-select-1");
        shell.apply_document(&mut doc, &[]).unwrap();
        assert_eq!(shell.active_id(), Some(1));
        assert_eq!(address(&doc).as_deref(), Some("https://example.com"));

        // 5. Home returns tab 1 to NEW_TAB_URL.
        click(&mut doc, "nav-home");
        shell.apply_document(&mut doc, &[]).unwrap();
        assert_eq!(
            address(&doc).as_deref(),
            Some(crate::internal_urls::NEW_TAB_URL)
        );
        assert_eq!(shell.active_tab().unwrap().title, "New tab");

        // 6. Closing tab 1 returns to tab 0; closing tab 0 requests window close.
        click(&mut doc, "tab-close-1");
        let outcome = shell.apply_document(&mut doc, &[]).unwrap();
        assert!(!outcome.close_window);
        assert_eq!(shell.open_ids(), vec![0]);
        assert_eq!(shell.active_id(), Some(0));

        click(&mut doc, "tab-close-0");
        let outcome = shell.apply_document(&mut doc, &[]).unwrap();
        assert!(outcome.close_window);
        assert!(shell.open_ids().is_empty());
    }

    #[test]
    fn cef_browse_shell_updates_url_and_inspector_while_preserving_unified_dock() {
        let mut doc = crate::ui::document_for_cef_browse(1280, 800, None).unwrap();
        assert_eq!(
            address(&doc).as_deref(),
            Some(crate::internal_urls::NEW_TAB_URL)
        );
        committed_url(&mut doc, "https://example.org/").unwrap();
        assert_eq!(address(&doc).as_deref(), Some("https://example.org/"));

        update_inspector(
            &mut doc,
            &InspectorSnapshot {
                engine: "Loaded https://example.org/ (HTTP 200)",
                sandbox: "no_sandbox=0; renderer file probe ACCESS_DENIED",
                exposure: "External site has zero native/filesystem access.",
                server: "not_integrated (https://example.org)",
            },
        )
        .unwrap();

        let server_node = doc
            .renderer
            .document
            .get_element_by_id("inspector-server-summary")
            .unwrap();
        let dom = doc.renderer.document.get_node(server_node).unwrap();
        assert_eq!(dom.text_content(), "not_integrated (https://example.org)");
        assert_eq!(
            dom.attr("aria-label".into()),
            Some("not_integrated (https://example.org)")
        );

        let mut obs = crate::passive_inspector::PageObservationInput::default();
        obs.reset_for_navigation(
            "https://example.org/",
            "https://example.org",
            false,
            true,
            false,
        );
        obs.http_status = Some(200);
        obs.headers.hsts = Some("max-age=31536000".to_owned());
        obs.record_subresource("https://challenges.cloudflare.com/turnstile/v0/api.js");
        let vm = crate::passive_inspector::evaluate_passive(&obs);
        update_inspector_view(&mut doc, &vm).unwrap();

        let tls_pill = doc
            .renderer
            .document
            .get_element_by_id("insp-tls-pill")
            .unwrap();
        assert_eq!(
            doc.renderer
                .document
                .get_node(tls_pill)
                .unwrap()
                .text_content(),
            "HTTPS"
        );
        let prot_pill = doc
            .renderer
            .document
            .get_element_by_id("insp-prot-pill")
            .unwrap();
        assert_eq!(
            doc.renderer
                .document
                .get_node(prot_pill)
                .unwrap()
                .text_content(),
            "EQUIVALENT DEFENSE"
        );
        let act_click = |doc: &mut InteractiveDocument, id: &str| {
            let target = doc.renderer.document.get_element_by_id(id).unwrap();
            meari_native::infrastructure::accessibility::act(
                doc,
                &accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: accesskit::NodeId(target.as_u64()),
                    data: None,
                },
            )
            .unwrap();
        };
        act_click(&mut doc, "dock-right");
        act_click(&mut doc, "audit-tab");
        act_click(&mut doc, "inspector-refresh");
        act_click(&mut doc, "inspector-copy-json");
        let (_, intents) = intents_since(&doc, 0);
        assert!(intents.contains(&Intent::RefreshInspector));
        assert!(intents.contains(&Intent::CopySanitizedJson));
        assert_eq!(
            crate::ui::inspector_dock(&doc),
            crate::viewport::InspectorDock::Right
        );
    }

    #[test]
    fn ui45_inspector_cards_render_explainability_forensics_and_copy_sanitized_json() {
        struct MockClipboard(std::sync::Mutex<String>);
        impl blitz_traits::shell::ShellProvider for MockClipboard {
            fn set_clipboard_text(
                &self,
                text: String,
            ) -> Result<(), blitz_traits::shell::ClipboardError> {
                *self.0.lock().unwrap() = text;
                Ok(())
            }
        }

        let mut doc = crate::ui::document_for_cef_browse(1280, 800, None).unwrap();
        let clipboard = std::sync::Arc::new(MockClipboard(std::sync::Mutex::new(String::new())));
        doc.renderer.document.shell_provider = clipboard.clone();

        let mut obs = crate::passive_inspector::PageObservationInput::default();
        obs.reset_for_navigation(
            "https://shop.example/checkout?secret_token=DO_NOT_EXPORT",
            "https://shop.example",
            false,
            true,
            false,
        );
        obs.observer_active = true;
        obs.http_status = Some(403);
        obs.headers.accept_ch = Some("Sec-CH-UA-Platform".to_owned());
        obs.headers.vary_sec_ch_ua = true;
        obs.headers.permissions_policy = Some("geolocation=()".to_owned());
        obs.headers.corp = Some("same-origin".to_owned());
        obs.headers.cf_ray = Some("8abc1234-IAD".to_owned());
        obs.record_defense_cookie(
            "__cf_bm=SECRET_COOKIE_VAL; Path=/; HttpOnly; Secure; SameSite=None",
        );
        obs.push_security_event(
            crate::passive_inspector::SecurityEventKind::ChallengeResponse,
            Some(403),
            "https://shop.example/checkout?secret_token=DO_NOT_EXPORT",
            "HTTP 403 challenge",
        );
        obs.server_join = crate::passive_inspector::ServerJoinObservation::LoopbackDemo {
            core_url: "http://127.0.0.1:8080".to_owned(),
            core_status: "HTTP/1.1 200 OK".to_owned(),
            admin_url: "http://127.0.0.1:8445".to_owned(),
            admin_status: "Listening".to_owned(),
            session_masked: Some("hsid=0123...cdef".to_owned()),
            verdict: Some("CHALLENGE".to_owned()),
            risk_score: Some(61.0),
            hard_rule_fired: None,
            policy_version: Some("v2".to_owned()),
            client_signals: 5,
            network_signals: 1,
            top_contributors: vec![crate::passive_inspector::ServerContributor {
                id: "l1.navigator.webdriver".to_owned(),
                score: 12.0,
            }],
            crosschecks: vec![crate::passive_inspector::ServerCrosscheck {
                id: "ua_vs_ja4".to_owned(),
                claim: "chrome".to_owned(),
                observed: "chrome".to_owned(),
                consistent: true,
                score: 0.0,
            }],
            layer_coverage: crate::passive_inspector::LayerCoverage {
                counts: [2, 1, 1, 1, 1, 1, 1],
            },
            session_stage: crate::passive_inspector::LoopbackSessionStage::Scored,
        };

        let vm = crate::passive_inspector::evaluate_passive(&obs);
        update_inspector_view(&mut doc, &vm).unwrap();

        let node_text = |id: &str| {
            let n = doc.renderer.document.get_element_by_id(id).unwrap();
            doc.renderer.document.get_node(n).unwrap().text_content()
        };
        assert_eq!(node_text("insp-ch-pill"), "PASS");
        assert_eq!(node_text("insp-vary-pill"), "PASS");
        assert_eq!(node_text("insp-perm-pill"), "PASS");
        assert_eq!(node_text("insp-corp-pill"), "PASS");
        assert_eq!(node_text("insp-edge-pill"), "OBSERVED");
        assert_eq!(node_text("insp-cookies-pill"), "HARDENED");
        assert!(!node_text("insp-cookies-text").contains("SECRET_COOKIE_VAL"));
        assert_eq!(node_text("insp-tl-0-pill"), "CHALLENGE");
        assert!(!node_text("insp-tl-0-text").contains("DO_NOT_EXPORT"));
        assert!(node_text("insp-observer-disclosure").contains("RSRCH-10"));
        assert!(node_text("insp-next-cmd-1").contains("humanymous check"));
        assert_eq!(node_text("insp-layer-0-pill"), "2");
        assert_eq!(node_text("insp-contrib-0-pill"), "+12.0");
        assert_eq!(node_text("insp-xcheck-0-pill"), "MATCH");

        assert!(copy_to_clipboard(&doc, &vm.sanitized_json));
        let copied = clipboard.0.lock().unwrap().clone();
        assert!(copied.contains("\"rsrch_12_sanitized\":true"));
        assert!(!copied.contains("SECRET_COOKIE_VAL"));
        assert!(!copied.contains("DO_NOT_EXPORT"));

        // Verify StandaloneShell handles CopySanitizedJson cleanly via UI button click.
        let mut standalone_doc = crate::ui::document(1280, 800).unwrap();
        let standalone_clip =
            std::sync::Arc::new(MockClipboard(std::sync::Mutex::new(String::new())));
        standalone_doc.renderer.document.shell_provider = standalone_clip.clone();
        let mut shell = StandaloneShell::new(None);
        for id in ["dock-right", "inspector-copy-json"] {
            let btn = standalone_doc
                .renderer
                .document
                .get_element_by_id(id)
                .unwrap();
            meari_native::infrastructure::accessibility::act(
                &mut standalone_doc,
                &accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: accesskit::NodeId(btn.as_u64()),
                    data: None,
                },
            )
            .unwrap();
        }
        let outcome = shell.apply_document(&mut standalone_doc, &[]).unwrap();
        assert!(outcome.handled);
        assert!(
            standalone_clip
                .0
                .lock()
                .unwrap()
                .contains("\"rsrch_12_sanitized\":true")
        );
        let export_status = standalone_doc
            .renderer
            .document
            .get_element_by_id("insp-export-status")
            .unwrap();
        assert_eq!(
            standalone_doc
                .renderer
                .document
                .get_node(export_status)
                .unwrap()
                .text_content(),
            "Copied sanitized JSON (RSRCH-12)"
        );
    }
}
