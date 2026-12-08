//! Meari typed native management UI; no target-content surface is simulated.
use meari::domain::{Attribute, Component, Node, NodeKind, Span, Value};
use meari_native::{domain::Viewport, infrastructure::document::InteractiveDocument};

pub(crate) fn text(value: &str) -> Node {
    Node {
        kind: NodeKind::Text(Value::String(value.into())),
        span: Span::default(),
    }
}

pub(crate) fn element(tag: &str, attributes: &[(&str, &str)], children: Vec<Node>) -> Node {
    let mut attributes: Vec<_> = attributes
        .iter()
        .map(|(name, value)| Attribute {
            name: (*name).into(),
            value: Value::String((*value).into()),
        })
        .collect();
    // Explicit names compensate for the pinned renderer's incomplete static-text
    // name propagation into Windows UIA. This grants no native engine capability.
    if matches!(tag, "h1" | "h2" | "p" | "Label") {
        let name = children
            .iter()
            .filter_map(|node| match &node.kind {
                NodeKind::Text(Value::String(value)) => Some(value.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        attributes.push(Attribute {
            name: "aria-label".into(),
            value: Value::String(name),
        });
    }
    if attributes.iter().any(|attribute| {
        attribute.name == "id" && attribute.value == Value::String("browser-shell".into())
    }) {
        attributes.push(Attribute {
            name: "data-browser-ready".into(),
            value: Value::State("browserReady".into()),
        });
    }
    Node {
        kind: NodeKind::Element {
            tag: tag.into(),
            attributes,
            children,
        },
        span: Span::default(),
    }
}

pub(crate) fn navigation_button(
    id: &str,
    label: &str,
    icon: crate::icons::Icon,
    enabled: bool,
) -> Node {
    let mut node = element(
        "button",
        &[
            ("id", id),
            ("aria-label", label),
            ("title", label),
            ("className", "nav-button"),
        ],
        vec![crate::icons::node(icon)],
    );
    if let NodeKind::Element { attributes, .. } = &mut node.kind {
        attributes.push(Attribute {
            name: "aria-disabled".into(),
            value: Value::String((!enabled).to_string()),
        });
        if !enabled {
            attributes.push(Attribute {
                name: "disabled".into(),
                value: Value::Bool(true),
            });
        }
    }
    node
}

/// Browser-first native shell. Actual page pixels are owned by the CEF child.
/// Loopback-only preview snapshot of a locally running `humanymous demo` server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoPreview {
    /// Loopback Core URL (e.g. `http://127.0.0.1:8080`).
    pub core_url: String,
    /// Loopback AdminPlane URL (e.g. `http://127.0.0.1:8445`).
    pub admin_url: String,
    /// Whether the loopback Core health endpoint answered cleanly.
    pub core_reachable: bool,
    /// Whether the loopback AdminPlane health endpoint answered cleanly.
    pub admin_reachable: bool,
    /// Bounded single-line status summary from Core health check.
    pub core_status: String,
    /// Bounded single-line status summary from AdminPlane health check.
    pub admin_status: String,
    /// Human-readable active window renderer policy (e.g. `GPU-preferred (Auto)`).
    pub renderer_label: String,
}

impl Default for DemoPreview {
    fn default() -> Self {
        Self {
            core_url: "http://127.0.0.1:8080".into(),
            admin_url: "http://127.0.0.1:8445".into(),
            core_reachable: false,
            admin_reachable: false,
            core_status: "Not probed (offline standalone preview)".into(),
            admin_status: "Not probed (offline standalone preview)".into(),
            renderer_label: "CPU (VelloCpu)".into(),
        }
    }
}

/// Browser-first native shell. Actual page pixels are owned by the CEF child.
pub fn component() -> Component {
    component_with_options(false, false, false, None)
}

pub(crate) fn native_states() -> Vec<meari::domain::state_program::StateBinding> {
    vec![meari::domain::state_program::StateBinding {
        name: "browserReady".into(),
        setter: "setBrowserReady".into(),
        initial: meari::domain::component_state::StateValue::Bool(false),
        span: Span::default(),
    }]
}

/// Native pilot variant with owned window commands enabled.
pub fn component_with_window_controls(enabled: bool) -> Component {
    component_with_options(enabled, enabled, false, None)
}

/// Standalone preview variant enriched with observed loopback `humanymous demo` status.
pub fn component_with_preview(preview: &DemoPreview) -> Component {
    component_with_options(true, false, false, Some(preview))
}

/// Interactive CEF browsing shell with borderless window controls and honest `not_integrated` defaults.
pub fn component_for_cef_browse(preview: Option<&DemoPreview>) -> Component {
    component_with_options(true, true, true, preview)
}

fn component_with_options(
    window_controls_enabled: bool,
    enabled: bool,
    browse_mode: bool,
    preview: Option<&DemoPreview>,
) -> Component {
    let demo_live = preview.is_some_and(|p| p.core_reachable || p.admin_reachable);
    let server_summary = match preview {
        Some(p) if p.core_reachable || p.admin_reachable => format!(
            "not_integrated on external sites · Loopback demo connected · Core ({}): {} · AdminPlane ({}): {}",
            p.core_url, p.core_status, p.admin_url, p.admin_status
        ),
        Some(p) if browse_mode => format!(
            "not_integrated (external/local site has no verified humanymous server receipt). Local demo offline at {} / {}.",
            p.core_url, p.admin_url
        ),
        Some(p) => format!(
            "No local demo listener detected at {} or {}. Run `humanymous demo --print-dev-tokens` to connect.",
            p.core_url, p.admin_url
        ),
        None => {
            "not_integrated. No verified server verdict, receipt or origin effect is available."
                .to_owned()
        }
    };
    let initial_obs = {
        let mut obs = crate::passive_inspector::PageObservationInput::default();
        if enabled {
            obs.reset_for_navigation(
                crate::internal_urls::NEW_TAB_URL,
                "humanymous://newtab",
                true,
                false,
                false,
            );
            obs.sandbox_probes = 0;
        }
        if let Some(p) = preview {
            obs.server_join = crate::passive_inspector::ServerJoinObservation::NotIntegrated {
                demo_core_url: p.core_url.clone(),
                demo_core_reachable: p.core_reachable,
                demo_core_status: p.core_status.clone(),
                demo_admin_url: p.admin_url.clone(),
                demo_admin_reachable: p.admin_reachable,
                demo_admin_status: p.admin_status.clone(),
            };
        }
        crate::passive_inspector::evaluate_passive(&obs)
    };
    let insp_row = |label: &str,
                    pill_id: &str,
                    row: &crate::passive_inspector::InspectorRow,
                    text_id: &str| {
        element(
            "div",
            &[("className", "insp-row")],
            vec![
                element("span", &[("className", "insp-label")], vec![text(label)]),
                element(
                    "span",
                    &[
                        ("id", pill_id),
                        ("role", "status"),
                        ("aria-label", &row.badge),
                        ("className", row.tone.class_name()),
                    ],
                    vec![text(&row.badge)],
                ),
                element(
                    "span",
                    &[
                        ("id", text_id),
                        ("aria-label", &row.detail),
                        ("className", "insp-val"),
                    ],
                    vec![text(&row.detail)],
                ),
            ],
        )
    };
    let insp_text_row = |label: &str, text_id: &str, detail: &str| {
        element(
            "div",
            &[("className", "insp-row")],
            vec![
                element("span", &[("className", "insp-label")], vec![text(label)]),
                element(
                    "span",
                    &[
                        ("id", text_id),
                        ("aria-label", detail),
                        ("className", "insp-val"),
                    ],
                    vec![text(detail)],
                ),
            ],
        )
    };
    let inspector_panel = {
        let tabs = [
            ("diagnostics", "Engine"),
            ("scenario", "Page exposure"),
            ("audit", "Server"),
        ];
        let triggers = tabs
            .iter()
            .map(|(value, label)| {
                let id = format!("{value}-tab");
                element(
                    "TabsTrigger",
                    &[("id", &id), ("value", value)],
                    vec![text(label)],
                )
            })
            .collect();
        let header_labels = [
            "HSTS",
            "CSP",
            "Frame / XFO",
            "Nosniff",
            "Referrer",
            "COOP / COEP",
        ];
        let mut engine_body = vec![
            element(
                "p",
                &[("className", "insp-plane")],
                vec![text("Evidence plane: engine_private")],
            ),
            element(
                "p",
                &[("id", "inspector-engine-summary")],
                vec![text(if browse_mode {
                    &initial_obs.engine_summary
                } else {
                    "Observer sources are not connected. Missing events are unknown, not zero."
                })],
            ),
            insp_row(
                "TLS & Status",
                "insp-tls-pill",
                &initial_obs.tls_row,
                "insp-tls-text",
            ),
            element(
                "div",
                &[("className", "insp-sec")],
                vec![text("Security response headers")],
            ),
        ];
        for (idx, label) in header_labels.iter().enumerate() {
            let pill_id = format!("insp-hdr-{idx}-pill");
            let text_id = format!("insp-hdr-{idx}-text");
            engine_body.push(insp_row(
                label,
                &pill_id,
                &initial_obs.header_rows[idx],
                &text_id,
            ));
        }
        engine_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Client Hints & isolation")],
        ));
        engine_body.push(insp_row(
            "Client Hints",
            "insp-ch-pill",
            &initial_obs.ch_row,
            "insp-ch-text",
        ));
        engine_body.push(insp_row(
            "Vary Hint",
            "insp-vary-pill",
            &initial_obs.vary_row,
            "insp-vary-text",
        ));
        engine_body.push(insp_row(
            "Permissions",
            "insp-perm-pill",
            &initial_obs.permissions_row,
            "insp-perm-text",
        ));
        engine_body.push(insp_row(
            "CORP",
            "insp-corp-pill",
            &initial_obs.corp_row,
            "insp-corp-text",
        ));
        engine_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Bot-defense headers & cookies (RSRCH-12)")],
        ));
        engine_body.push(insp_row(
            "Edge headers",
            "insp-edge-pill",
            &initial_obs.edge_headers_row,
            "insp-edge-text",
        ));
        engine_body.push(insp_row(
            "Defense cookies",
            "insp-cookies-pill",
            &initial_obs.cookies_row,
            "insp-cookies-text",
        ));
        engine_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Security event timeline (<= 24)")],
        ));
        engine_body.push(insp_text_row(
            "Timeline",
            "insp-timeline-summary",
            &initial_obs.timeline_summary,
        ));
        for idx in 0..6 {
            let label = format!("Event {}", idx + 1);
            let pill_id = format!("insp-tl-{idx}-pill");
            let text_id = format!("insp-tl-{idx}-text");
            engine_body.push(insp_row(
                &label,
                &pill_id,
                &initial_obs.timeline_rows[idx],
                &text_id,
            ));
        }
        engine_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Audit & sandbox")],
        ));
        engine_body.push(insp_text_row(
            "Subresources",
            "insp-audit-text",
            &initial_obs.audit_detail,
        ));
        engine_body.push(element(
            "p",
            &[("id", "inspector-engine-sandbox"), ("className", "muted")],
            vec![text(if browse_mode {
                &initial_obs.sandbox_detail
            } else {
                "Required sandbox: partial evidence. Full qualification pending."
            })],
        ));
        engine_body.push(element(
            "p",
            &[("id", "insp-observer-disclosure"), ("className", "muted")],
            vec![text(&initial_obs.observer_disclosure)],
        ));
        engine_body.push(element(
            "p",
            &[("id", "insp-wire-limit"), ("className", "muted")],
            vec![text(&initial_obs.wire_limit_note)],
        ));

        let pillar_labels = [
            "1. Transport",
            "2. Challenge",
            "3. Collector",
            "4. Headers",
            "5. Step-Up",
            "6. Fail-Closed",
            "7. A11y Pass",
        ];
        let mut exposure_body = vec![
            element(
                "p",
                &[("className", "insp-plane")],
                vec![text(
                    "Evidence plane: page_observable (passive only · RSRCH-02)",
                )],
            ),
            insp_row(
                "Defense",
                "insp-prot-pill",
                &initial_obs.protection_row,
                "inspector-exposure-summary",
            ),
            element(
                "div",
                &[("className", "insp-sec")],
                vec![text("7-Pillar passive posture")],
            ),
        ];
        for (idx, label) in pillar_labels.iter().enumerate() {
            let pill_id = format!("insp-pil-{idx}-pill");
            let text_id = format!("insp-pil-{idx}-text");
            exposure_body.push(insp_row(
                label,
                &pill_id,
                &initial_obs.pillar_rows[idx],
                &text_id,
            ));
        }
        exposure_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Top passive findings")],
        ));
        for idx in 0..4 {
            let label = format!("Finding {}", idx + 1);
            let pill_id = format!("insp-find-{idx}-pill");
            let text_id = format!("insp-find-{idx}-text");
            exposure_body.push(insp_row(
                &label,
                &pill_id,
                &initial_obs.finding_rows[idx],
                &text_id,
            ));
        }
        exposure_body.push(element(
            "p",
            &[("id", "insp-surface-text"), ("className", "muted")],
            vec![text(&initial_obs.surface_note)],
        ));
        exposure_body.push(element(
            "div",
            &[("id", "insp-next-card"), ("className", "cmd-box")],
            vec![
                element(
                    "div",
                    &[("className", "cmd-title")],
                    vec![text("Next-Step CLI Guide (RSRCH-12)")],
                ),
                element(
                    "p",
                    &[("id", "insp-next-summary"), ("className", "muted")],
                    vec![text(&initial_obs.next_step_summary)],
                ),
                element(
                    "p",
                    &[("id", "insp-next-cmd-1"), ("className", "cmd-line")],
                    vec![text(&initial_obs.next_step_cmd_1)],
                ),
                element(
                    "p",
                    &[("id", "insp-next-cmd-2"), ("className", "cmd-line")],
                    vec![text(&initial_obs.next_step_cmd_2)],
                ),
            ],
        ));
        exposure_body.push(element(
            "p",
            &[("id", "inspector-exposure-note"), ("className", "muted")],
            vec![text(
                "No filesystem, download, clipboard bridge, or native IPC privilege is granted to web content.",
            )],
        ));

        let mut server_body = vec![
            element(
                "p",
                &[("className", "insp-plane")],
                vec![text("Evidence plane: server_observed")],
            ),
            insp_row(
                "Receipt",
                "insp-srv-pill",
                &initial_obs.server_status_row,
                "inspector-server-summary",
            ),
            element(
                "div",
                &[("className", "insp-sec")],
                vec![text("Gate & Demo Telemetry")],
            ),
            insp_text_row("Verdict", "insp-srv-verdict", &initial_obs.verdict_detail),
            insp_text_row("Session", "insp-srv-signals", &initial_obs.signals_detail),
            insp_text_row("Stage", "insp-srv-stage", &initial_obs.session_stage_detail),
            insp_text_row("Loopback demo", "insp-srv-demo", &initial_obs.demo_detail),
            element(
                "div",
                &[("className", "insp-sec")],
                vec![text("7-Layer Explainability (L1-L7)")],
            ),
        ];
        for idx in 0..7 {
            let label = format!("Layer {}", idx + 1);
            let pill_id = format!("insp-layer-{idx}-pill");
            let text_id = format!("insp-layer-{idx}-text");
            server_body.push(insp_row(
                &label,
                &pill_id,
                &initial_obs.layer_rows[idx],
                &text_id,
            ));
        }
        server_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("Top score contributors")],
        ));
        for idx in 0..4 {
            let label = format!("Top {}", idx + 1);
            let pill_id = format!("insp-contrib-{idx}-pill");
            let text_id = format!("insp-contrib-{idx}-text");
            server_body.push(insp_row(
                &label,
                &pill_id,
                &initial_obs.contributor_rows[idx],
                &text_id,
            ));
        }
        server_body.push(element(
            "div",
            &[("className", "insp-sec")],
            vec![text("L6 cross-checks")],
        ));
        for idx in 0..4 {
            let label = format!("Check {}", idx + 1);
            let pill_id = format!("insp-xcheck-{idx}-pill");
            let text_id = format!("insp-xcheck-{idx}-text");
            server_body.push(insp_row(
                &label,
                &pill_id,
                &initial_obs.crosscheck_rows[idx],
                &text_id,
            ));
        }
        server_body.push(element(
            "p",
            &[("id", "inspector-server-note"), ("className", "muted")],
            vec![text(if browse_mode {
                &initial_obs.server_boundary_note
            } else {
                server_summary.as_str()
            })],
        ));

        let children = vec![
            element(
                "TabsList",
                &[
                    ("aria-label", "Laboratory panels"),
                    ("className", "analysis-tabs"),
                ],
                triggers,
            ),
            element("TabsContent", &[("value", "diagnostics")], engine_body),
            element("TabsContent", &[("value", "scenario")], exposure_body),
            element("TabsContent", &[("value", "audit")], server_body),
        ];
        element(
            "div",
            &[
                ("id", "inspector-panel"),
                ("role", "region"),
                ("aria-label", "Research inspector"),
                ("className", "inspector"),
            ],
            vec![
                element(
                    "div",
                    &[("className", "insp-head")],
                    vec![
                        element(
                            "div",
                            &[("className", "inspector-title")],
                            vec![text("Research inspector")],
                        ),
                        element(
                            "div",
                            &[("className", "insp-actions")],
                            vec![
                                element(
                                    "button",
                                    &[
                                        ("id", "inspector-copy-json"),
                                        ("className", "insp-btn"),
                                        ("aria-label", "Copy sanitized posture JSON to clipboard"),
                                    ],
                                    vec![text("Copy sanitized JSON")],
                                ),
                                element(
                                    "button",
                                    &[
                                        ("id", "inspector-refresh"),
                                        ("className", "insp-btn"),
                                        (
                                            "aria-label",
                                            "Refresh inspector and loopback server check",
                                        ),
                                    ],
                                    vec![text("Refresh")],
                                ),
                            ],
                        ),
                    ],
                ),
                element(
                    "p",
                    &[("className", "muted")],
                    vec![text(if browse_mode && demo_live {
                        "CEF Chromium + loopback humanymous demo"
                    } else if browse_mode {
                        "CEF Chromium (sandboxed) · external sites = not_integrated"
                    } else if demo_live {
                        "Loopback humanymous demo telemetry · bounded native shell"
                    } else {
                        "Local fixture · bounded native pilot"
                    })],
                ),
                element(
                    "p",
                    &[
                        ("id", "insp-export-status"),
                        ("role", "status"),
                        ("className", "muted"),
                    ],
                    vec![text(
                        "RSRCH-12 sanitized export ready (no cookies/tokens/queries)",
                    )],
                ),
                element(
                    "Tabs",
                    &[
                        ("id", "inspector-tabs"),
                        (
                            "defaultValue",
                            if demo_live { "audit" } else { "diagnostics" },
                        ),
                    ],
                    children,
                ),
            ],
        )
    };
    let (badge_class, badge_text) = if browse_mode {
        ("mode-badge live", "CEF SANDBOXED")
    } else if enabled {
        ("mode-badge local", "LOCAL ONLY")
    } else if demo_live {
        ("mode-badge live", "DEMO CONNECTED")
    } else {
        ("mode-badge preview", "PREVIEW")
    };
    let address_default = if enabled {
        crate::internal_urls::NEW_TAB_URL.to_owned()
    } else if let Some(p) = preview.filter(|p| p.core_reachable) {
        format!("{}/demo", p.core_url)
    } else {
        "about:blank".to_owned()
    };
    let standalone_content = if enabled {
        vec![]
    } else {
        let (core_badge_cls, core_badge_txt, core_detail) = match preview {
            Some(p) if p.core_reachable => (
                "pill pill-ok",
                "CONNECTED",
                format!("{}/demo · {}", p.core_url, p.core_status),
            ),
            Some(p) => (
                "pill pill-off",
                "OFFLINE",
                format!("{} · {}", p.core_url, p.core_status),
            ),
            None => (
                "pill pill-off",
                "STANDALONE",
                "Native CEF surface is not attached in the standalone controls preview.".to_owned(),
            ),
        };
        let (admin_badge_cls, admin_badge_txt, admin_detail) = match preview {
            Some(p) if p.admin_reachable => (
                "pill pill-ok",
                "CONNECTED",
                format!("{}/_humanymous/admin/console · {}", p.admin_url, p.admin_status),
            ),
            Some(p) => (
                "pill pill-off",
                "OFFLINE",
                format!("{} · {}", p.admin_url, p.admin_status),
            ),
            None => (
                "pill pill-off",
                "NOT PROBED",
                "Launch with `humanymous demo --print-dev-tokens` to inspect live loopback services."
                    .to_owned(),
            ),
        };
        let (renderer_badge_cls, renderer_badge_txt, renderer_detail) = match preview {
            Some(p) if p.renderer_label.contains("GPU") => {
                ("pill pill-ok", "GPU AUTO", p.renderer_label.clone())
            }
            Some(p) => ("pill pill-off", "CPU", p.renderer_label.clone()),
            None => (
                "pill pill-off",
                "CPU",
                "CPU (VelloCpu standalone default)".to_owned(),
            ),
        };
        vec![element(
            "div",
            &[("className", "preview-panel")],
            vec![element(
                "div",
                &[("className", "preview-card")],
                vec![
                    element(
                        "h1",
                        &[("className", "preview-heading")],
                        vec![text("humanymous research browser (Meari native shell)")],
                    ),
                    element(
                        "p",
                        &[("className", "preview-sub")],
                        vec![text(
                            "Native CEF surface is not attached in standalone mode. Use the inspector dock (Right / Bottom) or connect a local loopback demo server.",
                        )],
                    ),
                    element(
                        "div",
                        &[("className", "status-row")],
                        vec![
                            element(
                                "span",
                                &[("className", "status-name")],
                                vec![text("Demo Core")],
                            ),
                            element(
                                "span",
                                &[("className", core_badge_cls)],
                                vec![text(core_badge_txt)],
                            ),
                            element(
                                "span",
                                &[("className", "status-detail")],
                                vec![text(&core_detail)],
                            ),
                        ],
                    ),
                    element(
                        "div",
                        &[("className", "status-row")],
                        vec![
                            element(
                                "span",
                                &[("className", "status-name")],
                                vec![text("Admin Console")],
                            ),
                            element(
                                "span",
                                &[("className", admin_badge_cls)],
                                vec![text(admin_badge_txt)],
                            ),
                            element(
                                "span",
                                &[("className", "status-detail")],
                                vec![text(&admin_detail)],
                            ),
                        ],
                    ),
                    element(
                        "div",
                        &[("className", "status-row")],
                        vec![
                            element(
                                "span",
                                &[("className", "status-name")],
                                vec![text("Renderer")],
                            ),
                            element(
                                "span",
                                &[("className", renderer_badge_cls)],
                                vec![text(renderer_badge_txt)],
                            ),
                            element(
                                "span",
                                &[("className", "status-detail")],
                                vec![text(&renderer_detail)],
                            ),
                        ],
                    ),
                    element(
                        "p",
                        &[
                            ("id", "standalone-route-note"),
                            ("role", "status"),
                            ("className", "route-note"),
                        ],
                        vec![text(if demo_live {
                            "Demo listener connected — tabs and local route classification active (no CEF target surface attached)."
                        } else {
                            "Standalone shell active — use +, tab switch/close, or enter a local route (humanymous://newtab/ or chrome://version/)."
                        })],
                    ),
                    element(
                        "div",
                        &[("className", "cmd-box")],
                        vec![
                            element(
                                "div",
                                &[("className", "cmd-title")],
                                vec![text("Unified CLI commands")],
                            ),
                            element(
                                "p",
                                &[("id", "cmd-line-1"), ("className", "cmd-line")],
                                vec![text("humanymous demo --print-dev-tokens")],
                            ),
                            element(
                                "p",
                                &[("id", "cmd-line-2"), ("className", "cmd-line")],
                                vec![text("humanymous check --input site-observation.json")],
                            ),
                            element(
                                "p",
                                &[("id", "cmd-line-3"), ("className", "cmd-line")],
                                vec![text("humanymous init --framework electron --dry-run")],
                            ),
                        ],
                    ),
                ],
            )],
        )]
    };
    Component {
        hook_order: vec![],
        states: native_states(),
        client: false,
        name: "LaboratoryBrowser".into(),
        props: vec![],
        root: element(
            "Tabs",
            &[
                ("id", "browser-shell"),
                ("className", "browser-shell"),
                (
                    "defaultValue",
                    if !browse_mode && demo_live {
                        "right"
                    } else {
                        "hidden"
                    },
                ),
            ],
            vec![
                element(
                    "div",
                    &[("className", "tab-strip")],
                    vec![
                        element("span", &[("className", "brand")], vec![text("h")]),
                        element(
                            "div",
                            &[("className", "tab-workspace")],
                            vec![
                                crate::tabs_ui::strip(enabled),
                                navigation_button(
                                    "tab-new",
                                    "New tab",
                                    crate::icons::Icon::Plus,
                                    true,
                                ),
                            ],
                        ),
                        element(
                            "span",
                            &[("className", "tab-caption")],
                            vec![text("humanymous research browser")],
                        ),
                        crate::window_chrome::controls(window_controls_enabled),
                    ],
                ),
                element(
                    "div",
                    &[("className", "toolbar")],
                    vec![
                        navigation_button(
                            "nav-back",
                            if enabled {
                                "Back"
                            } else {
                                "Back — disabled in standalone preview (requires CEF engine history)"
                            },
                            crate::icons::Icon::Back,
                            false,
                        ),
                        navigation_button(
                            "nav-forward",
                            if enabled {
                                "Forward"
                            } else {
                                "Forward — disabled in standalone preview (requires CEF engine history)"
                            },
                            crate::icons::Icon::Forward,
                            false,
                        ),
                        navigation_button(
                            "nav-home",
                            "New tab page",
                            crate::icons::Icon::Home,
                            true,
                        ),
                        navigation_button(
                            "nav-reload",
                            if browse_mode {
                                "Reload page"
                            } else if enabled {
                                "Reload local page"
                            } else {
                                "Reload — disabled in standalone preview (no CEF target surface)"
                            },
                            crate::icons::Icon::Reload,
                            enabled,
                        ),
                        navigation_button(
                            "nav-stop",
                            if enabled {
                                "Stop loading"
                            } else {
                                "Stop — disabled in standalone preview (no active page load)"
                            },
                            crate::icons::Icon::Close,
                            false,
                        ),
                        element(
                            "Input",
                            &[
                                ("id", "address"),
                                ("defaultValue", &address_default),
                                (
                                    "aria-label",
                                    if browse_mode {
                                        "Address — enter HTTPS, loopback HTTP, or local route"
                                    } else if enabled {
                                        "Address — local pages only"
                                    } else {
                                        "Address — enter local route or inspect preview URL"
                                    },
                                ),
                                ("className", "address"),
                            ],
                            vec![],
                        ),
                        navigation_button(
                            "nav-go",
                            "Open address",
                            crate::icons::Icon::Forward,
                            true,
                        ),
                        element(
                            "span",
                            &[
                                ("role", "status"),
                                ("id", "navigation-status"),
                                ("className", badge_class),
                            ],
                            vec![text(badge_text)],
                        ),
                        element(
                            "span",
                            &[("className", "dock-label")],
                            vec![text("Inspector")],
                        ),
                        element(
                            "TabsList",
                            &[
                                ("aria-label", "Analysis panel position"),
                                ("className", "dock-controls"),
                            ],
                            vec![
                                element(
                                    "TabsTrigger",
                                    &[
                                        ("id", "dock-hidden"),
                                        ("value", "hidden"),
                                        ("aria-label", "Hide analysis panel"),
                                    ],
                                    vec![text("Off")],
                                ),
                                element(
                                    "TabsTrigger",
                                    &[
                                        ("id", "dock-right"),
                                        ("value", "right"),
                                        ("aria-label", "Dock analysis panel right"),
                                    ],
                                    vec![text("Right")],
                                ),
                                element(
                                    "TabsTrigger",
                                    &[
                                        ("id", "dock-bottom"),
                                        ("value", "bottom"),
                                        ("aria-label", "Dock analysis panel bottom"),
                                    ],
                                    vec![text("Bottom")],
                                ),
                            ],
                        ),
                    ],
                ),
                element(
                    "TabsContent",
                    &[
                        ("id", "dock-state-right"),
                        ("value", "right"),
                        ("className", "dock-state dock-state-right"),
                        ("aria-hidden", "true"),
                    ],
                    vec![],
                ),
                element(
                    "TabsContent",
                    &[
                        ("id", "dock-state-bottom"),
                        ("value", "bottom"),
                        ("className", "dock-state dock-state-bottom"),
                        ("aria-hidden", "true"),
                    ],
                    vec![],
                ),
                element(
                    "div",
                    &[("id", "shell-body"), ("className", "shell-body")],
                    vec![
                        element(
                            "div",
                            &[
                                ("id", "content-reservation"),
                                ("className", "content-reservation"),
                                ("aria-label", "Native Chromium content surface"),
                            ],
                            standalone_content,
                        ),
                        inspector_panel,
                    ],
                ),
                crate::window_chrome::resize_regions(),
            ],
        ),
    }
}

/// Read only the shell's root widget; inspector sections cannot alter allocation.
pub fn inspector_dock(doc: &InteractiveDocument) -> crate::viewport::InspectorDock {
    use crate::viewport::InspectorDock;
    match doc
        .session
        .widgets
        .get("0")
        .map(|widget| widget.value.as_str())
    {
        Some("right") => InspectorDock::Right,
        Some("bottom") => InspectorDock::Bottom,
        _ => InspectorDock::Hidden,
    }
}

/// CSS metrics and native allocation share the same Rust constants.
pub fn management_styles() -> &'static str {
    static STYLES: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    STYLES.get_or_init(|| {
        use crate::viewport::*;
        r#"
body{margin:0;background:#101620;color:#e8edf7;font-family:system-ui;font-size:14px}
*{box-sizing:border-box} button,input{font:inherit} [hidden]{display:none!important}
.browser-shell{display:flex;flex-direction:column;gap:0;width:100vw;height:100vh;position:relative;overflow:hidden;border:1px solid #26354c}
.tab-strip{height:__TABS__px;display:flex;align-items:center;gap:6px;padding:0 8px;background:#0d121b;flex-shrink:0}
.brand{font-size:20px;font-weight:700;color:#6cddca;width:20px;flex-shrink:0;text-align:center}
.tab-workspace{display:flex;align-items:center;gap:6px;flex:0 1 auto;min-width:0}
.tab-list{display:flex;align-items:center;gap:2px;overflow:auto;flex:0 1 auto;min-width:0}
.tab-slot{display:flex;position:relative;align-items:center;flex:0 1 232px;width:232px;min-width:32px;max-width:232px;height:32px}
.tab-slot.selected{min-width:52px}
.page-tab{display:flex;align-items:center;gap:8px;height:32px;width:100%;min-width:0;text-align:left;padding:0 38px 0 12px;border:0;border-radius:9px 9px 0 0;background:#202b3d;color:#f1f5fd;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.page-tab span{overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.tab-icon{width:16px;min-width:16px;height:16px}.tab-icon svg{width:16px;height:16px}
.page-tab[aria-selected="false"]{background:#111b29;color:#9daec6}
.page-tab[aria-selected="false"]:hover{background:#263246;color:#f1f5fd}
.tab-caption{flex:1;min-width:0;color:#8d9ab0;font-size:12px;text-align:right;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.window-controls{height:34px;display:flex;flex-shrink:0;gap:0;margin-right:-8px}
.window-button{width:46px;height:34px;display:flex;align-items:center;justify-content:center;padding:0;border:0;background:transparent;color:#d8e7fb}
.window-button:hover{background:#344259} #window-close:hover{background:#b6293b}
.page-tab:focus-visible,.tab-close:focus-visible,#tab-new:focus-visible,.nav-button:focus-visible,.dock-controls button:focus-visible,.analysis-tabs button:focus-visible,.address:focus-visible,.window-button:focus-visible,#inspector-refresh:focus-visible,#inspector-copy-json:focus-visible{outline:2px solid #9bbcff;outline-offset:-2px}
.nav-button{display:flex;align-items:center;justify-content:center} svg{pointer-events:none;flex-shrink:0}
.toolbar{height:__BAR__px;display:flex;align-items:center;gap:6px;padding:6px 10px;background:#202b3d;border-bottom:1px solid #344259;flex-shrink:0}
.nav-button{width:30px;height:30px;padding:0;border:0;border-radius:5px;background:transparent;color:#d8e7fb;font-size:18px;flex-shrink:0}
.nav-button:not(:disabled):hover{background:#344259;color:#ffffff}
.nav-button:disabled{color:#4d5c73;opacity:0.42}
.nav-button.reload{width:30px}
.nav-button.tab-close{position:absolute;right:4px;top:2px;width:28px;height:28px;border-radius:14px;color:#c6d0df}
.tab-close svg{width:14px;height:14px}
.tab-close:not(:disabled):hover,#tab-new:not(:disabled):hover{background:#3a485e;color:#ffffff}
#tab-new{flex-shrink:0;border-radius:15px;color:#d9e2ef}
.address{flex:1;min-width:80px;height:34px;padding:5px 12px;border:1px solid #43536e;border-radius:18px;background:#101925;color:#edf3ff}
.mode-badge{flex-shrink:0;font-size:10px;font-weight:600;letter-spacing:0.04em;white-space:nowrap;padding:3px 9px;border-radius:10px;border:1px solid #415572;background:#1c293c;color:#9fbbc7}
.mode-badge.live{background:#123834;border-color:#2c7a70;color:#6cddca}
.mode-badge.preview{background:#2d2516;border-color:#685226;color:#f0c674}
.mode-badge.local{background:#172b47;border-color:#345b8f;color:#90c5ff}
.dock-label{flex-shrink:0;font-size:11px;color:#93a5be;margin-left:4px;white-space:nowrap}
.dock-controls{flex-shrink:0;display:flex;gap:2px;height:32px;padding:2px;background:#101925;border-radius:6px;border:1px solid #2b3a50}
.dock-controls button{height:26px;padding:2px 9px;border:0;border-radius:4px;background:transparent;color:#9fb2cb;font-size:12px}
.dock-controls button:hover{background:#1e2c42;color:#e8edf7}
.dock-controls button[aria-selected="true"]{background:#2c5282;color:#ffffff;font-weight:600}
.resize-hit{position:absolute;z-index:20}
.resize-n{top:0;left:__EDGE__px;right:__EDGE__px;height:__EDGE__px;cursor:ns-resize}
.resize-s{bottom:0;left:__EDGE__px;right:__EDGE__px;height:__EDGE__px;cursor:ns-resize}
.resize-w{left:0;top:__EDGE__px;bottom:__EDGE__px;width:__EDGE__px;cursor:ew-resize}
.resize-e{right:0;top:__EDGE__px;bottom:__EDGE__px;width:__EDGE__px;cursor:ew-resize}
.resize-nw{left:0;top:0;width:__EDGE__px;height:__EDGE__px;cursor:nwse-resize}
.resize-ne{right:0;top:0;width:__EDGE__px;height:__EDGE__px;cursor:nesw-resize}
.resize-sw{left:0;bottom:0;width:__EDGE__px;height:__EDGE__px;cursor:nesw-resize}
.resize-se{right:0;bottom:0;width:__EDGE__px;height:__EDGE__px;cursor:nwse-resize}
button:not(:disabled){cursor:pointer} button:disabled{cursor:not-allowed} input{cursor:text}
.dock-state{display:none!important}
.shell-body{flex:1 1 0;min-width:0;min-height:0;display:flex;flex-direction:row;background:#16202e;overflow:hidden}
.content-reservation{flex:1 1 0;min-width:0;min-height:0;background:#16202e;padding:0;overflow:auto}
.preview-panel{padding:12px 20px;max-width:780px}
.preview-card{background:#1b2638;border:1px solid #2f4059;border-radius:12px;padding:14px 18px}
.preview-heading{margin:0 0 4px 0;font-size:17px;font-weight:600;color:#edf3ff}
.preview-sub{margin:0 0 10px 0;font-size:13px;line-height:1.4;color:#9cb0ca}
.status-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 10px;padding:6px 10px;margin-bottom:5px;border-radius:8px;background:#121b28;border:1px solid #26354c}
.status-name{min-width:96px;font-size:12px;font-weight:600;color:#d6e3f5;flex-shrink:0}
.status-detail{flex:1 1 200px;min-width:0;font-size:12px;line-height:1.4;color:#93a6c0;overflow-wrap:anywhere}
.route-note{margin:6px 0 0 0;font-size:12px;line-height:1.4;color:#a8c0dd;overflow-wrap:anywhere}
.pill{font-size:10px;font-weight:700;padding:2px 8px;border-radius:9px;letter-spacing:0.04em;flex-shrink:0}
.pill-ok{background:#123834;color:#6cddca;border:1px solid #2c7a70}
.pill-warn{background:#2d2516;color:#f0c674;border:1px solid #685226}
.pill-bad{background:#3b1a22;color:#ff8f9e;border:1px solid #8a2c3e}
.pill-off{background:#253042;color:#9aaec7;border:1px solid #3c4d66}
.insp-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:6px 8px}
.insp-actions{display:flex;flex-wrap:wrap;gap:4px}
.insp-btn{height:28px;padding:2px 8px;border:1px solid #3c5375;border-radius:5px;background:#1a2940;color:#d8e7fb;font-size:11px;flex-shrink:0}
.insp-btn:hover{background:#294063;color:#ffffff}
.insp-plane{font-size:11px;color:#7fb4e8;margin:6px 0 8px 0}
.insp-sec{margin-top:10px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:#8fa6c4}
.insp-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 8px;padding:5px 8px;margin-top:4px;border-radius:6px;background:#0f1724;border:1px solid #243347}
.insp-label{min-width:86px;font-size:11px;font-weight:600;color:#d6e3f5;flex-shrink:0}
.insp-val{flex:1 1 140px;min-width:0;font-size:12px;line-height:1.35;color:#adc0d9;overflow-wrap:anywhere}
.cmd-box{margin-top:8px;padding:8px 12px;border-radius:8px;background:#0e1520;border:1px solid #243347}
.cmd-title{font-size:11px;font-weight:600;color:#6cddca;text-transform:uppercase;letter-spacing:0.06em;margin-bottom:4px}
.cmd-line{margin:2px 0;font-family:monospace;font-size:12px;line-height:1.35;color:#dce7f7;overflow-wrap:anywhere}
.inspector{display:none;flex-shrink:0;background:#131d2c;border:1px solid #344259;padding:14px 16px;overflow:auto}
.dock-state-right[data-state="active"] ~ .shell-body{flex-direction:row}
.dock-state-right[data-state="active"] ~ .shell-body .inspector{display:block;width:32vw;max-width:__RIGHT__px;margin:0 __EDGE__px __EDGE__px 0}
.dock-state-bottom[data-state="active"] ~ .shell-body{flex-direction:column}
.dock-state-bottom[data-state="active"] ~ .shell-body .inspector{display:block;height:40vh;max-height:__BOTTOM__px;margin:0 __EDGE__px __EDGE__px __EDGE__px}
.inspector-title{font-size:15px;font-weight:600;color:#e9f3ff}
.inspector h2{font-size:14px;margin-top:16px}.inspector p{line-height:1.5;font-size:13px;overflow-wrap:anywhere}
.muted{color:#92a4bc;font-size:12px}.analysis-tabs{display:flex;gap:3px;margin-top:12px}
.analysis-tabs button{padding:7px 10px;background:#1d2b40;color:#b8c8df;border:0;border-radius:4px;font-size:12px}
.analysis-tabs button[aria-selected="true"]{background:#2c5282;color:#ffffff;font-weight:600}
"#.replace("__TABS__", &TAB_STRIP_DIP.to_string())
            .replace("__BAR__", &TOOLBAR_DIP.to_string())
            .replace("__RIGHT__", &RIGHT_MAX_DIP.to_string())
            .replace("__BOTTOM__", &BOTTOM_MAX_DIP.to_string())
            .replace("__EDGE__", &crate::frame_geometry::RESIZE_DIP.to_string())
            + &crate::tabs_ui::responsive_styles()
    })
}
/// Build the actual native document, with no parser or foreign application source.
pub fn document(width: u32, height: u32) -> Result<InteractiveDocument, String> {
    InteractiveDocument::new(
        component(),
        management_styles(),
        Viewport {
            width,
            height,
            dark: true,
        },
    )
}

/// Build the standalone preview document with observed loopback `humanymous demo` status.
pub fn document_with_preview(
    width: u32,
    height: u32,
    preview: &DemoPreview,
) -> Result<InteractiveDocument, String> {
    InteractiveDocument::new(
        component_with_preview(preview),
        management_styles(),
        Viewport {
            width,
            height,
            dark: true,
        },
    )
}

/// Build the CEF interactive browsing shell document.
pub fn document_for_cef_browse(
    width: u32,
    height: u32,
    preview: Option<&DemoPreview>,
) -> Result<InteractiveDocument, String> {
    InteractiveDocument::new(
        component_for_cef_browse(preview),
        management_styles(),
        Viewport {
            width,
            height,
            dark: true,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use blitz_dom::Document;
    use blitz_traits::events::{BlitzKeyEvent, KeyState, UiEvent};
    use keyboard_types::{Code, Key, Location, Modifiers, NamedKey};
    use meari_native::infrastructure::accessibility;

    #[test]
    fn keyboard_roving_tabs_and_accessibility_actions_reach_real_document() {
        let mut doc = document(1100, 720).unwrap();
        let dock = doc
            .renderer
            .document
            .get_element_by_id("dock-right")
            .unwrap();
        accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(dock.as_u64()),
                data: None,
            },
        )
        .unwrap();
        assert_eq!(inspector_dock(&doc), crate::viewport::InspectorDock::Right);
        let diagnostics = doc
            .renderer
            .document
            .get_element_by_id("diagnostics-tab")
            .unwrap();
        doc.renderer.document.set_focus_to(diagnostics);
        doc.handle_ui_event(UiEvent::KeyDown(BlitzKeyEvent {
            key: Key::Named(NamedKey::ArrowRight),
            code: Code::ArrowRight,
            modifiers: Modifiers::empty(),
            location: Location::Standard,
            is_auto_repeating: false,
            is_composing: false,
            state: KeyState::Pressed,
            text: None,
        }));
        assert!(doc.last_error.is_none(), "{:?}", doc.last_error);
        let scenario = doc
            .renderer
            .document
            .get_element_by_id("scenario-tab")
            .unwrap();
        assert_eq!(doc.renderer.document.get_focussed_node_id(), Some(scenario));
        let audit = doc
            .renderer
            .document
            .get_element_by_id("audit-tab")
            .unwrap();
        accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(audit.as_u64()),
                data: None,
            },
        )
        .unwrap();
        assert!(
            doc.session
                .widgets
                .values()
                .any(|widget| widget.value == "audit")
        );
    }

    #[test]
    fn dock_actions_change_allocation_state_without_navigation_or_authority() {
        use crate::viewport::InspectorDock;
        let mut doc = document(1280, 800).unwrap();
        assert_eq!(inspector_dock(&doc), InspectorDock::Hidden);
        for (id, expected) in [
            ("dock-right", InspectorDock::Right),
            ("dock-bottom", InspectorDock::Bottom),
            ("dock-hidden", InspectorDock::Hidden),
        ] {
            let target = doc.renderer.document.get_element_by_id(id).unwrap();
            accessibility::act(
                &mut doc,
                &accesskit::ActionRequest {
                    action: accesskit::Action::Click,
                    target_tree: accesskit::TreeId::ROOT,
                    target_node: accesskit::NodeId(target.as_u64()),
                    data: None,
                },
            )
            .unwrap();
            assert_eq!(inspector_dock(&doc), expected);
            assert!(doc.activation_requests.is_empty());
            assert!(doc.file_requests.is_empty());
            assert!(doc.callback_scope().is_none());
        }
    }

    #[test]
    fn accessible_address_edit_has_no_navigation_or_authority_side_effect() {
        let mut doc = document(1100, 720).unwrap();
        let address = doc.renderer.document.get_element_by_id("address").unwrap();
        accessibility::act(
            &mut doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::SetValue,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(address.as_u64()),
                data: Some(accesskit::ActionData::Value(
                    "https://fixture.invalid/synthetic".into(),
                )),
            },
        )
        .unwrap();
        assert!(
            doc.input_values
                .values()
                .any(|value| value == "https://fixture.invalid/synthetic")
        );
        assert!(doc.activation_requests.is_empty());
        assert!(doc.file_requests.is_empty());
        assert!(doc.last_error.is_none());
        assert!(doc.callback_scope().is_none());
    }

    #[test]
    fn native_document_accepts_bounded_window_sizes_without_target_surface() {
        for (width, height) in [(640, 480), (1100, 720), (1920, 1080)] {
            let doc = document(width, height).unwrap();
            assert_eq!(doc.viewport.width, width);
            assert!(doc.renderer.document.get_element_by_id("address").is_some());
            assert!(doc.file_requests.is_empty());
        }
    }

    #[test]
    fn ime_commit_stays_in_native_address_without_triggering_target_navigation() {
        use blitz_traits::events::BlitzImeEvent;
        let mut doc = document(1100, 720).unwrap();
        let address = doc.renderer.document.get_element_by_id("address").unwrap();
        doc.renderer.document.set_focus_to(address);
        doc.handle_ui_event(UiEvent::Ime(BlitzImeEvent::Enabled));
        doc.handle_ui_event(UiEvent::Ime(BlitzImeEvent::Preedit(
            "한".into(),
            Some((0, 3)),
        )));
        doc.handle_ui_event(UiEvent::Ime(BlitzImeEvent::Preedit(String::new(), None)));
        doc.handle_ui_event(UiEvent::Ime(BlitzImeEvent::Commit("한글".into())));
        assert!(doc.last_error.is_none(), "{:?}", doc.last_error);
        assert!(
            doc.input_values
                .values()
                .any(|value| value.contains("한글"))
        );
        assert!(doc.activation_requests.is_empty());
    }

    #[test]
    fn standalone_preview_hides_duplicate_window_controls() {
        fn has_hidden_window_controls(node: &Node) -> Option<bool> {
            if let NodeKind::Element {
                attributes,
                children,
                ..
            } = &node.kind
            {
                if attributes.iter().any(|a| {
                    a.name == "className" && a.value == Value::String("window-controls".into())
                }) {
                    return Some(
                        attributes
                            .iter()
                            .any(|a| a.name == "hidden" && a.value == Value::Bool(true)),
                    );
                }
                for child in children {
                    if let Some(found) = has_hidden_window_controls(child) {
                        return Some(found);
                    }
                }
            }
            None
        }
        assert_eq!(has_hidden_window_controls(&component().root), Some(true));
        assert_eq!(
            has_hidden_window_controls(&component_with_window_controls(true).root),
            Some(false)
        );
    }

    #[test]
    fn demo_preview_opens_right_inspector_when_connected() {
        let preview = DemoPreview {
            core_reachable: true,
            admin_reachable: true,
            core_status: "HTTP/1.1 200 OK".into(),
            admin_status: "HTTP/1.1 200 OK".into(),
            ..DemoPreview::default()
        };
        let doc = document_with_preview(1100, 720, &preview).unwrap();
        assert_eq!(inspector_dock(&doc), crate::viewport::InspectorDock::Right);
        let status = doc
            .renderer
            .document
            .get_element_by_id("navigation-status")
            .unwrap();
        assert_eq!(
            doc.renderer
                .document
                .get_node(status)
                .unwrap()
                .text_content(),
            "DEMO CONNECTED"
        );
    }

    fn bounds(doc: &InteractiveDocument, id: &str) -> (f32, f32, f32, f32) {
        let node_id = doc.renderer.document.get_element_by_id(id).unwrap();
        let node = doc.renderer.document.get_node(node_id).unwrap();
        let pos = node.absolute_position(0.0, 0.0);
        let size = node.final_layout().size;
        (pos.x, pos.y, size.width, size.height)
    }

    fn click_id(doc: &mut InteractiveDocument, id: &str) {
        let node = doc.renderer.document.get_element_by_id(id).unwrap();
        accessibility::act(
            doc,
            &accesskit::ActionRequest {
                action: accesskit::Action::Click,
                target_tree: accesskit::TreeId::ROOT,
                target_node: accesskit::NodeId(node.as_u64()),
                data: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn unified_inspector_preserves_sub_tab_across_dock_switches() {
        let mut doc = document(1280, 800).unwrap();
        assert!(
            doc.renderer
                .document
                .get_element_by_id("inspector-panel")
                .is_some()
        );
        assert!(
            doc.renderer
                .document
                .get_element_by_id("bottom-diagnostics-tab")
                .is_none()
        );
        assert!(
            doc.renderer
                .document
                .get_element_by_id("bottom-scenario-tab")
                .is_none()
        );
        assert!(
            doc.renderer
                .document
                .get_element_by_id("bottom-audit-tab")
                .is_none()
        );

        let (_, _, iw, ih) = bounds(&doc, "inspector-panel");
        assert_eq!((iw, ih), (0.0, 0.0));
        let diagnostics_id = doc
            .renderer
            .document
            .get_element_by_id("diagnostics-tab")
            .unwrap();
        assert!(
            !accessibility::tree(&doc)
                .nodes
                .iter()
                .any(|(id, _)| id.0 == diagnostics_id.as_u64())
        );

        click_id(&mut doc, "dock-right");
        assert_eq!(inspector_dock(&doc), crate::viewport::InspectorDock::Right);
        let (_, _, rw, rh) = bounds(&doc, "inspector-panel");
        assert!(rw > 0.0 && rh > 0.0);

        click_id(&mut doc, "scenario-tab");
        let scenario = doc
            .renderer
            .document
            .get_element_by_id("scenario-tab")
            .unwrap();
        assert_eq!(
            doc.renderer
                .document
                .get_node(scenario)
                .unwrap()
                .attr("aria-selected".into()),
            Some("true")
        );

        click_id(&mut doc, "dock-bottom");
        assert_eq!(inspector_dock(&doc), crate::viewport::InspectorDock::Bottom);
        let (_, _, bw, bh) = bounds(&doc, "inspector-panel");
        assert!(bw > 0.0 && bh > 0.0);
        assert_eq!(
            doc.renderer
                .document
                .get_node(scenario)
                .unwrap()
                .attr("aria-selected".into()),
            Some("true"),
            "switching Right -> Bottom must preserve active inspector sub-tab"
        );

        click_id(&mut doc, "audit-tab");
        click_id(&mut doc, "dock-hidden");
        assert_eq!(bounds(&doc, "inspector-panel").2, 0.0);
        click_id(&mut doc, "dock-right");
        let audit = doc
            .renderer
            .document
            .get_element_by_id("audit-tab")
            .unwrap();
        assert_eq!(
            doc.renderer
                .document
                .get_node(audit)
                .unwrap()
                .attr("aria-selected".into()),
            Some("true"),
            "switching Bottom -> Off -> Right must preserve active inspector sub-tab"
        );
    }

    #[test]
    fn bottom_and_right_docks_never_overlap_preview_card_or_third_cli_line() {
        let preview = DemoPreview {
            core_reachable: true,
            admin_reachable: true,
            core_status: "HTTP/1.1 200 OK".into(),
            admin_status: "Listening (fail-closed · bearer token required)".into(),
            renderer_label: "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)".into(),
            ..DemoPreview::default()
        };
        for (w, h) in [(1280, 800), (1100, 720), (640, 480)] {
            let mut doc = document_with_preview(w, h, &preview).unwrap();
            let (cx, _, cw, _) = bounds(&doc, "content-reservation");
            let (ix, _, _, _) = bounds(&doc, "inspector-panel");
            assert!(
                cx + cw <= ix + 0.5,
                "right dock overlaps content at {w}x{h}: content_right={} inspector_left={ix}",
                cx + cw
            );

            click_id(&mut doc, "dock-bottom");
            let (_, cy, _, ch) = bounds(&doc, "content-reservation");
            let (_, iy, _, ih) = bounds(&doc, "inspector-panel");
            assert!(ih > 0.0);
            assert!(
                cy + ch <= iy + 0.5,
                "bottom dock overlaps content at {w}x{h}: content_bottom={} inspector_top={iy}",
                cy + ch
            );
            if h >= 720 {
                let (_, l3y, _, l3h) = bounds(&doc, "cmd-line-3");
                assert!(
                    l3y + l3h <= iy + 0.5 && l3y + l3h <= cy + ch + 0.5,
                    "3rd CLI line obscured by bottom dock at {w}x{h}: line3_bottom={} inspector_top={iy}",
                    l3y + l3h
                );
            }
        }
    }

    #[test]
    fn status_strings_wrap_cleanly_without_ellipsis_truncation() {
        let styles = management_styles();
        let detail_rule = styles
            .lines()
            .find(|line| line.starts_with(".status-detail{"))
            .expect("status-detail CSS rule");
        assert!(!detail_rule.contains("text-overflow:ellipsis"));
        assert!(!detail_rule.contains("white-space:nowrap"));

        let preview = DemoPreview {
            core_reachable: true,
            admin_reachable: true,
            core_status: "HTTP/1.1 200 OK".into(),
            admin_status: "Listening (fail-closed · bearer token required)".into(),
            renderer_label: "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)".into(),
            ..DemoPreview::default()
        };
        for (w, h) in [(1280, 800), (640, 480)] {
            let mut doc = document_with_preview(w, h, &preview).unwrap();
            for dock in ["dock-right", "dock-bottom", "dock-hidden"] {
                click_id(&mut doc, dock);
                let (card_x, _, card_w, _) = bounds(&doc, "content-reservation");
                for element in doc.elements() {
                    if element
                        .attributes
                        .get("class")
                        .is_some_and(|c| c.contains("status-detail"))
                    {
                        let node_id = doc
                            .renderer
                            .document
                            .get_element_by_id(&element.id)
                            .unwrap();
                        let node = doc.renderer.document.get_node(node_id).unwrap();
                        let pos = node.absolute_position(0.0, 0.0);
                        let size = node.final_layout().size;
                        assert!(size.width > 0.0 && size.height >= 14.0);
                        assert!(
                            pos.x + size.width <= card_x + card_w + 1.0,
                            "status-detail overflows container at {w}x{h} ({dock})"
                        );
                    }
                }
                let (bx, _, bw, _) = bounds(&doc, "dock-bottom");
                assert!(
                    bx + bw <= w as f32 + 0.5,
                    "dock controls clipped off toolbar at {w}x{h} ({dock})"
                );
            }
        }
    }

    #[test]
    fn standalone_controls_have_no_phantom_buttons_and_disabled_rationale() {
        let doc = document(1280, 800).unwrap();
        for enabled_id in ["tab-new", "tab-close-0", "nav-go", "nav-home"] {
            let node = doc.renderer.document.get_element_by_id(enabled_id).unwrap();
            let dom = doc.renderer.document.get_node(node).unwrap();
            assert!(
                dom.attr("disabled".into()).is_none(),
                "{enabled_id} should be enabled in standalone"
            );
        }
        for disabled_id in ["nav-back", "nav-forward", "nav-reload", "nav-stop"] {
            let node = doc
                .renderer
                .document
                .get_element_by_id(disabled_id)
                .unwrap();
            let dom = doc.renderer.document.get_node(node).unwrap();
            assert!(dom.attr("disabled".into()).is_some());
            assert_eq!(dom.attr("aria-disabled".into()), Some("true"));
            let label = dom.attr("aria-label".into()).unwrap_or("");
            assert!(
                label.contains("disabled"),
                "{disabled_id} missing accessible disabled rationale: {label:?}"
            );
        }
    }

    #[test]
    fn preview_enables_integrated_window_controls_while_keeping_cef_nav_disabled() {
        let doc = document_with_preview(1280, 800, &DemoPreview::default()).unwrap();
        for id in ["window-minimize", "window-maximize", "window-close"] {
            let node = doc.renderer.document.get_element_by_id(id).unwrap();
            let dom = doc.renderer.document.get_node(node).unwrap();
            assert!(
                dom.attr("disabled".into()).is_none(),
                "{id} must be enabled in borderless preview mode"
            );
        }
        for id in ["nav-back", "nav-forward", "nav-reload", "nav-stop"] {
            let node = doc.renderer.document.get_element_by_id(id).unwrap();
            let dom = doc.renderer.document.get_node(node).unwrap();
            assert!(
                dom.attr("disabled".into()).is_some(),
                "{id} must remain disabled in preview mode"
            );
        }
    }

    #[test]
    fn ui45_inspector_action_buttons_meet_target_size_and_stay_within_dock_bounds() {
        for (w, h) in [(640, 480), (1280, 800)] {
            let mut doc = document_for_cef_browse(w, h, None).unwrap();
            for dock in ["dock-right", "dock-bottom"] {
                click_id(&mut doc, dock);
                let (ix, _, iw, _) = bounds(&doc, "inspector-panel");
                for btn_id in ["inspector-copy-json", "inspector-refresh"] {
                    let (bx, _, bw, bh) = bounds(&doc, btn_id);
                    assert!(
                        bh >= 28.0 && bw > 0.0,
                        "{btn_id} must meet >=28 DIP target height at {w}x{h} ({dock}): {bw}x{bh}"
                    );
                    assert!(
                        bx >= ix - 0.5 && bx + bw <= ix + iw + 1.0,
                        "{btn_id} overflows inspector bounds at {w}x{h} ({dock}): btn=({bx},{bw}) insp=({ix},{iw})"
                    );
                }
            }
        }
    }
}
