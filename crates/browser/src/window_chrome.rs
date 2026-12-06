//! Named window controls share pointer, keyboard and AccessKit activation paths.
use crate::icons::{self, Icon};
use meari::domain::{Attribute, Node, NodeKind, Span, Value};
use meari_native::infrastructure::document::InteractiveDocument;

/// Intent for the current owned window, never target-page authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowCommand {
    /// Minimize the host.
    Minimize,
    /// Toggle maximize/restore.
    ToggleMaximize,
    /// Request coordinated CEF and host close.
    Close,
}

const BUTTONS: [(&str, &str, Icon, WindowCommand); 3] = [
    (
        "window-minimize",
        "Minimize window",
        Icon::Minimize,
        WindowCommand::Minimize,
    ),
    (
        "window-maximize",
        "Maximize or restore window",
        Icon::Maximize,
        WindowCommand::ToggleMaximize,
    ),
    (
        "window-close",
        "Close window",
        Icon::Close,
        WindowCommand::Close,
    ),
];

/// Render the local title-strip controls. Standalone decorated windows hide
/// them so native OS caption buttons are never duplicated.
pub fn controls(enabled: bool) -> Node {
    fn attr(name: &str, value: &str) -> Attribute {
        Attribute {
            name: name.into(),
            value: Value::String(value.into()),
        }
    }
    let mut container_attrs = vec![attr("className", "window-controls")];
    if !enabled {
        container_attrs.push(Attribute {
            name: "hidden".into(),
            value: Value::Bool(true),
        });
    }
    Node {
        span: Span::default(),
        kind: NodeKind::Element {
            tag: "div".into(),
            attributes: container_attrs,
            children: BUTTONS
                .iter()
                .map(|(id, label, icon, _)| {
                    let mut attributes = vec![
                        attr("id", id),
                        attr("aria-label", label),
                        attr("title", label),
                        attr("className", "window-button"),
                    ];
                    if !enabled {
                        attributes.push(attr("disabled", "true"));
                    }
                    Node {
                        span: Span::default(),
                        kind: NodeKind::Element {
                            tag: "button".into(),
                            attributes,
                            children: vec![icons::node(*icon)],
                        },
                    }
                })
                .collect(),
        },
    }
}

/// Read new local button requests once; unknown paths cannot become native commands.
pub fn commands_since(doc: &InteractiveDocument, after: usize) -> (usize, Vec<WindowCommand>) {
    fn paths(node: &Node, path: String, output: &mut Vec<(String, WindowCommand)>) {
        if let NodeKind::Element {
            attributes,
            children,
            ..
        } = &node.kind
        {
            for (id, _, _, command) in BUTTONS {
                if attributes
                    .iter()
                    .any(|a| a.name == "id" && a.value == Value::String(id.into()))
                {
                    output.push((path.clone(), command));
                }
            }
            for (index, child) in children.iter().enumerate() {
                paths(child, format!("{path}/{index}"), output);
            }
        }
    }
    let mut paths_found = Vec::new();
    paths(&doc.source.root, "0".into(), &mut paths_found);
    let commands = doc
        .activation_requests
        .iter()
        .skip(after)
        .take(16)
        .filter_map(|path| {
            paths_found
                .iter()
                .find(|(known, _)| known == path)
                .map(|(_, command)| *command)
        })
        .collect();
    (doc.activation_requests.len(), commands)
}

/// Return true when a CSS-pixel hit inside the top tab strip lands on draggable empty
/// chrome rather than tabs, buttons, inputs, or outer window resize strips.
pub fn is_drag_region_hit(doc: &InteractiveDocument, logical_x: f64, logical_y: f64) -> bool {
    if !logical_x.is_finite()
        || !logical_y.is_finite()
        || logical_x < 0.0
        || logical_y < 0.0
        || logical_y >= crate::viewport::TAB_STRIP_DIP
    {
        return false;
    }
    let mut in_tab_strip = false;
    for node_id in doc
        .renderer
        .document
        .elements_from_point(logical_x as f32, logical_y as f32)
    {
        let Some(node) = doc.renderer.document.get_node(node_id) else {
            continue;
        };
        let Some(element) = node.element_data() else {
            continue;
        };
        if matches!(element.name.local.as_ref(), "button" | "input" | "a")
            || node.attr("role".into()) == Some("tab")
        {
            return false;
        }
        let classes = node.attr("class".into()).unwrap_or("");
        if classes.split_whitespace().any(|c| c == "resize-hit") {
            return false;
        }
        if classes.split_whitespace().any(|c| c == "tab-strip") {
            in_tab_strip = true;
        }
    }
    in_tab_strip
}

/// Eight app-owned hit strips stay outside the actual CEF child.
pub fn resize_regions() -> Node {
    Node {
        span: Span::default(),
        kind: NodeKind::Element {
            tag: "div".into(),
            attributes: vec![],
            children: ["n", "s", "e", "w", "nw", "ne", "sw", "se"]
                .iter()
                .map(|edge| Node {
                    span: Span::default(),
                    kind: NodeKind::Element {
                        tag: "div".into(),
                        attributes: vec![
                            Attribute {
                                name: "className".into(),
                                value: Value::String(format!("resize-hit resize-{edge}")),
                            },
                            Attribute {
                                name: "aria-hidden".into(),
                                value: Value::String("true".into()),
                            },
                        ],
                        children: vec![],
                    },
                })
                .collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blitz_dom::Document;
    use meari_native::{domain::Viewport, infrastructure::accessibility};

    #[test]
    fn native_window_buttons_route_ax_once_and_ignore_unknown_paths() {
        let mut doc = InteractiveDocument::new(
            crate::ui::component_with_window_controls(true),
            crate::ui::management_styles(),
            Viewport {
                width: 1100,
                height: 720,
                dark: true,
            },
        )
        .unwrap();
        let mut cursor = 0;
        for (id, _, _, expected) in BUTTONS {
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
            let (next, commands) = commands_since(&doc, cursor);
            assert_eq!(commands, vec![expected]);
            cursor = next;
            assert!(commands_since(&doc, cursor).1.is_empty());
        }
        doc.activation_requests
            .push("target-page/window-close".into());
        assert!(commands_since(&doc, cursor).1.is_empty());
        assert!(doc.file_requests.is_empty());
        assert!(doc.callback_scope().is_none());
    }

    #[test]
    fn keyboard_close_uses_same_named_button_path() {
        use blitz_traits::events::{BlitzKeyEvent, KeyState, UiEvent};
        use keyboard_types::{Code, Key, Location, Modifiers, NamedKey};
        let mut doc = InteractiveDocument::new(
            crate::ui::component_with_window_controls(true),
            crate::ui::management_styles(),
            Viewport {
                width: 1100,
                height: 720,
                dark: true,
            },
        )
        .unwrap();
        let close = doc
            .renderer
            .document
            .get_element_by_id("window-close")
            .unwrap();
        doc.renderer.document.set_focus_to(close);
        doc.handle_ui_event(UiEvent::KeyDown(BlitzKeyEvent {
            key: Key::Named(NamedKey::Enter),
            code: Code::Enter,
            modifiers: Modifiers::empty(),
            location: Location::Standard,
            is_auto_repeating: false,
            is_composing: false,
            state: KeyState::Pressed,
            text: None,
        }));
        assert_eq!(commands_since(&doc, 0).1, vec![WindowCommand::Close]);
        assert!(doc.last_error.is_none());
    }

    #[test]
    fn drag_region_hit_distinguishes_empty_tab_strip_from_buttons_tabs_and_edges() {
        let doc = crate::ui::document_with_preview(1100, 720, &crate::ui::DemoPreview::default())
            .unwrap();
        let rect = |id: &str| {
            let node_id = doc.renderer.document.get_element_by_id(id).unwrap();
            let node = doc.renderer.document.get_node(node_id).unwrap();
            let pos = node.absolute_position(0.0, 0.0);
            let size = node.final_layout().size;
            (
                f64::from(pos.x),
                f64::from(pos.y),
                f64::from(size.width),
                f64::from(size.height),
            )
        };
        // Blank space after `+` (around x=480, y=16 in 1100px width) is draggable.
        assert!(is_drag_region_hit(&doc, 480.0, 16.0));
        // Top 3px resize edge and toolbar (y >= 34) are never drag-region hits.
        assert!(!is_drag_region_hit(&doc, 480.0, 1.0));
        assert!(!is_drag_region_hit(&doc, 480.0, 50.0));
        // Interactive controls inside the strip (tab, close, +, min/max/close) are excluded.
        for id in [
            "tab-select-0",
            "tab-close-0",
            "tab-new",
            "window-minimize",
            "window-maximize",
            "window-close",
        ] {
            let (x, y, w, h) = rect(id);
            assert!(
                !is_drag_region_hit(&doc, x + w * 0.5, y + h * 0.5),
                "{id} center must not trigger window drag"
            );
        }
    }
}
