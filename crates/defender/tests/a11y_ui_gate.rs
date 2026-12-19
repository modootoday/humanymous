//! Track 2 ARIA-AT and keyboard accessibility regression gate for Pass and Console UI.
//!
//! Governed by `sot:root/a11y-offline-benchmark`. Verifies static HTML landmarks,
//! W3C ARIA-AT horizontal-slider, command-button, and modal-dialog contracts,
//! keyboard-only operability, and zero motor gating (`MotorEvidence::Off`).
//!
//! Component-only regression gate: never replaces real-human assistive-technology
//! verification (`docs/how-to/run-human-test-lab.md`).

use humanymous_defender::a11y_benchmark::sources::{RESEARCH_SUBMODULES, verify_submodule};
use humanymous_runtime::gateway::console;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

#[derive(Debug, Clone)]
struct ElementTag {
    name: String,
    attrs: BTreeMap<String, String>,
    inner_text: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn strip_tags(fragment: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_owned()
}

fn parse_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' {
            break;
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = raw[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let v = raw[val_start..i].to_owned();
                if i < bytes.len() {
                    i += 1;
                }
                v
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                raw[val_start..i].to_owned()
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            attrs.insert(key, value);
        }
    }
    attrs
}

/// Extract static markup elements before the inline `<script>` block.
fn static_markup_elements(html: &str) -> Vec<ElementTag> {
    let markup = html.split("<script>").next().unwrap_or(html);
    let mut elements = Vec::new();
    let mut pos = 0;
    while let Some(rel_open) = markup[pos..].find('<') {
        let open = pos + rel_open;
        let rest = &markup[open + 1..];
        let Some(rel_close) = rest.find('>') else {
            break;
        };
        let tag_body = rest[..rel_close].trim();
        let after_open = open + 1 + rel_close + 1;
        pos = after_open;

        if tag_body.is_empty()
            || tag_body.starts_with('/')
            || tag_body.starts_with('!')
            || tag_body.starts_with('?')
        {
            continue;
        }
        let name_end = tag_body
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(tag_body.len());
        let name = tag_body[..name_end].to_ascii_lowercase();
        let attr_slice = &tag_body[name_end..];
        let attrs = parse_attrs(attr_slice);
        let close_needle = format!("</{name}>");
        let inner_text = if let Some(rel_end) = markup[after_open..].find(&close_needle) {
            strip_tags(&markup[after_open..after_open + rel_end])
        } else {
            String::new()
        };
        elements.push(ElementTag {
            name,
            attrs,
            inner_text,
        });
    }
    elements
}

fn find_by_id<'a>(elements: &'a [ElementTag], id: &str) -> &'a ElementTag {
    elements
        .iter()
        .find(|el| el.attrs.get("id").map(String::as_str) == Some(id))
        .unwrap_or_else(|| panic!("expected element with id=\"{id}\""))
}

fn accessible_name(el: &ElementTag) -> Option<String> {
    if let Some(label) = el.attrs.get("aria-label").filter(|s| !s.trim().is_empty()) {
        return Some(label.clone());
    }
    if !el.inner_text.trim().is_empty() {
        return Some(el.inner_text.clone());
    }
    None
}

#[test]
fn pass_html_satisfies_horizontal_slider_and_keyboard_aria_at_contract() {
    let page = fs::read_to_string(repo_root().join("web/pass.html")).expect("read web/pass.html");
    let elements = static_markup_elements(&page);

    // Document language, title, and main landmark (W3C ARIA-AT main pattern).
    let html_el = elements
        .iter()
        .find(|el| el.name == "html")
        .expect("html element");
    assert_eq!(html_el.attrs.get("lang").map(String::as_str), Some("en"));
    let title = elements
        .iter()
        .find(|el| el.name == "title")
        .expect("title element");
    assert!(
        !title.inner_text.trim().is_empty(),
        "pass.html requires a nonempty document title"
    );
    assert!(
        elements.iter().any(|el| el.name == "main"),
        "pass.html must expose a <main> landmark"
    );

    // Static horizontal-slider contract (W3C ARIA-AT horizontal-slider assertions).
    let sliders: Vec<&ElementTag> = elements
        .iter()
        .filter(|el| el.attrs.get("role").map(String::as_str) == Some("slider"))
        .collect();
    assert_eq!(sliders.len(), 3, "expected 3 static slider rows");
    for slider in sliders {
        assert_eq!(slider.attrs.get("tabindex").map(String::as_str), Some("0"));
        assert_eq!(
            slider.attrs.get("aria-orientation").map(String::as_str),
            Some("horizontal")
        );
        for req in [
            "aria-label",
            "aria-valuemin",
            "aria-valuemax",
            "aria-valuenow",
            "aria-valuetext",
        ] {
            assert!(
                slider.attrs.get(req).is_some_and(|v| !v.trim().is_empty()),
                "slider missing required attribute {req}"
            );
        }
    }

    // Dynamic slider construction and keyboard-only handlers in inline script.
    for needle in [
        "el.setAttribute('role','slider')",
        "el.setAttribute('tabindex','0')",
        "el.setAttribute('aria-orientation','horizontal')",
        "el.setAttribute('aria-label',",
        "el.setAttribute('aria-valuemin','0')",
        "el.setAttribute('aria-valuemax',",
        "el.setAttribute('aria-valuenow',",
        "el.setAttribute('aria-valuetext',",
        "c.setAttribute('aria-hidden','true')",
        "e.key==='ArrowLeft'",
        "e.key==='ArrowRight'",
        "e.key==='ArrowUp'",
        "e.key==='ArrowDown'",
        "e.key==='Home'",
        "e.key==='End'",
    ] {
        assert!(
            page.contains(needle),
            "pass.html script missing ARIA-AT slider/keyboard wiring: {needle}"
        );
    }

    // Decorative slot is hidden from assistive technology.
    let slot = find_by_id(&elements, "slot");
    assert_eq!(
        slot.attrs.get("aria-hidden").map(String::as_str),
        Some("true")
    );

    // Every static button has explicit type="button" and a nonempty accessible name.
    let buttons: Vec<&ElementTag> = elements.iter().filter(|el| el.name == "button").collect();
    assert!(buttons.len() >= 5, "expected tap + submit + newp buttons");
    for btn in buttons {
        assert_eq!(
            btn.attrs.get("type").map(String::as_str),
            Some("button"),
            "button missing type=\"button\": {btn:?}"
        );
        assert!(
            accessible_name(btn).is_some(),
            "button missing accessible name: {btn:?}"
        );
    }

    // Live status regions for screen-reader announcements.
    let status = find_by_id(&elements, "status");
    assert_eq!(status.attrs.get("role").map(String::as_str), Some("status"));
    assert_eq!(
        status.attrs.get("aria-live").map(String::as_str),
        Some("polite")
    );
    assert_eq!(
        status.attrs.get("aria-atomic").map(String::as_str),
        Some("true")
    );
    let live = find_by_id(&elements, "live");
    assert_eq!(
        live.attrs.get("aria-live").map(String::as_str),
        Some("polite")
    );

    // Explicit non-speed / accessibility help copy (AX-04).
    assert!(page.contains("No speed requirement"));
    assert!(page.contains("help/challenge-accessibility"));
}

#[test]
fn console_html_satisfies_command_button_dialog_and_landmark_aria_at_contract() {
    let page = console::page();
    let elements = static_markup_elements(page);

    let html_el = elements
        .iter()
        .find(|el| el.name == "html")
        .expect("html element");
    assert_eq!(html_el.attrs.get("lang").map(String::as_str), Some("en"));
    let nav = elements
        .iter()
        .find(|el| el.name == "nav")
        .expect("nav landmark");
    assert!(
        nav.attrs
            .get("aria-label")
            .is_some_and(|v| !v.trim().is_empty()),
        "console <nav> must carry aria-label"
    );
    assert!(
        elements.iter().any(|el| el.name == "main"),
        "console must expose a <main> landmark"
    );

    // Every static button satisfies W3C ARIA-AT command-button (role + accessible name + type).
    let buttons: Vec<&ElementTag> = elements.iter().filter(|el| el.name == "button").collect();
    assert!(
        buttons.len() >= 6,
        "expected navToggle, refreshBtn, themeBtn, d-close, cCancel, cOk"
    );
    for btn in buttons {
        assert_eq!(
            btn.attrs.get("type").map(String::as_str),
            Some("button"),
            "console button missing type=\"button\": {btn:?}"
        );
        assert!(
            accessible_name(btn).is_some(),
            "console button missing accessible name: {btn:?}"
        );
    }

    // All static decorative SVGs in nav and icon buttons are aria-hidden="true".
    let svgs: Vec<&ElementTag> = elements.iter().filter(|el| el.name == "svg").collect();
    assert!(!svgs.is_empty());
    for svg in svgs {
        assert_eq!(
            svg.attrs.get("aria-hidden").map(String::as_str),
            Some("true"),
            "decorative console <svg> must set aria-hidden=\"true\": {svg:?}"
        );
    }

    // Modal dialog contract (W3C ARIA-AT modal-dialog).
    let modal = find_by_id(&elements, "cModal");
    assert_eq!(modal.attrs.get("role").map(String::as_str), Some("dialog"));
    assert_eq!(
        modal.attrs.get("aria-modal").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        modal.attrs.get("aria-labelledby").map(String::as_str),
        Some("cTitle")
    );
    assert_eq!(
        modal.attrs.get("aria-describedby").map(String::as_str),
        Some("cMsg")
    );
    let confirm_input = find_by_id(&elements, "cInput");
    assert!(
        confirm_input
            .attrs
            .get("aria-label")
            .is_some_and(|v| !v.trim().is_empty()),
        "confirmation input #cInput must carry an accessible name"
    );

    // Live toast region and keyboard-operable nav items.
    let toast = find_by_id(&elements, "toast");
    assert_eq!(toast.attrs.get("role").map(String::as_str), Some("status"));
    assert_eq!(
        toast.attrs.get("aria-live").map(String::as_str),
        Some("polite")
    );
    assert!(page.contains("n.setAttribute('role','button')"));
    assert!(page.contains("n.setAttribute('tabindex','0')"));
    assert!(page.contains("aria-current"));
}

#[test]
fn pass_application_boundary_keeps_motor_evidence_off() {
    let pass_app = fs::read_to_string(
        repo_root().join("crates/sdk/humanymous-runtime/src/gateway/application/pass.rs"),
    )
    .expect("read application/pass.rs");
    assert!(
        pass_app.contains("MotorEvidence::Off"),
        "PassFlow must remain mounted with MotorEvidence::Off (AX-01 / AX-04)"
    );
}

#[test]
fn w3c_aria_at_pinned_assertions_align_when_submodule_present() {
    let spec = RESEARCH_SUBMODULES
        .iter()
        .find(|s| s.name == "w3c-aria-at")
        .expect("w3c-aria-at in registry");
    match verify_submodule(&repo_root(), spec) {
        Err(err) => {
            // In shallow CI checkouts without initialized research submodules,
            // verification must fail closed with the canonical refusal code.
            assert_eq!(err.reason_code(), "submodule_not_initialized");
        }
        Ok(verified) => {
            let mut ref_ids = BTreeSet::new();
            for rel in [
                "tests/apg/horizontal-slider/data/assertions.csv",
                "tests/apg/command-button/data/assertions.csv",
                "tests/apg/modal-dialog/data/assertions.csv",
            ] {
                let csv = fs::read_to_string(verified.directory.join(rel))
                    .unwrap_or_else(|e| panic!("read {rel}: {e}"));
                for line in csv.lines().skip(1) {
                    if let Some(last) = line.rsplit(',').next() {
                        let token = last.trim();
                        if !token.is_empty() {
                            ref_ids.insert(token.to_owned());
                        }
                    }
                }
            }
            for expected in [
                "slider",
                "aria-valuemin",
                "aria-valuemax",
                "aria-valuenow",
                "aria-orientation",
                "button",
                "aria-modal",
            ] {
                assert!(
                    ref_ids.contains(expected),
                    "pinned w3c-aria-at assertions missing expected refId {expected}"
                );
            }
        }
    }
}
