//! Owned-window chrome only. No global hooks or target-page control bridge.
use meari_native::infrastructure::window::NativeScopedParent;
use std::io;
use windows::Win32::{Foundation::*, UI::WindowsAndMessaging::*};
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};

fn hwnd(parent: &NativeScopedParent<'_>) -> io::Result<HWND> {
    let RawWindowHandle::Win32(handle) = parent.window_handle().map_err(io::Error::other)?.as_raw()
    else {
        return Err(io::Error::other("Win32 parent required"));
    };
    Ok(HWND(handle.hwnd.get() as *mut _))
}

#[allow(unsafe_code)]
pub fn remove_decorations(parent: &NativeScopedParent<'_>) -> io::Result<()> {
    let hwnd = hwnd(parent)?;
    // SAFETY: live scoped Meari parent on its UI thread. Retain system menu and
    // minimize/maximize capabilities; do not alter CEF or any foreign window.
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        SetLastError(ERROR_SUCCESS);
        SetWindowLongPtrW(
            hwnd,
            GWL_STYLE,
            (style | WS_CLIPCHILDREN.0 as isize) & !((WS_CAPTION | WS_THICKFRAME).0 as isize),
        );
        if GetLastError() != ERROR_SUCCESS {
            return Err(io::Error::last_os_error());
        }
        SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        )
        .map_err(io::Error::other)?;
        if GetWindowLongPtrW(hwnd, GWL_STYLE) & ((WS_CAPTION | WS_THICKFRAME).0 as isize) != 0 {
            return Err(io::Error::other(
                "native decoration removal readback failed",
            ));
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub fn apply(
    parent: &NativeScopedParent<'_>,
    command: humanymous_browser::window_chrome::WindowCommand,
) -> io::Result<()> {
    use humanymous_browser::window_chrome::WindowCommand;
    let hwnd = hwnd(parent)?;
    // SAFETY: UI-thread access to this host only. Close uses lifecycle wake instead.
    unsafe {
        let show = match command {
            WindowCommand::Minimize => SW_MINIMIZE,
            WindowCommand::ToggleMaximize if IsZoomed(hwnd).as_bool() => SW_RESTORE,
            WindowCommand::ToggleMaximize => SW_MAXIMIZE,
            WindowCommand::Close => {
                return Err(io::Error::other("close requires lifecycle coordinator"));
            }
        };
        let _ = ShowWindow(hwnd, show);
    }
    Ok(())
}

/// UI-thread drag state stores geometry, never an HWND or foreign owner.
pub struct Drag {
    cursor: POINT,
    rect: RECT,
    edge: Option<humanymous_browser::frame_geometry::Edge>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerAction {
    None,
    Resize(humanymous_browser::frame_geometry::Edge),
    TitleDrag,
}

fn validate_dpi(dpi: u32) -> io::Result<u32> {
    if !(48..=768).contains(&dpi) {
        return Err(io::Error::other("parent DPI unavailable"));
    }
    Ok(dpi)
}

/// Blank title-strip drag region in physical pixels, bounded away from tabs,
/// caption buttons, and outer resize strips across 100%-200% HiDPI.
pub fn title_bar_hit(client_width: i32, client_height: i32, dpi: u32, x: f64, y: f64) -> bool {
    if client_width < 1
        || client_height < 1
        || !(48..=768).contains(&dpi)
        || !x.is_finite()
        || !y.is_finite()
    {
        return false;
    }
    let scale = f64::from(dpi) / 96.0;
    let strip_height = (humanymous_browser::viewport::TAB_STRIP_DIP * scale).round();
    let drag_left = (330.0 * scale).round();
    let drag_right = f64::from(client_width) - (150.0 * scale).round();
    drag_right > drag_left && x >= drag_left && x < drag_right && y >= 0.0 && y < strip_height
}

pub fn classify_pointer_press(
    client_width: i32,
    client_height: i32,
    dpi: u32,
    maximized: bool,
    x: f64,
    y: f64,
) -> PointerAction {
    if maximized {
        return PointerAction::None;
    }
    if let Some(edge) =
        humanymous_browser::frame_geometry::hit(client_width, client_height, dpi, x, y)
    {
        return PointerAction::Resize(edge);
    }
    if title_bar_hit(client_width, client_height, dpi, x, y) {
        PointerAction::TitleDrag
    } else {
        PointerAction::None
    }
}

#[allow(unsafe_code)]
pub fn pointer_event(
    parent: &NativeScopedParent<'_>,
    event: &winit::event::WindowEvent,
    drag: &mut Option<Drag>,
    doc_drag_hit: Option<bool>,
) -> io::Result<()> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetCapture, ReleaseCapture, SetCapture, SetFocus,
    };
    use winit::event::{ButtonSource, ElementState, MouseButton, WindowEvent};
    let hwnd = hwnd(parent)?;
    // SAFETY: scoped live host on its UI thread. Capture only starts in blank
    // chrome; no global hook. Every move rechecks current owned capture. Release
    // on button-up/focus loss; no HWND survives this callback or enters drag state.
    unsafe {
        match event {
            WindowEvent::PointerButton {
                state: ElementState::Pressed,
                button: ButtonSource::Mouse(MouseButton::Left),
                position,
                ..
            } => {
                // A parent chrome press must transfer OS keyboard focus too.
                // Meari DOM focus alone leaves the separate CEF child receiving keys.
                let _ = SetFocus(Some(hwnd));
                let mut client = RECT::default();
                GetClientRect(hwnd, &mut client).map_err(io::Error::other)?;
                let dpi = validate_dpi(windows::Win32::UI::HiDpi::GetDpiForWindow(hwnd))?;
                let maximized = IsZoomed(hwnd).as_bool();
                let mut action = classify_pointer_press(
                    client.right,
                    client.bottom,
                    dpi,
                    maximized,
                    position.x,
                    position.y,
                );
                if !maximized
                    && !matches!(action, PointerAction::Resize(_))
                    && let Some(hit) = doc_drag_hit
                {
                    action = if hit {
                        PointerAction::TitleDrag
                    } else {
                        PointerAction::None
                    };
                }
                if action != PointerAction::None {
                    let edge = match action {
                        PointerAction::Resize(edge) => Some(edge),
                        PointerAction::TitleDrag | PointerAction::None => None,
                    };
                    let mut start = Drag {
                        cursor: POINT::default(),
                        rect: RECT::default(),
                        edge,
                    };
                    GetWindowRect(hwnd, &mut start.rect).map_err(io::Error::other)?;
                    // Use the event's press point, not a later global cursor sample:
                    // queued/fast drags may already have reached their endpoint.
                    start.cursor = POINT {
                        x: start.rect.left.saturating_add(position.x.round() as i32),
                        y: start.rect.top.saturating_add(position.y.round() as i32),
                    };
                    SetCapture(hwnd);
                    if GetCapture() == hwnd {
                        *drag = Some(start);
                    }
                }
            }
            WindowEvent::PointerMoved { position, .. } => {
                let mut client = RECT::default();
                GetClientRect(hwnd, &mut client).map_err(io::Error::other)?;
                let dpi = validate_dpi(windows::Win32::UI::HiDpi::GetDpiForWindow(hwnd))?;
                let maximized = IsZoomed(hwnd).as_bool();
                let edge = humanymous_browser::frame_geometry::hit(
                    client.right,
                    client.bottom,
                    dpi,
                    position.x,
                    position.y,
                );
                if let Some(edge) = drag.as_ref().and_then(|d| d.edge).or(edge) {
                    SetCursor(Some(
                        LoadCursorW(None, cursor_for(edge, maximized)).map_err(io::Error::other)?,
                    ));
                }
                if GetCapture() != hwnd {
                    *drag = None;
                }
                if let Some(start) = drag {
                    let mut cursor = POINT::default();
                    GetCursorPos(&mut cursor).map_err(io::Error::other)?;
                    let dx = cursor.x.saturating_sub(start.cursor.x);
                    let dy = cursor.y.saturating_sub(start.cursor.y);
                    let original = [
                        start.rect.left,
                        start.rect.top,
                        start.rect.right,
                        start.rect.bottom,
                    ];
                    let rect = match start.edge {
                        Some(edge) => {
                            humanymous_browser::frame_geometry::resize(original, edge, dx, dy, dpi)
                                .map_err(io::Error::other)?
                        }
                        None => [
                            original[0].saturating_add(dx),
                            original[1].saturating_add(dy),
                            original[2].saturating_add(dx),
                            original[3].saturating_add(dy),
                        ],
                    };
                    SetWindowPos(
                        hwnd,
                        None,
                        rect[0],
                        rect[1],
                        rect[2] - rect[0],
                        rect[3] - rect[1],
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    )
                    .map_err(io::Error::other)?;
                }
            }
            WindowEvent::PointerButton {
                state: ElementState::Released,
                button: ButtonSource::Mouse(MouseButton::Left),
                ..
            }
            | WindowEvent::ScaleFactorChanged { .. }
            | WindowEvent::Focused(false)
                if drag.take().is_some() && GetCapture() == hwnd =>
            {
                let _ = ReleaseCapture();
            }
            _ => (),
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
pub fn is_minimized_or_zero(parent: &NativeScopedParent<'_>) -> io::Result<bool> {
    let hwnd = hwnd(parent)?;
    let mut client = RECT::default();
    // SAFETY: read-only current owned parent check under the UI-thread lease.
    unsafe {
        if IsIconic(hwnd).as_bool() {
            return Ok(true);
        }
        GetClientRect(hwnd, &mut client).map_err(io::Error::other)?;
        Ok(client.right <= 0 || client.bottom <= 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Observation {
    pub minimized: bool,
    pub maximized: bool,
    pub screen_rect: [i32; 4],
    pub cursor: &'static str,
}
#[allow(unsafe_code)]
pub fn observe(parent: &NativeScopedParent<'_>) -> io::Result<Observation> {
    let hwnd = hwnd(parent)?;
    let mut rect = RECT::default();
    // SAFETY: read-only current owned parent observation under the UI-thread lease.
    unsafe {
        GetWindowRect(hwnd, &mut rect).map_err(io::Error::other)?;
        Ok(Observation {
            minimized: IsIconic(hwnd).as_bool(),
            maximized: IsZoomed(hwnd).as_bool(),
            screen_rect: [rect.left, rect.top, rect.right, rect.bottom],
            cursor: cursor_name(),
        })
    }
}

fn cursor_for(
    edge: humanymous_browser::frame_geometry::Edge,
    maximized: bool,
) -> windows::core::PCWSTR {
    use humanymous_browser::frame_geometry::Edge::*;
    if maximized {
        return IDC_ARROW;
    }
    match edge {
        West | East => IDC_SIZEWE,
        North | South => IDC_SIZENS,
        NorthWest | SouthEast => IDC_SIZENWSE,
        NorthEast | SouthWest => IDC_SIZENESW,
    }
}
#[allow(unsafe_code)]
fn cursor_name() -> &'static str {
    // SAFETY: read OS cursor identity; load shared system cursors, never destroy them.
    unsafe {
        let mut info = CURSORINFO {
            cbSize: std::mem::size_of::<CURSORINFO>() as u32,
            ..Default::default()
        };
        if GetCursorInfo(&mut info).is_err() {
            return "unknown";
        }
        for (id, name) in [
            (IDC_ARROW, "arrow"),
            (IDC_IBEAM, "text"),
            (IDC_HAND, "pointer"),
            (IDC_NO, "not_allowed"),
            (IDC_SIZEWE, "ew_resize"),
            (IDC_SIZENS, "ns_resize"),
            (IDC_SIZENWSE, "nwse_resize"),
            (IDC_SIZENESW, "nesw_resize"),
        ] {
            if LoadCursorW(None, id).is_ok_and(|cursor| cursor == info.hCursor) {
                return name;
            }
        }
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximized_edges_use_arrow_instead_of_resize_cursor() {
        use humanymous_browser::frame_geometry::Edge::*;
        for edge in [
            West, East, North, South, NorthWest, NorthEast, SouthWest, SouthEast,
        ] {
            assert_eq!(cursor_for(edge, true), IDC_ARROW);
            assert_ne!(cursor_for(edge, false), IDC_ARROW);
        }
    }

    #[test]
    fn hidpi_hit_testing_and_title_drag_scale_cleanly_from_100_to_200_percent() {
        use humanymous_browser::frame_geometry::{Edge, RESIZE_DIP};
        for dpi in [96, 120, 144, 192] {
            let scale = f64::from(dpi) / 96.0;
            let width = (1280.0 * scale).round() as i32;
            let height = (800.0 * scale).round() as i32;
            let edge = (RESIZE_DIP * scale).round();
            // Outer physical perimeter hits resize strips, never TitleDrag.
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, 0.0, 0.0),
                PointerAction::Resize(Edge::NorthWest)
            );
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, f64::from(width) - 0.5, 0.5),
                PointerAction::Resize(Edge::NorthEast)
            );
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, edge - 0.5, 200.0),
                PointerAction::Resize(Edge::West)
            );
            // Blank title strip inside tab bar triggers TitleDrag only below North resize edge.
            let title_x = (500.0 * scale).round();
            let title_y = edge + 1.0;
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, title_x, title_y),
                PointerAction::TitleDrag
            );
            // Top resize strip wins over title drag at y < edge.
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, title_x, edge - 0.5),
                PointerAction::Resize(Edge::North)
            );
            // Below tab strip / inside page or address bar is never TitleDrag or Resize.
            let strip_h = (humanymous_browser::viewport::TAB_STRIP_DIP * scale).round();
            assert_eq!(
                classify_pointer_press(width, height, dpi, false, title_x, strip_h),
                PointerAction::None
            );
            // Maximized suppresses both resize and title drag.
            assert_eq!(
                classify_pointer_press(width, height, dpi, true, 0.0, 0.0),
                PointerAction::None
            );
            assert_eq!(
                classify_pointer_press(width, height, dpi, true, title_x, title_y),
                PointerAction::None
            );
        }
        assert!(validate_dpi(0).is_err());
        assert!(validate_dpi(96).is_ok());
        assert!(!title_bar_hit(1280, 800, 96, f64::NAN, 10.0));
        assert!(!title_bar_hit(400, 300, 96, 350.0, 10.0));
    }
}
