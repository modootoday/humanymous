//! Native management-window pilot; connects only to explicit loopback `humanymous demo`
//! listeners and never launches or probes external targets.
#![forbid(unsafe_code)]

use humanymous_browser::{
    frame_geometry::{self, Edge},
    tabs::Command,
    ui::{DemoPreview, document_with_preview},
    ui_navigation::{self, Intent, StandaloneShell},
    window_chrome::{self, WindowCommand},
};
use meari_native::{
    application::{
        WindowOptions,
        window_actions::{ResizeDirection, WindowAction},
        window_lifecycle::{
            CleanupProgress, CleanupRequest, CompletionSignal, LifecycleLimits, NativeChild,
        },
    },
    infrastructure::{
        native_host::{
            ChildWindowHost, CloseDecision, CloseRequest, HostEffects, HostLifecycle, HostStamp,
            HostTurn, IntentAdmission, NativeDocumentHandle, NativeHostRuntime, NativeWindowHost,
        },
        window::{
            NativeWindowActions, NativeWindowDriver, NativeWindowPreparation, WindowRendererChoice,
            loop_api::{
                ActiveEventLoop, ApplicationHandler, ControlFlow, EventLoop, WindowEvent, WindowId,
            },
        },
    },
};
use std::cell::{Cell, RefCell};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroU64;
use std::rc::Rc;
use std::time::{Duration, Instant};
use winit::event::{ButtonSource, ElementState, MouseButton};

fn parse_loopback(flag: &str, raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid {flag} socket address: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "{flag} must be a loopback address (127.0.0.1 or ::1)"
        ));
    }
    Ok(addr)
}

fn parse_renderer(raw: &str) -> Result<(WindowRendererChoice, &'static str), String> {
    match raw {
        "auto" => Ok((
            WindowRendererChoice::Auto,
            if cfg!(feature = "native-gpu") {
                "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)"
            } else {
                "CPU (Auto; native-gpu feature disabled)"
            },
        )),
        "gpu" => Ok((WindowRendererChoice::Gpu, "GPU required (VelloGpu)")),
        "cpu" => Ok((WindowRendererChoice::Cpu, "CPU (VelloCpu)")),
        _ => Err("invalid --renderer value (expected auto|gpu|cpu)".into()),
    }
}

fn default_renderer() -> (WindowRendererChoice, &'static str) {
    if cfg!(feature = "native-gpu") {
        (
            WindowRendererChoice::Auto,
            "GPU-preferred (Auto -> VelloGpu/VelloCpu fallback)",
        )
    } else {
        (WindowRendererChoice::Cpu, "CPU (VelloCpu)")
    }
}

fn probe_loopback_health(addr: SocketAddr, path: &str) -> (bool, String) {
    let connect_timeout = Duration::from_millis(50);
    let io_timeout = Duration::from_millis(150);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) else {
        return (false, "not listening".to_owned());
    };
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nX-Humanymous-Protocol: humanymous.browser/0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return (false, "write failed".to_owned());
    }
    let mut buf = Vec::with_capacity(512);
    let _ = stream.take(1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or("").trim();
    if status_line.is_empty() {
        (false, "empty response".to_owned())
    } else {
        (true, status_line.to_owned())
    }
}

#[derive(Default)]
struct NoopChild;

impl NativeChild for NoopChild {
    type Error = io::Error;

    fn parent_lost(&mut self) {}

    fn begin_cleanup(
        &mut self,
        _: CleanupRequest,
        _: CompletionSignal,
    ) -> Result<CleanupProgress, Self::Error> {
        Ok(CleanupProgress::Complete)
    }

    fn observe_cleanup(&mut self, _: CleanupRequest) -> Result<CleanupProgress, Self::Error> {
        Ok(CleanupProgress::Complete)
    }
}

fn issue_window_action(actions: &NativeWindowActions, next_id: &Cell<u64>, action: WindowAction) {
    let Ok(snapshot) = actions.snapshot() else {
        return;
    };
    let seq = next_id.get().saturating_add(1);
    next_id.set(seq);
    if let Some(id) = NonZeroU64::new(seq) {
        let _ = actions.request(snapshot.scope, id, action);
    }
}

fn map_resize_edge(edge: Edge) -> ResizeDirection {
    match edge {
        Edge::North => ResizeDirection::North,
        Edge::South => ResizeDirection::South,
        Edge::East => ResizeDirection::East,
        Edge::West => ResizeDirection::West,
        Edge::NorthWest => ResizeDirection::NorthWest,
        Edge::NorthEast => ResizeDirection::NorthEast,
        Edge::SouthWest => ResizeDirection::SouthWest,
        Edge::SouthEast => ResizeDirection::SouthEast,
    }
}

struct StandaloneHost {
    document: NativeDocumentHandle,
    shell: StandaloneShell,
    pending: Rc<RefCell<Vec<Intent>>>,
    close_requested: Rc<Cell<bool>>,
    actions: NativeWindowActions,
    next_action_id: Rc<Cell<u64>>,
    window_cmd_cursor: usize,
}

impl NativeWindowHost for StandaloneHost {
    type Error = io::Error;
    type CloseCheckpoint = ();

    fn admit_callback(
        &mut self,
        _: &HostStamp,
        _: &meari::application::host_callbacks::PendingCallback,
    ) -> IntentAdmission<Self::Error> {
        IntentAdmission::Rejected(io::Error::other(
            "standalone preview has no target callback bridge",
        ))
    }

    fn after_dispatch(&mut self, turn: HostTurn) -> io::Result<HostEffects> {
        let extra = std::mem::take(&mut *self.pending.borrow_mut());
        let (has_dom_intents, next_cmd_cursor, window_cmds) = self
            .document
            .try_with(|doc| {
                let dom_intents = ui_navigation::has_intents_since(doc, self.shell.cursor());
                let (next_cmd, cmds) = window_chrome::commands_since(doc, self.window_cmd_cursor);
                (dom_intents, next_cmd, cmds)
            })
            .unwrap_or((false, self.window_cmd_cursor, Vec::new()));
        self.window_cmd_cursor = next_cmd_cursor;
        let mut redraw = false;
        for cmd in window_cmds {
            match cmd {
                WindowCommand::Minimize => {
                    issue_window_action(
                        &self.actions,
                        &self.next_action_id,
                        WindowAction::SetMinimized(true),
                    );
                }
                WindowCommand::ToggleMaximize => {
                    let maximized = self
                        .actions
                        .snapshot()
                        .ok()
                        .and_then(|s| s.observed.maximized)
                        .unwrap_or(false);
                    issue_window_action(
                        &self.actions,
                        &self.next_action_id,
                        WindowAction::SetMaximized(!maximized),
                    );
                }
                WindowCommand::Close => {
                    self.close_requested.set(true);
                    redraw = true;
                }
            }
        }
        if extra.is_empty() && !has_dom_intents {
            return Ok(HostEffects {
                redraw,
                committed: None,
            });
        }
        let (outcome, receipt) = self
            .document
            .try_reproject(&turn.stamp, |doc| self.shell.apply_document(doc, &extra))
            .map_err(|error| {
                io::Error::other(format!("standalone shell update failed: {error}"))
            })?;
        if outcome.close_window {
            self.close_requested.set(true);
        }
        Ok(HostEffects {
            redraw: redraw || outcome.handled,
            committed: Some(receipt),
        })
    }

    fn close(&mut self, _: CloseRequest<Self::CloseCheckpoint>) -> CloseDecision<(), Self::Error> {
        CloseDecision::HostCleanupComplete { checkpoint: () }
    }
}

struct StandaloneApp {
    driver: NativeWindowDriver,
    document: NativeDocumentHandle,
    actions: NativeWindowActions,
    next_action_id: Rc<Cell<u64>>,
    pending: Rc<RefCell<Vec<Intent>>>,
    close_requested: Rc<Cell<bool>>,
    last_drag_click: Option<(Instant, f64, f64)>,
    modifiers: [bool; 4],
    errors: Rc<RefCell<Vec<String>>>,
}

impl StandaloneApp {
    fn check_close_or_exit(&mut self, event_loop: &dyn ActiveEventLoop) {
        if self.close_requested.replace(false) {
            let _ = self.driver.wake_handle().request_close();
        }
        if matches!(
            self.document.lifecycle(),
            HostLifecycle::Closed | HostLifecycle::ForcedIncomplete
        ) {
            event_loop.exit();
        }
    }
}

impl Drop for StandaloneApp {
    fn drop(&mut self) {
        *self.errors.borrow_mut() = self.driver.presentation_errors();
    }
}

impl ApplicationHandler for StandaloneApp {
    fn can_create_surfaces(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.can_create_surfaces(event_loop);
    }

    fn destroy_surfaces(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.destroy_surfaces(event_loop);
    }

    fn window_event(&mut self, event_loop: &dyn ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let mut queued = false;
        match &event {
            WindowEvent::ModifiersChanged(modifiers) => {
                let state = modifiers.state();
                self.modifiers = [
                    state.control_key(),
                    state.alt_key(),
                    state.shift_key(),
                    state.meta_key(),
                ];
            }
            WindowEvent::Focused(false) => {
                self.modifiers = [false; 4];
            }
            WindowEvent::KeyboardInput { event: key, .. }
                if key.state.is_pressed() && !key.repeat =>
            {
                let [ctrl, alt, shift, meta] = self.modifiers;
                let text = key.logical_key.to_text();
                let vk = match text {
                    Some("\t") => 0x09,
                    Some(t) if t.len() == 1 => u32::from(t.as_bytes()[0].to_ascii_uppercase()),
                    _ => 0,
                };
                if let Some(cmd) =
                    humanymous_browser::tabs::shortcut(vk, ctrl, alt, shift, meta, key.repeat)
                    && matches!(
                        cmd,
                        Command::New | Command::Close | Command::Cycle(_) | Command::Address
                    )
                {
                    self.pending.borrow_mut().push(Intent::Tab(cmd));
                    queued = true;
                } else if !ctrl && !alt && !meta && text == Some("\r") {
                    let focused = self
                        .document
                        .try_with(ui_navigation::address_focused)
                        .unwrap_or(false);
                    if focused
                        && let Ok(Some(addr)) = self.document.try_with(ui_navigation::address)
                    {
                        self.pending.borrow_mut().push(Intent::Open(addr));
                        queued = true;
                    }
                }
            }
            WindowEvent::PointerButton {
                state: ElementState::Pressed,
                button: ButtonSource::Mouse(MouseButton::Left),
                position,
                ..
            } => {
                if let Ok((width, height, scale)) = self.document.try_with(|doc| {
                    let vp = doc.renderer.document.viewport();
                    (
                        vp.window_size.0 as i32,
                        vp.window_size.1 as i32,
                        vp.scale_f64(),
                    )
                }) {
                    let maximized = self
                        .actions
                        .snapshot()
                        .ok()
                        .and_then(|s| s.observed.maximized)
                        .unwrap_or(false);
                    let dpi = (scale * 96.0).round() as u32;
                    if !maximized
                        && let Some(edge) =
                            frame_geometry::hit(width, height, dpi, position.x, position.y)
                    {
                        self.last_drag_click = None;
                        issue_window_action(
                            &self.actions,
                            &self.next_action_id,
                            WindowAction::BeginResize(map_resize_edge(edge)),
                        );
                        self.check_close_or_exit(event_loop);
                        return;
                    }
                    if self
                        .document
                        .try_with(|doc| {
                            window_chrome::is_drag_region_hit(
                                doc,
                                position.x / scale,
                                position.y / scale,
                            )
                        })
                        .unwrap_or(false)
                    {
                        let now = Instant::now();
                        let is_double = self.last_drag_click.is_some_and(|(prev, px, py)| {
                            now.duration_since(prev) <= Duration::from_millis(450)
                                && (position.x - px).abs() <= 6.0
                                && (position.y - py).abs() <= 6.0
                        });
                        if is_double {
                            self.last_drag_click = None;
                            issue_window_action(
                                &self.actions,
                                &self.next_action_id,
                                WindowAction::SetMaximized(!maximized),
                            );
                        } else {
                            self.last_drag_click = Some((now, position.x, position.y));
                            issue_window_action(
                                &self.actions,
                                &self.next_action_id,
                                WindowAction::BeginDrag,
                            );
                        }
                        self.check_close_or_exit(event_loop);
                        return;
                    }
                    self.last_drag_click = None;
                }
            }
            _ => {}
        }
        self.driver.window_event(event_loop, id, event);
        if queued {
            let _ = self.driver.wake_handle().wake();
        }
        self.check_close_or_exit(event_loop);
    }

    fn proxy_wake_up(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.proxy_wake_up(event_loop);
        self.check_close_or_exit(event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.about_to_wait(event_loop);
        self.check_close_or_exit(event_loop);
    }
}

fn run_standalone(
    preview: &DemoPreview,
    seconds: Option<u64>,
    title: &str,
    renderer_choice: WindowRendererChoice,
) -> Result<(), String> {
    let document = document_with_preview(1100, 720, preview)?;
    let handle = NativeDocumentHandle::new(document, 1).map_err(|error| error.to_string())?;
    let pending = Rc::new(RefCell::new(Vec::new()));
    let close_requested = Rc::new(Cell::new(false));
    let next_action_id = Rc::new(Cell::new(0));
    println!("native_window_pid={}", std::process::id());
    let event_loop = EventLoop::builder().build().map_err(|e| e.to_string())?;
    event_loop.set_control_flow(ControlFlow::Wait);
    let prepared = NativeWindowPreparation::<NoopChild>::new_with_renderer(
        &event_loop,
        handle.clone(),
        LifecycleLimits::new(1, Duration::from_secs(5)).map_err(|e| e.to_string())?,
        WindowOptions {
            title: title.into(),
        },
        None,
        renderer_choice,
    )
    .map_err(|e| e.to_string())?
    .with_decorations(false)
    .map_err(|e| e.to_string())?;
    let actions = prepared.window_actions();
    let children = prepared.children();
    let host = StandaloneHost {
        document: handle.clone(),
        shell: StandaloneShell::new(Some(preview)),
        pending: pending.clone(),
        close_requested: close_requested.clone(),
        actions: actions.clone(),
        next_action_id: next_action_id.clone(),
        window_cmd_cursor: 0,
    };
    let runtime = Rc::new(RefCell::new(NativeHostRuntime::new(
        handle.clone(),
        ChildWindowHost::new(host, children),
    )));
    let driver = prepared.attach(runtime).map_err(|e| format!("{e:?}"))?;
    if let Some(seconds) = seconds {
        let wake = driver.wake_handle();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds.clamp(1, 600)));
            let _ = wake.request_close();
        });
    }
    let errors = Rc::new(RefCell::new(Vec::new()));
    let app = StandaloneApp {
        driver,
        document: handle,
        actions,
        next_action_id,
        pending,
        close_requested,
        last_drag_click: None,
        modifiers: [false; 4],
        errors: errors.clone(),
    };
    event_loop.run_app(app).map_err(|e| e.to_string())?;
    let collected = errors.borrow();
    if !collected.is_empty() {
        return Err(collected.join("; "));
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let mut seconds: Option<u64> = None;
    let mut core_addr: SocketAddr = "127.0.0.1:8080".parse().expect("valid loopback");
    let mut admin_addr: SocketAddr = "127.0.0.1:8445".parse().expect("valid loopback");
    let (mut renderer_choice, mut renderer_label) = default_renderer();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pilot-seconds" => {
                let value = args
                    .next()
                    .ok_or("--pilot-seconds requires a value (1..600)")?;
                let parsed = value.parse::<u64>().map_err(|_| "invalid pilot duration")?;
                if !(1..=600).contains(&parsed) {
                    return Err("pilot duration must be 1..600".into());
                }
                seconds = Some(parsed);
            }
            "--demo-core" => {
                let value = args
                    .next()
                    .ok_or("--demo-core requires a loopback socket address")?;
                core_addr = parse_loopback("--demo-core", &value)?;
            }
            "--demo-admin" => {
                let value = args
                    .next()
                    .ok_or("--demo-admin requires a loopback socket address")?;
                admin_addr = parse_loopback("--demo-admin", &value)?;
            }
            "--renderer" => {
                let value = args
                    .next()
                    .ok_or("--renderer requires a value (auto|gpu|cpu)")?;
                (renderer_choice, renderer_label) = parse_renderer(&value)?;
            }
            "--help" | "-h" => {
                println!(
                    "usage: humanymous-browser [--pilot-seconds 1..600] [--demo-core 127.0.0.1:8080] [--demo-admin 127.0.0.1:8445] [--renderer auto|gpu|cpu]"
                );
                return Ok(());
            }
            _ => {
                return Err(
                    "usage: humanymous-browser [--pilot-seconds 1..600] [--demo-core 127.0.0.1:8080] [--demo-admin 127.0.0.1:8445] [--renderer auto|gpu|cpu]"
                        .into(),
                );
            }
        }
    }

    let ((core_reachable, core_status), (admin_reachable, admin_raw)) =
        std::thread::scope(|scope| {
            let core = scope.spawn(|| probe_loopback_health(core_addr, "/healthz"));
            let admin =
                scope.spawn(|| probe_loopback_health(admin_addr, "/_humanymous/admin/console"));
            (
                core.join()
                    .unwrap_or_else(|_| (false, "probe failed".to_owned())),
                admin
                    .join()
                    .unwrap_or_else(|_| (false, "probe failed".to_owned())),
            )
        });
    let admin_status = if admin_reachable && admin_raw.contains("404") {
        "Listening (fail-closed · bearer token required)".to_owned()
    } else {
        admin_raw
    };
    let preview = DemoPreview {
        core_url: format!("http://{core_addr}"),
        admin_url: format!("http://{admin_addr}"),
        core_reachable,
        admin_reachable,
        core_status,
        admin_status,
        renderer_label: renderer_label.to_owned(),
    };
    let title = if preview.core_reachable || preview.admin_reachable {
        "humanymous research browser | local demo connected"
    } else {
        "humanymous research browser | standalone preview"
    };
    run_standalone(&preview, seconds, title, renderer_choice)
}

#[cfg(test)]
mod tests {
    use super::{WindowRendererChoice, parse_loopback, parse_renderer, probe_loopback_health};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn loopback_address_parser_refuses_non_loopback_targets() {
        assert!(parse_loopback("--demo-core", "127.0.0.1:8080").is_ok());
        assert!(parse_loopback("--demo-admin", "[::1]:8445").is_ok());
        assert!(parse_loopback("--demo-core", "8.8.8.8:80").is_err());
        assert!(parse_loopback("--demo-core", "example.com:80").is_err());
    }

    #[test]
    fn renderer_flag_parser_accepts_auto_gpu_cpu_only() {
        assert_eq!(
            parse_renderer("auto").unwrap().0,
            WindowRendererChoice::Auto
        );
        assert_eq!(parse_renderer("gpu").unwrap().0, WindowRendererChoice::Gpu);
        assert_eq!(parse_renderer("cpu").unwrap().0, WindowRendererChoice::Cpu);
        assert!(parse_renderer("vulkan").is_err());
    }

    #[test]
    fn loopback_probe_answers_live_listener_and_refuses_unbound_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let live_addr = listener.local_addr().expect("live local addr");
        let server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = [0u8; 256];
                let _ = conn.read(&mut req);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let (ok, status) = probe_loopback_health(live_addr, "/healthz");
        assert!(ok);
        assert!(status.contains("200 OK"), "unexpected status: {status}");
        let _ = server.join();

        let unused_listener = TcpListener::bind("127.0.0.1:0").expect("bind unused loopback port");
        let dead_addr = unused_listener.local_addr().expect("dead local addr");
        drop(unused_listener);
        let (dead_ok, dead_status) = probe_loopback_health(dead_addr, "/healthz");
        assert!(!dead_ok);
        assert_eq!(dead_status, "not listening");
    }
}
