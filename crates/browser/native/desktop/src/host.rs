use crate::{
    child::{CefChild, Shared, State},
    native,
};
use meari_native::{
    application::{WindowOptions, window_lifecycle::*},
    infrastructure::{native_host::*, window::*},
};
use std::{
    cell::RefCell,
    io,
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use winit::{
    application::ApplicationHandler,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::WindowId,
};

struct Host;
#[path = "host_deadline.rs"]
pub(crate) mod deadline;
pub(crate) use deadline::CloseDeadline;
impl NativeWindowHost for Host {
    type Error = io::Error;
    type CloseCheckpoint = ();
    fn admit_callback(
        &mut self,
        _: &HostStamp,
        _: &meari::application::host_callbacks::PendingCallback,
    ) -> IntentAdmission<io::Error> {
        IntentAdmission::Rejected(io::Error::other(
            "qualification UI has no target callback bridge",
        ))
    }
    fn after_dispatch(&mut self, _: HostTurn) -> io::Result<HostEffects> {
        Ok(HostEffects::default())
    }
    fn close(&mut self, _: CloseRequest<()>) -> CloseDecision<(), io::Error> {
        CloseDecision::HostCleanupComplete { checkpoint: () }
    }
}
struct Pilot {
    driver: NativeWindowDriver,
    document: NativeDocumentHandle,
    controls: crate::browser_controls::Controls,
    dock: humanymous_browser::viewport::InspectorDock,
    registrar: NativeChildRegistrar<CefChild>,
    state: Shared,
    tabs: crate::tab_sessions::Sessions,
    timings: crate::shell_timings::Shared,
    parent: Option<Rc<NativeParentLease>>,
    registered: bool,
    initial_url: Option<String>,
    ticks: usize,
    window_request_cursor: usize,
    drag: Option<crate::window_frame::Drag>,
    last_drag_click: Option<(Instant, f64, f64)>,
    last_bounds: Option<(i32, i32, i32, i32, u32)>,
    focus_requested: bool,
    started: Instant,
    last_tick: Instant,
    close_requested: bool,
    pilot_seconds: Option<u64>,
    cancel_immediately: bool,
    report: Rc<RefCell<Report>>,
    renderer_accounting: Rc<RefCell<crate::renderer_status::RendererAccounting>>,
    failure: Rc<RefCell<Option<String>>>,
}
#[path = "host_report.rs"]
mod report;
use report::Report;
impl Pilot {
    fn observe_renderer(&mut self) -> io::Result<()> {
        let status = self.driver.renderer_status();
        let errors = self.driver.presentation_errors();
        let mut accounting = self.renderer_accounting.borrow_mut();
        accounting.observe(status.as_ref(), &errors);
        self.timings
            .borrow_mut()
            .record_window_frame_timings(self.driver.last_frame_timings());
        if accounting.required_gpu_violated() {
            return Err(io::Error::other(
                "required GPU renderer rejected non-hardware, fallback, or lost device",
            ));
        }
        Ok(())
    }
    fn synchronize_page_geometry(&mut self) -> io::Result<()> {
        if self.close_requested {
            return Ok(());
        }
        if self.registrar.phase().map_err(io::Error::other)? != WindowPhase::Ready {
            return Ok(());
        }
        let Some(parent) = self.parent.clone() else {
            return Ok(());
        };
        let browser = {
            let state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("state poisoned"))?;
            if !state.is_live() || !state.active {
                return Ok(());
            }
            state.browser.clone()
        };
        let Some(browser) = browser else {
            return Ok(());
        };
        parent
            .with_parent(|scoped| -> io::Result<()> {
                if crate::window_frame::is_minimized_or_zero(scoped)? {
                    return Ok(());
                }
                let (hwnd, bounds, dpi) = native::dock_geometry(scoped, self.dock)?;
                native::validate_parent(&browser, hwnd)?;
                let key = (bounds.x, bounds.y, bounds.width, bounds.height, dpi);
                if self.last_bounds != Some(key) {
                    native::resize_child(&browser, &bounds)?;
                    self.last_bounds = Some(key);
                    let mut report = self.report.borrow_mut();
                    report.resize_readbacks += 1;
                    if report.page_allocations.len() < 128 {
                        report
                            .page_allocations
                            .push(([bounds.x, bounds.y, bounds.width, bounds.height], dpi));
                    }
                }
                Ok(())
            })
            .map_err(io::Error::other)??;
        Ok(())
    }
    fn tick(&mut self) -> io::Result<()> {
        self.ticks += 1;
        if !self.close_requested
            && self
                .state
                .lock()
                .is_ok_and(|s| s.created && !s.revoked && !s.closed)
        {
            self.controls.poll()?;
        }
        if let Ok(dock) = self
            .document
            .try_with(humanymous_browser::ui::inspector_dock)
        {
            self.dock = dock;
        }
        if !self.close_requested
            && self
                .registrar
                .phase()
                .is_ok_and(|phase| phase == WindowPhase::Ready)
            && let Some(parent) = &self.parent
        {
            let (cursor, commands) = self
                .document
                .try_with(|doc| {
                    humanymous_browser::window_chrome::commands_since(
                        doc,
                        self.window_request_cursor,
                    )
                })
                .map_err(io::Error::other)?;
            self.window_request_cursor = cursor;
            if cursor > 4096 {
                return Err(io::Error::other("window intent budget exceeded"));
            }
            for command in commands {
                if self.report.borrow().window_commands.len() < 128 {
                    self.report
                        .borrow_mut()
                        .window_commands
                        .push(format!("{command:?}:requested"));
                }
                if command == humanymous_browser::window_chrome::WindowCommand::Close {
                    self.close_requested = true;
                    self.driver
                        .wake_handle()
                        .request_close()
                        .map_err(io::Error::other)?;
                    break;
                }
                parent
                    .with_parent(|scoped| crate::window_frame::apply(scoped, command))
                    .map_err(io::Error::other)??;
            }
        }
        // Windows CEF owns its dedicated UI thread. Winit remains the Meari
        // parent thread; async creation copies WindowInfo within the lease call.
        if !self.registered
            && self.registrar.phase().map_err(io::Error::other)? == WindowPhase::Ready
        {
            let state = self.state.clone();
            let dock = self.dock;
            let initial_url = self.initial_url.take();
            eprintln!("native: registered parent ready; CEF child creation begin");
            let mut parent = None;
            let lease = self
                .registrar
                .register(
                    self.registrar.stamp().map_err(io::Error::other)?,
                    |scoped, lease| {
                        let child = CefChild::create(scoped, lease, state, dock, initial_url)?;
                        parent = Some(child.parent.clone());
                        Ok(child)
                    },
                )
                .map_err(|error| {
                    io::Error::other(format!("native CEF registration: {:?}", error.problem))
                })?;
            self.parent = parent;
            self.tabs.attach_initial(
                self.state.clone(),
                self.parent
                    .clone()
                    .ok_or_else(|| io::Error::other("initial tab parent absent"))?,
                lease,
            );
            eprintln!("native: CEF child creation end");
            self.registered = true;
            self.report.borrow_mut().decorations_removed_readback = true;
            if self.cancel_immediately {
                self.report.borrow_mut().cancellation_requested = true;
                self.close_requested = true;
                self.driver
                    .wake_handle()
                    .request_close()
                    .map_err(io::Error::other)?;
            }
        }
        if self.registered
            && !self.close_requested
            && self.registrar.phase().map_err(io::Error::other)? == WindowPhase::Ready
        {
            if let Some(active) = self.tabs.step(&self.registrar, &self.document, self.dock)? {
                self.state = active.state;
                self.parent = Some(active.parent);
                self.controls.bind(self.state.clone());
                self.last_bounds = None;
                self.focus_requested = active.address;
            }
            if self.tabs.final_tab_closing() {
                self.close_requested = true;
                self.driver
                    .wake_handle()
                    .request_close()
                    .map_err(io::Error::other)?;
            }
        }
        let phase = self.registrar.phase().map_err(io::Error::other)?;
        if should_close_for_phase(self.registered, phase) {
            self.close_requested = true;
        }
        self.synchronize_page_geometry()?;
        if let Some(parent) = &self.parent {
            let browser = self
                .state
                .lock()
                .map_err(|_| io::Error::other("state poisoned"))?
                .browser
                .clone();
            if let Some(browser) = browser.filter(|_| !self.close_requested) {
                parent
                    .with_parent(|scoped| -> io::Result<()> {
                        let observation = crate::window_frame::observe(scoped)?;
                        let minimized = observation.minimized;
                        if self.report.borrow().window_observations.len() < 64
                            && self.report.borrow().window_observations.last() != Some(&observation)
                        {
                            self.report
                                .borrow_mut()
                                .window_observations
                                .push(observation);
                        }
                        // Minimized zero client size is not a drawable viewport; retain
                        // the child and last valid bounds until restoration.
                        if minimized {
                            return Ok(());
                        }
                        Ok(())
                    })
                    .map_err(io::Error::other)??;
                let mut report = self.report.borrow_mut();
                report.cef_child_created = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("state poisoned"))?
                    .created;
                report.actual_parent_matched = true;
                if !self.focus_requested {
                    crate::child::queue_action(browser.clone(), false, self.state.clone())?;
                    self.focus_requested = true;
                }
                report.focus_observed |= native::focus_observed(&browser)?;
                if self.ticks.is_multiple_of(10)
                    && report.owned_surface_transitions.len() < 64
                    && std::env::args().any(|a| a == "--native-measured-hanja")
                {
                    let surfaces = crate::measured_input::owned_surfaces()?;
                    if report.owned_surface_transitions.last() != Some(&surfaces) {
                        eprintln!(
                            "native: owned surface geometry {}",
                            serde_json::to_string(&surfaces).map_err(io::Error::other)?
                        );
                        report.owned_surface_transitions.push(surfaces);
                    }
                }
                let snapshot = native::input_snapshot(&browser)?;
                if report.input_snapshots.len() < 64
                    && report.input_snapshots.last() != Some(&snapshot)
                {
                    report.input_snapshots.push(snapshot);
                }
                // Native process tokens are independent OS observations, but process
                // type/complete sandbox policy still needs separate attestation.
                if self.started.elapsed() > Duration::from_secs(2)
                    && report.process_tokens.is_empty()
                {
                    report.process_tokens = native::owned_process_tokens()?;
                }
            }
        }
        if let Some(pilot_seconds) = self.pilot_seconds {
            if self.started.elapsed() > Duration::from_secs(pilot_seconds) && !self.close_requested
            {
                self.close_requested = true;
                self.driver
                    .wake_handle()
                    .request_close()
                    .map_err(io::Error::other)?;
            }
            if self.started.elapsed() > Duration::from_secs(pilot_seconds + 15) {
                return Err(io::Error::other("native child close timed out"));
            }
        }
        self.observe_renderer()?;
        Ok(())
    }
    fn fail(&self, event_loop: &dyn ActiveEventLoop, error: io::Error) {
        *self.failure.borrow_mut() = Some(error.to_string());
        event_loop.exit();
    }
    fn service(&mut self, event_loop: &dyn ActiveEventLoop) {
        if self.last_tick.elapsed() < Duration::from_millis(10) {
            return;
        }
        self.last_tick = Instant::now();
        if let Err(error) = self.tick() {
            self.fail(event_loop, error);
        }
        if self
            .registrar
            .phase()
            .is_ok_and(|phase| phase == WindowPhase::Closed)
        {
            event_loop.exit();
        }
    }
}
impl ApplicationHandler for Pilot {
    fn can_create_surfaces(&mut self, event_loop: &dyn ActiveEventLoop) {
        eprintln!("native: Meari surface creation begin");
        self.driver.can_create_surfaces(event_loop);
        eprintln!("native: Meari surface creation end");
        if let Err(error) = self.observe_renderer() {
            self.fail(event_loop, error);
        }
    }
    fn destroy_surfaces(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.destroy_surfaces(event_loop);
    }
    fn window_event(&mut self, event_loop: &dyn ActiveEventLoop, id: WindowId, event: WindowEvent) {
        // Geometry is already observable from Win32 when winit delivers this event.
        // Update the owned child before parent rendering, outside diagnostic polling.
        if matches!(
            event,
            WindowEvent::SurfaceResized(_) | WindowEvent::ScaleFactorChanged { .. }
        ) && let Err(error) = self.synchronize_page_geometry()
        {
            self.fail(event_loop, error);
            return;
        }
        if matches!(event, WindowEvent::KeyboardInput { .. }) {
            self.report.borrow_mut().parent_key_events += 1;
        }
        let frame_event = event.clone();
        let stage = match &event {
            WindowEvent::SurfaceResized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                Some(crate::shell_timings::Stage::MeariResizeHandler)
            }
            WindowEvent::RedrawRequested => Some(crate::shell_timings::Stage::MeariRedrawHandler),
            _ => None,
        };
        let started = stage.and_then(|_| self.timings.borrow().start());
        self.driver.window_event(event_loop, id, event);
        if let Some(stage) = stage
            && started.is_some()
        {
            let frame = self
                .driver
                .last_submission()
                .map(|s| s.ticket.scene_generation);
            self.timings
                .borrow_mut()
                .finish(stage, started, None, frame, None);
        }
        if !self.close_requested
            && let Err(error) = self.controls.event(&frame_event)
        {
            self.fail(event_loop, error);
        }
        if let Ok(dock) = self
            .document
            .try_with(humanymous_browser::ui::inspector_dock)
            && dock != self.dock
        {
            self.dock = dock;
            if let Err(error) = self.synchronize_page_geometry() {
                self.fail(event_loop, error);
                return;
            }
        }
        if let Some(parent) = &self.parent
            && !self.close_requested
        {
            let doc_drag_hit = match &frame_event {
                WindowEvent::PointerButton {
                    state: winit::event::ElementState::Pressed,
                    button: winit::event::ButtonSource::Mouse(winit::event::MouseButton::Left),
                    position,
                    ..
                } => {
                    let hit = self
                        .document
                        .try_with(|doc| {
                            let scale = doc.renderer.document.viewport().scale_f64();
                            humanymous_browser::window_chrome::is_drag_region_hit(
                                doc,
                                position.x / scale,
                                position.y / scale,
                            )
                        })
                        .ok();
                    if hit == Some(true) {
                        let now = Instant::now();
                        let is_double = self.last_drag_click.is_some_and(|(prev, px, py)| {
                            now.duration_since(prev) <= Duration::from_millis(450)
                                && (position.x - px).abs() <= 6.0
                                && (position.y - py).abs() <= 6.0
                        });
                        if is_double {
                            self.last_drag_click = None;
                            if let Ok(Err(error)) = parent.with_parent(|scoped| {
                                crate::window_frame::apply(
                                    scoped,
                                    humanymous_browser::window_chrome::WindowCommand::ToggleMaximize,
                                )
                            }) {
                                self.fail(event_loop, error);
                            }
                            return;
                        }
                        self.last_drag_click = Some((now, position.x, position.y));
                    } else {
                        self.last_drag_click = None;
                    }
                    hit
                }
                _ => None,
            };
            if let Ok(Err(error)) = parent.with_parent(|scoped| {
                crate::window_frame::pointer_event(
                    scoped,
                    &frame_event,
                    &mut self.drag,
                    doc_drag_hit,
                )
            }) {
                self.fail(event_loop, error);
            }
        }
        self.service(event_loop);
        if self
            .registrar
            .phase()
            .is_ok_and(|phase| should_close_for_phase(self.registered, phase))
        {
            self.close_requested = true;
        }
        if self
            .registrar
            .phase()
            .is_ok_and(|phase| phase == WindowPhase::Closed)
        {
            event_loop.exit();
        }
    }
    fn proxy_wake_up(&mut self, event_loop: &dyn ActiveEventLoop) {
        self.driver.proxy_wake_up(event_loop);
        self.service(event_loop);
        if self
            .registrar
            .phase()
            .is_ok_and(|phase| phase == WindowPhase::Closed)
        {
            event_loop.exit();
        }
    }
    fn about_to_wait(&mut self, event_loop: &dyn ActiveEventLoop) {
        if self.ticks == 0 {
            eprintln!("native: first Meari about-to-wait begin");
        }
        self.driver.about_to_wait(event_loop);
        if self.ticks == 0 {
            eprintln!("native: first Meari about-to-wait end");
        }
        self.service(event_loop);
        if self
            .registrar
            .phase()
            .is_ok_and(|phase| phase == WindowPhase::Closed)
        {
            event_loop.exit();
            return;
        }
        let next = Instant::now() + Duration::from_millis(10);
        match event_loop.control_flow() {
            ControlFlow::WaitUntil(earlier) if earlier < next => (),
            _ => event_loop.set_control_flow(ControlFlow::WaitUntil(next)),
        }
    }
}

// Only constructed after both native child and parent cleanup receipts.
pub(super) struct CleanExit {
    pub probe_passed: Option<bool>,
}
pub(super) fn run(
    launch_mode: crate::mode::LaunchMode,
) -> Result<CleanExit, Box<dyn std::error::Error>> {
    use crate::mode::LaunchMode;
    let browse_mode = launch_mode.is_browse();
    let (pilot_seconds, internal_probe_requested, cancel_immediately, initial_url, browse_cfg) =
        match &launch_mode {
            LaunchMode::Pilot(cfg) => (
                Some(cfg.pilot_seconds),
                cfg.internal_probe_requested,
                cfg.cancel_immediately,
                None,
                None,
            ),
            LaunchMode::InteractiveBrowse(cfg) => (
                cfg.pilot_seconds,
                false,
                false,
                cfg.initial_url.clone(),
                Some(cfg.as_ref().clone()),
            ),
        };
    let demo_core_addr = browse_cfg.as_ref().map(|c| c.core_addr);
    let preview = browse_cfg.as_ref().map(|c| &c.preview);
    let event_loop = EventLoop::builder().build()?;
    let document = if browse_mode {
        let doc = humanymous_browser::ui::document_for_cef_browse(1280, 800, preview)
            .map_err(io::Error::other)?;
        NativeDocumentHandle::new(doc, 1)?
    } else {
        NativeDocumentHandle::new(crate::fixture::management_document()?, 1)?
    };
    let renderer_choice = match std::env::args()
        .find_map(|arg| arg.strip_prefix("--native-renderer=").map(str::to_owned))
    {
        Some(raw) => {
            crate::renderer_status::parse_renderer_choice(&raw, cfg!(feature = "native-gpu"))?
        }
        None => crate::renderer_status::default_renderer_choice(cfg!(feature = "native-gpu")),
    };
    let renderer_accounting = Rc::new(RefCell::new(
        crate::renderer_status::RendererAccounting::new(
            renderer_choice,
            cfg!(feature = "native-gpu"),
        ),
    ));
    let title = if let Some(p) = &preview {
        if p.core_reachable || p.admin_reachable {
            "humanymous research browser | Chromium (CEF) + local demo"
        } else {
            "humanymous research browser | Chromium (CEF sandboxed)"
        }
    } else {
        "humanymous | CEF native child qualification | NOT READY"
    };
    let prepared = NativeWindowPreparation::new_with_renderer(
        &event_loop,
        document.clone(),
        LifecycleLimits::new(
            humanymous_browser::tabs::Tabs::CAPACITY,
            Duration::from_secs(5),
        )?,
        WindowOptions {
            title: title.into(),
        },
        None,
        renderer_choice,
    )?
    .with_decorations(false)?;
    let registrar = prepared.registrar();
    let children = prepared.children();
    let runtime = Rc::new(RefCell::new(NativeHostRuntime::new(
        document.clone(),
        ChildWindowHost::new(Host, children.clone()),
    )));
    let driver = prepared
        .attach(runtime.clone())
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    // Joined on success, error and unwind before this DLL can unload.
    let _close_deadline =
        pilot_seconds.map(|secs| CloseDeadline::start(driver.wake_handle(), secs));
    let state = Arc::new(Mutex::new(State {
        navigation: crate::navigation::State {
            probe: internal_probe_requested
                .then(humanymous_browser::navigation::ProbeLedger::default),
            ..Default::default()
        },
        browse_mode,
        demo_core_addr,
        process_info_status: "not_run",
        ..Default::default()
    }));
    let report = Rc::new(RefCell::new(Report {
        host_pid: std::process::id(),
        navigation_schema: 2,
        renderer_file_probe_schema: 2,
        internal_probe_requested,
        target_navigation_enabled: browse_mode,
        ime_candidate_placement: "not_run",
        ..Default::default()
    }));
    let failure = Rc::new(RefCell::new(None));
    crate::child::prepare_canary()?;
    let inventory = Rc::new(RefCell::new(vec![state.clone()]));
    let timings = crate::shell_timings::Trace::shared(
        std::env::args().any(|a| a == "--native-shell-timings"),
    );
    let tabs = crate::tab_sessions::Sessions::new(
        children,
        &state,
        inventory.clone(),
        timings.clone(),
        browse_mode,
        demo_core_addr,
    )?;
    event_loop.run_app(Pilot {
        driver,
        controls: crate::browser_controls::Controls::new(
            document.clone(),
            state.clone(),
            browse_mode,
            browse_cfg.as_ref(),
        ),
        document,
        dock: humanymous_browser::viewport::InspectorDock::Hidden,
        registrar,
        state: state.clone(),
        tabs,
        timings: timings.clone(),
        parent: None,
        registered: false,
        initial_url,
        ticks: 0,
        window_request_cursor: 0,
        drag: None,
        last_drag_click: None,
        last_bounds: None,
        focus_requested: false,
        started: Instant::now(),
        last_tick: Instant::now(),
        close_requested: false,
        pilot_seconds,
        cancel_immediately,
        report: report.clone(),
        renderer_accounting: renderer_accounting.clone(),
        failure: failure.clone(),
    })?;
    {
        let state = state
            .lock()
            .map_err(|_| io::Error::other("state poisoned"))?;
        report.borrow_mut().observe_state(
            &state,
            runtime.borrow().document().lifecycle() == HostLifecycle::Closed,
        );
    }
    report.borrow_mut().renderer_accounting = Some(renderer_accounting.borrow().clone());
    report.borrow_mut().observe_tabs(&inventory.borrow())?;
    report.borrow_mut().shell_timings = timings.borrow().snapshot()?;
    if !browse_mode {
        let output = std::env::current_exe()?
            .parent()
            .ok_or("missing bundle")?
            .join("native-report.json");
        std::fs::write(output, serde_json::to_vec_pretty(&*report.borrow())?)?;
    }
    if let Some(error) = failure.borrow().as_ref() {
        return Err(error.clone().into());
    }
    if report.borrow().renderer_sandbox_breach_observed {
        return Err("renderer sandbox canary unexpectedly succeeded".into());
    }
    if !report.borrow().before_close
        || !report.borrow().host_closed
        || report.borrow().tabs_incomplete != 0
    {
        return Err("native cleanup receipt incomplete".into());
    }
    Ok(CleanExit {
        probe_passed: report
            .borrow()
            .internal_probe_requested
            .then_some(report.borrow().internal_probe_passed),
    })
}

/// Only treat non-`Ready` phases as a close trigger after child registration;
/// initial `WindowPhase::NotReady` events before first redraw must not abort startup.
fn should_close_for_phase(registered: bool, phase: WindowPhase) -> bool {
    registered && phase != WindowPhase::Ready
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_ready_before_registration_does_not_trigger_close_requested() {
        assert!(!should_close_for_phase(false, WindowPhase::NotReady));
        assert!(!should_close_for_phase(false, WindowPhase::Ready));
        assert!(!should_close_for_phase(true, WindowPhase::Ready));
        for phase in [
            WindowPhase::Suspending,
            WindowPhase::Suspended,
            WindowPhase::Closing,
            WindowPhase::Closed,
            WindowPhase::ForcedIncomplete,
        ] {
            assert!(should_close_for_phase(true, phase));
        }
    }
}
