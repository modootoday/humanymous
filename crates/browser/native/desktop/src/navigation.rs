//! CEF adapter for the single pure navigation authority and bounded receipts.
use crate::child::Shared;
use cef::*;
use humanymous_browser::{
    browse_urls::{self, BrowseTarget},
    internal_urls::{self, InternalPage, Route},
    navigation::{Navigation, Outcome, ProbeLedger, Ticket},
};
use std::io;

#[derive(Default)]
pub struct State {
    pub control_epoch: u64,
    pub controls: humanymous_browser::history::Controls,
    pub transaction: Navigation,
    pub notice: Option<&'static str>,
    pub receipts: Vec<Receipt>,
    pub receipts_dropped: u64,
    pub probe: Option<ProbeLedger>,
}
#[derive(Clone, serde::Serialize)]
pub struct Receipt {
    pub generation: u64,
    pub route: &'static str,
    pub phase: &'static str,
    pub code: i32,
    pub bytes: usize,
    pub identity: bool,
}
impl State {
    fn record(
        &mut self,
        ticket: Ticket,
        phase: &'static str,
        code: i32,
        bytes: usize,
        identity: bool,
    ) {
        if self.receipts.len() < 128 {
            self.receipts.push(Receipt {
                generation: ticket.generation(),
                route: ticket.route().url(),
                phase,
                code,
                bytes,
                identity,
            });
        } else {
            self.receipts_dropped = self.receipts_dropped.saturating_add(1);
        }
    }
    pub fn begin(&mut self, route: Route, phase: &'static str) -> io::Result<Ticket> {
        self.invalidate_controls()?;
        let superseded = self.transaction.pending();
        let ticket = self.transaction.begin(route).map_err(io::Error::other)?;
        if let Some(old) = superseded {
            self.record(old, "superseded", 0, 0, false);
        }
        self.notice = None;
        self.record(ticket, phase, 0, 0, false);
        Ok(ticket)
    }
    pub fn committed(&self) -> Option<(u64, Route)> {
        self.transaction
            .committed()
            .map(|t| (t.generation(), t.route()))
    }
    pub fn invalidate_controls(&mut self) -> io::Result<()> {
        self.control_epoch = self
            .control_epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("control epoch exhausted"))?;
        Ok(())
    }
    fn commit(&mut self, route: Route) {
        if let Some(ticket) = self.transaction.pending().filter(|t| t.route() == route)
            && self.transaction.observe_commit(ticket)
        {
            self.record(ticket, "committed", 0, 0, false);
        }
    }
    fn load_end(&mut self, route: Route, status: i32) -> Option<Ticket> {
        let ticket = self.transaction.pending().filter(|t| t.route() == route)?;
        if self.transaction.committed() != Some(ticket) {
            return None;
        }
        self.record(ticket, "load_end", status, 0, false);
        if status != 200 {
            self.finish(ticket, Outcome::LoadStatusRejected, status, 0);
            return None;
        }
        Some(ticket)
    }
    fn load_error(&mut self, route: Route, code: i32) {
        if let Some(ticket) = self.transaction.pending().filter(|t| t.route() == route) {
            self.finish(ticket, Outcome::LoadError, code, 0);
        }
    }
    pub fn finish(&mut self, ticket: Ticket, outcome: Outcome, code: i32, bytes: usize) -> bool {
        if !self.transaction.finish(ticket, outcome) {
            return false;
        }
        let (phase, identity, notice) = match outcome {
            Outcome::Stopped => ("stopped", false, Some("Loading stopped")),
            Outcome::TaskRejected => (
                "task_rejected",
                false,
                Some("Local navigation task was rejected"),
            ),
            Outcome::FrameUnavailable => (
                "frame_unavailable",
                false,
                Some("Local page frame is unavailable"),
            ),
            Outcome::LoadError => ("load_error", false, Some("Local page could not be loaded")),
            Outcome::LoadStatusRejected => (
                "load_status_rejected",
                false,
                Some("Local page load was not successful"),
            ),
            Outcome::Content { identity: true } => ("content_observed", true, None),
            Outcome::Content { identity: false } => (
                "content_observed",
                false,
                Some("Local page identity could not be verified"),
            ),
            Outcome::SourceBudgetExceeded => (
                "source_budget_exceeded",
                false,
                Some("Local page exceeds the verification budget"),
            ),
            Outcome::ProbeTimeout => (
                "probe_timeout",
                false,
                Some("Local page verification timed out"),
            ),
        };
        self.notice = notice;
        self.record(ticket, phase, code, bytes, identity);
        true
    }
    pub fn revoke(&mut self) {
        if let Some(ticket) = self.transaction.pending() {
            self.record(ticket, "revoked", 0, 0, false);
        }
        self.transaction.revoke();
    }
}
pub fn initialize(state: &Shared) -> io::Result<()> {
    let mut state = state
        .lock()
        .map_err(|_| io::Error::other("state poisoned"))?;
    if state.revoked || state.closed {
        return Err(io::Error::other("navigation unavailable"));
    }
    state
        .navigation
        .begin(Route::NewTab, "creation_requested")?;
    Ok(())
}
fn reset_browse_observation(state: &mut crate::child::State, target: &BrowseTarget) {
    let url = target.url();
    let origin = target.origin_label();
    let is_internal = matches!(target, BrowseTarget::Internal(_));
    let is_https = url.starts_with("https://");
    let is_loopback_http = target.is_loopback_http();
    state
        .observation
        .reset_for_navigation(url, &origin, is_internal, is_https, is_loopback_http);
    state.observation.observer_active = true;
    state.observation.devtools_process_observer = state.observer.is_some();
    if !state.demo_core_addr.is_some_and(|addr| {
        humanymous_browser::passive_inspector::url_matches_socket_addr(url, addr)
    }) {
        state.demo_session_id = None;
    }
}
pub fn initialize_browse(state: &Shared, target: &BrowseTarget) -> io::Result<()> {
    let mut state = state
        .lock()
        .map_err(|_| io::Error::other("state poisoned"))?;
    if state.revoked || state.closed {
        return Err(io::Error::other("navigation unavailable"));
    }
    reset_browse_observation(&mut state, target);
    state.active_target = Some(target.clone());
    state.pending_internal_route = match target {
        BrowseTarget::Internal(route) => Some(*route),
        BrowseTarget::Web(_) => None,
    };
    state.live_url = target.url().to_owned();
    state.page_title = target.fallback_title();
    state.loading_web = true;
    state.browse_notice = None;
    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
    Ok(())
}
pub fn queue_url(
    browser: Browser,
    target: BrowseTarget,
    state: Shared,
    reload: bool,
) -> io::Result<()> {
    browse_urls::classify_navigation_url(target.url()).map_err(io::Error::other)?;
    {
        let mut state = state
            .lock()
            .map_err(|_| io::Error::other("state poisoned"))?;
        if state.revoked || state.closed {
            return Err(io::Error::other("navigation unavailable"));
        }
        reset_browse_observation(&mut state, &target);
        state.active_target = Some(target.clone());
        state.pending_internal_route = match &target {
            BrowseTarget::Internal(route) => Some(*route),
            BrowseTarget::Web(_) => None,
        };
        state.pending_host_history = false;
        state.live_url = target.url().to_owned();
        state.page_title = target.fallback_title();
        state.loading_web = true;
        state.last_http_status = None;
        state.browse_notice = None;
        state.metadata_epoch = state.metadata_epoch.saturating_add(1);
    }
    let mut task = NavigateBrowse::new(browser, state, target.url().to_owned(), reload);
    if post_task(ThreadId::UI, Some(&mut task)) != 1 {
        return Err(io::Error::other("browse navigation UI task rejected"));
    }
    Ok(())
}
wrap_task! {
    struct NavigateBrowse { browser: Browser, state: Shared, url: String, reload: bool, }
    impl Task {
        fn execute(&self) {
            if !self.state.lock().is_ok_and(|s| s.is_live()) { return; }
            let Some(frame) = self.browser.main_frame() else { return; };
            if self.reload && CefString::from(&frame.url()).to_string() == self.url {
                self.browser.reload();
            } else {
                frame.load_url(Some(&CefString::from(self.url.as_str())));
            }
            if let Some(host) = self.browser.host() {
                host.set_focus(1);
            }
        }
    }
}
pub fn queue(browser: Browser, route: Route, state: Shared, reload: bool) -> io::Result<Ticket> {
    // Chrome quit/restart can act before CEF throttle callbacks; exact preflight
    // precedes creation of the browser-initiated native UI task.
    internal_urls::classify(route.url()).map_err(io::Error::other)?;
    let ticket = {
        let mut state = state
            .lock()
            .map_err(|_| io::Error::other("state poisoned"))?;
        if state.revoked || state.closed {
            return Err(io::Error::other("navigation unavailable"));
        }
        state.navigation.begin(route, "request_accepted")?
    };
    let mut task = Navigate::new(browser, state.clone(), ticket, reload);
    if post_task(ThreadId::UI, Some(&mut task)) != 1 {
        if let Ok(mut state) = state.lock()
            && !state.revoked
            && !state.closed
        {
            state.navigation.finish(ticket, Outcome::TaskRejected, 0, 0);
        }
        return Err(io::Error::other("navigation UI task rejected"));
    }
    Ok(ticket)
}
wrap_task! {
    struct Navigate { browser:Browser,state:Shared,ticket:Ticket,reload:bool, }
    impl Task {
        fn execute(&self) {
            if !self.state.lock().is_ok_and(|s|!s.revoked && !s.closed && s.navigation.transaction.pending()==Some(self.ticket)) { return; }
            let Some(frame)=self.browser.main_frame() else {
                if let Ok(mut state)=self.state.lock() && !state.revoked && !state.closed
                    { state.navigation.finish(self.ticket,Outcome::FrameUnavailable,0,0); }
                return;
            };
            if self.reload && internal_urls::classify(&CefString::from(&frame.url()).to_string())==Ok(self.ticket.route()) { self.browser.reload(); }
            else { frame.load_url(Some(&CefString::from(self.ticket.route().url()))); }
        }
    }
}
pub fn handler(state: Shared) -> LoadHandler {
    Loads::new(state)
}
wrap_load_handler! {
    struct Loads { state:Shared, }
    impl LoadHandler {
        fn on_loading_state_change(&self,_browser:Option<&mut Browser>,loading:i32,back:i32,forward:i32) {
            if let Ok(mut state)=self.state.lock() && state.is_live() {
                state.navigation.controls=humanymous_browser::history::Controls {back:back==1,forward:forward==1,loading:loading==1};
            }
        }
        fn on_load_start(&self,_browser:Option<&mut Browser>,frame:Option<&mut Frame>,_transition:TransitionType) {
            let Some(frame)=frame.filter(|f|f.is_main()==1) else { return; };
            let url = CefString::from(&frame.url()).to_string();
            let browse_mode = self.state.lock().is_ok_and(|s| s.browse_mode);
            if browse_mode {
                if let Ok(mut state) = self.state.lock() && state.is_live() {
                    if let Ok(target) = browse_urls::classify_navigation_url(&url) {
                        state.active_target = Some(target.clone());
                        if state.page_title.is_empty() {
                            state.page_title = target.fallback_title();
                        }
                    }
                    state.live_url = url;
                    state.loading_web = true;
                    state.last_http_status = None;
                    state.browse_notice = None;
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
                return;
            }
            let Ok(route)=internal_urls::classify(&url) else { return; };
            if let Ok(mut state)=self.state.lock() && !state.revoked && !state.closed { state.navigation.commit(route); }
        }
        fn on_load_end(&self,browser:Option<&mut Browser>,frame:Option<&mut Frame>,status:i32) {
            let Some(frame)=frame.filter(|f|f.is_main()==1) else { return; };
            let url = CefString::from(&frame.url()).to_string();
            let browse_mode = self.state.lock().is_ok_and(|s| s.browse_mode);
            if browse_mode {
                let ssl = browser
                    .and_then(|b| b.host())
                    .and_then(|h| h.visible_navigation_entry())
                    .and_then(|entry| entry.sslstatus())
                    .map(|ssl| {
                        (
                            ssl.is_secure_connection() == 1,
                            ssl.cert_status() == CertStatus::NONE,
                        )
                    });
                if let Ok(mut state) = self.state.lock() && state.is_live() {
                    if let Ok(target) = browse_urls::classify_navigation_url(&url) {
                        let fallback = target.fallback_title();
                        state.active_target = Some(target);
                        if state.page_title.is_empty() {
                            state.page_title = fallback;
                        }
                    }
                    state.live_url = url;
                    state.loading_web = false;
                    state.last_http_status = Some(status);
                    state.observation.http_status = Some(status);
                    if let Some((secure, valid)) = ssl {
                        state.observation.ssl_secure = Some(secure);
                        state.observation.cert_valid = Some(valid);
                    }
                    state.pending_internal_route = None;
                    state.pending_host_history = false;
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
                return;
            }
            let Ok(route)=internal_urls::classify(&url) else { return; };
            let ticket=if let Ok(mut state)=self.state.lock() {
                if state.revoked || state.closed { return; }
                let Some(ticket)=state.navigation.load_end(route,status) else { return; }; ticket
            } else { return; };
            let mut visitor=Source::new(self.state.clone(),ticket); frame.source(Some(&mut visitor));
        }
        fn on_load_error(&self,_browser:Option<&mut Browser>,frame:Option<&mut Frame>,error:Errorcode,_text:Option<&CefString>,url:Option<&CefString>) {
            let Some(frame) = frame.filter(|f| f.is_main() == 1) else { return; };
            let Some(url)=url else { return; };
            let url_str = url.to_string();
            let browse_mode = self.state.lock().is_ok_and(|s| s.browse_mode);
            if browse_mode {
                let current_frame_url = CefString::from(&frame.url()).to_string();
                if let Ok(mut state) = self.state.lock() && state.is_live() {
                    state.loading_web = false;
                    state.pending_internal_route = None;
                    state.pending_host_history = false;
                    if let Ok(target) = browse_urls::classify_navigation_url(&current_frame_url) {
                        state.active_target = Some(target);
                        state.live_url = current_frame_url;
                    }
                    if error.get_raw() != -3 {
                        state.browse_notice = Some(format!("Load error ({})", error.get_raw()));
                    }
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
                return;
            }
            let Ok(route)=internal_urls::classify(&url_str) else { return; };
            if let Ok(mut state)=self.state.lock() && !state.revoked && !state.closed
                { state.navigation.load_error(route,error.get_raw()); }
        }
    }
}
wrap_string_visitor! {
    struct Source { state:Shared,ticket:Ticket, }
    impl CefStringVisitor {
        fn visit(&self,source:Option<&CefString>) {
            if !self.state.lock().is_ok_and(|s|!s.revoked && !s.closed && s.navigation.transaction.pending()==Some(self.ticket)) { return; }
            let Some(source)=source else { return; };
            if source.as_slice().is_some_and(|units|units.len()>8*1024*1024) {
                if let Ok(mut state)=self.state.lock() && !state.revoked && !state.closed {
                    state.navigation.finish(self.ticket,Outcome::SourceBudgetExceeded,0,0);
                }
                return;
            }
            // Raw source/paths/device data is transient; only structural identity
            // enters the bounded report. A captured ticket cannot mutate a new request.
            let source = source.to_string();
            let bytes = source.len();
            let outcome=if bytes>8*1024*1024 { Outcome::SourceBudgetExceeded }
                else { Outcome::Content {identity:identity(self.ticket.route(),&source)} };
            if let Ok(mut state)=self.state.lock() && !state.revoked && !state.closed {
                state.navigation.finish(self.ticket,outcome,0,bytes);
            }
        }
    }
}
fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn identity(route: Route, source: &str) -> bool {
    if contains_ascii_ignore_case(source, "chromewebdata")
        || contains_ascii_ignore_case(source, "err_unknown_url_scheme")
        || contains_ascii_ignore_case(source, "err_invalid_url")
    {
        return false;
    }
    match route {
        Route::NewTab => {
            source.contains("Start with a clear view.")
                && source.contains("/open/version")
                && !contains_ascii_ignore_case(source, "<script")
        }
        Route::Internal(InternalPage::Version) => {
            contains_ascii_ignore_case(source, "version")
                && (contains_ascii_ignore_case(source, "about_version")
                    || contains_ascii_ignore_case(source, "version-ui"))
        }
        Route::Internal(InternalPage::Gpu) => {
            contains_ascii_ignore_case(source, "gpu")
                && (contains_ascii_ignore_case(source, "gpu_internals")
                    || contains_ascii_ignore_case(source, "info-view"))
        }
        Route::Internal(InternalPage::Credits) => {
            contains_ascii_ignore_case(source, "credits")
                && (contains_ascii_ignore_case(source, "chromium")
                    || contains_ascii_ignore_case(source, "license"))
        }
        Route::Internal(InternalPage::License) => {
            contains_ascii_ignore_case(source, "license")
                && (contains_ascii_ignore_case(source, "chromium")
                    || contains_ascii_ignore_case(source, "copyright"))
        }
        Route::Internal(InternalPage::Sandbox) => {
            contains_ascii_ignore_case(source, "sandbox")
                && (contains_ascii_ignore_case(source, "sandbox_internals")
                    || contains_ascii_ignore_case(source, "sandbox-status"))
        }
    }
}

pub fn request_handler(state: Shared, fixture: String, browse_mode: bool) -> RequestHandler {
    Guard::new(state, fixture, browse_mode)
}
fn denied(state: &Shared) {
    if let Ok(mut state) = state.lock() {
        state.navigation.notice = Some("Only local newtab and permitted diagnostics are available");
    }
}
fn continue_open(state: &Shared, route: Route, main: bool, current_tab: bool) -> bool {
    if !main || !current_tab {
        return false;
    }
    let Ok(mut state) = state.lock() else {
        return false;
    };
    if !state.is_live() || !state.navigation.transaction.permits_browse(route) {
        return false;
    }
    let Some(ticket) = state.navigation.transaction.pending() else {
        return false;
    };
    state
        .navigation
        .record(ticket, "open_continued", 0, 0, false);
    true
}
fn browse_denied(state: &Shared, message: String) {
    if let Ok(mut state) = state.lock()
        && state.is_live()
    {
        state.observation.blocked_navigations =
            state.observation.blocked_navigations.saturating_add(1);
        state.observation.last_blocked = Some("navigation".to_owned());
        let target_url = state.observation.url.clone();
        state.observation.push_security_event(
            humanymous_browser::passive_inspector::SecurityEventKind::HostBlock,
            None,
            &target_url,
            &message,
        );
        state.browse_notice = Some(message);
        state.metadata_epoch = state.metadata_epoch.saturating_add(1);
    }
}

wrap_request_handler! {
    struct Guard { state: Shared, fixture: String, browse_mode: bool, }
    impl RequestHandler {
        fn on_before_browse(&self, browser: Option<&mut Browser>, frame: Option<&mut Frame>, request: Option<&mut Request>, gesture: i32, _redirect: i32) -> i32 {
            if self.state.lock().map_or(true,|s|s.revoked || s.closed) { return 1; }
            let Some(request)=request else { return 1; };
            let url=CefString::from(&request.url()).to_string();
            if self.browse_mode {
                let is_main = frame.as_ref().is_some_and(|f| f.is_main() == 1);
                if !is_main {
                    let active = self.state.lock().ok().and_then(|s| s.active_target.clone());
                    return i32::from(!browse_urls::browse_subframe_allowed(&url, active.as_ref()));
                }
                if gesture == 1
                    && frame.as_ref().is_some_and(|f| CefString::from(&f.url()).to_string() == internal_urls::NEW_TAB_URL)
                    && let Ok(target) = browse_urls::newtab_browse_action(&url)
                    && let Some(browser) = browser
                {
                    let _ = queue_url(browser.clone(), target, self.state.clone(), false);
                    return 1;
                }
                match browse_urls::classify_navigation_url(&url) {
                    Ok(BrowseTarget::Internal(route)) => {
                        let frame_is_internal = frame
                            .as_ref()
                            .is_some_and(|f| internal_urls::classify(&CefString::from(&f.url()).to_string()).is_ok());
                        let host_requested = self.state.lock().is_ok_and(|s| {
                            s.is_live()
                                && (s.pending_internal_route == Some(route)
                                    || s.pending_host_history)
                        });
                        if host_requested || frame_is_internal {
                            if let Ok(mut state) = self.state.lock() && state.is_live() {
                                let target = BrowseTarget::Internal(route);
                                if state.observation.url != target.url() {
                                    reset_browse_observation(&mut state, &target);
                                }
                                state.active_target = Some(target);
                                state.pending_internal_route = None;
                                state.browse_notice = None;
                                state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                            }
                            return 0;
                        }
                        browse_denied(&self.state, "Blocked: external site cannot open internal route".into());
                        return 1;
                    }
                    Ok(BrowseTarget::Web(web_url)) => {
                        if let Ok(mut state) = self.state.lock() && state.is_live() {
                            let target = BrowseTarget::Web(web_url);
                            if state.observation.url != target.url() {
                                reset_browse_observation(&mut state, &target);
                            }
                            state.active_target = Some(target);
                            state.pending_internal_route = None;
                            state.pending_host_history = false;
                            state.browse_notice = None;
                            state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                        }
                        return 0;
                    }
                    Err(msg) => {
                        browse_denied(&self.state, format!("Blocked: {msg}"));
                        return 1;
                    }
                }
            }
            if !self.fixture.is_empty() && (url==self.fixture || url=="about:blank") { return 0; }
            if let Ok(route)=internal_urls::classify(&url) {
                if frame.as_ref().is_none_or(|f|f.is_main()!=1) { return 1; }
                let permitted=self.state.lock().is_ok_and(|s|!s.revoked && !s.closed && s.navigation.transaction.permits_browse(route));
                if permitted { return 0; }
                // A renderer gesture gets a new host ticket; a delayed browser
                // callback cannot overwrite a newer pending request's authority.
                if gesture==1 && frame.as_ref().is_some_and(|f|internal_urls::classify(&CefString::from(&f.url()).to_string()).is_ok())
                    && let Some(browser)=browser {
                    let _=queue(browser.clone(),route,self.state.clone(),false);
                } else { denied(&self.state); }
                return 1;
            }
            if gesture==1 && frame.as_ref().is_some_and(|f|f.is_main()==1 && CefString::from(&f.url()).to_string()==internal_urls::NEW_TAB_URL)
                && let Ok(route)=internal_urls::newtab_action(&url) && let Some(browser)=browser {
                let _=queue(browser.clone(),route,self.state.clone(),false); return 1;
            }
            denied(&self.state); 1
        }
        fn on_open_urlfrom_tab(&self, browser: Option<&mut Browser>, frame: Option<&mut Frame>, target: Option<&CefString>, disposition: WindowOpenDisposition, gesture: i32) -> i32 {
            if self.state.lock().map_or(true,|s|s.revoked || s.closed) { return 1; }
            let Some(target)=target else { return 1; }; let target=target.to_string();
            if self.browse_mode {
                let is_main = frame.as_ref().is_some_and(|f| f.is_main() == 1);
                if disposition == WindowOpenDisposition::CURRENT_TAB && is_main {
                    if let Ok(parsed) = browse_urls::classify_navigation_url(&target) {
                        if let BrowseTarget::Internal(route) = parsed {
                            let host_ok = self.state.lock().is_ok_and(|s| s.pending_internal_route == Some(route) || s.pending_host_history);
                            let frame_ok = frame.as_ref().is_some_and(|f| internal_urls::classify(&CefString::from(&f.url()).to_string()).is_ok());
                            if !(host_ok || frame_ok) {
                                browse_denied(&self.state, "Blocked: external tab cannot open internal route".into());
                                return 1;
                            }
                        }
                        return 0;
                    }
                } else if gesture == 1
                    && (disposition == WindowOpenDisposition::NEW_FOREGROUND_TAB
                        || disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB)
                    && let Ok(BrowseTarget::Web(web_url)) = browse_urls::classify_navigation_url(&target)
                {
                    let _ = crate::tab_sessions::enqueue(
                        &self.state,
                        humanymous_browser::tabs::Command::OpenUrl(web_url),
                    );
                    return 1;
                }
                browse_denied(&self.state, "Blocked: disallowed tab navigation".into());
                return 1;
            }
            if disposition!=WindowOpenDisposition::CURRENT_TAB { return 1; }
            if let Ok(route)=internal_urls::classify(&target) {
                // Cross-origin history may pass this callback before OnBeforeBrowse.
                // Continue the existing host ticket instead of cancelling/reissuing it.
                if continue_open(&self.state,route,frame.as_ref().is_some_and(|f|f.is_main()==1),
                    disposition==WindowOpenDisposition::CURRENT_TAB) { return 0; }
                if gesture==1 && frame.as_ref().is_some_and(|f|f.is_main()==1 && internal_urls::classify(&CefString::from(&f.url()).to_string()).is_ok())
                    && let Some(browser)=browser {
                    let _=queue(browser.clone(),route,self.state.clone(),false);
                } else { denied(&self.state); }
                return 1;
            }
            if gesture==1 && frame.is_some_and(|f|f.is_main()==1 && CefString::from(&f.url()).to_string()==internal_urls::NEW_TAB_URL)
                && let Ok(route)=internal_urls::newtab_action(&target) && let Some(browser)=browser {
                let _=queue(browser.clone(),route,self.state.clone(),false);
            } else { denied(&self.state); }
            1
        }
        fn resource_request_handler(&self, _browser: Option<&mut Browser>, frame: Option<&mut Frame>, request: Option<&mut Request>, navigation: i32, download: i32, _initiator: Option<&CefString>, disable: Option<&mut i32>) -> Option<ResourceRequestHandler> {
            if self.browse_mode {
                let active = self.state.lock().ok().filter(|s| s.is_live()).and_then(|s| s.active_target.clone());
                let is_subframe = frame.as_ref().is_some_and(|f| f.is_main() == 0);
                let url = request
                    .as_ref()
                    .map(|request| CefString::from(&request.url()).to_string())
                    .unwrap_or_default();
                let allowed = download == 0 && !url.is_empty() && if navigation == 1 {
                    if is_subframe {
                        browse_urls::browse_subframe_allowed(&url, active.as_ref())
                    } else {
                        browse_urls::classify_navigation_url(&url).is_ok()
                            || browse_urls::newtab_browse_action(&url).is_ok()
                    }
                } else {
                    browse_urls::browse_subresource_allowed(&url, active.as_ref())
                };
                if allowed {
                    return Some(BrowseResourceObserver::new(
                        self.state.clone(),
                        navigation == 1 && !is_subframe,
                    ));
                }
                if let Ok(mut state) = self.state.lock() && state.is_live() {
                    state.observation.blocked_requests =
                        state.observation.blocked_requests.saturating_add(1);
                    let detail = if download != 0 {
                        state.observation.blocked_downloads =
                            state.observation.blocked_downloads.saturating_add(1);
                        state.observation.last_blocked = Some("download".to_owned());
                        "blocked download"
                    } else {
                        state.observation.last_blocked = Some("resource".to_owned());
                        "blocked subresource"
                    };
                    state.observation.push_security_event(
                        humanymous_browser::passive_inspector::SecurityEventKind::HostBlock,
                        None,
                        &url,
                        detail,
                    );
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
                if let Some(disable) = disable { *disable = 1; }
                return Some(BlockResource::new());
            }
            let snapshot=self.state.lock().ok().filter(|s|!s.revoked && !s.closed)
                .map(|s|s.navigation.committed().map(|(_,route)|route));
            let allowed=download==0 && snapshot.is_some_and(|current|request.is_some_and(|request| {
                let url=CefString::from(&request.url()).to_string();
                if !self.fixture.is_empty() && navigation==1 && url==self.fixture { return true; }
                internal_urls::resource_allowed(&url,navigation==1,current)
            }));
            if allowed { return None; }
            if let Some(disable)=disable { *disable=1; }
            Some(BlockResource::new())
        }
    }
}
fn truncate_header_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.len() <= 512 {
        Some(trimmed.to_owned())
    } else {
        Some(trimmed.chars().take(512).collect())
    }
}

wrap_resource_request_handler! {
    struct BrowseResourceObserver { state: Shared, is_main_nav: bool, }
    impl ResourceRequestHandler {
        fn on_before_resource_load(&self, _browser: Option<&mut Browser>, frame: Option<&mut Frame>, request: Option<&mut Request>, _callback: Option<&mut Callback>) -> ReturnValue {
            if let Some(request) = request {
                let url = CefString::from(&request.url()).to_string();
                let method = CefString::from(&request.method()).to_string();
                let is_main_subresource = !self.is_main_nav && frame.as_ref().is_none_or(|f| f.is_main() == 1);
                if (!self.is_main_nav || is_main_subresource)
                    && let Ok(mut state) = self.state.lock()
                    && state.is_live()
                {
                    state.observation.record_subresource_with_method(&url, &method);
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
            }
            ReturnValue::CONTINUE
        }
        fn on_resource_redirect(&self, _browser: Option<&mut Browser>, frame: Option<&mut Frame>, request: Option<&mut Request>, response: Option<&mut Response>, new_url: Option<&mut CefString>) {
            if self.is_main_nav
                && frame.as_ref().is_none_or(|f| f.is_main() == 1)
                && let Ok(mut state) = self.state.lock()
                && state.is_live()
            {
                let target = new_url
                    .as_ref()
                    .map(|u| u.to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| request.as_ref().map(|r| CefString::from(&r.url()).to_string()))
                    .unwrap_or_default();
                let status = response.as_ref().map(|r| r.status());
                state.observation.redirect_hops = state.observation.redirect_hops.saturating_add(1);
                state.observation.push_security_event(
                    humanymous_browser::passive_inspector::SecurityEventKind::RedirectHop,
                    status,
                    &target,
                    "main-frame redirect",
                );
                state.metadata_epoch = state.metadata_epoch.saturating_add(1);
            }
        }
        fn on_resource_response(&self, _browser: Option<&mut Browser>, frame: Option<&mut Frame>, request: Option<&mut Request>, response: Option<&mut Response>) -> i32 {
            let Some(response) = response else { return 0; };
            let url = request
                .as_ref()
                .map(|r| CefString::from(&r.url()).to_string())
                .unwrap_or_default();
            let status = response.status();
            let is_main = self.is_main_nav && frame.as_ref().is_none_or(|f| f.is_main() == 1);
            let mut header_map = CefStringMultimap::new();
            response.header_map(Some(&mut header_map));

            let mut parsed_cookies: Vec<(
                bool,
                Option<humanymous_browser::passive_inspector::ObservedCookieMeta>,
                Option<String>,
            )> = Vec::new();
            let mut hsts = None;
            let mut csp_val = None;
            let mut csp_ro = None;
            let mut xfo = None;
            let mut nosniff = false;
            let mut referrer = None;
            let mut coop = false;
            let mut accept_ch = None;
            let mut critical_ch = None;
            let mut vary_sec_ch_ua = false;
            let mut permissions_policy = None;
            let mut corp = None;
            let mut cf_ray = None;
            let mut x_datadome = None;
            let mut x_px = None;
            let mut server_timing = None;
            let mut cache_no_store = false;
            let mut rate_signal = false;
            let mut leaked_internal = false;
            let mut proto = None;
            let mut verdict = None;
            let mut req_id = None;
            let mut policy = None;
            let mut cf_mitigated = false;

            for (name, values) in header_map {
                let lower_name = name.to_ascii_lowercase();
                if lower_name == "set-cookie" {
                    for val in values {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            // Parse cookie name + attributes directly from the full raw header
                            // before any truncation, discarding the raw cookie value immediately.
                            let hardened =
                                humanymous_browser::passive_inspector::cookie_is_hardened(trimmed);
                            let meta = humanymous_browser::passive_inspector::parse_bot_defense_cookie_meta(trimmed);
                            let loopback_hsid =
                                humanymous_browser::passive_inspector::extract_loopback_hsid(
                                    trimmed,
                                );
                            parsed_cookies.push((hardened, meta, loopback_hsid));
                        }
                    }
                    continue;
                }
                if !is_main {
                    continue;
                }
                let joined = values.join(", ");
                let Some(val) = truncate_header_value(&joined) else {
                    continue;
                };
                match lower_name.as_str() {
                    "strict-transport-security" => hsts = Some(val),
                    "content-security-policy" => csp_val = Some(val),
                    "content-security-policy-report-only" => csp_ro = Some(val),
                    "x-frame-options" => xfo = Some(val),
                    "x-content-type-options" => {
                        nosniff |= contains_ascii_ignore_case(&val, "nosniff");
                    }
                    "referrer-policy" => referrer = Some(val),
                    "cross-origin-opener-policy" | "cross-origin-embedder-policy" => coop = true,
                    "accept-ch" => accept_ch = Some(val),
                    "critical-ch" => critical_ch = Some(val),
                    "vary" => {
                        vary_sec_ch_ua |=
                            humanymous_browser::passive_inspector::vary_contains_sec_ch_ua(&val);
                    }
                    "permissions-policy" => permissions_policy = Some(val),
                    "cross-origin-resource-policy" => corp = Some(val),
                    "cf-ray" => cf_ray = Some(val),
                    "x-datadome" => x_datadome = Some(val),
                    "x-px" => x_px = Some(val),
                    "server-timing" => server_timing = Some(val),
                    "cache-control" => {
                        cache_no_store |= contains_ascii_ignore_case(&val, "no-store");
                    }
                    "retry-after" | "x-ratelimit-limit" | "ratelimit-limit" => rate_signal = true,
                    "x-humanymous-score" | "x-humanymous-debug" | "x-humanymous-internal" => {
                        leaked_internal = true;
                    }
                    "x-humanymous-protocol" => proto = Some(val),
                    "x-humanymous-verdict" => verdict = Some(val),
                    "x-humanymous-request-id" => req_id = Some(val),
                    "x-humanymous-policy" => policy = Some(val),
                    "cf-mitigated" => cf_mitigated = true,
                    _ => {}
                }
            }

            if is_main {
                let frame_ancestors = csp_val
                    .as_deref()
                    .is_some_and(|v| contains_ascii_ignore_case(v, "frame-ancestors"));

                if let Ok(mut state) = self.state.lock() && state.is_live() {
                    state.last_http_status = Some(status);
                    state.observation.http_status = Some(status);
                    state.observation.observer_active = true;
                    state.observation.devtools_process_observer = state.observer.is_some();

                    let is_loopback_demo = state.demo_core_addr.is_some_and(|addr| {
                        humanymous_browser::passive_inspector::url_matches_socket_addr(&url, addr)
                    });
                    for (hardened, meta, loopback_hsid) in parsed_cookies {
                        state.observation.record_parsed_cookie(hardened, meta);
                        if is_loopback_demo && let Some(sid) = loopback_hsid {
                            state.demo_session_id = Some(sid);
                        }
                    }

                    let h = &mut state.observation.headers;
                    h.hsts = hsts;
                    h.csp = csp_val.is_some();
                    h.csp_report_only = csp_ro.is_some();
                    h.xfo_or_frame_ancestors = xfo.is_some() || frame_ancestors;
                    h.nosniff = nosniff;
                    h.referrer_policy = referrer;
                    h.coop_or_coep = coop;
                    h.accept_ch = accept_ch;
                    h.critical_ch = critical_ch;
                    h.vary_sec_ch_ua = vary_sec_ch_ua;
                    h.permissions_policy = permissions_policy;
                    h.corp = corp;
                    h.cf_ray = cf_ray;
                    h.x_datadome = x_datadome.clone();
                    h.x_px = x_px.clone();
                    h.server_timing = server_timing;
                    h.cache_no_store = cache_no_store;
                    h.rate_limit_signal = rate_signal;
                    h.leaked_internal_headers = leaked_internal;
                    h.humanymous_protocol = proto.clone();
                    h.humanymous_verdict = verdict;
                    h.humanymous_request_id = req_id;
                    h.humanymous_policy = policy;
                    if cf_mitigated {
                        h.edge_challenge_hint = Some("Cloudflare Mitigated".to_owned());
                        state.observation.has_equivalent_defense = true;
                        state.observation.push_defense("Cloudflare Challenge");
                    }
                    if x_datadome.is_some() {
                        state.observation.has_equivalent_defense = true;
                        state.observation.push_defense("DataDome");
                    }
                    if x_px.is_some() {
                        state.observation.has_equivalent_defense = true;
                        state.observation.push_defense("PerimeterX");
                    }
                    if proto.is_some() || is_loopback_demo {
                        state.observation.has_humanymous_endpoints = true;
                    }
                    if matches!(status, 403 | 429 | 503) {
                        let detail = if cf_mitigated || x_datadome.is_some() || x_px.is_some() {
                            format!("HTTP {status} (edge challenge)")
                        } else {
                            format!("HTTP {status} challenge/rate-limit")
                        };
                        state.observation.push_security_event(
                            humanymous_browser::passive_inspector::SecurityEventKind::ChallengeResponse,
                            Some(status),
                            &url,
                            &detail,
                        );
                    }
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
            } else if let Ok(mut state) = self.state.lock() && state.is_live() {
                let is_loopback_demo = !url.is_empty()
                    && (url.contains("/api/collect") || url.contains("/api/session"))
                    && state.demo_core_addr.is_some_and(|addr| {
                        humanymous_browser::passive_inspector::url_matches_socket_addr(&url, addr)
                    });
                for (hardened, meta, loopback_hsid) in parsed_cookies {
                    state.observation.record_parsed_cookie(hardened, meta);
                    if is_loopback_demo
                        && state.demo_session_id.is_none()
                        && let Some(sid) = loopback_hsid
                    {
                        state.demo_session_id = Some(sid);
                    }
                }
                if matches!(status, 403 | 429 | 503) {
                    state.observation.push_security_event(
                        humanymous_browser::passive_inspector::SecurityEventKind::ChallengeResponse,
                        Some(status),
                        &url,
                        &format!("HTTP {status} subresource challenge"),
                    );
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
                if is_loopback_demo {
                    state.metadata_epoch = state.metadata_epoch.saturating_add(1);
                }
            }
            0
        }
    }
}
wrap_resource_request_handler! {
    struct BlockResource;
    impl ResourceRequestHandler {
        fn on_before_resource_load(&self, _browser: Option<&mut Browser>, _frame: Option<&mut Frame>, _request: Option<&mut Request>, _callback: Option<&mut Callback>) -> ReturnValue { ReturnValue::CANCEL }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_route_engine_callbacks_do_not_supply_generation_identity() {
        // Reproducer of an unresolved adapter limitation, not an isolation proof.
        // Native start/error callbacks expose the route, not the captured ticket.
        let mut state = State::default();
        let old = state.begin(Route::NewTab, "creation_requested").unwrap();
        let newer = state.begin(Route::NewTab, "request_accepted").unwrap();
        assert_ne!(old, newer);
        state.commit(old.route());
        assert_eq!(state.transaction.committed(), Some(newer));
        state.load_error(old.route(), -3);
        assert_eq!(state.transaction.outcome(newer), Some(Outcome::LoadError));
        assert_eq!(state.transaction.outcome(old), None);
    }
    #[test]
    fn open_continuation_keeps_one_host_ticket_and_denies_stopped_or_foreign_work() {
        let state = Shared::default();
        let first = state
            .lock()
            .unwrap()
            .navigation
            .begin(Route::NewTab, "creation_requested")
            .unwrap();
        assert!(!continue_open(&state, Route::NewTab, false, true));
        assert!(!continue_open(&state, Route::NewTab, true, false));
        assert!(continue_open(&state, Route::NewTab, true, true));
        assert_eq!(
            state.lock().unwrap().navigation.transaction.pending(),
            Some(first)
        );
        let version = Route::Internal(InternalPage::Version);
        let second = state
            .lock()
            .unwrap()
            .navigation
            .begin(version, "request_accepted")
            .unwrap();
        assert!(!continue_open(&state, Route::NewTab, true, true));
        assert!(continue_open(&state, version, true, true));
        {
            let mut state = state.lock().unwrap();
            assert!(state.navigation.finish(second, Outcome::Stopped, 0, 0));
        }
        assert!(!continue_open(&state, version, true, true));
        let third = state
            .lock()
            .unwrap()
            .navigation
            .begin(Route::NewTab, "request_accepted")
            .unwrap();
        assert!(continue_open(&state, Route::NewTab, true, true));
        {
            let mut state = state.lock().unwrap();
            assert!(state.navigation.transaction.observe_commit(third));
            assert!(
                state
                    .navigation
                    .finish(third, Outcome::Content { identity: true }, 0, 1)
            );
        }
        assert!(!continue_open(&state, Route::NewTab, true, true));
        state
            .lock()
            .unwrap()
            .navigation
            .begin(version, "request_accepted")
            .unwrap();
        state.lock().unwrap().revoke();
        assert!(!continue_open(&state, version, true, true));
        let closed = Shared::default();
        closed
            .lock()
            .unwrap()
            .navigation
            .begin(version, "request_accepted")
            .unwrap();
        closed.lock().unwrap().closed = true;
        assert!(!continue_open(&closed, version, true, true));
    }
    #[test]
    fn commit_or_error_markup_is_not_rendering_support() {
        assert!(!identity(
            Route::Internal(InternalPage::Gpu),
            "<title>chrome://gpu</title>ERR_INVALID_URL"
        ));
        assert!(!identity(
            Route::NewTab,
            "Start with a clear view.<script>bad</script>"
        ));
        assert!(identity(
            Route::NewTab,
            &humanymous_browser::newtab::markup().unwrap()
        ));
    }
}
