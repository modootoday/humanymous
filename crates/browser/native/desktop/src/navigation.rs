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
pub fn initialize_browse(state: &Shared, target: &BrowseTarget) -> io::Result<()> {
    let mut state = state
        .lock()
        .map_err(|_| io::Error::other("state poisoned"))?;
    if state.revoked || state.closed {
        return Err(io::Error::other("navigation unavailable"));
    }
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
        fn on_load_end(&self,_browser:Option<&mut Browser>,frame:Option<&mut Frame>,status:i32) {
            let Some(frame)=frame.filter(|f|f.is_main()==1) else { return; };
            let url = CefString::from(&frame.url()).to_string();
            let browse_mode = self.state.lock().is_ok_and(|s| s.browse_mode);
            if browse_mode {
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
                                state.active_target = Some(BrowseTarget::Internal(route));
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
                            state.active_target = Some(BrowseTarget::Web(web_url));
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
                let allowed = download == 0 && request.as_ref().is_some_and(|request| {
                    let url = CefString::from(&request.url()).to_string();
                    if navigation == 1 {
                        if is_subframe {
                            browse_urls::browse_subframe_allowed(&url, active.as_ref())
                        } else {
                            browse_urls::classify_navigation_url(&url).is_ok()
                                || browse_urls::newtab_browse_action(&url).is_ok()
                        }
                    } else {
                        browse_urls::browse_subresource_allowed(&url, active.as_ref())
                    }
                });
                if allowed { return None; }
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
