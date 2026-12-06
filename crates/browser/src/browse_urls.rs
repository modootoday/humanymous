//! Admitted interactive browsing URL classification (https://, loopback http://, internal routes).
//! Preserves hard denials on file:, javascript:, unowned data:, blob:, credentials, and arbitrary chrome://.
use crate::internal_urls::{self, Route};
use url::{Host, Url};

/// Validated navigation destination for InteractiveBrowse mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowseTarget {
    /// Local app-owned or individually admitted read-only `chrome://` route.
    Internal(Route),
    /// Admitted `https://` URL or loopback development `http://` URL.
    Web(String),
}

impl BrowseTarget {
    /// Canonical string URL passed to CEF `LoadURL` and shown in the address bar.
    pub fn url(&self) -> &str {
        match self {
            Self::Internal(route) => route.url(),
            Self::Web(url) => url.as_str(),
        }
    }

    /// Safe initial/fallback tab label before an HTML `<title>` arrives.
    pub fn fallback_title(&self) -> String {
        match self {
            Self::Internal(route) => route.title().to_owned(),
            Self::Web(url) => Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_else(|| "Page".to_owned()),
        }
    }

    /// Short serialized origin descriptor for Inspector metadata.
    pub fn origin_label(&self) -> String {
        match self {
            Self::Internal(route) => route.url().to_owned(),
            Self::Web(url) => Url::parse(url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|_| "unknown".to_owned()),
        }
    }

    /// Whether this target is a permitted loopback development HTTP origin.
    pub fn is_loopback_http(&self) -> bool {
        matches!(self, Self::Web(url) if is_loopback_http_url(url))
    }
}

fn bounded(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 4096 && !raw.chars().any(char::is_control)
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn is_loopback_http_url(address: &str) -> bool {
    Url::parse(address).is_ok_and(|url| {
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && is_loopback_host(&url)
    })
}

fn looks_like_schemeless_loopback(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower == "localhost"
        || lower.starts_with("localhost:")
        || lower.starts_with("localhost/")
        || lower.starts_with("127.0.0.1:")
        || lower.starts_with("127.0.0.1/")
        || lower == "127.0.0.1"
        || lower.starts_with("[::1]")
}

fn validate_web_url(url: &Url) -> Result<BrowseTarget, &'static str> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL credentials are not permitted");
    }
    if url.host_str().is_none() {
        return Err("URL host is required");
    }
    match url.scheme() {
        "https" => Ok(BrowseTarget::Web(url.as_str().to_owned())),
        "http" if is_loopback_host(url) => Ok(BrowseTarget::Web(url.as_str().to_owned())),
        "http" => Err("only HTTPS or loopback http:// (127.0.0.1 / localhost) is allowed"),
        _ => Err("unsupported URL scheme"),
    }
}

/// Normalize and classify address-bar input typed or submitted by the user.
pub fn classify_user_input(raw: &str) -> Result<BrowseTarget, &'static str> {
    let trimmed = raw.trim();
    if !bounded(trimmed) {
        return Err("invalid or empty address");
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("addresses cannot contain whitespace");
    }
    if let Ok(route) = internal_urls::classify(trimmed) {
        return Ok(BrowseTarget::Internal(route));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("chrome://") || lower.starts_with("humanymous://") {
        return Err("only admitted local routes are permitted for chrome:// or humanymous://");
    }
    for forbidden in [
        "file:",
        "javascript:",
        "data:",
        "vbscript:",
        "blob:",
        "ftp:",
        "chrome-extension:",
        "chrome-untrusted:",
        "about:",
        "mailto:",
    ] {
        if lower.starts_with(forbidden) {
            return Err("blocked URL scheme");
        }
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_owned()
    } else if looks_like_schemeless_loopback(trimmed) {
        format!("http://{trimmed}")
    } else {
        let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
        let host_only = host_part.split(':').next().unwrap_or("");
        if !host_only.contains('.') {
            return Err("enter a full domain name or https:// URL");
        }
        format!("https://{trimmed}")
    };
    if !bounded(&candidate) {
        return Err("normalized address exceeds maximum length");
    }
    let url = Url::parse(&candidate).map_err(|_| "invalid URL")?;
    validate_web_url(&url)
}

/// Strictly classify an already-schemed URL from CEF callbacks or redirects.
pub fn classify_navigation_url(address: &str) -> Result<BrowseTarget, &'static str> {
    if !bounded(address) {
        return Err("invalid address bounds");
    }
    if let Ok(route) = internal_urls::classify(address) {
        return Ok(BrowseTarget::Internal(route));
    }
    let lower = address.to_ascii_lowercase();
    if lower.starts_with("chrome://") || lower.starts_with("humanymous://") {
        return Err("disallowed internal URL");
    }
    let url = Url::parse(address).map_err(|_| "invalid URL")?;
    validate_web_url(&url)
}

/// Resolve form/link actions originating on the interactive `humanymous://newtab/` page.
pub fn newtab_browse_action(address: &str) -> Result<BrowseTarget, &'static str> {
    if !bounded(address) {
        return Err("invalid newtab action bounds");
    }
    let url = Url::parse(address).map_err(|_| "invalid newtab action")?;
    if url.scheme() != "humanymous"
        || url.host_str() != Some("newtab")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err("invalid newtab action authority");
    }
    if let Ok(route) = internal_urls::newtab_action(address) {
        return Ok(BrowseTarget::Internal(route));
    }
    if url.path() != "/open/" || !address.starts_with("humanymous://newtab/open/?") {
        return Err("unknown newtab action");
    }
    let mut pairs = url.query_pairs();
    let Some((key, value)) = pairs.next() else {
        return Err("one address field required");
    };
    if key != "address" || pairs.next().is_some() {
        return Err("one address field required");
    }
    classify_user_input(&value)
}

/// Subframe navigation admission in InteractiveBrowse mode.
pub fn browse_subframe_allowed(address: &str, main_target: Option<&BrowseTarget>) -> bool {
    if !bounded(address) {
        return false;
    }
    let Some(BrowseTarget::Web(_)) = main_target else {
        return false;
    };
    if address == "about:blank" {
        return true;
    }
    let Ok(url) = Url::parse(address) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => main_target.is_some_and(BrowseTarget::is_loopback_http) && is_loopback_host(&url),
        _ => false,
    }
}

/// Subresource admission in InteractiveBrowse mode.
pub fn browse_subresource_allowed(address: &str, main_target: Option<&BrowseTarget>) -> bool {
    if !bounded(address) {
        return false;
    }
    match main_target {
        Some(BrowseTarget::Internal(route)) => {
            address == route.url() || internal_urls::resource_allowed(address, false, Some(*route))
        }
        Some(BrowseTarget::Web(_)) => {
            let Ok(url) = Url::parse(address) else {
                return false;
            };
            if !url.username().is_empty() || url.password().is_some() {
                return false;
            }
            match url.scheme() {
                "https" => url.host_str().is_some(),
                "http" => {
                    main_target.is_some_and(BrowseTarget::is_loopback_http)
                        && is_loopback_host(&url)
                }
                "data" | "blob" => true,
                _ => false,
            }
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::internal_urls::InternalPage;

    #[test]
    fn user_input_admits_internal_https_schemeless_and_loopback() {
        assert_eq!(
            classify_user_input("humanymous://newtab/"),
            Ok(BrowseTarget::Internal(Route::NewTab))
        );
        assert_eq!(
            classify_user_input("chrome://version"),
            Ok(BrowseTarget::Internal(Route::Internal(
                InternalPage::Version
            )))
        );
        assert_eq!(
            classify_user_input("  example.org  "),
            Ok(BrowseTarget::Web("https://example.org/".to_owned()))
        );
        assert_eq!(
            classify_user_input("https://example.org/path?a=1#h"),
            Ok(BrowseTarget::Web(
                "https://example.org/path?a=1#h".to_owned()
            ))
        );
        assert_eq!(
            classify_user_input("http://127.0.0.1:8080/demo"),
            Ok(BrowseTarget::Web("http://127.0.0.1:8080/demo".to_owned()))
        );
        assert_eq!(
            classify_user_input("localhost:8080/demo"),
            Ok(BrowseTarget::Web("http://localhost:8080/demo".to_owned()))
        );
        assert_eq!(
            classify_user_input("http://[::1]:8080/"),
            Ok(BrowseTarget::Web("http://[::1]:8080/".to_owned()))
        );
    }

    #[test]
    fn dangerous_schemes_credentials_cleartext_remote_and_controls_are_denied() {
        for bad in [
            "",
            "   ",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "blob:https://example.org/id",
            "ftp://example.org/file",
            "chrome-extension://abcdef/index.html",
            "chrome-untrusted://gpu/",
            "about:blank",
            "chrome://settings/",
            "chrome://quit/",
            "chrome://chrome-urls/",
            "http://example.org/",
            "https://user:pass@example.org/",
            "https://example.org/\nnewline",
            "not a url",
            "localhostonly",
        ] {
            assert!(
                classify_user_input(bad).is_err(),
                "expected denial for {bad:?}"
            );
        }
        assert!(classify_navigation_url("example.org").is_err());
        assert!(classify_navigation_url("file:///etc/passwd").is_err());
        assert!(classify_navigation_url("http://example.org/").is_err());
        assert!(classify_user_input(&format!("https://example.org/{}", "a".repeat(4096))).is_err());
    }

    #[test]
    fn newtab_actions_and_subresource_isolation_enforce_origin_boundaries() {
        assert_eq!(
            newtab_browse_action("humanymous://newtab/open/?address=https%3A%2F%2Fexample.org"),
            Ok(BrowseTarget::Web("https://example.org/".to_owned()))
        );
        assert!(
            newtab_browse_action("humanymous://newtab/open/?address=file%3A%2F%2F%2FC%3A%2Fx")
                .is_err()
        );
        assert!(
            newtab_browse_action("humanymous://evil/open/?address=https%3A%2F%2Fexample.org")
                .is_err()
        );

        let web = BrowseTarget::Web("https://example.org/".to_owned());
        assert!(browse_subresource_allowed(
            "https://cdn.example.org/style.css",
            Some(&web)
        ));
        assert!(browse_subresource_allowed(
            "data:image/png;base64,AA==",
            Some(&web)
        ));
        assert!(!browse_subresource_allowed(
            "file:///C:/secret.txt",
            Some(&web)
        ));
        assert!(!browse_subresource_allowed("chrome://version/", Some(&web)));
        assert!(!browse_subresource_allowed(
            "humanymous://newtab/",
            Some(&web)
        ));
        assert!(!browse_subresource_allowed(
            "http://127.0.0.1:8080/probe",
            Some(&web)
        ));

        let loopback = BrowseTarget::Web("http://127.0.0.1:8080/demo".to_owned());
        assert!(browse_subresource_allowed(
            "http://127.0.0.1:8080/app.js",
            Some(&loopback)
        ));

        let internal = BrowseTarget::Internal(Route::NewTab);
        assert!(browse_subresource_allowed(
            internal_urls::NEW_TAB_URL,
            Some(&internal)
        ));
        assert!(!browse_subresource_allowed(
            "https://example.org/tracker.js",
            Some(&internal)
        ));
        assert!(browse_subframe_allowed(
            "https://sub.example.org/frame",
            Some(&web)
        ));
        assert!(!browse_subframe_allowed("chrome://version/", Some(&web)));
        assert!(!browse_subframe_allowed("file:///C:/x.html", Some(&web)));
    }
}
