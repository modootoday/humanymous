//! Fail-closed target scope and URL authorization validation.
use super::model::{SiteObservation, TargetScope};

/// Validate that a `SiteObservation` has a well-formed URL and complies with
/// defense-only authorization boundaries.
pub fn validate_scope(obs: &SiteObservation) -> Result<(), String> {
    let url = obs.target_url.trim();
    if url.is_empty() {
        return Err("target_url must not be empty".to_owned());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "target_url must start with http:// or https://".to_owned())?;
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err("target_url is missing a host".to_owned());
    }
    let host = extract_host(host_port);

    match &obs.scope {
        TargetScope::OfflineSnapshot => Ok(()),
        TargetScope::LoopbackOrLab => {
            if is_loopback_or_lab_host(host) {
                Ok(())
            } else {
                Err(format!(
                    "loopback_or_lab scope refuses non-local host '{host}'; use offline_snapshot or authorized_self_audit"
                ))
            }
        }
        TargetScope::AuthorizedSelfAudit { authorization_ref } => {
            if authorization_ref.trim().len() < 4 {
                return Err(
                    "authorized_self_audit requires a non-empty authorization_ref (>= 4 chars)"
                        .to_owned(),
                );
            }
            Ok(())
        }
    }
}

fn extract_host(host_port: &str) -> &str {
    if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    }
}

fn is_loopback_or_lab_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "::1"
        || lower.ends_with(".localhost")
        || lower.ends_with(".humanymous.test")
        || lower.ends_with(".local")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_scope_rejects_third_party_domains() {
        let mut obs = SiteObservation::sample_hardened();
        obs.target_url = "https://example.com".to_owned();
        obs.scope = TargetScope::LoopbackOrLab;
        assert!(validate_scope(&obs).is_err());
    }

    #[test]
    fn offline_snapshot_and_authorized_self_audit_accept_valid_targets() {
        let mut obs = SiteObservation::sample_hardened();
        obs.target_url = "https://example.com".to_owned();
        obs.scope = TargetScope::OfflineSnapshot;
        assert_eq!(validate_scope(&obs), Ok(()));

        obs.scope = TargetScope::AuthorizedSelfAudit {
            authorization_ref: "well-known:humanymous-verify-01".to_owned(),
        };
        assert_eq!(validate_scope(&obs), Ok(()));
    }

    #[test]
    fn authorized_self_audit_rejects_blank_reference() {
        let mut obs = SiteObservation::sample_hardened();
        obs.target_url = "https://example.com".to_owned();
        obs.scope = TargetScope::AuthorizedSelfAudit {
            authorization_ref: " ".to_owned(),
        };
        assert!(validate_scope(&obs).is_err());
    }
}
