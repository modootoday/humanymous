//! Pure comparisons of caller-observed engines; this module never runs Docker.
//!
//! Local Docker priority follows Rule 96 (owner decision 2026-12-19): WSL Linux
//! Docker (`unix:///var/run/docker.sock`) is primary, and Windows Docker Desktop
//! (`desktop-linux` / `npipe:////./pipe/dockerDesktopLinuxEngine`) is the
//! explicit fallback.
//! Query SDK identity through the actual SDK connection, not a separate CLI.
//! Equality binds observations; it does not authenticate their provenance.
use serde_json::{Value, json};
use std::fmt;

/// Canonical local WSL Docker CLI context.
pub const WSL_CONTEXT: &str = "default";
/// Canonical local WSL Linux Docker engine Unix socket endpoint.
pub const WSL_ENDPOINT: &str = "unix:///var/run/docker.sock";
/// Explicit Windows Desktop CLI context (fallback engine).
pub const DESKTOP_CONTEXT: &str = "desktop-linux";
/// Canonical Desktop Linux engine named-pipe endpoint (fallback engine).
pub const DESKTOP_ENDPOINT: &str = "npipe:////./pipe/dockerDesktopLinuxEngine";

/// Local engine selection role under Rule 96 (WSL primary, Windows Desktop fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEngineRole {
    /// Primary local WSL Linux Docker engine.
    WslPrimary,
    /// Explicit fallback to Windows Docker Desktop (`desktop-linux`).
    WindowsDesktopFallback,
}
impl LocalEngineRole {
    /// Stable venue label for receipts and preflight observations.
    pub fn venue(self) -> &'static str {
        match self {
            Self::WslPrimary => "local-wsl-docker",
            Self::WindowsDesktopFallback => "local-windows-desktop-fallback",
        }
    }
}

/// Private execution metadata. Intentionally does not implement Debug/Serialize.
#[derive(Clone, Copy)]
pub struct ServerIdentity<'a> {
    /// Actual observed server ID, retained only in private execution evidence.
    pub server_id: &'a str,
    /// Actual observed server version, compared exactly with the baseline.
    pub server_version: &'a str,
    /// Container engine OS type; local and Desktop bindings require `linux`.
    pub os_type: &'a str,
}

#[derive(Clone, Copy)]
/// Context, endpoint and server queried through the primary WSL Docker CLI.
pub struct WslObservation<'a> {
    /// Context reported by the WSL Docker CLI (normally `default`).
    pub context: &'a str,
    /// Unix socket endpoint reported by the WSL Docker engine.
    pub endpoint: &'a str,
    /// Server actually queried through that WSL socket.
    pub server: ServerIdentity<'a>,
}

#[derive(Clone, Copy)]
/// Context, endpoint and server queried through the selected Desktop CLI.
pub struct DesktopObservation<'a> {
    /// Context explicitly passed to the Windows CLI.
    pub context: &'a str,
    /// Endpoint returned by inspecting that context.
    pub endpoint: &'a str,
    /// Server actually queried through that context.
    pub server: ServerIdentity<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Static failure vocabulary that never echoes private identifiers.
pub enum AffinityError {
    /// A required observation is empty, oversized or contains invalid bytes.
    MissingOrInvalidMetadata,
    /// The Desktop CLI context was not explicitly selected.
    WrongContext,
    /// The selected context does not name the expected Desktop pipe.
    WrongDesktopEndpoint,
    /// The observed WSL endpoint does not name a valid Linux Unix socket.
    WrongWslEndpoint,
    /// The queried engine does not report Linux containers.
    NonLinuxServer,
    /// The observed engine differs from the selected baseline.
    UnexpectedEngine,
    /// The observed version changed and needs explicit resolution.
    UnexpectedVersion,
    /// An allocated connection host was absent or invalid.
    MissingExplicitSdkHost,
    /// The configured connection host differs from its explicit allocation.
    UnexpectedSdkHost,
}

impl fmt::Display for AffinityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingOrInvalidMetadata => "engine metadata missing or invalid",
            Self::WrongContext => "explicit Desktop context required",
            Self::WrongDesktopEndpoint => "expected Desktop endpoint required",
            Self::WrongWslEndpoint => "expected WSL Unix socket endpoint required",
            Self::NonLinuxServer => "Linux container engine required",
            Self::UnexpectedEngine => "engine identity changed; resolve before mutation",
            Self::UnexpectedVersion => "engine version changed; resolve before mutation",
            Self::MissingExplicitSdkHost => "explicit allocated SDK host required",
            Self::UnexpectedSdkHost => "SDK host differs from explicit allocation",
        })
    }
}
impl std::error::Error for AffinityError {}

/// Constructed only after all comparisons pass; contains no private identifiers.
#[derive(Debug, Clone, Copy)]
pub struct AffinityProof {
    sdk: bool,
    role: LocalEngineRole,
}
impl AffinityProof {
    /// Project public comparison facts without publishing private observations.
    pub fn summary(&self) -> Value {
        json!({"schema":"humanymous.docker-engine-affinity/1", "qualification":"observed-engine-binding", "engine_venue":self.role.venue(), "engine_identity_matches":true, "server_version_matches":true, "linux_container_os":true, "explicit_endpoint_matches":true, "sdk_connection":self.sdk, "authenticated_provenance":false})
    }
}

fn metadata(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && value.bytes().all(|byte| byte.is_ascii_graphic())
}
fn server(value: &ServerIdentity<'_>) -> Result<(), AffinityError> {
    if !metadata(value.server_id, 256) || !metadata(value.server_version, 128) {
        return Err(AffinityError::MissingOrInvalidMetadata);
    }
    if value.os_type != "linux" {
        return Err(AffinityError::NonLinuxServer);
    }
    Ok(())
}
fn wsl(value: &WslObservation<'_>) -> Result<(), AffinityError> {
    if !metadata(value.context, 128) {
        return Err(AffinityError::MissingOrInvalidMetadata);
    }
    if !metadata(value.endpoint, 2048)
        || !value.endpoint.starts_with("unix:///")
        || value.endpoint.contains("..")
    {
        return Err(AffinityError::WrongWslEndpoint);
    }
    server(&value.server)
}
fn desktop(value: &DesktopObservation<'_>) -> Result<(), AffinityError> {
    if value.context != DESKTOP_CONTEXT {
        return Err(AffinityError::WrongContext);
    }
    if value.endpoint != DESKTOP_ENDPOINT {
        return Err(AffinityError::WrongDesktopEndpoint);
    }
    server(&value.server)
}
fn same_server(
    expected: &ServerIdentity<'_>,
    actual: &ServerIdentity<'_>,
) -> Result<(), AffinityError> {
    server(actual)?;
    if expected.server_id != actual.server_id {
        return Err(AffinityError::UnexpectedEngine);
    }
    if expected.server_version != actual.server_version {
        return Err(AffinityError::UnexpectedVersion);
    }
    Ok(())
}

/// Compare two actual WSL Docker observations against the primary local profile.
pub fn verify_wsl(
    expected: &WslObservation<'_>,
    actual: &WslObservation<'_>,
) -> Result<AffinityProof, AffinityError> {
    wsl(expected)?;
    wsl(actual)?;
    if expected.context != actual.context {
        return Err(AffinityError::WrongContext);
    }
    if expected.endpoint != actual.endpoint {
        return Err(AffinityError::WrongWslEndpoint);
    }
    same_server(&expected.server, &actual.server)?;
    Ok(AffinityProof {
        sdk: false,
        role: LocalEngineRole::WslPrimary,
    })
}

/// Compare an SDK connection against the primary WSL Docker observation.
pub fn verify_wsl_sdk(
    expected: &WslObservation<'_>,
    allocated_host: &str,
    configured_host: Option<&str>,
    queried_server: &ServerIdentity<'_>,
) -> Result<AffinityProof, AffinityError> {
    wsl(expected)?;
    if !metadata(allocated_host, 2048) || !allocated_host.starts_with("unix:///") {
        return Err(AffinityError::MissingExplicitSdkHost);
    }
    let configured = configured_host
        .filter(|host| metadata(host, 2048))
        .ok_or(AffinityError::MissingExplicitSdkHost)?;
    if configured != allocated_host {
        return Err(AffinityError::UnexpectedSdkHost);
    }
    same_server(&expected.server, queried_server)?;
    Ok(AffinityProof {
        sdk: true,
        role: LocalEngineRole::WslPrimary,
    })
}

/// Compare two actual Desktop observations against the fallback local profile.
pub fn verify_desktop(
    expected: &DesktopObservation<'_>,
    actual: &DesktopObservation<'_>,
) -> Result<AffinityProof, AffinityError> {
    desktop(expected)?;
    desktop(actual)?;
    same_server(&expected.server, &actual.server)?;
    Ok(AffinityProof {
        sdk: false,
        role: LocalEngineRole::WindowsDesktopFallback,
    })
}

/// The allocated host comes from explicit execution policy, never ambient fallback.
/// The caller supplies both the host actually configured on the SDK and the server
/// actually queried through that connection. No environment variables are read.
pub fn verify_sdk(
    expected: &DesktopObservation<'_>,
    allocated_host: &str,
    configured_host: Option<&str>,
    queried_server: &ServerIdentity<'_>,
) -> Result<AffinityProof, AffinityError> {
    allocated_connection(expected, allocated_host, configured_host, queried_server)?;
    Ok(AffinityProof {
        sdk: true,
        role: LocalEngineRole::WindowsDesktopFallback,
    })
}

/// Compare an explicitly allocated CLI proxy without claiming an SDK query.
/// The caller must query through the CLI connection it actually configured.
pub fn verify_allocated_cli(
    expected: &DesktopObservation<'_>,
    allocated_host: &str,
    configured_host: Option<&str>,
    queried_server: &ServerIdentity<'_>,
) -> Result<AffinityProof, AffinityError> {
    allocated_connection(expected, allocated_host, configured_host, queried_server)?;
    Ok(AffinityProof {
        sdk: false,
        role: LocalEngineRole::WindowsDesktopFallback,
    })
}

fn allocated_connection(
    expected: &DesktopObservation<'_>,
    allocated_host: &str,
    configured_host: Option<&str>,
    queried_server: &ServerIdentity<'_>,
) -> Result<(), AffinityError> {
    desktop(expected)?;
    if !metadata(allocated_host, 2048) {
        return Err(AffinityError::MissingExplicitSdkHost);
    }
    let configured = configured_host
        .filter(|host| metadata(host, 2048))
        .ok_or(AffinityError::MissingExplicitSdkHost)?;
    if configured != allocated_host {
        return Err(AffinityError::UnexpectedSdkHost);
    }
    same_server(&expected.server, queried_server)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn baseline() -> DesktopObservation<'static> {
        DesktopObservation {
            context: DESKTOP_CONTEXT,
            endpoint: DESKTOP_ENDPOINT,
            server: ServerIdentity {
                server_id: "private-desktop-id",
                server_version: "29.9.2",
                os_type: "linux",
            },
        }
    }
    #[test]
    fn allocated_cli_proxy_does_not_claim_sdk_observation() {
        let expected = baseline();
        let host = "unix:///var/run/docker.sock";
        let proof = verify_allocated_cli(&expected, host, Some(host), &expected.server).unwrap();
        assert_eq!(proof.summary()["sdk_connection"], false);
        assert_eq!(proof.summary()["engine_identity_matches"], true);
        assert!(verify_allocated_cli(&expected, host, None, &expected.server).is_err());
        let mut foreign = expected.server;
        foreign.server_id = "other-engine";
        assert!(verify_allocated_cli(&expected, host, Some(host), &foreign).is_err());
    }
    #[test]
    fn identical_observations_produce_only_sanitized_binding_facts() {
        let expected = baseline();
        let public = verify_desktop(&expected, &expected).unwrap().summary();
        assert_eq!(public["engine_identity_matches"], true);
        assert_eq!(public["authenticated_provenance"], false);
        assert!(!public.to_string().contains("private-desktop-id"));
    }
    #[test]
    fn different_engine_or_changed_version_requires_resolution() {
        let expected = baseline();
        let mut actual = expected;
        actual.server.server_id = "private-wsl-id";
        assert!(matches!(
            verify_desktop(&expected, &actual),
            Err(AffinityError::UnexpectedEngine)
        ));
        actual = expected;
        actual.server.server_version = "29.1.3";
        assert!(matches!(
            verify_desktop(&expected, &actual),
            Err(AffinityError::UnexpectedVersion)
        ));
    }
    #[test]
    fn context_endpoint_os_and_metadata_are_required_for_the_baseline_too() {
        let good = baseline();
        let mut bad = good;
        bad.context = "default";
        assert!(verify_desktop(&bad, &good).is_err());
        bad = good;
        bad.endpoint = "unix:///var/run/docker.sock";
        assert!(verify_desktop(&good, &bad).is_err());
        bad = good;
        bad.server.os_type = "windows";
        assert!(verify_desktop(&good, &bad).is_err());
        for id in ["", "private\nid", " id"] {
            bad = good;
            bad.server.server_id = id;
            assert!(verify_desktop(&good, &bad).is_err());
        }
    }
    #[test]
    fn sdk_needs_explicit_host_and_actual_matching_server_observation() {
        let expected = baseline();
        assert!(verify_sdk(&expected, DESKTOP_ENDPOINT, None, &expected.server).is_err());
        assert!(
            verify_sdk(
                &expected,
                DESKTOP_ENDPOINT,
                Some("unix:///var/run/docker.sock"),
                &expected.server
            )
            .is_err()
        );
        let mut foreign = expected.server;
        foreign.server_id = "private-wsl-id";
        assert!(
            verify_sdk(
                &expected,
                DESKTOP_ENDPOINT,
                Some(DESKTOP_ENDPOINT),
                &foreign
            )
            .is_err()
        );
        let proof = verify_sdk(
            &expected,
            DESKTOP_ENDPOINT,
            Some(DESKTOP_ENDPOINT),
            &expected.server,
        )
        .unwrap();
        assert_eq!(proof.summary()["sdk_connection"], true);
        assert!(
            !AffinityError::UnexpectedEngine
                .to_string()
                .contains("private")
        );
    }
    #[test]
    fn wsl_primary_binds_unix_socket_and_rejects_desktop_or_drift() {
        let expected = WslObservation {
            context: WSL_CONTEXT,
            endpoint: WSL_ENDPOINT,
            server: ServerIdentity {
                server_id: "private-wsl-id",
                server_version: "29.10.1",
                os_type: "linux",
            },
        };
        let proof = verify_wsl(&expected, &expected).unwrap().summary();
        assert_eq!(proof["engine_venue"], "local-wsl-docker");
        assert_eq!(proof["engine_identity_matches"], true);
        assert_eq!(proof["sdk_connection"], false);
        assert!(!proof.to_string().contains("private-wsl-id"));

        let mut bad = expected;
        bad.endpoint = DESKTOP_ENDPOINT;
        assert!(matches!(
            verify_wsl(&expected, &bad),
            Err(AffinityError::WrongWslEndpoint)
        ));

        bad = expected;
        bad.server.server_id = "other-wsl-id";
        assert!(matches!(
            verify_wsl(&expected, &bad),
            Err(AffinityError::UnexpectedEngine)
        ));

        let sdk = verify_wsl_sdk(
            &expected,
            WSL_ENDPOINT,
            Some(WSL_ENDPOINT),
            &expected.server,
        )
        .unwrap()
        .summary();
        assert_eq!(sdk["engine_venue"], "local-wsl-docker");
        assert_eq!(sdk["sdk_connection"], true);
        assert!(verify_wsl_sdk(&expected, WSL_ENDPOINT, None, &expected.server).is_err());
    }
}
