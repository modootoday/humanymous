//! Zero-dependency, pointer-free multi-platform surface envelope validator.
//!
//! Accepts a bounded canonical `key=value\n` ASCII envelope written into a
//! registry buffer from any host language (C/C++/Unreal, C#/Unity IL2CPP,
//! Go, Rust, Electron/Node, Android/Kotlin, iOS/Swift). Enforces strict
//! fail-closed validation and A11y non-blocking invariants (`accessibility_active`
//! alone never triggers refusal).
use crate::Status;

/// Maximum serialized bytes accepted for one surface envelope.
pub const MAX_ENVELOPE_BYTES: usize = 4096;

/// Client execution surface declared by the host adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SurfaceKind {
    /// Browser or WebView surface.
    Web = 1,
    /// Native desktop application (including Electron Main).
    Desktop = 2,
    /// Mobile application (Android / iOS).
    Mobile = 3,
    /// Native game engine runtime (Unity / Unreal).
    GameEngine = 4,
}

/// Hardware or dual-process attestation kind carried by the envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AttestationKind {
    /// No platform hardware attestation attached.
    None = 0,
    /// Android Play Integrity API token.
    PlayIntegrity = 1,
    /// Apple App Attest assertion.
    AppAttest = 2,
    /// Electron Main + Renderer dual-attestation binding.
    ElectronDual = 3,
}

/// Validated, bounded surface envelope summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedEnvelope {
    /// Validated client surface kind.
    pub surface: SurfaceKind,
    /// Validated attestation kind.
    pub attestation: AttestationKind,
    /// Observational A11y flag; never used to refuse or block.
    pub accessibility_active: bool,
    /// Bounded observational sensor sample count (0..=10_000).
    pub sensor_samples: u32,
}

impl ValidatedEnvelope {
    /// Pack deterministic scalar metadata for the pointer-free C-ABI `Reply.value`.
    pub const fn to_scalar(self) -> u64 {
        let surface = (self.surface as u64) << 8;
        let attest = self.attestation as u64;
        let a11y = if self.accessibility_active {
            1_u64 << 16
        } else {
            0
        };
        surface | attest | a11y
    }
}

fn is_safe_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x21..=0x7e).contains(&b))
}

fn is_nonce_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Parse and strictly validate one canonical `key=value\n` surface envelope.
pub fn validate_envelope(raw: &[u8]) -> Result<ValidatedEnvelope, Status> {
    if raw.is_empty() || raw.len() > MAX_ENVELOPE_BYTES {
        return Err(Status::ARGUMENT);
    }
    if raw.contains(&0) || raw.contains(&b'\r') {
        return Err(Status::ARGUMENT);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Status::ARGUMENT)?;
    let mut version_seen = false;
    let mut surface: Option<SurfaceKind> = None;
    let mut app_id_seen = false;
    let mut nonce_seen = false;
    let mut attestation: Option<AttestationKind> = None;
    let mut attest_token_seen = false;
    let mut a11y_seen = false;
    let mut accessibility_active = false;
    let mut samples_seen = false;
    let mut sensor_samples: u32 = 0;
    let mut imu_seen = false;
    let mut touch_seen = false;

    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(Status::ARGUMENT);
        };
        match key {
            "v" => {
                if version_seen || value != "1" {
                    return Err(Status::ARGUMENT);
                }
                version_seen = true;
            }
            "surface" => {
                if surface.is_some() {
                    return Err(Status::ARGUMENT);
                }
                surface = Some(match value {
                    "web" => SurfaceKind::Web,
                    "desktop" => SurfaceKind::Desktop,
                    "mobile" => SurfaceKind::Mobile,
                    "game_engine" => SurfaceKind::GameEngine,
                    _ => return Err(Status::ARGUMENT),
                });
            }
            "app_id" => {
                if app_id_seen
                    || value.is_empty()
                    || value.len() > 128
                    || !is_safe_ascii(value.as_bytes())
                {
                    return Err(Status::ARGUMENT);
                }
                app_id_seen = true;
            }
            "nonce" => {
                if nonce_seen
                    || value.len() < 16
                    || value.len() > 128
                    || !value.bytes().all(is_nonce_byte)
                {
                    return Err(Status::ARGUMENT);
                }
                nonce_seen = true;
            }
            "attest_kind" => {
                if attestation.is_some() {
                    return Err(Status::ARGUMENT);
                }
                attestation = Some(match value {
                    "none" => AttestationKind::None,
                    "play_integrity" => AttestationKind::PlayIntegrity,
                    "app_attest" => AttestationKind::AppAttest,
                    "electron_dual" => AttestationKind::ElectronDual,
                    _ => return Err(Status::ARGUMENT),
                });
            }
            "attest_token" => {
                if attest_token_seen
                    || value.is_empty()
                    || value.len() > 2048
                    || !is_safe_ascii(value.as_bytes())
                {
                    return Err(Status::ARGUMENT);
                }
                attest_token_seen = true;
            }
            "accessibility_active" => {
                if a11y_seen {
                    return Err(Status::ARGUMENT);
                }
                accessibility_active = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Status::ARGUMENT),
                };
                a11y_seen = true;
            }
            "sensor_samples" => {
                if samples_seen {
                    return Err(Status::ARGUMENT);
                }
                let parsed: u32 = value.parse().map_err(|_| Status::ARGUMENT)?;
                if parsed > 10_000 {
                    return Err(Status::ARGUMENT);
                }
                sensor_samples = parsed;
                samples_seen = true;
            }
            "imu_variance_milli" => {
                if imu_seen {
                    return Err(Status::ARGUMENT);
                }
                let parsed: u32 = value.parse().map_err(|_| Status::ARGUMENT)?;
                if parsed > 1_000_000 {
                    return Err(Status::ARGUMENT);
                }
                imu_seen = true;
            }
            "touch_area_variance_milli" => {
                if touch_seen {
                    return Err(Status::ARGUMENT);
                }
                let parsed: u32 = value.parse().map_err(|_| Status::ARGUMENT)?;
                if parsed > 1_000_000 {
                    return Err(Status::ARGUMENT);
                }
                touch_seen = true;
            }
            _ => return Err(Status::ARGUMENT),
        }
    }

    if !version_seen || !app_id_seen || !nonce_seen {
        return Err(Status::ARGUMENT);
    }
    let surface = surface.ok_or(Status::ARGUMENT)?;
    let attestation = attestation.unwrap_or(AttestationKind::None);
    if attestation != AttestationKind::None && !attest_token_seen {
        return Err(Status::ARGUMENT);
    }
    if attestation == AttestationKind::None && attest_token_seen {
        return Err(Status::ARGUMENT);
    }
    Ok(ValidatedEnvelope {
        surface,
        attestation,
        accessibility_active,
        sensor_samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Boundary, Command, Version};

    fn write_all(boundary: &mut Boundary, context: u64, buffer: u64, payload: &[u8]) {
        for (idx, chunk) in payload.chunks(32).enumerate() {
            let mut data = [0_u8; 32];
            data[..chunk.len()].copy_from_slice(chunk);
            let res = boundary.dispatch(Command {
                version: Version::default(),
                operation: Command::WRITE,
                flags: 0,
                context,
                buffer,
                offset: (idx * 32) as u64,
                length: chunk.len() as u64,
                data,
            });
            assert_eq!(res.reply.status, Status::OK.0);
        }
    }

    #[test]
    fn all_surfaces_and_a11y_envelopes_validate_across_pointer_free_c_abi() {
        let mut boundary = Boundary::default();
        let ctx = boundary
            .dispatch(Command {
                version: Version::default(),
                operation: Command::OPEN,
                ..Command::default()
            })
            .reply
            .value;

        let cases = [
            (
                b"v=1\nsurface=mobile\napp_id=com.example.app\nnonce=0123456789abcdef\nattest_kind=play_integrity\nattest_token=ok\naccessibility_active=1\nsensor_samples=0\nimu_variance_milli=0\n"
                    .as_slice(),
                SurfaceKind::Mobile,
                AttestationKind::PlayIntegrity,
                true,
            ),
            (
                b"v=1\nsurface=game_engine\napp_id=unreal.sample.client\nnonce=abcdef0123456789\nattest_kind=none\naccessibility_active=0\n"
                    .as_slice(),
                SurfaceKind::GameEngine,
                AttestationKind::None,
                false,
            ),
            (
                b"v=1\nsurface=desktop\napp_id=electron.main.host\nnonce=fedcba9876543210\nattest_kind=electron_dual\nattest_token=ok\n"
                    .as_slice(),
                SurfaceKind::Desktop,
                AttestationKind::ElectronDual,
                false,
            ),
        ];

        for (payload, surface, attest, a11y) in cases {
            let buf = boundary
                .dispatch(Command {
                    version: Version::default(),
                    operation: Command::ALLOCATE,
                    context: ctx,
                    length: payload.len() as u64,
                    ..Command::default()
                })
                .reply
                .value;
            write_all(&mut boundary, ctx, buf, payload);
            let res = boundary.dispatch(Command {
                version: Version::default(),
                operation: Command::VALIDATE_ENVELOPE,
                context: ctx,
                buffer: buf,
                ..Command::default()
            });
            assert_eq!(res.reply.status, Status::OK.0);
            let expected = ValidatedEnvelope {
                surface,
                attestation: attest,
                accessibility_active: a11y,
                sensor_samples: 0,
            }
            .to_scalar();
            assert_eq!(res.reply.value, expected);
            assert_eq!(res.data, [0; 32]);
        }
    }

    #[test]
    fn malformed_unknown_or_unbound_attestation_envelopes_fail_closed() {
        // Missing attest_token when attest_kind != none.
        assert_eq!(
            validate_envelope(
                b"v=1\nsurface=mobile\napp_id=com.example.app\nnonce=0123456789abcdef\nattest_kind=app_attest\n"
            ),
            Err(Status::ARGUMENT)
        );
        // Unknown key fails closed.
        assert_eq!(
            validate_envelope(
                b"v=1\nsurface=web\napp_id=web.app\nnonce=0123456789abcdef\nextra=bad\n"
            ),
            Err(Status::ARGUMENT)
        );
        // Duplicate key fails closed.
        assert_eq!(
            validate_envelope(
                b"v=1\nsurface=web\nsurface=mobile\napp_id=web.app\nnonce=0123456789abcdef\n"
            ),
            Err(Status::ARGUMENT)
        );
        // CRLF / NUL rejected.
        assert_eq!(
            validate_envelope(b"v=1\r\nsurface=web\napp_id=web.app\nnonce=0123456789abcdef\n"),
            Err(Status::ARGUMENT)
        );
    }
}
