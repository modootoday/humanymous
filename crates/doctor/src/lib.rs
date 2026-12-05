//! Defense-only website automation-protection posture diagnostic engine.
//!
//! Evaluates structured `SiteObservation` snapshots against 7 humanymous-equivalent
//! defense pillars (transport, challenge enforcement, client collector, step-up/replay,
//! header hygiene, fail-closed isolation, and accessibility non-blocking) without
//! issuing unauthorized third-party probes.
pub mod engine;
pub mod model;
pub mod scope;

pub use engine::evaluate;
pub use model::{
    DoctorReport, Finding, PillarId, PillarScore, PostureGrade, ProtectionKind, Severity,
    SiteObservation, TargetScope,
};
pub use scope::validate_scope;
