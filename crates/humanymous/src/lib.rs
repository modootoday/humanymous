//! Public Rust library facade. Optional contexts and adapters retain their owning contracts.
//! Namespace availability is not host, native-provider or product qualification.

pub mod build_profile;

/// Shared detection, scoring, integrity, challenge, and watermark core.
#[cfg(feature = "core")]
pub use humanymous_core as core;

/// Bounded HTTP/1.1 gateway, authority, audit, capture, and network runtime.
#[cfg(feature = "runtime")]
pub use humanymous_runtime as runtime;

/// Browser/WASM client collector logic.
#[cfg(feature = "collector")]
pub use humanymous_collector as collector;

/// Explicitly enabled adapter contexts; no automatic host initialization.
#[cfg(feature = "adapter-go")]
pub mod adapters {
    /// Rust Gate deployment contracts for external Go HTTP origins.
    pub use humanymous_adapter_go as go;
}
