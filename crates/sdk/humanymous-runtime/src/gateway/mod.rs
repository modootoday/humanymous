//! Loopback application/session owner; component support is not product qualification.
pub(crate) mod accept;
pub mod admin_approval;
pub mod admin_plane;
pub mod application;
pub mod attest_floor;
pub mod attestation;
pub mod ban;
pub mod browser;
pub mod configuration;
pub mod connection_cap;
pub mod console;
pub mod control;
pub mod control_flood;
pub mod control_plane;
pub mod coordinator;
pub mod core_server;
pub mod credential;
pub mod custody_init;
pub mod demo;
pub mod external_input;
pub mod gate_config;
pub mod gates;
pub mod guard;
pub mod http;
pub mod inject;
#[cfg(feature = "hosted-pilot")]
pub mod lab_h2_measure;
pub mod logging;
pub mod management;
pub mod model_admission;
pub mod observatory;
pub mod operations;
pub mod pass_flow;
pub mod pass_proof;
pub mod pass_scoring;
pub mod pass_store;
pub mod proxy_listener;
pub mod recon;
pub mod request;
pub mod resource;
pub mod route_policy;
pub mod seams;
pub mod service;
pub mod session;
pub mod settings;
pub mod shipping;
pub mod smuggle;
pub mod startup;
pub mod tls;
pub mod token;
pub mod verdict_store;
pub mod virtual_usb;

pub use crate::authority::Rejection;

#[cfg(test)]
mod tests;
