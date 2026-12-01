//! Library interface for VSM.
//!
//! This crate is primarily a binary, but integration tests need access to
//! internal types for fixture manipulation. This lib re-exports the modules
//! needed by tests and the binary.

pub mod authz;
pub mod config;
pub mod error;
pub mod oidc;
pub mod ovpn;
pub mod ratelimit;
pub mod session;
pub mod state;
pub mod vault;
pub mod web;
