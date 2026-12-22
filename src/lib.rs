//! Shared functionality for the `omg` CLI and `omgd` daemon.
//!
//! ## Architecture
//! - [`daemon`] - Background daemon with Unix socket IPC
//! - [`cli`] - Command-line interface
//! - [`core`] - Shared types, database, and utilities
//! - [`package_managers`] - System package backends
//! - [`runtimes`] - Language runtimes and developer tools

pub mod cli;
pub mod config;
pub mod core;
#[cfg(unix)]
pub mod daemon;
pub mod hooks;
pub mod package_managers;
pub mod runtimes;
