//! NSH CLI, Daemon & Dream UX Library.
//!
//! Wires together all NSH subsystems (`nsh-proto`, `nsh-crypto`, `nsh-pty`, `nsh-transfer`,
//! `nsh-transport`, and `agent`) into reusable library modules shared by the `nsh` client
//! binary, the `nshd` server daemon binary, and integration test suites.

#![forbid(unsafe_code)]

pub mod agent;
pub mod auth;
pub mod auto_connect;
pub mod client;
pub mod completions;
pub mod dir_sync;
pub mod file_sync;
pub mod persistent_pty;
pub mod proxy_jump;
pub mod rpc_wire;
pub mod server;
pub mod ssh_agent;
pub mod updater;

#[cfg(test)]
mod e2e_tests;
