#![forbid(unsafe_code)]
//! NSH FastCDC + SIMD BLAKE3 resumable delta file transfer, zero-HoL TCP/UDP/Unix
//! & SOCKS5 port forwarding, OpenSSH `~/.ssh/config` parser + `ssh -G` oracle,
//! and Day-0 unprivileged auto-bootstrap & legacy SSH-2.0 fallback.

pub mod bootstrap;
pub mod delta;
pub mod forward;
pub mod ssh_config;
pub mod stream_io;

use thiserror::Error;

/// Unified crate-level error type wrapping all `nsh-transfer` subsystem errors.
#[derive(Debug, Error)]
pub enum TransferError {
    #[error("delta transfer error: {0}")]
    Delta(#[from] delta::DeltaError),
    #[error("forwarding error: {0}")]
    Forward(#[from] forward::ForwardError),
    #[error("ssh config error: {0}")]
    SshConfig(#[from] ssh_config::SshConfigError),
    #[error("bootstrap error: {0}")]
    Bootstrap(#[from] bootstrap::BootstrapError),
}
