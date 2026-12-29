//! Transport-layer error definitions for `nsh-transport`.

use thiserror::Error;

/// Convenience result alias for transport operations.
pub type Result<T> = std::result::Result<T, TransportError>;

/// Errors produced by NSH carriers, Happy Eyeballs v3, live migration, and impairment proxies.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(#[from] nsh_proto::ProtocolError),

    #[error("TLS/crypto error: {0}")]
    Tls(#[from] nsh_crypto::TlsError),

    #[error("0-RTT replay protection error: {0}")]
    Replay(#[from] nsh_crypto::ReplayError),

    #[error("QUIC connect error: {0}")]
    QuicConnect(#[from] quinn::ConnectError),

    #[error("QUIC connection error: {0}")]
    QuicConnection(#[from] quinn::ConnectionError),

    #[error("QUIC stream write error: {0}")]
    QuicWrite(#[from] quinn::WriteError),

    #[error("QUIC stream read error: {0}")]
    QuicRead(#[from] quinn::ReadError),

    #[error("QUIC datagram error: {0}")]
    QuicDatagram(#[from] quinn::SendDatagramError),

    #[error("HTTP/2 error: {0}")]
    H2(#[from] h2::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] http::Error),

    #[error("carrier closed")]
    Closed,

    #[error("handshake failed: {0}")]
    HandshakeFailed(String),

    #[error("carrier attach rejected (code {code}): {message}")]
    CarrierAttachRejected { code: u16, message: String },

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("TLS keying material exporter failed: {0}")]
    ExporterFailed(String),

    #[error("invalid transport state: {0}")]
    InvalidState(String),
}
