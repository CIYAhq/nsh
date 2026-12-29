//! Zero-HoL Port Forwarding & SOCKS5 Engine.
//!
//! Parses OpenSSH-compatible `-L`, `-R`, `-D`, `udp://`, and Unix domain socket
//! forwarding specifications, implements an async RFC 1928 SOCKS5 no-auth CONNECT
//! handshake parser, and provides `SO_REUSEADDR` TCP/UDP/Unix listener binders and
//! bidirectional stream-copy helpers.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// Errors produced by port-forwarding spec parsing, SOCKS5 handshakes, or socket operations.
#[derive(Debug, Error)]
pub enum ForwardError {
    #[error("invalid forward specification '{spec}': {reason}")]
    InvalidSpec { spec: String, reason: String },

    #[error("invalid port '{value}' in specification '{spec}'")]
    InvalidPort { spec: String, value: String },

    #[error("SOCKS5 protocol error: unsupported version 0x{0:02x} (expected 0x05)")]
    Socks5InvalidVersion(u8),

    #[error("SOCKS5 protocol error: client did not offer no-auth (0x00) method")]
    Socks5NoAcceptableAuth,

    #[error("SOCKS5 protocol error: unsupported command 0x{0:02x} (only CONNECT 0x01 supported)")]
    Socks5UnsupportedCommand(u8),

    #[error("SOCKS5 protocol error: non-zero reserved byte 0x{0:02x}")]
    Socks5InvalidReserved(u8),

    #[error("SOCKS5 protocol error: unsupported address type 0x{0:02x}")]
    Socks5UnsupportedAddressType(u8),

    #[error("SOCKS5 protocol error: invalid domain name ({0})")]
    Socks5InvalidDomain(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed port / socket forwarding specification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForwardSpec {
    /// Local TCP port forward (`-L [bind:]port:remote_host:remote_port`).
    LocalTcp {
        bind_addr: String,
        bind_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// Remote TCP port forward (`-R [bind:]port:local_host:local_port`).
    RemoteTcp {
        bind_addr: String,
        bind_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// Dynamic SOCKS5 proxy forward (`-D [bind:]port`).
    DynamicSocks5 { bind_addr: String, bind_port: u16 },
    /// Local UDP forward (`-L udp://[bind:]port:remote_host:remote_port`).
    LocalUdp {
        bind_addr: String,
        bind_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// Local-to-remote Unix domain socket forward (`-L /local.sock:/remote.sock`).
    LocalUnix {
        local_path: PathBuf,
        remote_path: PathBuf,
    },
}

impl ForwardSpec {
    /// Parse an OpenSSH `-L` specification.
    ///
    /// Supports:
    /// - `port:host:hostport` (defaults bind address to `127.0.0.1`)
    /// - `bind:port:host:hostport` (including `*` / empty bind -> `0.0.0.0`, bracketed IPv6 `[::1]`)
    /// - `udp://[bind:]port:host:hostport` -> [`ForwardSpec::LocalUdp`]
    /// - `/local.sock:/remote.sock` -> [`ForwardSpec::LocalUnix`]
    pub fn parse_local(spec: &str) -> Result<Self, ForwardError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ForwardError::InvalidSpec {
                spec: spec.to_owned(),
                reason: "empty specification".into(),
            });
        }

        if let Some(rest) = trimmed
            .strip_prefix("udp://")
            .or_else(|| trimmed.strip_prefix("UDP://"))
        {
            return Self::parse_udp_inner(rest, spec);
        }

        if looks_like_unix_forward(trimmed) {
            return Self::parse_unix_pair(trimmed, spec);
        }

        let (bind_addr, bind_port, remote_host, remote_port) = parse_four_tuple(trimmed, spec)?;
        Ok(Self::LocalTcp {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
        })
    }

    /// Parse an OpenSSH `-R` specification (`[bind:]port:local_host:local_port`).
    pub fn parse_remote(spec: &str) -> Result<Self, ForwardError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ForwardError::InvalidSpec {
                spec: spec.to_owned(),
                reason: "empty specification".into(),
            });
        }
        let (bind_addr, bind_port, local_host, local_port) = parse_four_tuple(trimmed, spec)?;
        Ok(Self::RemoteTcp {
            bind_addr,
            bind_port,
            local_host,
            local_port,
        })
    }

    /// Parse an OpenSSH `-D` specification (`[bind:]port`).
    pub fn parse_dynamic(spec: &str) -> Result<Self, ForwardError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(ForwardError::InvalidSpec {
                spec: spec.to_owned(),
                reason: "empty specification".into(),
            });
        }

        let parts = split_colon_respecting_brackets(trimmed, spec)?;
        match parts.as_slice() {
            [port_str] => {
                let bind_port = parse_port(port_str, spec)?;
                Ok(Self::DynamicSocks5 {
                    bind_addr: "127.0.0.1".into(),
                    bind_port,
                })
            }
            [bind_str, port_str] => {
                let bind_addr = normalize_bind_addr(bind_str);
                let bind_port = parse_port(port_str, spec)?;
                Ok(Self::DynamicSocks5 {
                    bind_addr,
                    bind_port,
                })
            }
            _ => Err(ForwardError::InvalidSpec {
                spec: spec.to_owned(),
                reason: "expected '[bind_addr:]port'".into(),
            }),
        }
    }

    /// Parse a UDP forward specification (with or without `udp://` prefix).
    pub fn parse_udp(spec: &str) -> Result<Self, ForwardError> {
        let trimmed = spec.trim();
        let rest = trimmed
            .strip_prefix("udp://")
            .or_else(|| trimmed.strip_prefix("UDP://"))
            .unwrap_or(trimmed);
        Self::parse_udp_inner(rest, spec)
    }

    /// Parse an `~/.ssh/config` two-token `LocalForward` directive:
    /// `<listen_spec> <target_spec>` (e.g. `127.0.0.1:8080 10.0.0.1:80` or `/local.sock /remote.sock`).
    pub fn parse_config_local(listen: &str, target: &str) -> Result<Self, ForwardError> {
        let combined = format!("{listen}:{target}");
        if looks_like_unix_path(listen) && looks_like_unix_path(target) {
            return Ok(Self::LocalUnix {
                local_path: PathBuf::from(listen),
                remote_path: PathBuf::from(target),
            });
        }
        Self::parse_local(&combined)
    }

    /// Parse an `~/.ssh/config` two-token `RemoteForward` directive:
    /// `<listen_spec> <target_spec>`.
    pub fn parse_config_remote(listen: &str, target: &str) -> Result<Self, ForwardError> {
        let combined = format!("{listen}:{target}");
        Self::parse_remote(&combined)
    }

    fn parse_udp_inner(rest: &str, original: &str) -> Result<Self, ForwardError> {
        let (bind_addr, bind_port, remote_host, remote_port) = parse_four_tuple(rest, original)?;
        Ok(Self::LocalUdp {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
        })
    }

    fn parse_unix_pair(trimmed: &str, original: &str) -> Result<Self, ForwardError> {
        let Some((local, remote)) = trimmed.split_once(':') else {
            return Err(ForwardError::InvalidSpec {
                spec: original.to_owned(),
                reason: "unix forward requires 'local_path:remote_path'".into(),
            });
        };
        if local.is_empty() || remote.is_empty() {
            return Err(ForwardError::InvalidSpec {
                spec: original.to_owned(),
                reason: "unix socket paths must be non-empty".into(),
            });
        }
        Ok(Self::LocalUnix {
            local_path: PathBuf::from(local),
            remote_path: PathBuf::from(remote),
        })
    }
}

impl fmt::Display for ForwardSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalTcp {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => write!(
                f,
                "{}:{}:{}:{}",
                format_host(bind_addr),
                bind_port,
                format_host(remote_host),
                remote_port
            ),
            Self::RemoteTcp {
                bind_addr,
                bind_port,
                local_host,
                local_port,
            } => write!(
                f,
                "{}:{}:{}:{}",
                format_host(bind_addr),
                bind_port,
                format_host(local_host),
                local_port
            ),
            Self::DynamicSocks5 {
                bind_addr,
                bind_port,
            } => write!(f, "{}:{}", format_host(bind_addr), bind_port),
            Self::LocalUdp {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => write!(
                f,
                "udp://{}:{}:{}:{}",
                format_host(bind_addr),
                bind_port,
                format_host(remote_host),
                remote_port
            ),
            Self::LocalUnix {
                local_path,
                remote_path,
            } => write!(f, "{}:{}", local_path.display(), remote_path.display()),
        }
    }
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn looks_like_unix_path(s: &str) -> bool {
    s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s.starts_with("~/")
}

fn looks_like_unix_forward(s: &str) -> bool {
    if let Some((left, right)) = s.split_once(':') {
        looks_like_unix_path(left) && looks_like_unix_path(right)
    } else {
        false
    }
}

fn normalize_bind_addr(raw: &str) -> String {
    if raw.is_empty() || raw == "*" {
        "0.0.0.0".into()
    } else {
        strip_brackets(raw).to_owned()
    }
}

fn strip_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s)
}

fn parse_port(value: &str, original: &str) -> Result<u16, ForwardError> {
    value.parse::<u16>().map_err(|_| ForwardError::InvalidPort {
        spec: original.to_owned(),
        value: value.to_owned(),
    })
}

fn split_colon_respecting_brackets<'a>(
    input: &'a str,
    original: &str,
) -> Result<Vec<&'a str>, ForwardError> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_brackets = false;

    for (i, ch) in input.char_indices() {
        match ch {
            '[' => {
                if in_brackets {
                    return Err(ForwardError::InvalidSpec {
                        spec: original.to_owned(),
                        reason: "nested '[' in address".into(),
                    });
                }
                in_brackets = true;
            }
            ']' => {
                if !in_brackets {
                    return Err(ForwardError::InvalidSpec {
                        spec: original.to_owned(),
                        reason: "unmatched ']' in address".into(),
                    });
                }
                in_brackets = false;
            }
            ':' if !in_brackets => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }

    if in_brackets {
        return Err(ForwardError::InvalidSpec {
            spec: original.to_owned(),
            reason: "unclosed '[' in address".into(),
        });
    }
    parts.push(&input[start..]);
    Ok(parts)
}

fn parse_four_tuple(
    input: &str,
    original: &str,
) -> Result<(String, u16, String, u16), ForwardError> {
    let parts = split_colon_respecting_brackets(input, original)?;
    match parts.as_slice() {
        [bind_port_s, target_host_s, target_port_s] => {
            let bind_port = parse_port(bind_port_s, original)?;
            let target_host = strip_brackets(target_host_s).to_owned();
            if target_host.is_empty() {
                return Err(ForwardError::InvalidSpec {
                    spec: original.to_owned(),
                    reason: "target host must be non-empty".into(),
                });
            }
            let target_port = parse_port(target_port_s, original)?;
            Ok(("127.0.0.1".into(), bind_port, target_host, target_port))
        }
        [bind_addr_s, bind_port_s, target_host_s, target_port_s] => {
            let bind_addr = normalize_bind_addr(bind_addr_s);
            let bind_port = parse_port(bind_port_s, original)?;
            let target_host = strip_brackets(target_host_s).to_owned();
            if target_host.is_empty() {
                return Err(ForwardError::InvalidSpec {
                    spec: original.to_owned(),
                    reason: "target host must be non-empty".into(),
                });
            }
            let target_port = parse_port(target_port_s, original)?;
            Ok((bind_addr, bind_port, target_host, target_port))
        }
        _ => Err(ForwardError::InvalidSpec {
            spec: original.to_owned(),
            reason: "expected '[bind_addr:]port:host:hostport'".into(),
        }),
    }
}

// ============================================================================
// RFC 1928 Async SOCKS5 (No-Auth CONNECT) Handshake Parser
// ============================================================================

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Destination target requested by a SOCKS5 `CONNECT` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Socks5Target {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl Socks5Target {
    /// Return the destination host without port.
    pub fn host(&self) -> String {
        match self {
            Self::Ipv4(ip, _) => ip.to_string(),
            Self::Ipv6(ip, _) => ip.to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    /// Return the destination TCP port.
    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    /// Format as `host:port` (bracketed for IPv6).
    pub fn to_host_port(&self) -> String {
        match self {
            Self::Ipv4(ip, p) => format!("{ip}:{p}"),
            Self::Ipv6(ip, p) => format!("[{ip}]:{p}"),
            Self::Domain(d, p) => format!("{d}:{p}"),
        }
    }
}

/// RFC 1928 SOCKS5 reply status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Socks5Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    ConnectionNotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

/// Perform the RFC 1928 SOCKS5 no-auth greeting + `CONNECT` request handshake on an async stream.
///
/// On success, returns the requested [`Socks5Target`]. The caller should then open the remote
/// NSH channel and call [`write_socks5_reply`] with [`Socks5Reply::Succeeded`] (or an appropriate
/// failure code) before proxying bidirectional bytes.
pub async fn parse_socks5_connect<S>(stream: &mut S) -> Result<Socks5Target, ForwardError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. Greeting: [VER, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(ForwardError::Socks5InvalidVersion(header[0]));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        stream
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE])
            .await?;
        stream.flush().await?;
        return Err(ForwardError::Socks5NoAcceptableAuth);
    }

    // Accept No-Auth (0x00).
    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
        .await?;
    stream.flush().await?;

    // 2. Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != SOCKS5_VERSION {
        return Err(ForwardError::Socks5InvalidVersion(req_head[0]));
    }
    if req_head[2] != 0x00 {
        return Err(ForwardError::Socks5InvalidReserved(req_head[2]));
    }
    if req_head[1] != SOCKS5_CMD_CONNECT {
        let _ = write_socks5_reply(
            stream,
            Socks5Reply::CommandNotSupported,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        )
        .await;
        return Err(ForwardError::Socks5UnsupportedCommand(req_head[1]));
    }

    let target = match req_head[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Socks5Target::Ipv4(ip, port)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Socks5Target::Ipv6(ip, port)
        }
        SOCKS5_ATYP_DOMAIN => {
            let len = stream.read_u8().await? as usize;
            if len == 0 {
                return Err(ForwardError::Socks5InvalidDomain(
                    "empty domain name".into(),
                ));
            }
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf[..len].to_vec())
                .map_err(|e| ForwardError::Socks5InvalidDomain(e.to_string()))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Socks5Target::Domain(domain, port)
        }
        atyp => {
            let _ = write_socks5_reply(
                stream,
                Socks5Reply::AddressTypeNotSupported,
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            )
            .await;
            return Err(ForwardError::Socks5UnsupportedAddressType(atyp));
        }
    };

    Ok(target)
}

/// Write an RFC 1928 SOCKS5 reply frame to the client stream.
pub async fn write_socks5_reply<S>(
    stream: &mut S,
    reply: Socks5Reply,
    bind_addr: SocketAddr,
) -> Result<(), ForwardError>
where
    S: AsyncWrite + Unpin,
{
    let mut frame = Vec::with_capacity(22);
    frame.push(SOCKS5_VERSION);
    frame.push(reply as u8);
    frame.push(0x00); // RSV
    match bind_addr.ip() {
        IpAddr::V4(v4) => {
            frame.push(SOCKS5_ATYP_IPV4);
            frame.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            frame.push(SOCKS5_ATYP_IPV6);
            frame.extend_from_slice(&v6.octets());
        }
    }
    frame.extend_from_slice(&bind_addr.port().to_be_bytes());
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

// ============================================================================
// Socket Binding (`SO_REUSEADDR`) & Bidirectional Stream Copy Helpers
// ============================================================================

/// Bind a non-blocking [`tokio::net::TcpListener`] with `SO_REUSEADDR` enabled.
pub fn bind_tcp_listener(addr: SocketAddr) -> Result<TcpListener, ForwardError> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Bind a non-blocking [`tokio::net::UdpSocket`] with `SO_REUSEADDR` enabled.
pub fn bind_udp_socket(addr: SocketAddr) -> Result<UdpSocket, ForwardError> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Bind a [`tokio::net::UnixListener`] at `path`, creating parent directories and removing a
/// stale socket file if present.
#[cfg(unix)]
pub fn bind_unix_listener(path: impl AsRef<Path>) -> Result<tokio::net::UnixListener, ForwardError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(tokio::net::UnixListener::bind(path)?)
}

/// Byte counters returned by [`copy_bidirectional_streams`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyStats {
    pub a_to_b: u64,
    pub b_to_a: u64,
}

/// Pump bytes bidirectionally between two independent async streams (e.g. local TCP socket and
/// dedicated NSH QUIC stream) with zero head-of-line blocking across channels.
pub async fn copy_bidirectional_streams<A, B>(a: &mut A, b: &mut B) -> Result<CopyStats, ForwardError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(a, b).await?;
    Ok(CopyStats { a_to_b, b_to_a })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_local_tcp_udp_unix_remote_and_dynamic_specs() {
        assert_eq!(
            ForwardSpec::parse_local("8080:localhost:80").unwrap(),
            ForwardSpec::LocalTcp {
                bind_addr: "127.0.0.1".into(),
                bind_port: 8080,
                remote_host: "localhost".into(),
                remote_port: 80,
            }
        );

        assert_eq!(
            ForwardSpec::parse_local("*:8080:10.0.0.5:443").unwrap(),
            ForwardSpec::LocalTcp {
                bind_addr: "0.0.0.0".into(),
                bind_port: 8080,
                remote_host: "10.0.0.5".into(),
                remote_port: 443,
            }
        );

        assert_eq!(
            ForwardSpec::parse_local("[::1]:8443:[2001:db8::1]:443").unwrap(),
            ForwardSpec::LocalTcp {
                bind_addr: "::1".into(),
                bind_port: 8443,
                remote_host: "2001:db8::1".into(),
                remote_port: 443,
            }
        );

        assert_eq!(
            ForwardSpec::parse_local("udp://5353:1.1.1.1:53").unwrap(),
            ForwardSpec::LocalUdp {
                bind_addr: "127.0.0.1".into(),
                bind_port: 5353,
                remote_host: "1.1.1.1".into(),
                remote_port: 53,
            }
        );

        assert_eq!(
            ForwardSpec::parse_local("udp://0.0.0.0:5353:8.8.8.8:53").unwrap(),
            ForwardSpec::LocalUdp {
                bind_addr: "0.0.0.0".into(),
                bind_port: 5353,
                remote_host: "8.8.8.8".into(),
                remote_port: 53,
            }
        );

        assert_eq!(
            ForwardSpec::parse_local("/tmp/local.sock:/var/run/remote.sock").unwrap(),
            ForwardSpec::LocalUnix {
                local_path: PathBuf::from("/tmp/local.sock"),
                remote_path: PathBuf::from("/var/run/remote.sock"),
            }
        );

        assert_eq!(
            ForwardSpec::parse_remote("9000:127.0.0.1:3000").unwrap(),
            ForwardSpec::RemoteTcp {
                bind_addr: "127.0.0.1".into(),
                bind_port: 9000,
                local_host: "127.0.0.1".into(),
                local_port: 3000,
            }
        );

        assert_eq!(
            ForwardSpec::parse_dynamic("1080").unwrap(),
            ForwardSpec::DynamicSocks5 {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
            }
        );

        assert_eq!(
            ForwardSpec::parse_dynamic("[::1]:1080").unwrap(),
            ForwardSpec::DynamicSocks5 {
                bind_addr: "::1".into(),
                bind_port: 1080,
            }
        );
    }

    #[tokio::test]
    async fn socks5_handshake_domain_ipv4_ipv6_and_error_cases() {
        // 1. Domain target CONNECT
        let (mut client, mut server) = tokio::io::duplex(256);
        let server_task = tokio::spawn(async move {
            let target = parse_socks5_connect(&mut server).await.unwrap();
            write_socks5_reply(
                &mut server,
                Socks5Reply::Succeeded,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1080)),
            )
            .await
            .unwrap();
            target
        });

        // Client greeting: VER=5, NMETHODS=2, [USERPASS=0x02, NOAUTH=0x00]
        client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        // CONNECT example.com:443
        let domain = b"example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00); // Succeeded
        assert_eq!(reply[3], 0x01); // IPv4

        let target = server_task.await.unwrap();
        assert_eq!(target, Socks5Target::Domain("example.com".into(), 443));
        assert_eq!(target.to_host_port(), "example.com:443");

        // 2. IPv6 target CONNECT
        let (mut client6, mut server6) = tokio::io::duplex(256);
        let task6 = tokio::spawn(async move { parse_socks5_connect(&mut server6).await.unwrap() });
        client6.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        client6.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);
        let ipv6 = Ipv6Addr::LOCALHOST;
        let mut req6 = vec![0x05, 0x01, 0x00, 0x04];
        req6.extend_from_slice(&ipv6.octets());
        req6.extend_from_slice(&8080u16.to_be_bytes());
        client6.write_all(&req6).await.unwrap();
        assert_eq!(task6.await.unwrap(), Socks5Target::Ipv6(ipv6, 8080));

        // 3. Reject when client offers no 0x00 method
        let (mut client_bad, mut server_bad) = tokio::io::duplex(64);
        let task_bad = tokio::spawn(async move { parse_socks5_connect(&mut server_bad).await });
        client_bad.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        client_bad.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0xFF]);
        assert!(matches!(
            task_bad.await.unwrap(),
            Err(ForwardError::Socks5NoAcceptableAuth)
        ));

        // 4. Reject unsupported BIND command (0x02)
        let (mut client_bind, mut server_bind) = tokio::io::duplex(64);
        let task_bind = tokio::spawn(async move { parse_socks5_connect(&mut server_bind).await });
        client_bind.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        client_bind.read_exact(&mut resp).await.unwrap();
        client_bind
            .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut err_reply = [0u8; 10];
        client_bind.read_exact(&mut err_reply).await.unwrap();
        assert_eq!(err_reply[1], Socks5Reply::CommandNotSupported as u8);
        assert!(matches!(
            task_bind.await.unwrap(),
            Err(ForwardError::Socks5UnsupportedCommand(0x02))
        ));
    }

    #[tokio::test]
    async fn bind_tcp_udp_unix_and_copy_bidirectional() {
        let listener = bind_tcp_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();

        let udp = bind_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        assert_ne!(udp.local_addr().unwrap().port(), 0);

        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            sock.write_all(b"world").await.unwrap();
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut pipe_a, mut pipe_b) = tokio::io::duplex(64);
        let copy_task =
            tokio::spawn(async move { copy_bidirectional_streams(&mut client, &mut pipe_a).await });

        pipe_b.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        pipe_b.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        drop(pipe_b);

        accept_task.await.unwrap();
        let stats = copy_task.await.unwrap().unwrap();
        assert_eq!(stats.a_to_b, 5);
        assert_eq!(stats.b_to_a, 5);

        #[cfg(unix)]
        {
            let sock_path = std::env::temp_dir().join(format!(
                "nsh-transfer-test-{}.sock",
                std::process::id()
            ));
            let _unix_listener = bind_unix_listener(&sock_path).unwrap();
            assert!(sock_path.exists());
            let _ = std::fs::remove_file(&sock_path);
        }
    }
}
