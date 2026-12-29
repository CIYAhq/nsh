//! OpenSSH Agent Protocol Client (`SSH_AUTH_SOCK`) and in-process mock agent.
//!
//! Implements the draft-miller-ssh-agent wire protocol over Unix domain sockets:
//! - 4-byte big-endian message length + 1-byte message type + payload (max 256 KiB).
//! - `SSH_AGENTC_REQUEST_IDENTITIES (11)` / `SSH_AGENT_IDENTITIES_ANSWER (12)`
//! - `SSH_AGENTC_SIGN_REQUEST (13)` / `SSH_AGENT_SIGN_RESPONSE (14)`
//! - `SSH_AGENT_FAILURE (5)`
//! - RSA SHA-2 flags (`SSH_AGENT_RSA_SHA2_256 = 0x02`, `SSH_AGENT_RSA_SHA2_512 = 0x04`).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

/// Maximum permitted SSH agent wire message payload size (256 KiB).
pub const MAX_AGENT_MESSAGE_LEN: usize = 256 * 1024;

/// Generic failure response from an SSH agent.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// Client request to list identities held by the agent.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// Agent response containing the list of held identities.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// Client request to sign data with a specific identity.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// Agent response containing the raw SSH signature blob.
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Signature flag requesting `rsa-sha2-256` for RSA keys.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
/// Signature flag requesting `rsa-sha2-512` for RSA keys.
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IDENTITIES_COUNT: usize = 4096;

/// Public identity reported by an SSH agent (`SSH_AGENT_IDENTITIES_ANSWER`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    /// Leading SSH key type string extracted from `key_blob` (e.g. `"ssh-ed25519"`).
    pub key_type: String,
    /// Raw SSH wire-encoded public key or certificate blob.
    pub key_blob: Vec<u8>,
    /// Human-readable comment associated with the key.
    pub comment: String,
}

/// Client for the OpenSSH Agent protocol over a Unix domain socket.
pub struct SshAgentClient {
    socket_path: PathBuf,
    stream: Mutex<UnixStream>,
}

impl SshAgentClient {
    /// Connects to the SSH agent advertised by the `SSH_AUTH_SOCK` environment variable.
    pub fn from_env() -> Result<Self> {
        let sock = std::env::var_os("SSH_AUTH_SOCK")
            .ok_or_else(|| anyhow!("SSH_AUTH_SOCK is not set"))?;
        if sock.is_empty() {
            bail!("SSH_AUTH_SOCK is empty");
        }
        Self::connect(Path::new(&sock))
    }

    /// Connects to an SSH agent listening on the given Unix domain socket path.
    pub fn connect(path: &Path) -> Result<Self> {
        let stream = open_agent_stream(path)?;
        Ok(Self {
            socket_path: path.to_path_buf(),
            stream: Mutex::new(stream),
        })
    }

    /// Returns the Unix socket path this client is connected to.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Lists all identities currently loaded in the SSH agent.
    pub fn list_identities(&self) -> Result<Vec<AgentIdentity>> {
        let (msg_type, payload) = self.exchange(SSH_AGENTC_REQUEST_IDENTITIES, &[])?;
        if msg_type == SSH_AGENT_FAILURE {
            bail!("SSH agent refused REQUEST_IDENTITIES (SSH_AGENT_FAILURE)");
        }
        if msg_type != SSH_AGENT_IDENTITIES_ANSWER {
            bail!(
                "unexpected SSH agent response type {msg_type} (expected {SSH_AGENT_IDENTITIES_ANSWER})"
            );
        }

        let mut cur = payload.as_slice();
        let nkeys = read_u32(&mut cur).context("read identity count")? as usize;
        if nkeys > MAX_IDENTITIES_COUNT {
            bail!("SSH agent returned excessive identity count ({nkeys})");
        }

        let mut identities = Vec::with_capacity(nkeys);
        for idx in 0..nkeys {
            let key_blob = read_ssh_string(&mut cur)
                .with_context(|| format!("read key_blob for agent identity {idx}"))?;
            let comment_bytes = read_ssh_string(&mut cur)
                .with_context(|| format!("read comment for agent identity {idx}"))?;

            let mut blob_cur = key_blob;
            let key_type_bytes = read_ssh_string(&mut blob_cur)
                .with_context(|| format!("read key_type inside key_blob for identity {idx}"))?;
            let key_type = String::from_utf8(key_type_bytes.to_vec())
                .with_context(|| format!("invalid UTF-8 key_type in identity {idx}"))?;
            let comment = String::from_utf8_lossy(comment_bytes).into_owned();

            identities.push(AgentIdentity {
                key_type,
                key_blob: key_blob.to_vec(),
                comment,
            });
        }

        if !cur.is_empty() {
            bail!(
                "unexpected trailing {} bytes in SSH_AGENT_IDENTITIES_ANSWER",
                cur.len()
            );
        }
        Ok(identities)
    }

    /// Requests the SSH agent to sign `data` with the key identified by `key_blob` and `flags`.
    ///
    /// Returns the raw SSH wire signature blob (`string alg || string sig_data [|| sk fields]`).
    pub fn sign(&self, key_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
        let payload_len = 4usize
            .saturating_add(key_blob.len())
            .saturating_add(4)
            .saturating_add(data.len())
            .saturating_add(4);
        if payload_len + 1 > MAX_AGENT_MESSAGE_LEN {
            bail!(
                "SSH_AGENTC_SIGN_REQUEST exceeds maximum agent message length ({} > {})",
                payload_len + 1,
                MAX_AGENT_MESSAGE_LEN
            );
        }

        let mut req = Vec::with_capacity(payload_len);
        write_ssh_string(&mut req, key_blob);
        write_ssh_string(&mut req, data);
        req.extend_from_slice(&flags.to_be_bytes());

        let (msg_type, payload) = self.exchange(SSH_AGENTC_SIGN_REQUEST, &req)?;
        if msg_type == SSH_AGENT_FAILURE {
            bail!("SSH agent refused SIGN_REQUEST (SSH_AGENT_FAILURE)");
        }
        if msg_type != SSH_AGENT_SIGN_RESPONSE {
            bail!(
                "unexpected SSH agent response type {msg_type} (expected {SSH_AGENT_SIGN_RESPONSE})"
            );
        }

        let mut cur = payload.as_slice();
        let sig_blob = read_ssh_string(&mut cur).context("read signature blob")?;
        if !cur.is_empty() {
            bail!(
                "unexpected trailing {} bytes in SSH_AGENT_SIGN_RESPONSE",
                cur.len()
            );
        }
        Ok(sig_blob.to_vec())
    }

    /// Signs `data` for `ident`, automatically passing `SSH_AGENT_RSA_SHA2_256` when
    /// `ident.key_type` is `"ssh-rsa"` or `"ssh-rsa-cert-v01@openssh.com"`.
    pub fn sign_for_key(&self, ident: &AgentIdentity, data: &[u8]) -> Result<Vec<u8>> {
        let flags = match ident.key_type.as_str() {
            "ssh-rsa" | "ssh-rsa-cert-v01@openssh.com" => SSH_AGENT_RSA_SHA2_256,
            _ => 0,
        };
        self.sign(&ident.key_blob, data, flags)
    }

    fn exchange(&self, msg_type: u8, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        let mut guard = self
            .stream
            .lock()
            .map_err(|_| anyhow!("SSH agent client mutex poisoned"))?;

        match send_and_recv(&mut guard, msg_type, payload) {
            Ok(resp) => Ok(resp),
            Err(err) if is_reconnectable_io_error(&err) => {
                // Agent may have closed an idle stream between requests; reconnect once.
                *guard = open_agent_stream(&self.socket_path)?;
                send_and_recv(&mut guard, msg_type, payload)
            }
            Err(err) => Err(err),
        }
    }
}

fn open_agent_stream(path: &Path) -> Result<UnixStream> {
    let stream = UnixStream::connect(path)
        .with_context(|| format!("connect to SSH agent socket {}", path.display()))?;
    let _ = stream.set_read_timeout(Some(DEFAULT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_IO_TIMEOUT));
    Ok(stream)
}

fn is_reconnectable_io_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<io::Error>().is_some_and(|io_err| {
        matches!(
            io_err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
        )
    })
}

fn send_and_recv(stream: &mut UnixStream, msg_type: u8, payload: &[u8]) -> Result<(u8, Vec<u8>)> {
    write_agent_frame(stream, msg_type, payload)?;
    read_agent_frame(stream)
}

fn write_agent_frame<W: Write>(writer: &mut W, msg_type: u8, payload: &[u8]) -> Result<()> {
    let total_len = 1usize
        .checked_add(payload.len())
        .ok_or_else(|| anyhow!("agent message length overflow"))?;
    if total_len > MAX_AGENT_MESSAGE_LEN {
        bail!(
            "agent message too large ({total_len} bytes, max {MAX_AGENT_MESSAGE_LEN})"
        );
    }

    let mut frame = Vec::with_capacity(4 + total_len);
    frame.extend_from_slice(&(total_len as u32).to_be_bytes());
    frame.push(msg_type);
    frame.extend_from_slice(payload);
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}

fn read_agent_frame<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 {
        bail!("SSH agent returned empty 0-byte frame");
    }
    if frame_len > MAX_AGENT_MESSAGE_LEN {
        bail!(
            "SSH agent frame exceeds maximum length ({frame_len} > {MAX_AGENT_MESSAGE_LEN})"
        );
    }

    let mut body = vec![0u8; frame_len];
    reader.read_exact(&mut body)?;
    let msg_type = body[0];
    let payload = body[1..].to_vec();
    Ok((msg_type, payload))
}

fn read_u32(buf: &mut &[u8]) -> Result<u32> {
    if buf.len() < 4 {
        bail!("unexpected EOF reading SSH u32");
    }
    let v = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(v)
}

fn read_ssh_string<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = read_u32(buf)? as usize;
    if buf.len() < len {
        bail!("unexpected EOF reading SSH string of length {len}");
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn write_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// Real Unix-domain-socket mock OpenSSH agent for unit and integration testing.
pub mod mock_agent {
    use std::fs;
    use std::io;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, RwLock};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use anyhow::{Context, Result, anyhow, bail};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use zeroize::Zeroizing;

    use super::{
        SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
        SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, read_agent_frame, read_ssh_string,
        read_u32, write_agent_frame, write_ssh_string,
    };

    static MOCK_AGENT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct MockEntry {
        /// Wire-encoded public key or certificate blob returned in `IDENTITIES_ANSWER`.
        key_blob: Vec<u8>,
        /// Human-readable comment.
        comment: String,
        /// Ed25519 signing seed used to produce `ssh-ed25519` signatures.
        seed_32: Zeroizing<[u8; 32]>,
        /// Records the most recent flags passed to `SIGN_REQUEST` for this identity.
        last_flags: Option<u32>,
    }

    /// Background OpenSSH-compatible mock agent bound to a real Unix domain socket.
    ///
    /// Serves `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` for registered
    /// Ed25519 keys and OpenSSH Ed25519 user certificates, and shuts down cleanly on drop.
    pub struct MockSshAgent {
        socket_path: PathBuf,
        entries: Arc<RwLock<Vec<MockEntry>>>,
        shutdown: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl MockSshAgent {
        /// Starts a new mock agent listening on a fresh unique Unix socket in `std::env::temp_dir()`.
        pub fn start() -> Result<Self> {
            let seq = MOCK_AGENT_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nsh-mock-ssh-agent-{}-{seq}.sock",
                std::process::id()
            ));
            Self::start_at(&path)
        }

        /// Starts a new mock agent listening on `socket_path`.
        pub fn start_at(socket_path: &Path) -> Result<Self> {
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).with_context(|| {
                    format!("create parent directory for mock agent {}", parent.display())
                })?;
            }
            if socket_path.exists() {
                let _ = fs::remove_file(socket_path);
            }

            let listener = UnixListener::bind(socket_path).with_context(|| {
                format!("bind mock SSH agent Unix socket {}", socket_path.display())
            })?;
            listener
                .set_nonblocking(true)
                .context("set mock SSH agent listener nonblocking")?;

            let entries: Arc<RwLock<Vec<MockEntry>>> = Arc::new(RwLock::new(Vec::new()));
            let shutdown = Arc::new(AtomicBool::new(false));

            let entries_bg = Arc::clone(&entries);
            let shutdown_bg = Arc::clone(&shutdown);
            let worker = thread::Builder::new()
                .name("nsh-mock-ssh-agent".to_owned())
                .spawn(move || run_accept_loop(listener, entries_bg, shutdown_bg))
                .context("spawn mock SSH agent background thread")?;

            Ok(Self {
                socket_path: socket_path.to_path_buf(),
                entries,
                shutdown,
                worker: Some(worker),
            })
        }

        /// Returns the Unix domain socket path where this mock agent is listening.
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Registers a raw `ssh-ed25519` keypair from its 32-byte seed and returns its wire `key_blob`.
        pub fn add_ed25519_key(
            &self,
            seed_32: [u8; 32],
            comment: impl Into<String>,
        ) -> Result<Vec<u8>> {
            let kp = Ed25519KeyPair::from_seed_unchecked(&seed_32)
                .map_err(|_| anyhow!("invalid Ed25519 seed"))?;
            let pub_bytes = kp.public_key().as_ref();

            let mut key_blob = Vec::with_capacity(4 + 11 + 4 + 32);
            write_ssh_string(&mut key_blob, b"ssh-ed25519");
            write_ssh_string(&mut key_blob, pub_bytes);

            let mut guard = self
                .entries
                .write()
                .map_err(|_| anyhow!("mock agent lock poisoned"))?;
            guard.push(MockEntry {
                key_blob: key_blob.clone(),
                comment: comment.into(),
                seed_32: Zeroizing::new(seed_32),
                last_flags: None,
            });
            Ok(key_blob)
        }

        /// Registers an OpenSSH Ed25519 user certificate (`ssh-ed25519-cert-v01@openssh.com`)
        /// paired with the holder's 32-byte Ed25519 private seed.
        pub fn add_ed25519_cert(
            &self,
            seed_32: [u8; 32],
            cert_blob: Vec<u8>,
            comment: impl Into<String>,
        ) -> Result<()> {
            // Confirm seed is valid and cert_blob starts with a valid SSH key_type string.
            let _ = Ed25519KeyPair::from_seed_unchecked(&seed_32)
                .map_err(|_| anyhow!("invalid Ed25519 seed"))?;
            let mut cur = cert_blob.as_slice();
            let cert_type = read_ssh_string(&mut cur).context("read cert key type")?;
            if cert_type != b"ssh-ed25519-cert-v01@openssh.com" {
                bail!(
                    "expected ssh-ed25519-cert-v01@openssh.com certificate blob, got '{}'",
                    String::from_utf8_lossy(cert_type)
                );
            }

            let mut guard = self
                .entries
                .write()
                .map_err(|_| anyhow!("mock agent lock poisoned"))?;
            guard.push(MockEntry {
                key_blob: cert_blob,
                comment: comment.into(),
                seed_32: Zeroizing::new(seed_32),
                last_flags: None,
            });
            Ok(())
        }

        /// Returns the last `flags` value received in a `SIGN_REQUEST` for `key_blob`, if any.
        pub fn last_sign_flags(&self, key_blob: &[u8]) -> Option<u32> {
            let guard = self.entries.read().ok()?;
            guard
                .iter()
                .find(|entry| entry.key_blob == key_blob)
                .and_then(|entry| entry.last_flags)
        }
    }

    impl Drop for MockSshAgent {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            // Wake any listener poll promptly, then join the worker thread.
            let _ = UnixStream::connect(&self.socket_path);
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    fn run_accept_loop(
        listener: UnixListener,
        entries: Arc<RwLock<Vec<MockEntry>>>,
        shutdown: Arc<AtomicBool>,
    ) {
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let entries_conn = Arc::clone(&entries);
                    let shutdown_conn = Arc::clone(&shutdown);
                    let _ = thread::Builder::new()
                        .name("nsh-mock-ssh-agent-conn".to_owned())
                        .spawn(move || handle_connection(stream, entries_conn, shutdown_conn));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    }

    fn handle_connection(
        mut stream: UnixStream,
        entries: Arc<RwLock<Vec<MockEntry>>>,
        shutdown: Arc<AtomicBool>,
    ) {
        while !shutdown.load(Ordering::Acquire) {
            let (msg_type, payload) = match read_agent_frame(&mut stream) {
                Ok(frame) => frame,
                Err(_) => break,
            };

            match msg_type {
                SSH_AGENTC_REQUEST_IDENTITIES => {
                    let resp = match entries.read() {
                        Ok(list) => {
                            let mut out = Vec::new();
                            out.extend_from_slice(&(list.len() as u32).to_be_bytes());
                            for entry in list.iter() {
                                write_ssh_string(&mut out, &entry.key_blob);
                                write_ssh_string(&mut out, entry.comment.as_bytes());
                            }
                            (SSH_AGENT_IDENTITIES_ANSWER, out)
                        }
                        Err(_) => (SSH_AGENT_FAILURE, Vec::new()),
                    };
                    if write_agent_frame(&mut stream, resp.0, &resp.1).is_err() {
                        break;
                    }
                }
                SSH_AGENTC_SIGN_REQUEST => {
                    let resp = handle_sign_request(&payload, &entries);
                    if write_agent_frame(&mut stream, resp.0, &resp.1).is_err() {
                        break;
                    }
                }
                _ => {
                    if write_agent_frame(&mut stream, SSH_AGENT_FAILURE, &[]).is_err() {
                        break;
                    }
                }
            }
        }
    }

    fn handle_sign_request(
        payload: &[u8],
        entries: &Arc<RwLock<Vec<MockEntry>>>,
    ) -> (u8, Vec<u8>) {
        let mut cur = payload;
        let Ok(req_key_blob) = read_ssh_string(&mut cur) else {
            return (SSH_AGENT_FAILURE, Vec::new());
        };
        let Ok(data) = read_ssh_string(&mut cur) else {
            return (SSH_AGENT_FAILURE, Vec::new());
        };
        let Ok(flags) = read_u32(&mut cur) else {
            return (SSH_AGENT_FAILURE, Vec::new());
        };
        if !cur.is_empty() {
            return (SSH_AGENT_FAILURE, Vec::new());
        }

        let seed_opt = {
            let Ok(mut list) = entries.write() else {
                return (SSH_AGENT_FAILURE, Vec::new());
            };
            list.iter_mut()
                .find(|entry| entry.key_blob == req_key_blob)
                .map(|entry| {
                    entry.last_flags = Some(flags);
                    *entry.seed_32
                })
        };

        let Some(seed_32) = seed_opt else {
            return (SSH_AGENT_FAILURE, Vec::new());
        };
        let seed_guard = Zeroizing::new(seed_32);
        let Ok(kp) = Ed25519KeyPair::from_seed_unchecked(&*seed_guard) else {
            return (SSH_AGENT_FAILURE, Vec::new());
        };
        let raw_sig = kp.sign(data);

        // OpenSSH signature wire blob: string "ssh-ed25519" || string raw_sig_64.
        let mut sig_blob = Vec::with_capacity(4 + 11 + 4 + 64);
        write_ssh_string(&mut sig_blob, b"ssh-ed25519");
        write_ssh_string(&mut sig_blob, raw_sig.as_ref());

        // SSH_AGENT_SIGN_RESPONSE payload wraps sig_blob as an SSH string.
        let mut out = Vec::with_capacity(4 + sig_blob.len());
        write_ssh_string(&mut out, &sig_blob);
        (SSH_AGENT_SIGN_RESPONSE, out)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};

    use super::mock_agent::MockSshAgent;
    use super::*;

    fn random_seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed).expect("CSPRNG");
        seed
    }

    #[test]
    fn mock_agent_list_and_sign_ed25519_roundtrip() {
        let agent = MockSshAgent::start().expect("start mock agent");
        let seed1 = random_seed();
        let seed2 = random_seed();
        let blob1 = agent
            .add_ed25519_key(seed1, "alice@nsh")
            .expect("add key 1");
        let blob2 = agent
            .add_ed25519_key(seed2, "bob@nsh")
            .expect("add key 2");

        let client = SshAgentClient::connect(agent.socket_path()).expect("connect mock agent");
        let idents = client.list_identities().expect("list identities");
        assert_eq!(idents.len(), 2);
        assert_eq!(idents[0].key_type, "ssh-ed25519");
        assert_eq!(idents[0].key_blob, blob1);
        assert_eq!(idents[0].comment, "alice@nsh");
        assert_eq!(idents[1].key_type, "ssh-ed25519");
        assert_eq!(idents[1].key_blob, blob2);
        assert_eq!(idents[1].comment, "bob@nsh");

        let challenge = b"nsh-agent-test-challenge-payload";
        let sig_blob = client
            .sign_for_key(&idents[0], challenge)
            .expect("sign challenge");

        // Verify signature wire format and cryptographic validity.
        let mut cur = sig_blob.as_slice();
        let alg = read_ssh_string(&mut cur).expect("sig alg");
        let raw_sig = read_ssh_string(&mut cur).expect("raw sig");
        assert!(cur.is_empty());
        assert_eq!(alg, b"ssh-ed25519");
        assert_eq!(raw_sig.len(), 64);

        let kp1 = Ed25519KeyPair::from_seed_unchecked(&seed1).unwrap();
        UnparsedPublicKey::new(&ED25519, kp1.public_key().as_ref())
            .verify(challenge, raw_sig)
            .expect("Ed25519 signature from mock agent must verify");

        // Unknown key must fail cleanly with SSH_AGENT_FAILURE.
        let mut unknown_blob = Vec::new();
        write_ssh_string(&mut unknown_blob, b"ssh-ed25519");
        write_ssh_string(&mut unknown_blob, &[0xAA; 32]);
        let err = client
            .sign(&unknown_blob, challenge, 0)
            .expect_err("unknown key must be rejected");
        assert!(err.to_string().contains("SSH_AGENT_FAILURE"));
    }

    #[test]
    fn sign_for_key_sets_rsa_sha2_256_flag_for_rsa_identities() {
        let agent = MockSshAgent::start().expect("start mock agent");
        let seed = random_seed();
        let blob = agent.add_ed25519_key(seed, "rsa-flag-probe").unwrap();

        let client = SshAgentClient::connect(agent.socket_path()).unwrap();
        let fake_rsa_ident = AgentIdentity {
            key_type: "ssh-rsa".to_owned(),
            key_blob: blob.clone(),
            comment: "probe".to_owned(),
        };
        let _ = client
            .sign_for_key(&fake_rsa_ident, b"probe-data")
            .expect("mock signs matching blob");
        assert_eq!(agent.last_sign_flags(&blob), Some(SSH_AGENT_RSA_SHA2_256));

        let fake_rsa_cert_ident = AgentIdentity {
            key_type: "ssh-rsa-cert-v01@openssh.com".to_owned(),
            key_blob: blob.clone(),
            comment: "probe-cert".to_owned(),
        };
        let _ = client
            .sign_for_key(&fake_rsa_cert_ident, b"probe-data-2")
            .expect("mock signs matching cert blob");
        assert_eq!(agent.last_sign_flags(&blob), Some(SSH_AGENT_RSA_SHA2_256));
    }

    #[test]
    fn mock_agent_cleans_up_socket_on_drop() {
        let sock_path = {
            let agent = MockSshAgent::start().expect("start mock agent");
            let p = agent.socket_path().to_path_buf();
            assert!(p.exists());
            let _client = SshAgentClient::connect(&p).expect("connect");
            p
        };
        assert!(!sock_path.exists(), "socket file should be removed on drop");
    }

    #[test]
    fn agent_wire_framing_rejects_oversized_and_zero_length_frames() {
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&((MAX_AGENT_MESSAGE_LEN as u32) + 1).to_be_bytes());
        oversized.push(SSH_AGENT_IDENTITIES_ANSWER);
        let err = read_agent_frame(&mut oversized.as_slice())
            .expect_err("oversized frame must be rejected");
        assert!(err.to_string().contains("exceeds maximum length"));

        let zero_len = [0u8; 4];
        let err2 = read_agent_frame(&mut zero_len.as_slice())
            .expect_err("zero-length frame must be rejected");
        assert!(err2.to_string().contains("empty 0-byte frame"));
    }
}
