//! Lightweight client authentication for `nshd` and `nsh`.
//!
//! Supports two zero-wire-breakage authentication mechanisms carried inside
//! `Frame::SessionInit.term` after an ASCII Record Separator (`\x1e`):
//! 1. **One-time ephemeral token** (`token=<64-hex-chars>`, 256-bit CSPRNG entropy)
//!    for zero-config `nsh user@host` SSH auto-bootstrap.
//! 2. **OpenSSH `authorized_keys` (`ssh-ed25519`) signature proof**
//!    (`keyauth=<pubkey_hex>:<sig_hex>`) over
//!    `blake3("nsh-key-auth-v1" || session_id || server_fp)` for permanent VPS deployments.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::constant_time;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD};
use nsh_transport::SessionAuthHook;

/// ASCII Record Separator used to delimit `TERM` from optional NSH auth metadata
/// inside `Frame::SessionInit.term` without altering wire framing.
pub const TERM_AUTH_SEPARATOR: char = '\x1e';

const KEY_AUTH_DOMAIN: &[u8] = b"nsh-key-auth-v1";
const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";
const SSH_ED25519_KEYTYPE: &[u8] = b"ssh-ed25519";

/// Encodes `term` together with a hex-encoded bearer token for `SessionInit.term`.
///
/// Format: `"{term}\x1e token={token_hex}"`.
pub fn encode_term_with_token(term: &str, token_hex: &str) -> String {
    format!("{term}{TERM_AUTH_SEPARATOR} token={token_hex}")
}

/// Encodes `term` together with an Ed25519 public key and signature for `SessionInit.term`.
///
/// Format: `"{term}\x1e keyauth={pub_hex}:{sig_hex}"`.
pub fn encode_term_with_ed25519_sig(
    term: &str,
    pubkey_raw: &[u8; 32],
    sig_bytes: &[u8],
) -> String {
    format!(
        "{term}{TERM_AUTH_SEPARATOR} keyauth={}:{}",
        hex::encode(pubkey_raw),
        hex::encode(sig_bytes)
    )
}

/// Splits a raw `SessionInit.term` value into `(term, auth_payload)`.
///
/// If no `\x1e` separator is present, returns `(raw, None)`.
pub fn split_term_and_auth(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(TERM_AUTH_SEPARATOR) {
        Some((term, auth)) => (term, Some(auth.trim())),
        None => (raw, None),
    }
}

/// Generates a 256-bit cryptographically random hex token (64 lowercase hex characters)
/// using `aws_lc_rs::rand::fill`.
pub fn generate_ephemeral_token_hex() -> String {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut bytes).expect("aws-lc-rs CSPRNG failed");
    hex::encode(bytes)
}

/// Constant-time string equality check backed by `aws_lc_rs::constant_time`.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// Parses all valid `ssh-ed25519` public keys from OpenSSH `authorized_keys` text.
///
/// Ignores blank lines, `#` comments, non-`ssh-ed25519` key types, and malformed entries.
/// Supports optional OpenSSH key options prefixes (including quoted values containing spaces).
pub fn parse_openssh_ed25519_pubkeys(content: &str) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    for line in content.lines() {
        if let Some(pk) = parse_authorized_keys_line(line)
            && !keys.contains(&pk)
        {
            keys.push(pk);
        }
    }
    keys
}

/// Reads an OpenSSH `authorized_keys` file and parses all valid `ssh-ed25519` public keys.
pub fn load_authorized_keys_file(path: &Path) -> Result<Vec<[u8; 32]>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("read authorized_keys file {}", path.display()))?;
    Ok(parse_openssh_ed25519_pubkeys(&content))
}

/// Formats a raw 32-byte Ed25519 public key into standard OpenSSH `authorized_keys` line format.
pub fn format_openssh_ed25519_pubkey(pubkey: &[u8; 32], comment: &str) -> String {
    let mut blob = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + 32);
    write_ssh_string(&mut blob, SSH_ED25519_KEYTYPE);
    write_ssh_string(&mut blob, pubkey);
    let b64 = BASE64_STANDARD.encode(&blob);
    if comment.is_empty() {
        format!("ssh-ed25519 {b64}")
    } else {
        format!("ssh-ed25519 {b64} {comment}")
    }
}

/// Loads an unencrypted OpenSSH (`openssh-key-v1`) Ed25519 private key from disk
/// and returns `(seed_32, pub_32)`.
pub fn load_openssh_ed25519_private_key(path: &Path) -> Result<([u8; 32], [u8; 32])> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("read OpenSSH private key {}", path.display()))?;
    parse_openssh_ed25519_private_key(&content)
        .with_context(|| format!("parse OpenSSH Ed25519 private key {}", path.display()))
}

/// Parses an unencrypted PEM-armored `-----BEGIN OPENSSH PRIVATE KEY-----` Ed25519 key
/// and returns `(seed_32, pub_32)`.
pub fn parse_openssh_ed25519_private_key(pem: &str) -> Result<([u8; 32], [u8; 32])> {
    let begin_marker = "-----BEGIN OPENSSH PRIVATE KEY-----";
    let end_marker = "-----END OPENSSH PRIVATE KEY-----";

    let start = pem
        .find(begin_marker)
        .ok_or_else(|| anyhow!("missing '{begin_marker}' header"))?
        + begin_marker.len();
    let rest = &pem[start..];
    let end = rest
        .find(end_marker)
        .ok_or_else(|| anyhow!("missing '{end_marker}' footer"))?;

    let b64_clean: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw = BASE64_STANDARD
        .decode(&b64_clean)
        .context("base64-decode OpenSSH private key body")?;

    let mut cur = raw.as_slice();
    if !cur.starts_with(OPENSSH_KEY_V1_MAGIC) {
        bail!("invalid OpenSSH private key magic (expected 'openssh-key-v1')");
    }
    cur = &cur[OPENSSH_KEY_V1_MAGIC.len()..];

    let ciphername = read_ssh_string(&mut cur).context("read ciphername")?;
    let kdfname = read_ssh_string(&mut cur).context("read kdfname")?;
    let _kdfoptions = read_ssh_string(&mut cur).context("read kdfoptions")?;

    if ciphername != b"none" || kdfname != b"none" {
        bail!(
            "encrypted OpenSSH private keys (cipher='{}', kdf='{}') are not supported",
            String::from_utf8_lossy(ciphername),
            String::from_utf8_lossy(kdfname),
        );
    }

    let num_keys = read_ssh_u32(&mut cur).context("read key count")?;
    if num_keys == 0 {
        bail!("OpenSSH private key contains 0 keys");
    }

    let mut first_pub_32: Option<[u8; 32]> = None;
    for idx in 0..num_keys {
        let pub_blob = read_ssh_string(&mut cur).context("read public key blob")?;
        if idx == 0 {
            first_pub_32 = Some(parse_ssh_ed25519_wire_pubkey(pub_blob)?);
        }
    }
    let pub_32 = first_pub_32.ok_or_else(|| anyhow!("missing public key section"))?;

    let mut priv_cur = read_ssh_string(&mut cur).context("read private key section")?;
    if !cur.is_empty() {
        bail!("unexpected trailing bytes in OpenSSH private key");
    }

    let check1 = read_ssh_u32(&mut priv_cur).context("read checkint1")?;
    let check2 = read_ssh_u32(&mut priv_cur).context("read checkint2")?;
    if check1 != check2 {
        bail!("OpenSSH private key checkint mismatch ({check1:#x} != {check2:#x})");
    }

    let priv_keytype = read_ssh_string(&mut priv_cur).context("read private key type")?;
    if priv_keytype != SSH_ED25519_KEYTYPE {
        bail!(
            "unsupported OpenSSH key type '{}' (expected 'ssh-ed25519')",
            String::from_utf8_lossy(priv_keytype)
        );
    }

    let priv_pub = read_ssh_string(&mut priv_cur).context("read private section pubkey")?;
    if priv_pub != pub_32.as_slice() {
        bail!("public key mismatch between public and private sections");
    }

    let priv_sk = read_ssh_string(&mut priv_cur).context("read Ed25519 private key bytes")?;
    if priv_sk.len() != 64 {
        bail!("invalid Ed25519 private key length {} (expected 64)", priv_sk.len());
    }
    if &priv_sk[32..64] != pub_32.as_slice() {
        bail!("Ed25519 private key suffix does not match public key");
    }

    let mut seed_32 = [0u8; 32];
    seed_32.copy_from_slice(&priv_sk[0..32]);

    let _comment = read_ssh_string(&mut priv_cur).context("read key comment")?;

    // Verify standard OpenSSH deterministic padding bytes (1, 2, 3, ..., N).
    for (idx, &pad_byte) in priv_cur.iter().enumerate() {
        let expected = (idx + 1) as u8;
        if pad_byte != expected {
            bail!("invalid OpenSSH private key padding byte at offset {idx}");
        }
    }

    // Cryptographically confirm seed_32 derives pub_32.
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed_32)
        .map_err(|_| anyhow!("aws-lc-rs rejected Ed25519 seed"))?;
    if kp.public_key().as_ref() != pub_32.as_slice() {
        bail!("Ed25519 seed does not derive the embedded public key");
    }

    Ok((seed_32, pub_32))
}

/// Computes the domain-separated BLAKE3 digest signed for NSH key authentication:
/// `blake3("nsh-key-auth-v1" || session_id || server_fp)`.
fn session_auth_digest(session_id: &[u8; 16], server_fp: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_AUTH_DOMAIN);
    hasher.update(session_id);
    hasher.update(server_fp.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Signs an NSH session authentication proof using an Ed25519 32-byte private seed.
pub fn sign_session_auth(
    seed_32: &[u8; 32],
    session_id: &[u8; 16],
    server_fp: &str,
) -> Result<Vec<u8>> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed_32)
        .map_err(|_| anyhow!("invalid Ed25519 private seed"))?;
    let digest = session_auth_digest(session_id, server_fp);
    Ok(kp.sign(&digest).as_ref().to_vec())
}

/// Verifies an Ed25519 session authentication proof against a list of allowed public keys,
/// bound cryptographically to `(session_id, server_fp)`.
pub fn verify_session_auth(
    allowed_pubkeys: &[[u8; 32]],
    pubkey_32: &[u8; 32],
    sig: &[u8],
    session_id: &[u8; 16],
    server_fp: &str,
) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let is_allowed = allowed_pubkeys
        .iter()
        .fold(false, |acc, candidate| {
            acc | constant_time::verify_slices_are_equal(candidate, pubkey_32).is_ok()
        });
    if !is_allowed {
        return false;
    }
    let digest = session_auth_digest(session_id, server_fp);
    UnparsedPublicKey::new(&ED25519, pubkey_32)
        .verify(&digest, sig)
        .is_ok()
}

/// Builds an optional [`SessionAuthHook`] for [`nsh_transport::AgileServer::bind_with_auth`].
///
/// - Returns `None` if neither `token` nor any `authorized_keys` are configured.
/// - Otherwise accepts a `SessionInit` if EITHER the constant-time bearer `token` matches OR
///   a valid `keyauth` Ed25519 signature from an allowed `authorized_keys` entry verifies.
pub fn build_auth_hook(
    token: Option<String>,
    authorized_keys: Vec<[u8; 32]>,
    server_fp: String,
) -> Option<SessionAuthHook> {
    if token.is_none() && authorized_keys.is_empty() {
        return None;
    }

    Some(Arc::new(move |session_id: &[u8; 16], raw_term: &str| {
        let (_, auth_opt) = split_term_and_auth(raw_term);
        if let Some(auth_raw) = auth_opt {
            let trimmed = auth_raw.trim();
            // Tolerate optional leading "n " prefix while keeping canonical "token=" / "keyauth=".
            let payload = trimmed.strip_prefix("n ").unwrap_or(trimmed).trim();

            if let Some(cand_token) = payload.strip_prefix("token=")
                && let Some(ref expected) = token
                && constant_time_eq_str(expected, cand_token)
            {
                return Ok(());
            }

            if let Some(keyauth) = payload.strip_prefix("keyauth=")
                && !authorized_keys.is_empty()
                && let Some((pub_hex, sig_hex)) = keyauth.split_once(':')
                && let (Ok(pub_vec), Ok(sig_vec)) = (hex::decode(pub_hex), hex::decode(sig_hex))
                && pub_vec.len() == 32
            {
                let mut pub_32 = [0u8; 32];
                pub_32.copy_from_slice(&pub_vec);
                if verify_session_auth(&authorized_keys, &pub_32, &sig_vec, session_id, &server_fp)
                {
                    return Ok(());
                }
            }
        }

        Err(
            "unauthorized: valid NSH token or authorized_keys Ed25519 signature required"
                .to_owned(),
        )
    }))
}

fn parse_authorized_keys_line(line: &str) -> Option<[u8; 32]> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let (first, rest) = next_token_respecting_quotes(trimmed)?;
    let b64_token = if first == "ssh-ed25519" {
        next_token_respecting_quotes(rest)?.0
    } else {
        // Optional OpenSSH key options prefix (e.g. `no-pty,command="..." ssh-ed25519 <b64>`).
        let (second, rest2) = next_token_respecting_quotes(rest)?;
        if second != "ssh-ed25519" {
            return None;
        }
        next_token_respecting_quotes(rest2)?.0
    };

    let blob = BASE64_STANDARD
        .decode(b64_token)
        .or_else(|_| BASE64_NO_PAD.decode(b64_token))
        .ok()?;
    parse_ssh_ed25519_wire_pubkey(&blob).ok()
}

fn next_token_respecting_quotes(input: &str) -> Option<(&str, &str)> {
    let s = input.trim_start_matches([' ', '\t']);
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut end = bytes.len();

    for (i, &b) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b' ' || b == b'\t' {
            end = i;
            break;
        }
    }

    Some((&s[..end], &s[end..]))
}

fn parse_ssh_ed25519_wire_pubkey(mut blob: &[u8]) -> Result<[u8; 32]> {
    let key_type = read_ssh_string(&mut blob).context("read SSH key type")?;
    if key_type != SSH_ED25519_KEYTYPE {
        bail!(
            "unsupported SSH key type '{}'",
            String::from_utf8_lossy(key_type)
        );
    }
    let pk = read_ssh_string(&mut blob).context("read SSH Ed25519 public key")?;
    if !blob.is_empty() {
        bail!("trailing bytes in SSH Ed25519 public key blob");
    }
    if pk.len() != 32 {
        bail!("invalid SSH Ed25519 public key length {} (expected 32)", pk.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(pk);
    Ok(out)
}

fn read_ssh_u32(buf: &mut &[u8]) -> Result<u32> {
    if buf.len() < 4 {
        bail!("unexpected EOF reading SSH u32");
    }
    let val = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(val)
}

fn read_ssh_string<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = read_ssh_u32(buf)? as usize;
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use nsh_crypto::generate_session_id;
    use nsh_transport::{AgileConfig, AgileSessionClient, TransportError};

    use super::*;
    use crate::server::{EphemeralExitReason, NshdAuthOptions, NshdConfig, NshdHandle};

    static AUTH_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = AUTH_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-auth-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    /// Synthesizes a valid unencrypted `openssh-key-v1` PEM string for a random Ed25519 keypair.
    fn make_synthetic_openssh_ed25519_keypair(comment: &str) -> (String, String, [u8; 32], [u8; 32]) {
        let mut seed = [0u8; 32];
        aws_lc_rs::rand::fill(&mut seed).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut pub_32 = [0u8; 32];
        pub_32.copy_from_slice(kp.public_key().as_ref());

        let mut pub_blob = Vec::new();
        write_ssh_string(&mut pub_blob, SSH_ED25519_KEYTYPE);
        write_ssh_string(&mut pub_blob, &pub_32);

        let mut priv_section = Vec::new();
        let checkint: u32 = 0x1234_5678;
        priv_section.extend_from_slice(&checkint.to_be_bytes());
        priv_section.extend_from_slice(&checkint.to_be_bytes());
        write_ssh_string(&mut priv_section, SSH_ED25519_KEYTYPE);
        write_ssh_string(&mut priv_section, &pub_32);
        let mut sk64 = Vec::with_capacity(64);
        sk64.extend_from_slice(&seed);
        sk64.extend_from_slice(&pub_32);
        write_ssh_string(&mut priv_section, &sk64);
        write_ssh_string(&mut priv_section, comment.as_bytes());
        let pad_len = (8 - (priv_section.len() % 8)) % 8;
        for i in 1..=pad_len {
            priv_section.push(i as u8);
        }

        let mut outer = Vec::new();
        outer.extend_from_slice(OPENSSH_KEY_V1_MAGIC);
        write_ssh_string(&mut outer, b"none");
        write_ssh_string(&mut outer, b"none");
        write_ssh_string(&mut outer, b"");
        outer.extend_from_slice(&1u32.to_be_bytes());
        write_ssh_string(&mut outer, &pub_blob);
        write_ssh_string(&mut outer, &priv_section);

        let b64 = BASE64_STANDARD.encode(&outer);
        let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

        let pub_line = format_openssh_ed25519_pubkey(&pub_32, comment);
        (pem, pub_line, seed, pub_32)
    }

    #[test]
    fn token_generation_encoding_and_constant_time_eq() {
        let t1 = generate_ephemeral_token_hex();
        let t2 = generate_ephemeral_token_hex();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
        assert!(constant_time_eq_str(&t1, &t1));
        assert!(!constant_time_eq_str(&t1, &t2));
        assert!(!constant_time_eq_str(&t1, "short"));

        let encoded = encode_term_with_token("xterm-256color", &t1);
        let (term, auth) = split_term_and_auth(&encoded);
        assert_eq!(term, "xterm-256color");
        assert_eq!(auth, Some(format!("token={t1}").as_str()));

        let (plain_term, plain_auth) = split_term_and_auth("xterm-256color");
        assert_eq!(plain_term, "xterm-256color");
        assert_eq!(plain_auth, None);
    }

    #[test]
    fn openssh_authorized_keys_and_private_key_roundtrip() {
        let (pem, pub_line, seed, pub_32) = make_synthetic_openssh_ed25519_keypair("alice@nsh");
        let (parsed_seed, parsed_pub) =
            parse_openssh_ed25519_private_key(&pem).expect("parse synthetic openssh key");
        assert_eq!(parsed_seed, seed);
        assert_eq!(parsed_pub, pub_32);

        let (_pem2, pub_line2, _seed2, pub2_32) = make_synthetic_openssh_ed25519_keypair("bob@nsh");

        let authorized_keys_content = format!(
            "# Leading comment\n\
             \n\
             ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ ignored@rsa\n\
             {pub_line}\n\
             no-port-forwarding,command=\"/bin/echo hello world\" {pub_line2}\n\
             ssh-ed25519 NOT_VALID_BASE64!!!\n"
        );

        let parsed = parse_openssh_ed25519_pubkeys(&authorized_keys_content);
        assert_eq!(parsed, vec![pub_32, pub2_32]);

        let sid = generate_session_id();
        let fp = "nsh-fp:deadbeef01234567";
        let sig = sign_session_auth(&seed, &sid, fp).expect("sign session auth");
        assert!(verify_session_auth(&parsed, &pub_32, &sig, &sid, fp));
        // Wrong fingerprint must fail.
        assert!(!verify_session_auth(&parsed, &pub_32, &sig, &sid, "nsh-fp:wrong"));
        // Wrong session_id must fail.
        let mut wrong_sid = sid;
        wrong_sid[0] ^= 0xFF;
        assert!(!verify_session_auth(&parsed, &pub_32, &sig, &wrong_sid, fp));
        // Unlisted public key must fail even with valid signature.
        let (_pem3, _pub3, seed3, pub3_32) = make_synthetic_openssh_ed25519_keypair("eve@nsh");
        let sig3 = sign_session_auth(&seed3, &sid, fp).unwrap();
        assert!(!verify_session_auth(&parsed, &pub3_32, &sig3, &sid, fp));

        // Verify interoperability with real `ssh-keygen -t ed25519` if available on the host.
        let dir = temp_dir("ssh-keygen");
        let key_path = dir.join("id_ed25519");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "real-test@nsh", "-f"])
            .arg(&key_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if let Ok(st) = status
            && st.success()
        {
            let pub_path = dir.join("id_ed25519.pub");
            let (real_seed, real_pub) =
                load_openssh_ed25519_private_key(&key_path).expect("parse real ssh-keygen key");
            let real_allowed =
                load_authorized_keys_file(&pub_path).expect("parse real ssh-keygen .pub");
            assert_eq!(real_allowed, vec![real_pub]);
            let real_sig = sign_session_auth(&real_seed, &sid, fp).unwrap();
            assert!(verify_session_auth(&real_allowed, &real_pub, &real_sig, &sid, fp));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nshd_token_auth_accepts_valid_and_rejects_invalid_with_401() {
        let dir = temp_dir("token-auth");
        let token = generate_ephemeral_token_hex();
        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let auth_opts = NshdAuthOptions {
            auth_token: Some(token.clone()),
            authorized_keys: None,
            ephemeral: false,
        };
        let handle = NshdHandle::start_with_auth(cfg, auth_opts)
            .await
            .expect("start authenticated nshd");

        // 1. Missing token -> 401 CarrierAttachRejected.
        let unauth_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let err = AgileSessionClient::connect(unauth_cfg)
            .await
            .err()
            .expect("missing token must be rejected");
        assert!(
            matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
            "expected 401 rejection, got {err:?}"
        );

        // 2. Wrong token -> 401 CarrierAttachRejected.
        let mut wrong_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        wrong_cfg.term = encode_term_with_token("xterm-256color", &generate_ephemeral_token_hex());
        let err2 = AgileSessionClient::connect(wrong_cfg)
            .await
            .err()
            .expect("wrong token must be rejected");
        assert!(
            matches!(err2, TransportError::CarrierAttachRejected { code: 401, .. }),
            "expected 401 rejection for wrong token, got {err2:?}"
        );
        assert_eq!(handle.total_accepted_sessions(), 0);

        // 3. Valid token -> accepted!
        let mut good_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        good_cfg.term = encode_term_with_token("xterm-256color", &token);
        let client = AgileSessionClient::connect(good_cfg)
            .await
            .expect("valid token must succeed");
        assert_eq!(handle.total_accepted_sessions(), 1);

        client.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nshd_authorized_keys_ed25519_accepts_valid_and_rejects_invalid_with_401() {
        let dir = temp_dir("key-auth");
        let (pem_good, pub_line_good, _seed_good, _pub_good) =
            make_synthetic_openssh_ed25519_keypair("authorized@nsh");
        let (pem_rogue, _pub_line_rogue, _seed_rogue, _pub_rogue) =
            make_synthetic_openssh_ed25519_keypair("rogue@nsh");

        let auth_keys_path = dir.join("authorized_keys");
        fs::write(&auth_keys_path, format!("{pub_line_good}\n")).unwrap();
        let good_key_path = dir.join("id_ed25519_good");
        fs::write(&good_key_path, &pem_good).unwrap();
        let rogue_key_path = dir.join("id_ed25519_rogue");
        fs::write(&rogue_key_path, &pem_rogue).unwrap();

        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let auth_opts = NshdAuthOptions {
            auth_token: None,
            authorized_keys: Some(auth_keys_path),
            ephemeral: false,
        };
        let handle = NshdHandle::start_with_auth(cfg, auth_opts)
            .await
            .expect("start key-authenticated nshd");

        // 1. Rogue Ed25519 key -> 401.
        let (rogue_seed, rogue_pub) = load_openssh_ed25519_private_key(&rogue_key_path).unwrap();
        let sid_rogue = generate_session_id();
        let sig_rogue = sign_session_auth(&rogue_seed, &sid_rogue, &handle.fingerprint).unwrap();
        let mut rogue_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        rogue_cfg.term = encode_term_with_ed25519_sig("xterm-256color", &rogue_pub, &sig_rogue);
        let err = AgileSessionClient::connect_with_session_id(rogue_cfg, sid_rogue)
            .await
            .err()
            .expect("rogue key must be rejected");
        assert!(
            matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
            "expected 401 for rogue key, got {err:?}"
        );

        // 2. Authorized Ed25519 key with tampered session_id -> 401.
        let (good_seed, good_pub) = load_openssh_ed25519_private_key(&good_key_path).unwrap();
        let sid_signed = generate_session_id();
        let mut sid_sent = sid_signed;
        sid_sent[0] ^= 0x01;
        let sig_mismatch = sign_session_auth(&good_seed, &sid_signed, &handle.fingerprint).unwrap();
        let mut mismatch_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        mismatch_cfg.term = encode_term_with_ed25519_sig("xterm-256color", &good_pub, &sig_mismatch);
        let err2 = AgileSessionClient::connect_with_session_id(mismatch_cfg, sid_sent)
            .await
            .err()
            .expect("mismatched session_id signature must be rejected");
        assert!(matches!(
            err2,
            TransportError::CarrierAttachRejected { code: 401, .. }
        ));

        // 3. Authorized Ed25519 key with valid signature -> accepted!
        let sid_good = generate_session_id();
        let sig_good = sign_session_auth(&good_seed, &sid_good, &handle.fingerprint).unwrap();
        let mut good_cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        good_cfg.term = encode_term_with_ed25519_sig("xterm-256color", &good_pub, &sig_good);
        let client = AgileSessionClient::connect_with_session_id(good_cfg, sid_good)
            .await
            .expect("authorized Ed25519 key must succeed");
        assert_eq!(handle.total_accepted_sessions(), 1);

        client.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nshd_ephemeral_mode_auto_exits_on_idle_and_after_session_close() {
        // Case A: No client connects -> exits with NoClientConnected after initial timeout.
        let dir_a = temp_dir("ephemeral-nocli");
        let cfg_a = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir_a.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle_a = NshdHandle::start_with_auth(
            cfg_a,
            NshdAuthOptions {
                auth_token: None,
                authorized_keys: None,
                ephemeral: true,
            },
        )
        .await
        .unwrap();

        let t0 = Instant::now();
        let reason_a = handle_a
            .wait_ephemeral_exit(Duration::from_millis(200), Duration::from_millis(200))
            .await;
        assert_eq!(reason_a, EphemeralExitReason::NoClientConnected);
        assert!(t0.elapsed() >= Duration::from_millis(180));
        handle_a.shutdown();
        let _ = fs::remove_dir_all(&dir_a);

        // Case B: Authenticated client connects, stays connected, then closes -> exits with SessionsCompleted.
        let dir_b = temp_dir("ephemeral-session");
        let token = generate_ephemeral_token_hex();
        let cfg_b = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir_b.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle_b = NshdHandle::start_with_auth(
            cfg_b,
            NshdAuthOptions {
                auth_token: Some(token.clone()),
                authorized_keys: None,
                ephemeral: true,
            },
        )
        .await
        .unwrap();

        let mut cli_cfg = AgileConfig::new(
            handle_b.quic_addr,
            handle_b.h2_addr,
            "localhost",
            Some(handle_b.fingerprint.clone()),
        );
        cli_cfg.term = encode_term_with_token("xterm-256color", &token);
        let client = AgileSessionClient::connect(cli_cfg)
            .await
            .expect("connect ephemeral nshd");

        // Wait briefly for server handle_session task to register active session.
        let active_deadline = Instant::now() + Duration::from_secs(2);
        while handle_b.active_session_count() == 0 {
            assert!(Instant::now() < active_deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle_b.total_accepted_sessions(), 1);

        // Spawn client close after 150ms; watchdog has initial=5s and post_session_idle=200ms.
        let closer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            client.close().await;
        });

        let t1 = Instant::now();
        let reason_b = handle_b
            .wait_ephemeral_exit(Duration::from_secs(5), Duration::from_millis(200))
            .await;
        closer.await.unwrap();
        assert_eq!(reason_b, EphemeralExitReason::SessionsCompleted);
        assert!(
            t1.elapsed() >= Duration::from_millis(300) && t1.elapsed() < Duration::from_secs(3),
            "ephemeral exit should occur shortly after session close + idle grace (took {:?})",
            t1.elapsed()
        );
        handle_b.shutdown();
        let _ = fs::remove_dir_all(&dir_b);
    }
}
