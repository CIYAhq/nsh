//! Client & server authentication for `nshd` and `nsh`.
//!
//! Supports zero-wire-breakage authentication mechanisms carried inside
//! `Frame::SessionInit.term` after an ASCII Record Separator (`\x1e`):
//! 1. **One-time ephemeral token** (`token=<64-hex-chars>`, 256-bit CSPRNG entropy)
//!    for zero-config `nsh user@host` SSH auto-bootstrap.
//! 2. **Legacy OpenSSH Ed25519 signature proof** (`keyauth=<pubkey_hex>:<sig_hex>`)
//!    over `blake3("nsh-key-auth-v1" || session_id || server_fp)`.
//! 3. **Enterprise multi-algorithm & certificate proof (`keyauth2`)**
//!    (`[user=<username>] keyauth2=<b64_pubkey_blob>:<b64_sig_blob>`) supporting:
//!    - `ssh-ed25519`
//!    - `ecdsa-sha2-nistp256` & `ecdsa-sha2-nistp384`
//!    - `ssh-rsa` (`rsa-sha2-256` / `rsa-sha2-512` only; legacy SHA-1 `ssh-rsa` forbidden)
//!    - FIDO2 hardware keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`)
//!    - OpenSSH User Certificates (`ssh-ed25519-cert-v01@openssh.com`,
//!      `ecdsa-sha2-nistp256-cert-v01@openssh.com`)
//!    - Passphrase-protected `openssh-key-v1` private keys (`bcrypt` KDF + `aes256-ctr` /
//!      `aes256-gcm@openssh.com`) and OpenSSH Agent (`SSH_AUTH_SOCK`) signing.
//!    - Full OpenSSH `authorized_keys` options enforcement (`PeerAuthPolicy`), per-IP rate
//!      limiting (`AuthRateLimiter`), `StrictModes` checks, and OS multi-user lookup.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::IsTerminal as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, AES_256, DecryptingKey, DecryptionContext, UnboundCipherKey};
use aws_lc_rs::constant_time;
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, Ed25519KeyPair, KeyPair as _,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD};
use nsh_transport::{PeerSessionAuthHook, SessionAuthHook};
use zeroize::Zeroizing;

use crate::ssh_agent::SshAgentClient;

/// ASCII Record Separator used to delimit `TERM` from optional NSH auth metadata
/// inside `Frame::SessionInit.term` without altering wire framing.
pub const TERM_AUTH_SEPARATOR: char = '\x1e';

/// OpenSSH certificate type constant for user certificates (`SSH_CERT_TYPE_USER`).
pub const SSH_CERT_TYPE_USER: u32 = 1;

const KEY_AUTH_DOMAIN: &[u8] = b"nsh-key-auth-v1";
const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";

const SSH_ED25519_KEYTYPE: &[u8] = b"ssh-ed25519";
const SSH_ECDSA_P256_KEYTYPE: &[u8] = b"ecdsa-sha2-nistp256";
const SSH_ECDSA_P384_KEYTYPE: &[u8] = b"ecdsa-sha2-nistp384";
const SSH_RSA_KEYTYPE: &[u8] = b"ssh-rsa";
const SSH_SK_ED25519_KEYTYPE: &[u8] = b"sk-ssh-ed25519@openssh.com";
const SSH_SK_ECDSA_P256_KEYTYPE: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";
const SSH_ED25519_CERT_KEYTYPE: &[u8] = b"ssh-ed25519-cert-v01@openssh.com";
const SSH_ECDSA_P256_CERT_KEYTYPE: &[u8] = b"ecdsa-sha2-nistp256-cert-v01@openssh.com";

const FIDO2_FLAG_USER_PRESENCE: u8 = 0x01;
const DEFAULT_MAX_TRACKED_IPS: usize = 10_000;
const MAX_POLICY_MAP_ENTRIES: usize = 16_384;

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

/// Encodes `term` together with an optional `user=<username>` token and an auth field
/// (e.g. `token=...`, `keyauth=...`, or `keyauth2=...`).
pub fn encode_term_with_auth_and_user(
    term: &str,
    user: Option<&str>,
    auth_field: &str,
) -> String {
    match user.filter(|u| !u.is_empty()) {
        Some(username) => format!("{term}{TERM_AUTH_SEPARATOR} user={username} {auth_field}"),
        None => format!("{term}{TERM_AUTH_SEPARATOR} {auth_field}"),
    }
}

/// Encodes `term` with optional `user=<username>` and a `keyauth2=<b64_pubkey_blob>:<b64_sig_blob>`
/// multi-algorithm / certificate authentication proof.
pub fn encode_term_with_keyauth2(
    term: &str,
    user: Option<&str>,
    pubkey_blob: &[u8],
    sig_blob: &[u8],
) -> String {
    let field = format!(
        "keyauth2={}:{}",
        BASE64_STANDARD.encode(pubkey_blob),
        BASE64_STANDARD.encode(sig_blob)
    );
    encode_term_with_auth_and_user(term, user, &field)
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

/// Parsed authentication metadata extracted from `SessionInit.term` after `\x1e`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedTermAuth {
    /// Optional requested target OS username (`user=<username>`).
    pub user: Option<String>,
    /// Optional ephemeral bearer token (`token=<hex>`).
    pub token: Option<String>,
    /// Optional legacy Ed25519 signature proof (`keyauth=<pub_hex>:<sig_hex>`).
    pub keyauth: Option<([u8; 32], Vec<u8>)>,
    /// Optional multi-algorithm or certificate proof (`keyauth2=<b64_pubkey_blob>:<b64_sig_blob>`).
    pub keyauth2: Option<(Vec<u8>, Vec<u8>)>,
}

/// Parses `SessionInit.term` into `(clean_term, ParsedTermAuth)`.
///
/// Backwards-compatible with `token=`, `keyauth=`, leading `"n "` prefix, and new
/// `user=` + `keyauth2=` whitespace-separated tokens after `\x1e`.
pub fn parse_term_auth_fields(raw: &str) -> (&str, ParsedTermAuth) {
    let (term, auth_opt) = split_term_and_auth(raw);
    let mut parsed = ParsedTermAuth::default();
    let Some(auth_raw) = auth_opt else {
        return (term, parsed);
    };

    for tok in auth_raw.split_ascii_whitespace() {
        if tok == "n" {
            continue;
        }
        if let Some(u) = tok.strip_prefix("user=") {
            if is_valid_username(u) {
                parsed.user = Some(u.to_owned());
            }
        } else if let Some(t) = tok.strip_prefix("token=") {
            if !t.is_empty() {
                parsed.token = Some(t.to_owned());
            }
        } else if let Some(ka) = tok.strip_prefix("keyauth=") {
            if let Some(pair) = parse_keyauth_payload(ka) {
                parsed.keyauth = Some(pair);
            }
        } else if let Some(ka2) = tok.strip_prefix("keyauth2=")
            && let Some(pair) = parse_keyauth2_payload(ka2)
        {
            parsed.keyauth2 = Some(pair);
        }
    }

    (term, parsed)
}

fn is_valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && !u.contains('/')
        && !u.contains('\\')
        && !u.contains("..")
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
}

fn parse_keyauth2_payload(payload: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (pub_b64, sig_b64) = payload.split_once(':')?;
    if pub_b64.is_empty() || sig_b64.is_empty() {
        return None;
    }
    let pub_blob = decode_base64_flex(pub_b64)?;
    let sig_blob = decode_base64_flex(sig_b64)?;
    Some((pub_blob, sig_blob))
}

fn decode_base64_flex(s: &str) -> Option<Vec<u8>> {
    BASE64_STANDARD
        .decode(s)
        .or_else(|_| BASE64_NO_PAD.decode(s))
        .ok()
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

/// Parses all valid unrestricted `ssh-ed25519` public keys from OpenSSH `authorized_keys` text.
///
/// Ignores blank lines, `#` comments, non-`ssh-ed25519` key types, and malformed entries.
/// Fails closed on any OpenSSH key options prefix (such as `command=`, `restrict`, `from=`,
/// `expiry-time=`, `no-pty`, or `cert-authority`): only lines whose first non-whitespace token
/// is literally `"ssh-ed25519"` are accepted.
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
    let content = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("read OpenSSH private key {}", path.display()))?,
    );
    parse_openssh_ed25519_private_key(&content)
        .with_context(|| format!("parse OpenSSH Ed25519 private key {}", path.display()))
}

/// Parses an unencrypted PEM-armored `-----BEGIN OPENSSH PRIVATE KEY-----` Ed25519 key
/// and returns `(seed_32, pub_32)`.
pub fn parse_openssh_ed25519_private_key(pem: &str) -> Result<([u8; 32], [u8; 32])> {
    parse_openssh_ed25519_private_key_with_passphrase(pem, None)
}

/// Parses an OpenSSH (`openssh-key-v1`) Ed25519 private key, decrypting it with `passphrase`
/// when encrypted with OpenSSH `bcrypt` KDF + `aes256-ctr`, `aes128-ctr`,
/// `aes256-gcm@openssh.com`, or `aes128-gcm@openssh.com`.
///
/// Zeroizes derived key material and the decrypted private key section before returning.
pub fn parse_openssh_ed25519_private_key_with_passphrase(
    content: &str,
    passphrase: Option<&str>,
) -> Result<([u8; 32], [u8; 32])> {
    let raw = decode_openssh_private_key_pem(content)?;

    let mut cur = raw.as_slice();
    if !cur.starts_with(OPENSSH_KEY_V1_MAGIC) {
        bail!("invalid OpenSSH private key magic (expected 'openssh-key-v1')");
    }
    cur = &cur[OPENSSH_KEY_V1_MAGIC.len()..];

    let ciphername = read_ssh_string(&mut cur).context("read ciphername")?;
    let kdfname = read_ssh_string(&mut cur).context("read kdfname")?;
    let kdfoptions = read_ssh_string(&mut cur).context("read kdfoptions")?;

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

    let priv_blob = read_ssh_string(&mut cur).context("read private key section")?;

    let plaintext_priv: Zeroizing<Vec<u8>> = if ciphername == b"none" && kdfname == b"none" {
        if !cur.is_empty() {
            bail!("unexpected trailing bytes in OpenSSH private key");
        }
        Zeroizing::new(priv_blob.to_vec())
    } else {
        let Some(pw) = passphrase else {
            bail!(
                "encrypted OpenSSH private key (cipher='{}', kdf='{}') requires a passphrase",
                String::from_utf8_lossy(ciphername),
                String::from_utf8_lossy(kdfname),
            );
        };
        if pw.is_empty() {
            bail!("passphrase cannot be empty for encrypted OpenSSH private key");
        }
        if kdfname != b"bcrypt" {
            bail!(
                "unsupported OpenSSH private key KDF '{}' (expected 'bcrypt')",
                String::from_utf8_lossy(kdfname)
            );
        }

        let mut kdf_cur = kdfoptions;
        let salt = read_ssh_string(&mut kdf_cur).context("read bcrypt salt")?;
        let rounds = read_ssh_u32(&mut kdf_cur).context("read bcrypt rounds")?;
        if !kdf_cur.is_empty() {
            bail!("unexpected trailing bytes in OpenSSH bcrypt kdfoptions");
        }
        if salt.is_empty() || rounds == 0 {
            bail!("invalid OpenSSH bcrypt parameters (empty salt or 0 rounds)");
        }

        decrypt_openssh_private_section(ciphername, pw.as_bytes(), salt, rounds, priv_blob, cur)?
    };

    parse_decrypted_ed25519_private_section(&plaintext_priv, &pub_32)
}

/// Loads an OpenSSH (`openssh-key-v1`) Ed25519 private key from disk, handling both
/// unencrypted and passphrase-protected keys.
///
/// Order of resolution for encrypted keys:
/// 1. `NSH_KEY_PASSPHRASE` environment variable (zeroized after use).
/// 2. Interactive TTY prompt via `rpassword::prompt_password` (zeroized after use).
/// 3. Fails cleanly if encrypted and neither `NSH_KEY_PASSPHRASE` nor a TTY is available.
pub fn load_openssh_ed25519_private_key_interactive(path: &Path) -> Result<([u8; 32], [u8; 32])> {
    let content = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("read OpenSSH private key {}", path.display()))?,
    );

    if !is_openssh_private_key_encrypted(&content)? {
        return parse_openssh_ed25519_private_key_with_passphrase(&content, None)
            .with_context(|| format!("parse OpenSSH Ed25519 private key {}", path.display()));
    }

    if let Ok(env_pw) = std::env::var("NSH_KEY_PASSPHRASE") {
        let pw = Zeroizing::new(env_pw);
        return parse_openssh_ed25519_private_key_with_passphrase(&content, Some(&pw))
            .with_context(|| {
                format!(
                    "decrypt OpenSSH Ed25519 private key {} using NSH_KEY_PASSPHRASE",
                    path.display()
                )
            });
    }

    if !std::io::stdin().is_terminal() {
        bail!(
            "OpenSSH private key {} is passphrase-protected; set NSH_KEY_PASSPHRASE or run interactively on a TTY",
            path.display()
        );
    }

    let prompt = format!("Enter passphrase for key '{}': ", path.display());
    let pw = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .with_context(|| format!("prompt passphrase for {}", path.display()))?,
    );
    parse_openssh_ed25519_private_key_with_passphrase(&content, Some(&pw))
        .with_context(|| format!("decrypt OpenSSH Ed25519 private key {}", path.display()))
}

fn decode_openssh_private_key_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>> {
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

    let b64_clean = Zeroizing::new(
        rest[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    let raw = BASE64_STANDARD
        .decode(&*b64_clean)
        .context("base64-decode OpenSSH private key body")?;
    Ok(Zeroizing::new(raw))
}

fn is_openssh_private_key_encrypted(pem: &str) -> Result<bool> {
    let raw = decode_openssh_private_key_pem(pem)?;
    let mut cur = raw.as_slice();
    if !cur.starts_with(OPENSSH_KEY_V1_MAGIC) {
        bail!("invalid OpenSSH private key magic (expected 'openssh-key-v1')");
    }
    cur = &cur[OPENSSH_KEY_V1_MAGIC.len()..];
    let ciphername = read_ssh_string(&mut cur).context("read ciphername")?;
    let kdfname = read_ssh_string(&mut cur).context("read kdfname")?;
    Ok(ciphername != b"none" || kdfname != b"none")
}

fn decrypt_openssh_private_section(
    ciphername: &[u8],
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
    ciphertext: &[u8],
    trailing: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match ciphername {
        b"aes256-ctr" | b"aes128-ctr" => {
            if !trailing.is_empty() {
                bail!("unexpected trailing bytes in encrypted OpenSSH CTR private key");
            }
            let key_len = if ciphername == b"aes256-ctr" { 32 } else { 16 };
            let mut key_iv = Zeroizing::new(vec![0u8; key_len + IV_LEN_128_BIT]);
            bcrypt_pbkdf::bcrypt_pbkdf(passphrase, salt, rounds, &mut key_iv)
                .map_err(|err| anyhow!("bcrypt_pbkdf failed: {err}"))?;

            let alg = if key_len == 32 { &AES_256 } else { &AES_128 };
            let unbound = UnboundCipherKey::new(alg, &key_iv[..key_len])
                .map_err(|_| anyhow!("construct AES-CTR key"))?;
            let decrypting_key =
                DecryptingKey::ctr(unbound).map_err(|_| anyhow!("initialize AES-CTR cipher"))?;

            let mut iv_arr = [0u8; IV_LEN_128_BIT];
            iv_arr.copy_from_slice(&key_iv[key_len..key_len + IV_LEN_128_BIT]);
            let context = DecryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(iv_arr));

            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let _ = decrypting_key
                .decrypt(&mut buf, context)
                .map_err(|_| anyhow!("AES-CTR decryption of OpenSSH private key failed"))?;
            Ok(buf)
        }
        b"aes256-gcm@openssh.com" | b"aes128-gcm@openssh.com" => {
            if trailing.len() != 16 {
                bail!(
                    "expected 16-byte GCM authentication tag after OpenSSH private section, found {} bytes",
                    trailing.len()
                );
            }
            let key_len = if ciphername == b"aes256-gcm@openssh.com" {
                32
            } else {
                16
            };
            let mut key_iv = Zeroizing::new(vec![0u8; key_len + 12]);
            bcrypt_pbkdf::bcrypt_pbkdf(passphrase, salt, rounds, &mut key_iv)
                .map_err(|err| anyhow!("bcrypt_pbkdf failed: {err}"))?;

            let alg = if key_len == 32 {
                &AES_256_GCM
            } else {
                &AES_128_GCM
            };
            let unbound = UnboundKey::new(alg, &key_iv[..key_len])
                .map_err(|_| anyhow!("construct AES-GCM key"))?;
            let key = LessSafeKey::new(unbound);
            let nonce = Nonce::try_assume_unique_for_key(&key_iv[key_len..key_len + 12])
                .map_err(|_| anyhow!("construct AES-GCM nonce"))?;

            let mut buf = Zeroizing::new(Vec::with_capacity(ciphertext.len() + 16));
            buf.extend_from_slice(ciphertext);
            buf.extend_from_slice(trailing);
            let pt_len = key
                .open_in_place(nonce, Aad::empty(), &mut buf)
                .map_err(|_| {
                    anyhow!(
                        "wrong passphrase or corrupted OpenSSH private key (AES-GCM authentication failed)"
                    )
                })?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
        other => bail!(
            "unsupported OpenSSH private key cipher '{}' (supported: none, aes256-ctr, aes128-ctr, aes256-gcm@openssh.com, aes128-gcm@openssh.com)",
            String::from_utf8_lossy(other)
        ),
    }
}

fn parse_decrypted_ed25519_private_section(
    plaintext: &[u8],
    pub_32: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let mut priv_cur = plaintext;
    let check1 = read_ssh_u32(&mut priv_cur).context("read checkint1")?;
    let check2 = read_ssh_u32(&mut priv_cur).context("read checkint2")?;
    if check1 != check2 {
        bail!(
            "wrong passphrase or corrupted OpenSSH private key (checkint mismatch {check1:#x} != {check2:#x})"
        );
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
        bail!(
            "invalid Ed25519 private key length {} (expected 64)",
            priv_sk.len()
        );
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

    Ok((seed_32, *pub_32))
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

/// Computes the 32-byte BLAKE3 challenge digest for `keyauth2` (and legacy `keyauth`)
/// proofs, bound to `KEY_AUTH_DOMAIN || session_id || server_fp`.
pub fn build_keyauth2_challenge(session_id: &[u8; 16], server_fp: &str) -> [u8; 32] {
    session_auth_digest(session_id, server_fp)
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
    let is_allowed = allowed_pubkeys.iter().fold(false, |acc, candidate| {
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

/// Verifies an OpenSSH wire signature blob against an OpenSSH wire public key blob over `challenge`.
///
/// Supported key types and returned method identifiers:
/// - `ssh-ed25519` -> `"ed25519"`
/// - `ecdsa-sha2-nistp256` -> `"ecdsa-p256"`
/// - `ecdsa-sha2-nistp384` -> `"ecdsa-p384"`
/// - `ssh-rsa` -> `"rsa-sha2-256"` or `"rsa-sha2-512"` (**legacy SHA-1 `ssh-rsa` is rejected**)
/// - `sk-ssh-ed25519@openssh.com` -> `"sk-ed25519"` (requires User Presence `flags & 0x01 != 0`)
/// - `sk-ecdsa-sha2-nistp256@openssh.com` -> `"sk-ecdsa-p256"` (requires User Presence `flags & 0x01 != 0`)
pub fn verify_ssh_signature_blob(
    pubkey_blob: &[u8],
    sig_blob: &[u8],
    challenge: &[u8],
) -> Result<String> {
    let mut pk_cur = pubkey_blob;
    let key_type = read_ssh_string(&mut pk_cur).context("read pubkey_blob key type")?;

    let mut sig_cur = sig_blob;
    let sig_alg = read_ssh_string(&mut sig_cur).context("read sig_blob algorithm")?;
    let sig_data = read_ssh_string(&mut sig_cur).context("read sig_blob data")?;

    match key_type {
        SSH_ED25519_KEYTYPE => {
            let pk_bytes = read_ssh_string(&mut pk_cur).context("read Ed25519 pubkey bytes")?;
            if !pk_cur.is_empty() || !sig_cur.is_empty() {
                bail!("unexpected trailing bytes in ssh-ed25519 key or signature blob");
            }
            if sig_alg != SSH_ED25519_KEYTYPE {
                bail!(
                    "signature algorithm '{}' does not match key type 'ssh-ed25519'",
                    String::from_utf8_lossy(sig_alg)
                );
            }
            if pk_bytes.len() != 32 || sig_data.len() != 64 {
                bail!("invalid ssh-ed25519 key or signature length");
            }
            UnparsedPublicKey::new(&ED25519, pk_bytes)
                .verify(challenge, sig_data)
                .map_err(|_| anyhow!("ssh-ed25519 signature verification failed"))?;
            Ok("ed25519".to_owned())
        }
        SSH_ECDSA_P256_KEYTYPE => {
            let curve = read_ssh_string(&mut pk_cur).context("read ECDSA P-256 curve name")?;
            let q = read_ssh_string(&mut pk_cur).context("read ECDSA P-256 point")?;
            if !pk_cur.is_empty() || !sig_cur.is_empty() {
                bail!("unexpected trailing bytes in ecdsa-sha2-nistp256 key or signature blob");
            }
            if curve != b"nistp256" || sig_alg != SSH_ECDSA_P256_KEYTYPE {
                bail!("invalid ECDSA P-256 curve or signature algorithm");
            }
            let fixed_sig = ssh_ecdsa_mpints_to_fixed(sig_data, 32)?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, q)
                .verify(challenge, &fixed_sig)
                .map_err(|_| anyhow!("ecdsa-sha2-nistp256 signature verification failed"))?;
            Ok("ecdsa-p256".to_owned())
        }
        SSH_ECDSA_P384_KEYTYPE => {
            let curve = read_ssh_string(&mut pk_cur).context("read ECDSA P-384 curve name")?;
            let q = read_ssh_string(&mut pk_cur).context("read ECDSA P-384 point")?;
            if !pk_cur.is_empty() || !sig_cur.is_empty() {
                bail!("unexpected trailing bytes in ecdsa-sha2-nistp384 key or signature blob");
            }
            if curve != b"nistp384" || sig_alg != SSH_ECDSA_P384_KEYTYPE {
                bail!("invalid ECDSA P-384 curve or signature algorithm");
            }
            let fixed_sig = ssh_ecdsa_mpints_to_fixed(sig_data, 48)?;
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, q)
                .verify(challenge, &fixed_sig)
                .map_err(|_| anyhow!("ecdsa-sha2-nistp384 signature verification failed"))?;
            Ok("ecdsa-p384".to_owned())
        }
        SSH_RSA_KEYTYPE => {
            let e_mpint = read_ssh_string(&mut pk_cur).context("read RSA public exponent e")?;
            let n_mpint = read_ssh_string(&mut pk_cur).context("read RSA modulus n")?;
            if !pk_cur.is_empty() || !sig_cur.is_empty() {
                bail!("unexpected trailing bytes in ssh-rsa key or signature blob");
            }
            let der_pubkey = build_rsa_pkcs1_der_pubkey(n_mpint, e_mpint)?;

            match sig_alg {
                b"rsa-sha2-256" => {
                    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der_pubkey)
                        .verify(challenge, sig_data)
                        .map_err(|_| anyhow!("rsa-sha2-256 signature verification failed"))?;
                    Ok("rsa-sha2-256".to_owned())
                }
                b"rsa-sha2-512" => {
                    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA512, &der_pubkey)
                        .verify(challenge, sig_data)
                        .map_err(|_| anyhow!("rsa-sha2-512 signature verification failed"))?;
                    Ok("rsa-sha2-512".to_owned())
                }
                b"ssh-rsa" => {
                    bail!(
                        "legacy SHA-1 ssh-rsa signatures are rejected; use rsa-sha2-256 or rsa-sha2-512"
                    );
                }
                other => bail!(
                    "unsupported RSA signature algorithm '{}'",
                    String::from_utf8_lossy(other)
                ),
            }
        }
        SSH_SK_ED25519_KEYTYPE => {
            let pk_bytes = read_ssh_string(&mut pk_cur).context("read SK Ed25519 pubkey")?;
            let application =
                read_ssh_string(&mut pk_cur).context("read SK Ed25519 application")?;
            if !pk_cur.is_empty() {
                bail!("unexpected trailing bytes in sk-ssh-ed25519@openssh.com pubkey blob");
            }
            if sig_alg != SSH_SK_ED25519_KEYTYPE {
                bail!(
                    "signature algorithm '{}' does not match 'sk-ssh-ed25519@openssh.com'",
                    String::from_utf8_lossy(sig_alg)
                );
            }
            if pk_bytes.len() != 32 || sig_data.len() != 64 {
                bail!("invalid sk-ssh-ed25519@openssh.com key or signature length");
            }
            let flags = read_ssh_u8(&mut sig_cur).context("read SK flags")?;
            let counter = read_ssh_u32(&mut sig_cur).context("read SK counter")?;
            if !sig_cur.is_empty() {
                bail!("unexpected trailing bytes in sk-ssh-ed25519@openssh.com signature blob");
            }
            if flags & FIDO2_FLAG_USER_PRESENCE == 0 {
                bail!("FIDO2 User Presence (UP) flag is not set in sk-ssh-ed25519 signature");
            }
            let webauthn_msg = build_sk_webauthn_message(application, flags, counter, challenge);
            UnparsedPublicKey::new(&ED25519, pk_bytes)
                .verify(&webauthn_msg, sig_data)
                .map_err(|_| anyhow!("sk-ssh-ed25519@openssh.com signature verification failed"))?;
            Ok("sk-ed25519".to_owned())
        }
        SSH_SK_ECDSA_P256_KEYTYPE => {
            let curve = read_ssh_string(&mut pk_cur).context("read SK ECDSA curve")?;
            let q = read_ssh_string(&mut pk_cur).context("read SK ECDSA point")?;
            let application = read_ssh_string(&mut pk_cur).context("read SK ECDSA application")?;
            if !pk_cur.is_empty() {
                bail!("unexpected trailing bytes in sk-ecdsa-sha2-nistp256@openssh.com pubkey blob");
            }
            if curve != b"nistp256" || sig_alg != SSH_SK_ECDSA_P256_KEYTYPE {
                bail!("invalid sk-ecdsa-sha2-nistp256@openssh.com curve or signature algorithm");
            }
            let flags = read_ssh_u8(&mut sig_cur).context("read SK flags")?;
            let counter = read_ssh_u32(&mut sig_cur).context("read SK counter")?;
            if !sig_cur.is_empty() {
                bail!(
                    "unexpected trailing bytes in sk-ecdsa-sha2-nistp256@openssh.com signature blob"
                );
            }
            if flags & FIDO2_FLAG_USER_PRESENCE == 0 {
                bail!(
                    "FIDO2 User Presence (UP) flag is not set in sk-ecdsa-sha2-nistp256 signature"
                );
            }
            let fixed_sig = ssh_ecdsa_mpints_to_fixed(sig_data, 32)?;
            let webauthn_msg = build_sk_webauthn_message(application, flags, counter, challenge);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, q)
                .verify(&webauthn_msg, &fixed_sig)
                .map_err(|_| {
                    anyhow!("sk-ecdsa-sha2-nistp256@openssh.com signature verification failed")
                })?;
            Ok("sk-ecdsa-p256".to_owned())
        }
        other => bail!(
            "unsupported SSH key type '{}'",
            String::from_utf8_lossy(other)
        ),
    }
}

fn build_sk_webauthn_message(
    application: &[u8],
    flags: u8,
    counter: u32,
    challenge: &[u8],
) -> [u8; 69] {
    let app_hash = digest::digest(&SHA256, application);
    let msg_hash = digest::digest(&SHA256, challenge);
    let mut out = [0u8; 69];
    out[0..32].copy_from_slice(app_hash.as_ref());
    out[32] = flags;
    out[33..37].copy_from_slice(&counter.to_be_bytes());
    out[37..69].copy_from_slice(msg_hash.as_ref());
    out
}

fn ssh_ecdsa_mpints_to_fixed(mut sig_data: &[u8], coord_len: usize) -> Result<Vec<u8>> {
    let r = read_ssh_string(&mut sig_data).context("read ECDSA mpint r")?;
    let s = read_ssh_string(&mut sig_data).context("read ECDSA mpint s")?;
    if !sig_data.is_empty() {
        bail!("unexpected trailing bytes in ECDSA signature mpint pair");
    }
    let mut out = vec![0u8; coord_len * 2];
    mpint_to_fixed_be(r, &mut out[..coord_len])?;
    mpint_to_fixed_be(s, &mut out[coord_len..])?;
    Ok(out)
}

fn mpint_to_fixed_be(mpint: &[u8], dest: &mut [u8]) -> Result<()> {
    if mpint.is_empty() {
        bail!("ECDSA signature component mpint is zero/empty");
    }
    if mpint[0] & 0x80 != 0 {
        bail!("negative SSH mpint is invalid for unsigned cryptographic integer");
    }
    let trimmed = strip_leading_zeros(mpint);
    if trimmed.is_empty() {
        bail!("ECDSA signature component is zero");
    }
    if trimmed.len() > dest.len() {
        bail!(
            "SSH mpint length {} exceeds curve coordinate size {}",
            trimmed.len(),
            dest.len()
        );
    }
    let offset = dest.len() - trimmed.len();
    dest[..offset].fill(0);
    dest[offset..].copy_from_slice(trimmed);
    Ok(())
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len());
    &bytes[first_nz..]
}

fn build_rsa_pkcs1_der_pubkey(n_mpint: &[u8], e_mpint: &[u8]) -> Result<Vec<u8>> {
    let n_pos = positive_mpint_bytes(n_mpint).context("RSA modulus n")?;
    let e_pos = positive_mpint_bytes(e_mpint).context("RSA exponent e")?;

    let mut body = Vec::with_capacity(n_pos.len() + e_pos.len() + 16);
    encode_der_positive_integer(&mut body, n_pos);
    encode_der_positive_integer(&mut body, e_pos);

    let mut der = Vec::with_capacity(body.len() + 8);
    der.push(0x30); // ASN.1 SEQUENCE
    encode_der_length(&mut der, body.len());
    der.extend_from_slice(&body);
    Ok(der)
}

fn positive_mpint_bytes(mpint: &[u8]) -> Result<&[u8]> {
    if mpint.is_empty() {
        bail!("empty SSH mpint");
    }
    if mpint[0] & 0x80 != 0 {
        bail!("negative SSH mpint");
    }
    let trimmed = strip_leading_zeros(mpint);
    if trimmed.is_empty() {
        bail!("zero SSH mpint");
    }
    Ok(trimmed)
}

fn encode_der_positive_integer(out: &mut Vec<u8>, unsigned_be: &[u8]) {
    let needs_pad = unsigned_be.first().is_some_and(|&b| b & 0x80 != 0);
    let len = unsigned_be.len() + usize::from(needs_pad);
    out.push(0x02); // ASN.1 INTEGER
    encode_der_length(out, len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(unsigned_be);
}

fn encode_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

/// Parsed OpenSSH user certificate (`ssh-ed25519-cert-v01@openssh.com` or
/// `ecdsa-sha2-nistp256-cert-v01@openssh.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshCert {
    pub cert_key_type: String,
    pub inner_pubkey_blob: Vec<u8>,
    pub serial: u64,
    pub cert_type: u32,
    pub key_id: String,
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub force_command: Option<String>,
    pub source_address: Option<String>,
    pub extensions: Vec<String>,
    pub ca_pubkey_blob: Vec<u8>,
    pub ca_signature_blob: Vec<u8>,
    /// Byte offset inside the original `cert_blob` covering everything signed by the CA.
    pub signed_bytes_len: usize,
}

/// Specification for minting an OpenSSH `ssh-ed25519-cert-v01@openssh.com` user certificate.
#[derive(Debug, Clone)]
pub struct UserCertSpec {
    pub key_id: String,
    pub serial: u64,
    pub cert_type: u32,
    pub valid_principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub force_command: Option<String>,
    pub source_address: Option<String>,
    /// Additional critical options `(name, raw_data)` for testing fail-closed unknown options.
    pub extra_critical_options: Vec<(String, Vec<u8>)>,
    /// OpenSSH extensions (default: standard `permit-*` set).
    pub extensions: Vec<String>,
}

impl UserCertSpec {
    /// Creates a standard user certificate specification with default OpenSSH `permit-*` extensions.
    pub fn new(
        key_id: impl Into<String>,
        valid_principals: Vec<String>,
        valid_after: u64,
        valid_before: u64,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            serial: 1,
            cert_type: SSH_CERT_TYPE_USER,
            valid_principals,
            valid_after,
            valid_before,
            force_command: None,
            source_address: None,
            extra_critical_options: Vec::new(),
            extensions: vec![
                "permit-X11-forwarding".to_owned(),
                "permit-agent-forwarding".to_owned(),
                "permit-port-forwarding".to_owned(),
                "permit-pty".to_owned(),
                "permit-user-rc".to_owned(),
            ],
        }
    }
}

/// Mints a valid wire-encoded OpenSSH `ssh-ed25519-cert-v01@openssh.com` certificate
/// signed by an Ed25519 CA seed (`ca_seed_32`).
pub fn build_ed25519_user_cert(
    user_pub_32: &[u8; 32],
    ca_seed_32: &[u8; 32],
    spec: &UserCertSpec,
) -> Result<Vec<u8>> {
    let ca_kp = Ed25519KeyPair::from_seed_unchecked(ca_seed_32)
        .map_err(|_| anyhow!("invalid CA Ed25519 seed"))?;
    let mut ca_pub_blob = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + 32);
    write_ssh_string(&mut ca_pub_blob, SSH_ED25519_KEYTYPE);
    write_ssh_string(&mut ca_pub_blob, ca_kp.public_key().as_ref());

    let mut nonce = [0u8; 32];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| anyhow!("CSPRNG failed"))?;

    let mut cert = Vec::with_capacity(512);
    write_ssh_string(&mut cert, SSH_ED25519_CERT_KEYTYPE);
    write_ssh_string(&mut cert, &nonce);
    write_ssh_string(&mut cert, user_pub_32);
    cert.extend_from_slice(&spec.serial.to_be_bytes());
    cert.extend_from_slice(&spec.cert_type.to_be_bytes());
    write_ssh_string(&mut cert, spec.key_id.as_bytes());

    let mut principals_buf = Vec::new();
    for p in &spec.valid_principals {
        write_ssh_string(&mut principals_buf, p.as_bytes());
    }
    write_ssh_string(&mut cert, &principals_buf);

    cert.extend_from_slice(&spec.valid_after.to_be_bytes());
    cert.extend_from_slice(&spec.valid_before.to_be_bytes());

    let mut crit_entries: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(ref cmd) = spec.force_command {
        let mut val = Vec::new();
        write_ssh_string(&mut val, cmd.as_bytes());
        crit_entries.push(("force-command".to_owned(), val));
    }
    if let Some(ref src) = spec.source_address {
        let mut val = Vec::new();
        write_ssh_string(&mut val, src.as_bytes());
        crit_entries.push(("source-address".to_owned(), val));
    }
    for (k, v) in &spec.extra_critical_options {
        crit_entries.push((k.clone(), v.clone()));
    }
    crit_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut crit_buf = Vec::new();
    for (name, data) in &crit_entries {
        write_ssh_string(&mut crit_buf, name.as_bytes());
        write_ssh_string(&mut crit_buf, data);
    }
    write_ssh_string(&mut cert, &crit_buf);

    let mut exts = spec.extensions.clone();
    exts.sort();
    exts.dedup();
    let mut ext_buf = Vec::new();
    for ext in &exts {
        write_ssh_string(&mut ext_buf, ext.as_bytes());
        write_ssh_string(&mut ext_buf, &[]);
    }
    write_ssh_string(&mut cert, &ext_buf);

    // reserved
    write_ssh_string(&mut cert, &[]);
    // signature_key (CA pubkey blob)
    write_ssh_string(&mut cert, &ca_pub_blob);

    // CA signature over all preceding certificate bytes.
    let ca_sig_raw = ca_kp.sign(&cert);
    let mut ca_sig_blob = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + 64);
    write_ssh_string(&mut ca_sig_blob, SSH_ED25519_KEYTYPE);
    write_ssh_string(&mut ca_sig_blob, ca_sig_raw.as_ref());
    write_ssh_string(&mut cert, &ca_sig_blob);

    Ok(cert)
}

/// Parses an OpenSSH user certificate wire blob (`ssh-ed25519-cert-v01@openssh.com` or
/// `ecdsa-sha2-nistp256-cert-v01@openssh.com`).
///
/// Fails closed on any unknown critical option per OpenSSH `PROTOCOL.certkeys`.
pub fn parse_ssh_user_cert(cert_blob: &[u8]) -> Result<ParsedSshCert> {
    let mut cur = cert_blob;
    let key_type_bytes = read_ssh_string(&mut cur).context("read cert key type")?;
    let _nonce = read_ssh_string(&mut cur).context("read cert nonce")?;

    let (cert_key_type, inner_pubkey_blob) = match key_type_bytes {
        SSH_ED25519_CERT_KEYTYPE => {
            let pk = read_ssh_string(&mut cur).context("read cert Ed25519 pubkey")?;
            if pk.len() != 32 {
                bail!("invalid cert Ed25519 pubkey length {}", pk.len());
            }
            let mut inner = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + 32);
            write_ssh_string(&mut inner, SSH_ED25519_KEYTYPE);
            write_ssh_string(&mut inner, pk);
            ("ssh-ed25519-cert-v01@openssh.com".to_owned(), inner)
        }
        SSH_ECDSA_P256_CERT_KEYTYPE => {
            let curve = read_ssh_string(&mut cur).context("read cert ECDSA curve")?;
            if curve != b"nistp256" {
                bail!("invalid ECDSA cert curve '{}'", String::from_utf8_lossy(curve));
            }
            let q = read_ssh_string(&mut cur).context("read cert ECDSA point")?;
            let mut inner = Vec::with_capacity(
                4 + SSH_ECDSA_P256_KEYTYPE.len() + 4 + curve.len() + 4 + q.len(),
            );
            write_ssh_string(&mut inner, SSH_ECDSA_P256_KEYTYPE);
            write_ssh_string(&mut inner, curve);
            write_ssh_string(&mut inner, q);
            (
                "ecdsa-sha2-nistp256-cert-v01@openssh.com".to_owned(),
                inner,
            )
        }
        other => bail!(
            "unsupported OpenSSH certificate type '{}'",
            String::from_utf8_lossy(other)
        ),
    };

    let serial = read_ssh_u64(&mut cur).context("read cert serial")?;
    let cert_type = read_ssh_u32(&mut cur).context("read cert type")?;
    let key_id_bytes = read_ssh_string(&mut cur).context("read cert key_id")?;
    let key_id = String::from_utf8(key_id_bytes.to_vec()).context("invalid UTF-8 cert key_id")?;

    let mut principals_cur = read_ssh_string(&mut cur).context("read cert valid_principals")?;
    let mut valid_principals = Vec::new();
    while !principals_cur.is_empty() {
        let p = read_ssh_string(&mut principals_cur).context("read cert principal")?;
        valid_principals.push(
            String::from_utf8(p.to_vec()).context("invalid UTF-8 in cert valid_principals")?,
        );
    }

    let valid_after = read_ssh_u64(&mut cur).context("read cert valid_after")?;
    let valid_before = read_ssh_u64(&mut cur).context("read cert valid_before")?;

    let mut crit_cur = read_ssh_string(&mut cur).context("read cert critical_options")?;
    let mut force_command: Option<String> = None;
    let mut source_address: Option<String> = None;
    while !crit_cur.is_empty() {
        let opt_name = read_ssh_string(&mut crit_cur).context("read critical option name")?;
        let mut opt_data = read_ssh_string(&mut crit_cur).context("read critical option data")?;
        match opt_name {
            b"force-command" => {
                let cmd_bytes =
                    read_ssh_string(&mut opt_data).context("read force-command value")?;
                if !opt_data.is_empty() {
                    bail!("trailing bytes in force-command critical option");
                }
                let cmd = String::from_utf8(cmd_bytes.to_vec())
                    .context("invalid UTF-8 in force-command")?;
                force_command = Some(cmd);
            }
            b"source-address" => {
                let addr_bytes =
                    read_ssh_string(&mut opt_data).context("read source-address value")?;
                if !opt_data.is_empty() {
                    bail!("trailing bytes in source-address critical option");
                }
                let addr = String::from_utf8(addr_bytes.to_vec())
                    .context("invalid UTF-8 in source-address")?;
                source_address = Some(addr);
            }
            unknown => {
                bail!(
                    "rejecting OpenSSH certificate with unknown critical option '{}' (fail-closed)",
                    String::from_utf8_lossy(unknown)
                );
            }
        }
    }

    let mut ext_cur = read_ssh_string(&mut cur).context("read cert extensions")?;
    let mut extensions = Vec::new();
    while !ext_cur.is_empty() {
        let ext_name = read_ssh_string(&mut ext_cur).context("read extension name")?;
        let _ext_data = read_ssh_string(&mut ext_cur).context("read extension data")?;
        extensions.push(String::from_utf8_lossy(ext_name).into_owned());
    }

    let _reserved = read_ssh_string(&mut cur).context("read cert reserved")?;
    let ca_pubkey_blob = read_ssh_string(&mut cur)
        .context("read cert signature_key")?
        .to_vec();

    // Everything before the trailing signature field is signed by the CA.
    let signed_bytes_len = cert_blob.len() - cur.len();
    let ca_signature_blob = read_ssh_string(&mut cur)
        .context("read cert CA signature")?
        .to_vec();

    if !cur.is_empty() {
        bail!("unexpected trailing bytes in OpenSSH certificate");
    }

    Ok(ParsedSshCert {
        cert_key_type,
        inner_pubkey_blob,
        serial,
        cert_type,
        key_id,
        valid_principals,
        valid_after,
        valid_before,
        force_command,
        source_address,
        extensions,
        ca_pubkey_blob,
        ca_signature_blob,
        signed_bytes_len,
    })
}

/// Verifies an OpenSSH user certificate and its accompanying user session signature against
/// trusted `cert-authority` entries from `authorized_keys`, enforcing validity window,
/// principal match, critical options (`force-command`, `source-address`), and CA options.
pub fn verify_ssh_user_cert(
    cert_blob: &[u8],
    user_sig_blob: &[u8],
    challenge: &[u8],
    trusted_cas: &[&AuthorizedKeyEntry],
    target_user: Option<&str>,
    peer_ip: Option<IpAddr>,
    now_unix: u64,
) -> Result<(ParsedSshCert, PeerAuthPolicy)> {
    let cert = parse_ssh_user_cert(cert_blob)?;

    if cert.cert_type != SSH_CERT_TYPE_USER {
        bail!(
            "OpenSSH certificate type {} is not a user certificate (expected {})",
            cert.cert_type,
            SSH_CERT_TYPE_USER
        );
    }
    if now_unix < cert.valid_after || now_unix >= cert.valid_before {
        bail!(
            "OpenSSH user certificate '{}' is outside its validity window ({}..{}) at {}",
            cert.key_id,
            cert.valid_after,
            cert.valid_before,
            now_unix
        );
    }

    // Find matching trusted cert-authority entry (constant-time blob comparison).
    let matching_ca = trusted_cas.iter().copied().find(|entry| {
        entry.options.cert_authority
            && constant_time::verify_slices_are_equal(&entry.key_blob, &cert.ca_pubkey_blob).is_ok()
    });
    let Some(ca_entry) = matching_ca else {
        bail!("OpenSSH certificate CA key is not a trusted cert-authority");
    };

    // Enforce CA entry expiry and from= constraints.
    if let Some(exp) = ca_entry.options.expiry_time_unix
        && now_unix >= exp
    {
        bail!("trusted cert-authority entry in authorized_keys has expired");
    }
    if let Some(ref pats) = ca_entry.options.from_patterns
        && !matches_from_patterns(pats, peer_ip)
    {
        bail!("peer IP does not match cert-authority from= restriction");
    }

    // Enforce certificate source-address critical option.
    if let Some(ref src_addrs) = cert.source_address {
        let patterns: Vec<String> = src_addrs
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if patterns.is_empty() || !matches_from_patterns(&patterns, peer_ip) {
            bail!("peer IP does not match certificate source-address critical option");
        }
    }

    // Enforce principal matching.
    if let Some(ref ca_principals) = ca_entry.options.principals {
        let user = target_user.ok_or_else(|| {
            anyhow!("cert-authority principals= requires an explicit target username")
        })?;
        if !ca_principals.iter().any(|p| p == user) {
            bail!("target user '{user}' is not allowed by cert-authority principals=");
        }
    }
    if !cert.valid_principals.is_empty() {
        let user = target_user.ok_or_else(|| {
            anyhow!("certificate specifies valid_principals but no target username was provided")
        })?;
        if !cert.valid_principals.iter().any(|p| p == user) {
            bail!(
                "target user '{user}' is not in certificate valid_principals ({:?})",
                cert.valid_principals
            );
        }
    }

    // Cryptographically verify CA signature over certificate body.
    verify_ssh_signature_blob(
        &cert.ca_pubkey_blob,
        &cert.ca_signature_blob,
        &cert_blob[..cert.signed_bytes_len],
    )
    .context("verify OpenSSH certificate CA signature")?;

    // Cryptographically verify holder's session signature with inner public key.
    let inner_method = verify_ssh_signature_blob(&cert.inner_pubkey_blob, user_sig_blob, challenge)
        .context("verify OpenSSH certificate holder session signature")?;

    // Combine CA entry policy with certificate extensions and critical options.
    // Extensions are opt-in per OpenSSH spec (permit-pty, permit-port-forwarding, permit-agent-forwarding).
    let cert_permits_pty = cert.extensions.iter().any(|e| e == "permit-pty");
    let cert_permits_port_fwd = cert.extensions.iter().any(|e| e == "permit-port-forwarding");
    let cert_permits_agent_fwd = cert
        .extensions
        .iter()
        .any(|e| e == "permit-agent-forwarding");

    let forced_command = ca_entry
        .options
        .forced_command
        .clone()
        .or_else(|| cert.force_command.clone());

    let policy = PeerAuthPolicy {
        authenticated_user: target_user.map(ToOwned::to_owned),
        forced_command,
        allow_pty: ca_entry.options.allow_pty && cert_permits_pty,
        allow_port_forwarding: ca_entry.options.allow_port_forwarding && cert_permits_port_fwd,
        allow_agent_forwarding: ca_entry.options.allow_agent_forwarding && cert_permits_agent_fwd,
        key_comment: cert.key_id.clone(),
        auth_method: format!("cert-{inner_method}"),
    };

    Ok((cert, policy))
}

/// Effective authorization policy resolved for an authenticated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    pub authenticated_user: Option<String>,
    pub forced_command: Option<String>,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub key_comment: String,
    pub auth_method: String,
}

impl Default for PeerAuthPolicy {
    fn default() -> Self {
        Self {
            authenticated_user: None,
            forced_command: None,
            allow_pty: true,
            allow_port_forwarding: true,
            allow_agent_forwarding: true,
            key_comment: String::new(),
            auth_method: String::new(),
        }
    }
}

/// Parsed OpenSSH `authorized_keys` option flags and constraints for a single key line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyOptions {
    pub cert_authority: bool,
    pub restrict: bool,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub allow_x11_forwarding: bool,
    pub allow_user_rc: bool,
    pub forced_command: Option<String>,
    pub from_patterns: Option<Vec<String>>,
    pub expiry_time_unix: Option<u64>,
    pub principals: Option<Vec<String>>,
}

impl Default for AuthorizedKeyOptions {
    fn default() -> Self {
        Self {
            cert_authority: false,
            restrict: false,
            allow_pty: true,
            allow_port_forwarding: true,
            allow_agent_forwarding: true,
            allow_x11_forwarding: true,
            allow_user_rc: true,
            forced_command: None,
            from_patterns: None,
            expiry_time_unix: None,
            principals: None,
        }
    }
}

/// A parsed entry from an OpenSSH `authorized_keys` file, including its full options policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKeyEntry {
    pub options: AuthorizedKeyOptions,
    pub key_type: String,
    pub key_blob: Vec<u8>,
    pub comment: String,
}

const SUPPORTED_AUTHORIZED_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

fn is_supported_authorized_key_type(tok: &str) -> bool {
    SUPPORTED_AUTHORIZED_KEY_TYPES.contains(&tok)
}

/// Parses all valid entries from OpenSSH `authorized_keys` text, including full option support.
///
/// Fails closed on any unknown option, malformed option syntax, invalid expiry timestamp,
/// unsupported key type, or corrupted key blob (skipping that line rather than dropping restrictions).
pub fn parse_authorized_keys_entries(content: &str) -> Vec<AuthorizedKeyEntry> {
    content
        .lines()
        .filter_map(parse_authorized_keys_entry_line)
        .collect()
}

/// Reads an OpenSSH `authorized_keys` file and parses all valid entries with full options.
pub fn load_authorized_keys_entries(path: &Path) -> Result<Vec<AuthorizedKeyEntry>> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("read authorized_keys file {}", path.display()))?;
    Ok(parse_authorized_keys_entries(&content))
}

fn parse_authorized_keys_entry_line(line: &str) -> Option<AuthorizedKeyEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    // Check whether the line starts directly with a supported key type or with an options field.
    let first_ws = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let first_tok = &trimmed[..first_ws];

    let (options, rest) = if is_supported_authorized_key_type(first_tok) {
        (AuthorizedKeyOptions::default(), trimmed)
    } else {
        let (opt_str, after_opts) = split_options_field(trimmed)?;
        let opts = parse_options_list(opt_str)?;
        (opts, after_opts.trim_start())
    };

    let mut parts = rest.splitn(3, |c: char| c.is_ascii_whitespace());
    let key_type = parts.next()?.trim();
    if !is_supported_authorized_key_type(key_type) {
        return None;
    }
    let after_key_type = rest[key_type.len()..].trim_start();
    let b64_end = after_key_type
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(after_key_type.len());
    let b64_token = &after_key_type[..b64_end];
    if b64_token.is_empty() {
        return None;
    }
    let comment = after_key_type[b64_end..].trim().to_owned();

    let key_blob = decode_base64_flex(b64_token)?;
    validate_authorized_key_blob(key_type, &key_blob).ok()?;

    Some(AuthorizedKeyEntry {
        options,
        key_type: key_type.to_owned(),
        key_blob,
        comment,
    })
}

/// Splits the leading options field from the rest of an `authorized_keys` line,
/// respecting double-quoted values (`"..."`) and escaped quotes (`\"`).
fn split_options_field(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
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
        } else if b.is_ascii_whitespace() {
            return Some((&line[..idx], &line[idx..]));
        }
    }
    None
}

fn parse_options_list(opts_str: &str) -> Option<AuthorizedKeyOptions> {
    let mut cert_authority = false;
    let mut has_restrict = false;
    let mut explicit_pty = false;
    let mut explicit_no_pty = false;
    let mut explicit_port_fwd = false;
    let mut explicit_no_port_fwd = false;
    let mut explicit_agent_fwd = false;
    let mut explicit_no_agent_fwd = false;
    let mut explicit_x11_fwd = false;
    let mut explicit_no_x11_fwd = false;
    let mut explicit_user_rc = false;
    let mut explicit_no_user_rc = false;
    let mut forced_command: Option<String> = None;
    let mut from_patterns: Option<Vec<String>> = None;
    let mut expiry_time_unix: Option<u64> = None;
    let mut principals: Option<Vec<String>> = None;

    let bytes = opts_str.as_bytes();
    let mut i = 0usize;
    if bytes.is_empty() {
        return None;
    }

    while i < bytes.len() {
        // Parse option name up to `,` or `=`.
        let name_start = i;
        while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'=' {
            if bytes[i] == b'"' {
                return None;
            }
            i += 1;
        }
        let name = &opts_str[name_start..i];
        if name.is_empty() {
            return None;
        }
        let name_lower = name.to_ascii_lowercase();

        if i < bytes.len() && bytes[i] == b'=' {
            i += 1; // consume '='
            if i >= bytes.len() || bytes[i] != b'"' {
                return None;
            }
            i += 1; // consume opening '"'
            let mut val = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        return None;
                    }
                    let next_ch = opts_str[i..].chars().next()?;
                    val.push(next_ch);
                    i += next_ch.len_utf8();
                } else if b == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = opts_str[i..].chars().next()?;
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return None;
            }

            match name_lower.as_str() {
                "command" => {
                    if forced_command.is_some() {
                        return None;
                    }
                    forced_command = Some(val);
                }
                "from" => {
                    let pats: Vec<String> = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if pats.is_empty() {
                        return None;
                    }
                    from_patterns = Some(pats);
                }
                "expiry-time" => {
                    let ts = parse_expiry_time_utc(&val).ok()?;
                    expiry_time_unix = Some(ts);
                }
                "principals" => {
                    let list: Vec<String> = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if list.is_empty() {
                        return None;
                    }
                    principals = Some(list);
                }
                // Unknown valued option -> FAIL CLOSED.
                _ => {
                    tracing::debug!(
                        option = name,
                        "rejecting authorized_keys entry with unknown option (fail-closed)"
                    );
                    return None;
                }
            }
        } else {
            match name_lower.as_str() {
                "cert-authority" => cert_authority = true,
                "restrict" => has_restrict = true,
                "pty" => explicit_pty = true,
                "no-pty" => explicit_no_pty = true,
                "port-forwarding" => explicit_port_fwd = true,
                "no-port-forwarding" => explicit_no_port_fwd = true,
                "agent-forwarding" => explicit_agent_fwd = true,
                "no-agent-forwarding" => explicit_no_agent_fwd = true,
                "x11-forwarding" => explicit_x11_fwd = true,
                "no-x11-forwarding" => explicit_no_x11_fwd = true,
                "user-rc" => explicit_user_rc = true,
                "no-user-rc" => explicit_no_user_rc = true,
                // Unknown flag option -> FAIL CLOSED.
                _ => {
                    tracing::debug!(
                        option = name,
                        "rejecting authorized_keys entry with unknown option (fail-closed)"
                    );
                    return None;
                }
            }
        }

        if i < bytes.len() {
            if bytes[i] != b',' {
                return None;
            }
            i += 1;
            if i == bytes.len() {
                // Trailing comma with no following option.
                return None;
            }
        }
    }

    Some(AuthorizedKeyOptions {
        cert_authority,
        restrict: has_restrict,
        allow_pty: !explicit_no_pty && (!has_restrict || explicit_pty),
        allow_port_forwarding: !explicit_no_port_fwd && (!has_restrict || explicit_port_fwd),
        allow_agent_forwarding: !explicit_no_agent_fwd && (!has_restrict || explicit_agent_fwd),
        allow_x11_forwarding: !explicit_no_x11_fwd && (!has_restrict || explicit_x11_fwd),
        allow_user_rc: !explicit_no_user_rc && (!has_restrict || explicit_user_rc),
        forced_command,
        from_patterns,
        expiry_time_unix,
        principals,
    })
}

fn validate_authorized_key_blob(expected_key_type: &str, blob: &[u8]) -> Result<()> {
    let mut cur = blob;
    let wire_type = read_ssh_string(&mut cur).context("read wire key type")?;
    if wire_type != expected_key_type.as_bytes() {
        bail!("authorized_keys key type mismatch");
    }
    match wire_type {
        SSH_ED25519_KEYTYPE => {
            let pk = read_ssh_string(&mut cur)?;
            if pk.len() != 32 || !cur.is_empty() {
                bail!("invalid ssh-ed25519 blob");
            }
        }
        SSH_ECDSA_P256_KEYTYPE => {
            let curve = read_ssh_string(&mut cur)?;
            let q = read_ssh_string(&mut cur)?;
            if curve != b"nistp256" || q.len() != 65 || q[0] != 0x04 || !cur.is_empty() {
                bail!("invalid ecdsa-sha2-nistp256 blob");
            }
        }
        SSH_ECDSA_P384_KEYTYPE => {
            let curve = read_ssh_string(&mut cur)?;
            let q = read_ssh_string(&mut cur)?;
            if curve != b"nistp384" || q.len() != 97 || q[0] != 0x04 || !cur.is_empty() {
                bail!("invalid ecdsa-sha2-nistp384 blob");
            }
        }
        SSH_RSA_KEYTYPE => {
            let e = read_ssh_string(&mut cur)?;
            let n = read_ssh_string(&mut cur)?;
            let _ = build_rsa_pkcs1_der_pubkey(n, e)?;
            if !cur.is_empty() {
                bail!("invalid ssh-rsa blob");
            }
        }
        SSH_SK_ED25519_KEYTYPE => {
            let pk = read_ssh_string(&mut cur)?;
            let app = read_ssh_string(&mut cur)?;
            if pk.len() != 32 || app.is_empty() || !cur.is_empty() {
                bail!("invalid sk-ssh-ed25519@openssh.com blob");
            }
        }
        SSH_SK_ECDSA_P256_KEYTYPE => {
            let curve = read_ssh_string(&mut cur)?;
            let q = read_ssh_string(&mut cur)?;
            let app = read_ssh_string(&mut cur)?;
            if curve != b"nistp256"
                || q.len() != 65
                || q[0] != 0x04
                || app.is_empty()
                || !cur.is_empty()
            {
                bail!("invalid sk-ecdsa-sha2-nistp256@openssh.com blob");
            }
        }
        _ => bail!("unsupported key type"),
    }
    Ok(())
}

/// Parses an OpenSSH `expiry-time` specification (`YYYYMMDD[HHMM[SS]][Z]`) as a UTC Unix timestamp.
pub fn parse_expiry_time_utc(spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    let digits = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid expiry-time '{spec}': non-digit characters");
    }
    let (year, month, day, hour, minute, second) = match digits.len() {
        8 => (
            digits[0..4].parse::<i64>()?,
            digits[4..6].parse::<u32>()?,
            digits[6..8].parse::<u32>()?,
            0u32,
            0u32,
            0u32,
        ),
        12 => (
            digits[0..4].parse::<i64>()?,
            digits[4..6].parse::<u32>()?,
            digits[6..8].parse::<u32>()?,
            digits[8..10].parse::<u32>()?,
            digits[10..12].parse::<u32>()?,
            0u32,
        ),
        14 => (
            digits[0..4].parse::<i64>()?,
            digits[4..6].parse::<u32>()?,
            digits[6..8].parse::<u32>()?,
            digits[8..10].parse::<u32>()?,
            digits[10..12].parse::<u32>()?,
            digits[12..14].parse::<u32>()?,
        ),
        _ => bail!(
            "invalid expiry-time '{spec}': expected YYYYMMDD, YYYYMMDDHHMM, or YYYYMMDDHHMMSS (optional trailing Z)"
        ),
    };

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        bail!("out-of-range expiry-time '{spec}'");
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        bail!("invalid calendar day in expiry-time '{spec}'");
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        bail!("expiry-time '{spec}' predates Unix epoch");
    }
    let secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second)))
        .ok_or_else(|| anyhow!("expiry-time timestamp overflow"))?;
    Ok(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact civil-date-to-days-since-1970-01-01 algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Evaluates an OpenSSH `from="..."` / `source-address` pattern list against `peer_ip`.
///
/// Supports IPv4/IPv6 CIDR notation, exact IP addresses, `*`/`?` glob patterns, and `!`
/// negation patterns (negation takes precedence over positive matches).
/// Fails closed (`false`) if `peer_ip` is `None`.
pub fn matches_from_patterns(patterns: &[String], peer_ip: Option<IpAddr>) -> bool {
    let Some(raw_ip) = peer_ip else {
        return false;
    };
    let ip = normalize_ip(raw_ip);
    let ip_str = ip.to_string();

    let mut matched_positive = false;
    for raw_pat in patterns {
        let pat = raw_pat.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if single_from_pattern_matches(neg, ip, &ip_str) {
                return false;
            }
        } else if single_from_pattern_matches(pat, ip, &ip_str) {
            matched_positive = true;
        }
    }
    matched_positive
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn single_from_pattern_matches(pat: &str, ip: IpAddr, ip_str: &str) -> bool {
    if let Some((addr_part, prefix_part)) = pat.split_once('/') {
        let Ok(net_addr) = IpAddr::from_str(addr_part) else {
            return false;
        };
        let Ok(prefix) = prefix_part.parse::<u32>() else {
            return false;
        };
        return match (normalize_ip(net_addr), ip) {
            (IpAddr::V4(net4), IpAddr::V4(ip4)) => {
                if prefix > 32 {
                    return false;
                }
                if prefix == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - prefix);
                (u32::from(net4) & mask) == (u32::from(ip4) & mask)
            }
            (IpAddr::V6(net6), IpAddr::V6(ip6)) => {
                if prefix > 128 {
                    return false;
                }
                if prefix == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - prefix);
                (u128::from(net6) & mask) == (u128::from(ip6) & mask)
            }
            _ => false,
        };
    }

    if let Ok(exact) = IpAddr::from_str(pat) {
        return normalize_ip(exact) == ip;
    }

    glob_match(pat, ip_str)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Sliding-window per-IP authentication rate limiter with bounded memory.
#[derive(Debug)]
pub struct AuthRateLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    max_tracked_ips: usize,
    state: StdMutex<HashMap<IpAddr, IpRateState>>,
}

#[derive(Debug)]
struct IpRateState {
    failures: VecDeque<Instant>,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

impl AuthRateLimiter {
    /// Creates a new rate limiter with custom thresholds and bounded IP map capacity.
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        Self::with_capacity(max_failures, window, lockout, DEFAULT_MAX_TRACKED_IPS)
    }

    /// Creates a new rate limiter with explicit maximum tracked IP count.
    pub fn with_capacity(
        max_failures: u32,
        window: Duration,
        lockout: Duration,
        max_tracked_ips: usize,
    ) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window,
            lockout,
            max_tracked_ips: max_tracked_ips.max(1),
            state: StdMutex::new(HashMap::new()),
        }
    }

    /// Default strict production limiter: 10 failed attempts per 60 seconds -> 60 s lockout,
    /// capped at 10,000 tracked IPs.
    pub fn default_strict() -> Self {
        Self::new(10, Duration::from_secs(60), Duration::from_secs(60))
    }

    /// Checks whether `ip` is currently allowed to attempt authentication.
    ///
    /// Returns `Err(remaining_lockout)` if `ip` is currently locked out.
    pub fn check_allowed(&self, ip: IpAddr) -> std::result::Result<(), Duration> {
        let ip = normalize_ip(ip);
        let now = Instant::now();
        let mut map = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = map.get_mut(&ip)
            && let Some(until) = entry.locked_until
        {
            if now < until {
                return Err(until.saturating_duration_since(now));
            }
            entry.locked_until = None;
            entry.failures.clear();
        }
        Ok(())
    }

    /// Records a failed authentication attempt for `ip`, triggering lockout once the
    /// sliding-window threshold is reached.
    pub fn record_failure(&self, ip: IpAddr) {
        let ip = normalize_ip(ip);
        let now = Instant::now();
        let mut map = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !map.contains_key(&ip) && map.len() >= self.max_tracked_ips {
            // Evict expired entries first, then oldest entry if still full.
            let window = self.window;
            map.retain(|_, st| {
                let locked = st.locked_until.is_some_and(|u| now < u);
                let recent = now.saturating_duration_since(st.last_seen) < window;
                locked || recent
            });
            if map.len() >= self.max_tracked_ips
                && let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, st)| st.last_seen)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest_ip);
            }
        }

        let entry = map.entry(ip).or_insert_with(|| IpRateState {
            failures: VecDeque::new(),
            locked_until: None,
            last_seen: now,
        });
        entry.last_seen = now;
        while let Some(&front) = entry.failures.front() {
            if now.saturating_duration_since(front) > self.window {
                entry.failures.pop_front();
            } else {
                break;
            }
        }
        entry.failures.push_back(now);
        if entry.failures.len() as u32 >= self.max_failures {
            entry.locked_until = Some(now + self.lockout);
        }
    }

    /// Clears failure history for `ip` after a successful authentication.
    pub fn record_success(&self, ip: IpAddr) {
        let ip = normalize_ip(ip);
        let mut map = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.remove(&ip);
    }

    /// Returns the number of IPs currently tracked in the limiter map.
    pub fn tracked_ip_count(&self) -> usize {
        let map = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.len()
    }
}

/// Verifies OpenSSH-style `StrictModes` permissions on `path` and its parent directory:
/// neither the file nor its parent directory may be group- or world-writable (`mode & 0o022 == 0`).
pub fn check_strict_modes(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let meta = fs::metadata(path)
            .with_context(|| format!("StrictModes stat failed for {}", path.display()))?;
        let mode = meta.mode() & 0o7777;
        if mode & 0o022 != 0 {
            bail!(
                "StrictModes violation: {} has unsafe permissions {:04o} (must not be group- or world-writable)",
                path.display(),
                mode
            );
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let parent_meta = fs::metadata(parent).with_context(|| {
                format!("StrictModes stat failed for parent {}", parent.display())
            })?;
            let parent_mode = parent_meta.mode() & 0o7777;
            if parent_mode & 0o022 != 0 {
                bail!(
                    "StrictModes violation: parent directory {} has unsafe permissions {:04o} (must not be group- or world-writable)",
                    parent.display(),
                    parent_mode
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// OS user account metadata resolved via NSS / `/etc/passwd` (`nix::unistd::User`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsUserInfo {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home_dir: PathBuf,
    pub shell: PathBuf,
}

/// Looks up a local OS user by `username` using safe `nix::unistd::User::from_name`.
pub fn lookup_os_user(username: &str) -> Result<OsUserInfo> {
    if !is_valid_username(username) {
        bail!("invalid OS username '{username}'");
    }
    let user = nix::unistd::User::from_name(username)
        .with_context(|| format!("OS user lookup failed for '{username}'"))?
        .ok_or_else(|| anyhow!("OS user '{username}' not found"))?;
    Ok(OsUserInfo {
        username: user.name,
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
        home_dir: user.dir,
        shell: user.shell,
    })
}

/// Configuration for [`build_nshd_peer_auth_hook`].
#[derive(Debug, Clone)]
pub struct PeerAuthConfig {
    /// Optional constant-time bearer token.
    pub token: Option<String>,
    /// Optional single-user `authorized_keys` path (reloaded live on every login).
    pub authorized_keys_path: Option<PathBuf>,
    /// Server host identity fingerprint bound into challenge digests.
    pub server_fp: String,
    /// When `true`, enforces `check_strict_modes` on `authorized_keys` and its parent directory.
    pub strict_modes: bool,
    /// When `true` and `user=<name>` is sent, resolves `<home>/.ssh/authorized_keys` via `lookup_os_user`.
    pub multi_user: bool,
    /// Optional default username when the client omits `user=`.
    pub default_user: Option<String>,
    /// Optional per-IP rate limiter shared across login attempts.
    pub rate_limiter: Option<Arc<AuthRateLimiter>>,
}

/// Shared map storing the resolved [`PeerAuthPolicy`] for each authenticated `session_id`.
pub type PeerAuthPolicyMap = Arc<StdMutex<HashMap<[u8; 16], PeerAuthPolicy>>>;

/// Builds a full peer-aware [`PeerSessionAuthHook`] and shared policy map for `nshd`.
///
/// Enforces:
/// - Per-IP sliding-window rate limiting (`AuthRateLimiter`)
/// - Bearer token (`token=`)
/// - Multi-algorithm keys (`keyauth2=` & legacy `keyauth=`) across Ed25519, ECDSA P-256/P-384,
///   RSA SHA-2 (256/512 only), FIDO2 SK keys, and OpenSSH user certificates
/// - Full `authorized_keys` options (`cert-authority`, `restrict`, `no-pty`, `pty`,
///   `no-port-forwarding`, `port-forwarding`, `no-agent-forwarding`, `agent-forwarding`,
///   `command="..."`, `from="..."`, `expiry-time="..."`, `principals="..."`)
/// - Optional `StrictModes` file/dir permission check and OS multi-user `~/.ssh/authorized_keys`
/// - Stores the resolved [`PeerAuthPolicy`] keyed by `session_id` so `server.rs` can enforce it.
pub fn build_nshd_peer_auth_hook(
    config: PeerAuthConfig,
) -> (PeerSessionAuthHook, PeerAuthPolicyMap) {
    let policies: Arc<StdMutex<HashMap<[u8; 16], PeerAuthPolicy>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let policies_hook = Arc::clone(&policies);

    let hook: PeerSessionAuthHook =
        Arc::new(move |session_id: &[u8; 16], raw_term: &str, peer_addr: Option<SocketAddr>| {
            let peer_ip = peer_addr.map(|addr| normalize_ip(addr.ip()));

            if let (Some(limiter), Some(ip)) = (&config.rate_limiter, peer_ip)
                && let Err(remaining) = limiter.check_allowed(ip)
            {
                return Err(format!(
                    "rate limited: too many failed authentication attempts (retry in {}s)",
                    remaining.as_secs().max(1)
                ));
            }

            let res = evaluate_peer_auth(&config, session_id, raw_term, peer_ip);
            match res {
                Ok(policy) => {
                    if let (Some(limiter), Some(ip)) = (&config.rate_limiter, peer_ip) {
                        limiter.record_success(ip);
                    }
                    let mut map = policies_hook
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if map.len() >= MAX_POLICY_MAP_ENTRIES {
                        map.clear();
                    }
                    map.insert(*session_id, policy);
                    Ok(())
                }
                Err(msg) => {
                    if let (Some(limiter), Some(ip)) = (&config.rate_limiter, peer_ip) {
                        limiter.record_failure(ip);
                    }
                    Err(msg)
                }
            }
        });

    (hook, policies)
}

fn evaluate_peer_auth(
    config: &PeerAuthConfig,
    session_id: &[u8; 16],
    raw_term: &str,
    peer_ip: Option<IpAddr>,
) -> std::result::Result<PeerAuthPolicy, String> {
    let (_, parsed) = parse_term_auth_fields(raw_term);
    let target_user = parsed
        .user
        .clone()
        .or_else(|| config.default_user.clone());

    // 1. Constant-time bearer token check.
    if let (Some(cand_token), Some(expected_token)) = (&parsed.token, &config.token)
        && constant_time_eq_str(expected_token, cand_token)
    {
        return Ok(PeerAuthPolicy {
            authenticated_user: target_user,
            auth_method: "token".to_owned(),
            ..PeerAuthPolicy::default()
        });
    }

    // 2. Resolve authorized_keys file (multi-user OS lookup or configured path).
    let ak_path = if config.multi_user {
        if let Some(ref uname) = parsed.user {
            let os_user = lookup_os_user(uname)
                .map_err(|err| format!("unauthorized: OS user lookup failed: {err}"))?;
            Some(os_user.home_dir.join(".ssh").join("authorized_keys"))
        } else {
            config.authorized_keys_path.clone()
        }
    } else {
        config.authorized_keys_path.clone()
    };

    let Some(ak_path) = ak_path else {
        return Err(
            "unauthorized: valid NSH token or authorized_keys signature required".to_owned(),
        );
    };

    if config.strict_modes
        && let Err(err) = check_strict_modes(&ak_path)
    {
        return Err(format!("unauthorized: {err}"));
    }

    let entries = load_authorized_keys_entries(&ak_path)
        .map_err(|err| format!("unauthorized: failed to read authorized_keys: {err}"))?;
    if entries.is_empty() {
        return Err("unauthorized: authorized_keys contains no valid entries".to_owned());
    }

    let challenge = build_keyauth2_challenge(session_id, &config.server_fp);
    let now_unix = now_unix_secs();

    // 3. keyauth2 (multi-algorithm + FIDO2 + OpenSSH user certificates).
    if let Some((ref pubkey_blob, ref sig_blob)) = parsed.keyauth2 {
        return verify_keyauth2_against_entries(
            pubkey_blob,
            sig_blob,
            &challenge,
            &entries,
            target_user.as_deref(),
            peer_ip,
            now_unix,
        )
        .map_err(|err| format!("unauthorized: {err}"));
    }

    // 4. Legacy keyauth (raw 32-byte Ed25519 pubkey + 64-byte signature).
    if let Some((pub_32, ref raw_sig)) = parsed.keyauth {
        let mut pubkey_blob = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + 32);
        write_ssh_string(&mut pubkey_blob, SSH_ED25519_KEYTYPE);
        write_ssh_string(&mut pubkey_blob, &pub_32);

        let mut sig_blob = Vec::with_capacity(4 + SSH_ED25519_KEYTYPE.len() + 4 + raw_sig.len());
        write_ssh_string(&mut sig_blob, SSH_ED25519_KEYTYPE);
        write_ssh_string(&mut sig_blob, raw_sig);

        return verify_keyauth2_against_entries(
            &pubkey_blob,
            &sig_blob,
            &challenge,
            &entries,
            target_user.as_deref(),
            peer_ip,
            now_unix,
        )
        .map_err(|err| format!("unauthorized: {err}"));
    }

    Err("unauthorized: valid NSH token or authorized_keys signature required".to_owned())
}

fn verify_keyauth2_against_entries(
    pubkey_blob: &[u8],
    sig_blob: &[u8],
    challenge: &[u8],
    entries: &[AuthorizedKeyEntry],
    target_user: Option<&str>,
    peer_ip: Option<IpAddr>,
    now_unix: u64,
) -> Result<PeerAuthPolicy> {
    let mut cur = pubkey_blob;
    let key_type = read_ssh_string(&mut cur).context("read presented pubkey_blob key type")?;

    if key_type == SSH_ED25519_CERT_KEYTYPE || key_type == SSH_ECDSA_P256_CERT_KEYTYPE {
        let trusted_cas: Vec<&AuthorizedKeyEntry> = entries
            .iter()
            .filter(|e| e.options.cert_authority)
            .collect();
        if trusted_cas.is_empty() {
            bail!("no trusted cert-authority entries configured in authorized_keys");
        }
        let (_cert, policy) = verify_ssh_user_cert(
            pubkey_blob,
            sig_blob,
            challenge,
            &trusted_cas,
            target_user,
            peer_ip,
            now_unix,
        )?;
        return Ok(policy);
    }

    // Direct (non-certificate) key authentication: NEVER match cert-authority entries!
    let matching_entry = entries.iter().find(|entry| {
        !entry.options.cert_authority
            && constant_time::verify_slices_are_equal(&entry.key_blob, pubkey_blob).is_ok()
    });
    let Some(entry) = matching_entry else {
        bail!("presented public key is not authorized");
    };

    if let Some(exp) = entry.options.expiry_time_unix
        && now_unix >= exp
    {
        bail!("authorized key has expired");
    }
    if let Some(ref pats) = entry.options.from_patterns
        && !matches_from_patterns(pats, peer_ip)
    {
        bail!("peer IP does not match authorized_keys from= restriction");
    }

    let method = verify_ssh_signature_blob(pubkey_blob, sig_blob, challenge)?;
    Ok(PeerAuthPolicy {
        authenticated_user: target_user.map(ToOwned::to_owned),
        forced_command: entry.options.forced_command.clone(),
        allow_pty: entry.options.allow_pty,
        allow_port_forwarding: entry.options.allow_port_forwarding,
        allow_agent_forwarding: entry.options.allow_agent_forwarding,
        key_comment: entry.comment.clone(),
        auth_method: method,
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Client authentication helper that signs an NSH session challenge using:
/// 1. The OpenSSH agent advertised in `SSH_AUTH_SOCK` (`keyauth2=`), or
/// 2. The first readable identity file in `identity_files` (including passphrase-protected
///    keys via `load_openssh_ed25519_private_key_interactive`).
pub fn sign_session_via_agent_or_key(
    term: &str,
    user: Option<&str>,
    identity_files: &[PathBuf],
    session_id: &[u8; 16],
    server_fp: &str,
) -> Result<String> {
    sign_session_via_agent_socket_or_key(term, user, None, identity_files, session_id, server_fp)
}

/// Like [`sign_session_via_agent_or_key`], with an optional explicit SSH agent socket path
/// (falls back to `SSH_AUTH_SOCK` when `agent_sock` is `None`).
pub fn sign_session_via_agent_socket_or_key(
    term: &str,
    user: Option<&str>,
    agent_sock: Option<&Path>,
    identity_files: &[PathBuf],
    session_id: &[u8; 16],
    server_fp: &str,
) -> Result<String> {
    let challenge = build_keyauth2_challenge(session_id, server_fp);

    let agent_res = match agent_sock {
        Some(path) => SshAgentClient::connect(path),
        None => SshAgentClient::from_env(),
    };
    if let Ok(agent) = agent_res
        && let Ok(idents) = agent.list_identities()
    {
        for ident in &idents {
            if !is_supported_client_agent_key_type(&ident.key_type) {
                continue;
            }
            if let Ok(sig_blob) = agent.sign_for_key(ident, &challenge) {
                return Ok(encode_term_with_keyauth2(
                    term,
                    user,
                    &ident.key_blob,
                    &sig_blob,
                ));
            }
        }
    }

    let mut last_err: Option<anyhow::Error> = None;
    for path in identity_files {
        if !path.exists() {
            continue;
        }
        match load_openssh_ed25519_private_key_interactive(path) {
            Ok((seed, pub_32)) => {
                let sig = sign_session_auth(&seed, session_id, server_fp)?;
                return if user.is_some() {
                    let field = format!("keyauth={}:{}", hex::encode(pub_32), hex::encode(sig));
                    Ok(encode_term_with_auth_and_user(term, user, &field))
                } else {
                    Ok(encode_term_with_ed25519_sig(term, &pub_32, &sig))
                };
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    match last_err {
        Some(err) => Err(err),
        None => bail!("no SSH agent identity or usable Ed25519 private key file found"),
    }
}

fn is_supported_client_agent_key_type(key_type: &str) -> bool {
    matches!(
        key_type,
        "ssh-ed25519-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ssh-ed25519"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ssh-rsa"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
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

/// Builds an optional [`SessionAuthHook`] for [`nsh_transport::AgileServer::bind_with_auth`]
/// that reloads `authorized_keys_path` from disk on **every** `SessionInit` login attempt.
///
/// - Returns `None` if neither `token` nor `authorized_keys_path` is configured.
/// - Otherwise accepts a `SessionInit` if EITHER the constant-time bearer `token` matches OR
///   a valid `keyauth` Ed25519 signature verifies against the freshly parsed `authorized_keys_path`.
/// - Fails closed if `authorized_keys_path` cannot be read, was deleted, or contains 0 valid
///   unrestricted `ssh-ed25519` keys (unless a configured `token` matched).
pub fn build_auth_hook_live(
    token: Option<String>,
    authorized_keys_path: Option<PathBuf>,
    server_fp: String,
) -> Option<SessionAuthHook> {
    if token.is_none() && authorized_keys_path.is_none() {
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
                && let Some(ref path) = authorized_keys_path
                && let Some((pub_32, sig_vec)) = parse_keyauth_payload(keyauth)
            {
                match load_authorized_keys_file(path) {
                    Ok(allowed_keys) if !allowed_keys.is_empty() => {
                        if verify_session_auth(
                            &allowed_keys,
                            &pub_32,
                            &sig_vec,
                            session_id,
                            &server_fp,
                        ) {
                            return Ok(());
                        }
                    }
                    Ok(_) => {
                        tracing::debug!(
                            path = %path.display(),
                            "authorized_keys file has no valid unrestricted ssh-ed25519 keys; denying login"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "failed to read authorized_keys file on login; failing closed"
                        );
                    }
                }
            }
        }

        Err(
            "unauthorized: valid NSH token or authorized_keys Ed25519 signature required"
                .to_owned(),
        )
    }))
}

fn parse_keyauth_payload(keyauth: &str) -> Option<([u8; 32], Vec<u8>)> {
    let (pub_hex, sig_hex) = keyauth.split_once(':')?;
    let pub_vec = hex::decode(pub_hex).ok()?;
    let sig_vec = hex::decode(sig_hex).ok()?;
    if pub_vec.len() != 32 {
        return None;
    }
    let mut pub_32 = [0u8; 32];
    pub_32.copy_from_slice(&pub_vec);
    Some((pub_32, sig_vec))
}

fn parse_authorized_keys_line(line: &str) -> Option<[u8; 32]> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let mut tokens = trimmed.split_ascii_whitespace();
    let first = tokens.next()?;
    if first != "ssh-ed25519" {
        if trimmed.contains("ssh-ed25519") {
            tracing::debug!(
                leading_token = first,
                "rejecting option-restricted or cert-authority authorized_keys entry (fail-closed)"
            );
        } else {
            tracing::debug!(
                leading_token = first,
                "skipping non-ssh-ed25519 authorized_keys entry"
            );
        }
        return None;
    }

    let b64_token = tokens.next()?;
    let blob = BASE64_STANDARD
        .decode(b64_token)
        .or_else(|_| BASE64_NO_PAD.decode(b64_token))
        .ok()?;
    parse_ssh_ed25519_wire_pubkey(&blob).ok()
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
        bail!(
            "invalid SSH Ed25519 public key length {} (expected 32)",
            pk.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(pk);
    Ok(out)
}

fn read_ssh_u8(buf: &mut &[u8]) -> Result<u8> {
    if buf.is_empty() {
        bail!("unexpected EOF reading SSH u8");
    }
    let val = buf[0];
    *buf = &buf[1..];
    Ok(val)
}

fn read_ssh_u32(buf: &mut &[u8]) -> Result<u32> {
    if buf.len() < 4 {
        bail!("unexpected EOF reading SSH u32");
    }
    let val = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    *buf = &buf[4..];
    Ok(val)
}

fn read_ssh_u64(buf: &mut &[u8]) -> Result<u64> {
    if buf.len() < 8 {
        bail!("unexpected EOF reading SSH u64");
    }
    let val = u64::from_be_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    *buf = &buf[8..];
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize as RsaKeySize};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        RSA_PKCS1_SHA256, RSA_PKCS1_SHA512,
    };
    use nsh_crypto::generate_session_id;
    use nsh_transport::{AgileConfig, AgileSessionClient, TransportError};

    use super::*;
    use crate::server::{EphemeralExitReason, NshdAuthOptions, NshdConfig, NshdHandle};
    use crate::ssh_agent::mock_agent::MockSshAgent;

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

    fn write_ssh_mpint(out: &mut Vec<u8>, unsigned_be: &[u8]) {
        let trimmed = strip_leading_zeros(unsigned_be);
        if trimmed.is_empty() {
            write_ssh_string(out, &[]);
        } else if trimmed[0] & 0x80 != 0 {
            let mut padded = Vec::with_capacity(1 + trimmed.len());
            padded.push(0x00);
            padded.extend_from_slice(trimmed);
            write_ssh_string(out, &padded);
        } else {
            write_ssh_string(out, trimmed);
        }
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

        let (_pem2, pub_line2, _seed2, _pub2_32) = make_synthetic_openssh_ed25519_keypair("bob@nsh");

        let authorized_keys_content = format!(
            "# Leading comment\n\
             \n\
             ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ ignored@rsa\n\
             {pub_line}\n\
             no-port-forwarding,command=\"/bin/echo hello world\" {pub_line2}\n\
             ssh-ed25519 NOT_VALID_BASE64!!!\n"
        );

        let parsed = parse_openssh_ed25519_pubkeys(&authorized_keys_content);
        // Option-prefixed key (bob@nsh) must be strictly rejected (fail-closed).
        assert_eq!(parsed, vec![pub_32]);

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
            ..Default::default()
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
            ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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

    #[test]
    fn parse_authorized_keys_strictly_rejects_options_and_cert_authority() {
        let (_pem_ok, pub_line_ok, _seed_ok, pub_ok) =
            make_synthetic_openssh_ed25519_keypair("clean@nsh");
        let (_pem_cmd, pub_line_cmd, _, _) = make_synthetic_openssh_ed25519_keypair("cmd@nsh");
        let (_pem_res, pub_line_res, _, _) =
            make_synthetic_openssh_ed25519_keypair("restrict@nsh");
        let (_pem_from, pub_line_from, _, _) = make_synthetic_openssh_ed25519_keypair("from@nsh");
        let (_pem_exp, pub_line_exp, _, _) =
            make_synthetic_openssh_ed25519_keypair("expiry@nsh");
        let (_pem_ca, pub_line_ca, _, _) = make_synthetic_openssh_ed25519_keypair("ca@nsh");
        let (_pem_nopty, pub_line_nopty, _, _) =
            make_synthetic_openssh_ed25519_keypair("nopty@nsh");

        // Individual line rejections:
        assert_eq!(
            parse_authorized_keys_line(&format!("command=\"echo hi\" {pub_line_cmd}")),
            None,
            "command= option must be rejected"
        );
        assert_eq!(
            parse_authorized_keys_line(&format!("restrict {pub_line_res}")),
            None,
            "restrict option must be rejected"
        );
        assert_eq!(
            parse_authorized_keys_line(&format!("from=\"10.0.0.1\" {pub_line_from}")),
            None,
            "from= option must be rejected"
        );
        assert_eq!(
            parse_authorized_keys_line(&format!("expiry-time=\"20200101\" {pub_line_exp}")),
            None,
            "expiry-time= option must be rejected"
        );
        assert_eq!(
            parse_authorized_keys_line(&format!("cert-authority {pub_line_ca}")),
            None,
            "cert-authority key must be rejected"
        );
        assert_eq!(
            parse_authorized_keys_line(&format!("no-pty {pub_line_nopty}")),
            None,
            "no-pty option must be rejected"
        );

        // Clean unrestricted ssh-ed25519 key with comment -> accepted.
        assert_eq!(parse_authorized_keys_line(&pub_line_ok), Some(pub_ok));

        // Combined file: only the single unrestricted key is parsed.
        let combined = format!(
            "command=\"echo hi\" {pub_line_cmd}\n\
             restrict {pub_line_res}\n\
             from=\"10.0.0.1\" {pub_line_from}\n\
             expiry-time=\"20200101\" {pub_line_exp}\n\
             cert-authority {pub_line_ca}\n\
             no-pty {pub_line_nopty}\n\
             {pub_line_ok}\n"
        );
        assert_eq!(parse_openssh_ed25519_pubkeys(&combined), vec![pub_ok]);
    }

    async fn try_key_login(
        handle: &NshdHandle,
        seed: &[u8; 32],
        pubkey: &[u8; 32],
    ) -> std::result::Result<AgileSessionClient, TransportError> {
        let sid = generate_session_id();
        let sig = sign_session_auth(seed, &sid, &handle.fingerprint).expect("sign session auth");
        let mut cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        cfg.term = encode_term_with_ed25519_sig("xterm-256color", pubkey, &sig);
        AgileSessionClient::connect_with_session_id(cfg, sid).await
    }

    #[tokio::test]
    async fn restricted_and_cert_authority_keys_are_refused_live() {
        let dir = temp_dir("restricted-live");
        let (_, pub_line_ok, seed_ok, pub_ok) =
            make_synthetic_openssh_ed25519_keypair("unrestricted@nsh");
        let (_, pub_line_cmd, seed_cmd, pub_cmd) =
            make_synthetic_openssh_ed25519_keypair("cmd@nsh");
        let (_, pub_line_res, seed_res, pub_res) =
            make_synthetic_openssh_ed25519_keypair("restrict@nsh");
        let (_, pub_line_from, seed_from, pub_from) =
            make_synthetic_openssh_ed25519_keypair("from@nsh");
        let (_, pub_line_exp, seed_exp, pub_exp) =
            make_synthetic_openssh_ed25519_keypair("expiry@nsh");
        let (_, pub_line_ca, seed_ca, pub_ca) = make_synthetic_openssh_ed25519_keypair("ca@nsh");

        let auth_keys_path = dir.join("authorized_keys");
        let content = format!(
            "{pub_line_ok}\n\
             command=\"echo FORCED_OK\" {pub_line_cmd}\n\
             restrict {pub_line_res}\n\
             from=\"10.99.99.99\" {pub_line_from}\n\
             expiry-time=\"20200101\" {pub_line_exp}\n\
             cert-authority {pub_line_ca}\n"
        );
        fs::write(&auth_keys_path, content).unwrap();

        // Part 1: Legacy mode (`enforce_key_options: false`) — ALL optioned keys refused with 401.
        let cfg_legacy = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity-legacy"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle_legacy = NshdHandle::start_with_auth(
            cfg_legacy,
            NshdAuthOptions {
                auth_token: None,
                authorized_keys: Some(auth_keys_path.clone()),
                ephemeral: false,
                enforce_key_options: false,
                rate_limit_max_failures: None,
                ..Default::default()
            },
        )
        .await
        .expect("start legacy nshd with mixed authorized_keys");

        // Unrestricted key must succeed.
        let client = try_key_login(&handle_legacy, &seed_ok, &pub_ok)
            .await
            .expect("unrestricted key must succeed in legacy mode");
        assert_eq!(handle_legacy.total_accepted_sessions(), 1);
        client.close().await;

        // Every single restricted / cert-authority key MUST be refused with 401 in legacy mode.
        let forbidden_keys = [
            ("command=", &seed_cmd, &pub_cmd),
            ("restrict", &seed_res, &pub_res),
            ("from=", &seed_from, &pub_from),
            ("expiry-time=", &seed_exp, &pub_exp),
            ("cert-authority", &seed_ca, &pub_ca),
        ];
        for (label, seed, pubkey) in forbidden_keys {
            let err = try_key_login(&handle_legacy, seed, pubkey)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} key must be refused in legacy mode"));
            assert!(
                matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
                "expected 401 for {label} key in legacy mode, got {err:?}"
            );
        }
        assert_eq!(handle_legacy.total_accepted_sessions(), 1);
        handle_legacy.shutdown();

        // Part 2: Enterprise policy mode (`enforce_key_options: true`) — enforces expiry-time,
        // cert-authority, from=, restrict (403 on PTY/forward), and command= forced execution!
        let cfg_enforced = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity-enforced"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start_with_auth(
            cfg_enforced,
            NshdAuthOptions {
                auth_token: None,
                authorized_keys: Some(auth_keys_path),
                ephemeral: false,
                enforce_key_options: true,
                rate_limit_max_failures: None,
                ..Default::default()
            },
        )
        .await
        .expect("start policy-enforcing nshd");

        // 2a. Unrestricted key succeeds.
        let ok_cli = try_key_login(&handle, &seed_ok, &pub_ok)
            .await
            .expect("unrestricted key must succeed");
        ok_cli.close().await;

        // 2b. Expired key, cert-authority direct login, and non-matching from= MUST return 401.
        for (label, seed, pubkey) in [
            ("expiry-time=", &seed_exp, &pub_exp),
            ("cert-authority", &seed_ca, &pub_ca),
            ("non-matching from=", &seed_from, &pub_from),
        ] {
            let err = try_key_login(&handle, seed, pubkey)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} key must be refused with 401"));
            assert!(
                matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
                "expected 401 for {label}, got {err:?}"
            );
        }

        // 2c. `restrict` key logs in, but PTY and TcpForward MUST be rejected with ErrorFrame 403.
        let res_cli = try_key_login(&handle, &seed_res, &pub_res)
            .await
            .expect("restrict key must authenticate");
        let res_mux = crate::rpc_wire::ClientSessionMux::new(res_cli);

        let (_pty_ch, mut pty_rx) = res_mux
            .open_channel(
                nsh_proto::ChannelKind::Pty,
                nsh_proto::QosTier::Tier0Control,
                "24x80",
            )
            .await
            .expect("send Pty ChannelOpen");
        let pty_frame = tokio::time::timeout(Duration::from_secs(5), pty_rx.recv())
            .await
            .expect("timeout waiting for PTY 403")
            .expect("expected ErrorFrame for restricted PTY");
        assert!(
            matches!(pty_frame, nsh_proto::Frame::ErrorFrame { code: 403, .. }),
            "expected 403 ErrorFrame for restricted PTY, got {pty_frame:?}"
        );

        let (_fwd_ch, mut fwd_rx) = res_mux
            .open_channel(
                nsh_proto::ChannelKind::TcpForward,
                nsh_proto::QosTier::Tier3Forward,
                "127.0.0.1:9",
            )
            .await
            .expect("send TcpForward ChannelOpen");
        let fwd_frame = tokio::time::timeout(Duration::from_secs(5), fwd_rx.recv())
            .await
            .expect("timeout waiting for TcpForward 403")
            .expect("expected ErrorFrame for restricted TcpForward");
        assert!(
            matches!(fwd_frame, nsh_proto::Frame::ErrorFrame { code: 403, .. }),
            "expected 403 ErrorFrame for restricted TcpForward, got {fwd_frame:?}"
        );
        res_mux.close().await;

        // 2d. `command="echo FORCED_OK"` overrides any requested Exec command!
        let cmd_cli = try_key_login(&handle, &seed_cmd, &pub_cmd)
            .await
            .expect("forced-command key must authenticate");
        let cmd_mux = crate::rpc_wire::ClientSessionMux::new(cmd_cli);
        let (_exec_ch, mut exec_rx) = cmd_mux
            .open_channel(
                nsh_proto::ChannelKind::Exec,
                nsh_proto::QosTier::Tier2Rpc,
                "echo SHOULD_NOT_RUN",
            )
            .await
            .expect("open Exec channel");

        let mut stdout_bytes = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, exec_rx.recv()).await {
            match frame {
                nsh_proto::Frame::ChannelData { data, .. } => stdout_bytes.extend_from_slice(&data),
                nsh_proto::Frame::ChannelClose { .. } => break,
                _ => {}
            }
        }
        let stdout_str = String::from_utf8_lossy(&stdout_bytes);
        assert!(
            stdout_str.contains("FORCED_OK"),
            "expected forced command output 'FORCED_OK', got {stdout_str:?}"
        );
        assert!(
            !stdout_str.contains("SHOULD_NOT_RUN"),
            "requested command must not execute when forced command is configured: {stdout_str:?}"
        );
        cmd_mux.close().await;

        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn removed_key_is_refused_immediately_without_restart() {
        let dir = temp_dir("live-reload");
        let (_, pub_line_a, seed_a, pub_a) = make_synthetic_openssh_ed25519_keypair("key-a@nsh");
        let (_, pub_line_b, seed_b, pub_b) = make_synthetic_openssh_ed25519_keypair("key-b@nsh");

        let auth_keys_path = dir.join("authorized_keys");
        fs::write(&auth_keys_path, format!("{pub_line_a}\n")).unwrap();

        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start_with_auth(
            cfg,
            NshdAuthOptions {
                auth_token: None,
                authorized_keys: Some(auth_keys_path.clone()),
                ephemeral: false,
                ..Default::default()
            },
        )
        .await
        .expect("start nshd with key A");

        // 1. Key A logs in cleanly.
        let client_a = try_key_login(&handle, &seed_a, &pub_a)
            .await
            .expect("Key A must succeed initially");
        assert_eq!(handle.total_accepted_sessions(), 1);
        client_a.close().await;

        // 2. Overwrite authorized_keys removing Key A and adding Key B WITHOUT restarting nshd.
        fs::write(&auth_keys_path, format!("{pub_line_b}\n")).unwrap();

        // Key A must be IMMEDIATELY refused with 401.
        let err_a = try_key_login(&handle, &seed_a, &pub_a)
            .await
            .err()
            .expect("removed Key A must be refused immediately");
        assert!(
            matches!(err_a, TransportError::CarrierAttachRejected { code: 401, .. }),
            "expected 401 for removed Key A, got {err_a:?}"
        );

        // Key B must IMMEDIATELY succeed without restarting nshd.
        let client_b = try_key_login(&handle, &seed_b, &pub_b)
            .await
            .expect("newly added Key B must succeed immediately");
        assert_eq!(handle.total_accepted_sessions(), 2);
        client_b.close().await;

        // 3. Emptying authorized_keys -> BOTH Key A and Key B refused with 401 (fail-closed).
        fs::write(&auth_keys_path, "").unwrap();
        for (label, seed, pubkey) in [
            ("Key A (empty)", &seed_a, &pub_a),
            ("Key B (empty)", &seed_b, &pub_b),
        ] {
            let err = try_key_login(&handle, seed, pubkey)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} must be refused when file is empty"));
            assert!(
                matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
                "expected 401 for {label}, got {err:?}"
            );
        }

        // 4. Deleting authorized_keys -> BOTH Key A and Key B refused with 401 (fail-closed).
        fs::remove_file(&auth_keys_path).unwrap();
        for (label, seed, pubkey) in [
            ("Key A (deleted)", &seed_a, &pub_a),
            ("Key B (deleted)", &seed_b, &pub_b),
        ] {
            let err = try_key_login(&handle, seed, pubkey)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} must be refused when file is deleted"));
            assert!(
                matches!(err, TransportError::CarrierAttachRejected { code: 401, .. }),
                "expected 401 for {label}, got {err:?}"
            );
        }
        assert_eq!(handle.total_accepted_sessions(), 2);

        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    // =========================================================================
    // Pillar 1 Enterprise Authentication & Multi-User Security Tests
    // =========================================================================

    #[test]
    fn encrypted_openssh_ed25519_private_keys_aes256_ctr_and_gcm_roundtrip() {
        let dir = temp_dir("enc-keys");
        for (cipher, pass) in [
            ("aes256-ctr", "correct-horse-battery-staple"),
            ("aes256-gcm@openssh.com", "gcm-s3cr3t-passphrase!"),
        ] {
            let key_path = dir.join(format!("id_ed25519_{}", cipher.replace(['@', '.'], "_")));
            let status = std::process::Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", pass, "-Z", cipher, "-C", "enc@nsh", "-f"])
                .arg(&key_path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn ssh-keygen");
            if !status.success() {
                continue;
            }

            let pem = fs::read_to_string(&key_path).unwrap();
            let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
            let pub_allowed = load_authorized_keys_file(&pub_path).unwrap();
            assert_eq!(pub_allowed.len(), 1);

            // Missing passphrase must fail.
            assert!(
                parse_openssh_ed25519_private_key_with_passphrase(&pem, None).is_err(),
                "{cipher}: missing passphrase must fail"
            );
            // Wrong passphrase must fail.
            assert!(
                parse_openssh_ed25519_private_key_with_passphrase(&pem, Some("wrong-pass"))
                    .is_err(),
                "{cipher}: wrong passphrase must fail"
            );
            // Correct passphrase must decrypt and derive matching public key.
            let (seed, pub_32) =
                parse_openssh_ed25519_private_key_with_passphrase(&pem, Some(pass))
                    .unwrap_or_else(|e| panic!("{cipher}: decrypt failed: {e}"));
            assert_eq!(pub_32, pub_allowed[0]);

            let sid = generate_session_id();
            let sig = sign_session_auth(&seed, &sid, "nsh-fp:test").unwrap();
            assert!(verify_session_auth(
                &pub_allowed,
                &pub_32,
                &sig,
                &sid,
                "nsh-fp:test"
            ));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_multi_algorithm_signatures_and_reject_sha1_rsa_and_missing_fido_up() {
        let rng = SystemRandom::new();
        let challenge = build_keyauth2_challenge(&[0x42; 16], "nsh-fp:multi-alg");

        // 1. ECDSA P-256
        let p256_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let p256_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p256_pkcs8.as_ref())
                .unwrap();
        let mut p256_pub = Vec::new();
        write_ssh_string(&mut p256_pub, SSH_ECDSA_P256_KEYTYPE);
        write_ssh_string(&mut p256_pub, b"nistp256");
        write_ssh_string(&mut p256_pub, p256_kp.public_key().as_ref());
        let p256_raw_sig = p256_kp.sign(&rng, &challenge).unwrap();
        let mut p256_inner = Vec::new();
        write_ssh_mpint(&mut p256_inner, &p256_raw_sig.as_ref()[0..32]);
        write_ssh_mpint(&mut p256_inner, &p256_raw_sig.as_ref()[32..64]);
        let mut p256_sig = Vec::new();
        write_ssh_string(&mut p256_sig, SSH_ECDSA_P256_KEYTYPE);
        write_ssh_string(&mut p256_sig, &p256_inner);
        assert_eq!(
            verify_ssh_signature_blob(&p256_pub, &p256_sig, &challenge).unwrap(),
            "ecdsa-p256"
        );

        // 2. ECDSA P-384
        let p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, p384_pkcs8.as_ref())
                .unwrap();
        let mut p384_pub = Vec::new();
        write_ssh_string(&mut p384_pub, SSH_ECDSA_P384_KEYTYPE);
        write_ssh_string(&mut p384_pub, b"nistp384");
        write_ssh_string(&mut p384_pub, p384_kp.public_key().as_ref());
        let p384_raw_sig = p384_kp.sign(&rng, &challenge).unwrap();
        let mut p384_inner = Vec::new();
        write_ssh_mpint(&mut p384_inner, &p384_raw_sig.as_ref()[0..48]);
        write_ssh_mpint(&mut p384_inner, &p384_raw_sig.as_ref()[48..96]);
        let mut p384_sig = Vec::new();
        write_ssh_string(&mut p384_sig, SSH_ECDSA_P384_KEYTYPE);
        write_ssh_string(&mut p384_sig, &p384_inner);
        assert_eq!(
            verify_ssh_signature_blob(&p384_pub, &p384_sig, &challenge).unwrap(),
            "ecdsa-p384"
        );

        // 3. RSA 2048: rsa-sha2-256 and rsa-sha2-512 accepted, legacy ssh-rsa (SHA-1) REJECTED!
        let rsa_kp = RsaKeyPair::generate(RsaKeySize::Rsa2048).unwrap();
        let mut rsa_pub = Vec::new();
        write_ssh_string(&mut rsa_pub, SSH_RSA_KEYTYPE);
        write_ssh_mpint(
            &mut rsa_pub,
            rsa_kp.public_key().exponent().big_endian_without_leading_zero(),
        );
        write_ssh_mpint(
            &mut rsa_pub,
            rsa_kp.public_key().modulus().big_endian_without_leading_zero(),
        );

        let mut sig256_bytes = vec![0u8; rsa_kp.public_modulus_len()];
        rsa_kp
            .sign(&RSA_PKCS1_SHA256, &rng, &challenge, &mut sig256_bytes)
            .unwrap();
        let mut rsa_sig256 = Vec::new();
        write_ssh_string(&mut rsa_sig256, b"rsa-sha2-256");
        write_ssh_string(&mut rsa_sig256, &sig256_bytes);
        assert_eq!(
            verify_ssh_signature_blob(&rsa_pub, &rsa_sig256, &challenge).unwrap(),
            "rsa-sha2-256"
        );

        let mut sig512_bytes = vec![0u8; rsa_kp.public_modulus_len()];
        rsa_kp
            .sign(&RSA_PKCS1_SHA512, &rng, &challenge, &mut sig512_bytes)
            .unwrap();
        let mut rsa_sig512 = Vec::new();
        write_ssh_string(&mut rsa_sig512, b"rsa-sha2-512");
        write_ssh_string(&mut rsa_sig512, &sig512_bytes);
        assert_eq!(
            verify_ssh_signature_blob(&rsa_pub, &rsa_sig512, &challenge).unwrap(),
            "rsa-sha2-512"
        );

        let mut legacy_sha1_sig = Vec::new();
        write_ssh_string(&mut legacy_sha1_sig, b"ssh-rsa");
        write_ssh_string(&mut legacy_sha1_sig, &sig256_bytes);
        let err = verify_ssh_signature_blob(&rsa_pub, &legacy_sha1_sig, &challenge)
            .expect_err("legacy SHA-1 ssh-rsa must be rejected");
        assert!(err.to_string().contains("SHA-1"));

        // 4. FIDO2 sk-ssh-ed25519@openssh.com (UP=1 passes, UP=0 rejected!)
        let (_, _, sk_seed, sk_pub32) = make_synthetic_openssh_ed25519_keypair("sk@nsh");
        let sk_kp = Ed25519KeyPair::from_seed_unchecked(&sk_seed).unwrap();
        let mut sk_pub = Vec::new();
        write_ssh_string(&mut sk_pub, SSH_SK_ED25519_KEYTYPE);
        write_ssh_string(&mut sk_pub, &sk_pub32);
        write_ssh_string(&mut sk_pub, b"ssh:");

        let make_sk_ed_sig = |flags: u8, counter: u32| -> Vec<u8> {
            let msg = build_sk_webauthn_message(b"ssh:", flags, counter, &challenge);
            let raw = sk_kp.sign(&msg);
            let mut blob = Vec::new();
            write_ssh_string(&mut blob, SSH_SK_ED25519_KEYTYPE);
            write_ssh_string(&mut blob, raw.as_ref());
            blob.push(flags);
            blob.extend_from_slice(&counter.to_be_bytes());
            blob
        };
        assert_eq!(
            verify_ssh_signature_blob(&sk_pub, &make_sk_ed_sig(0x01, 42), &challenge).unwrap(),
            "sk-ed25519"
        );
        let up_err = verify_ssh_signature_blob(&sk_pub, &make_sk_ed_sig(0x00, 42), &challenge)
            .expect_err("UP=0 must be rejected");
        assert!(up_err.to_string().contains("User Presence"));

        // 5. FIDO2 sk-ecdsa-sha2-nistp256@openssh.com (UP=1 passes, UP=0 rejected!)
        let mut sk_ec_pub = Vec::new();
        write_ssh_string(&mut sk_ec_pub, SSH_SK_ECDSA_P256_KEYTYPE);
        write_ssh_string(&mut sk_ec_pub, b"nistp256");
        write_ssh_string(&mut sk_ec_pub, p256_kp.public_key().as_ref());
        write_ssh_string(&mut sk_ec_pub, b"ssh:prod");

        let make_sk_ec_sig = |flags: u8, counter: u32| -> Vec<u8> {
            let msg = build_sk_webauthn_message(b"ssh:prod", flags, counter, &challenge);
            let raw = p256_kp.sign(&rng, &msg).unwrap();
            let mut inner = Vec::new();
            write_ssh_mpint(&mut inner, &raw.as_ref()[0..32]);
            write_ssh_mpint(&mut inner, &raw.as_ref()[32..64]);
            let mut blob = Vec::new();
            write_ssh_string(&mut blob, SSH_SK_ECDSA_P256_KEYTYPE);
            write_ssh_string(&mut blob, &inner);
            blob.push(flags);
            blob.extend_from_slice(&counter.to_be_bytes());
            blob
        };
        assert_eq!(
            verify_ssh_signature_blob(&sk_ec_pub, &make_sk_ec_sig(0x01, 7), &challenge).unwrap(),
            "sk-ecdsa-p256"
        );
        assert!(verify_ssh_signature_blob(&sk_ec_pub, &make_sk_ec_sig(0x00, 7), &challenge).is_err());
    }

    #[test]
    fn openssh_user_certificate_verification_and_critical_options() {
        let (_, _, user_seed, user_pub) = make_synthetic_openssh_ed25519_keypair("user@nsh");
        let (_, ca_pub_line, ca_seed, _ca_pub) = make_synthetic_openssh_ed25519_keypair("ca@nsh");
        let (_, _, rogue_ca_seed, _) = make_synthetic_openssh_ed25519_keypair("rogue-ca@nsh");

        let ak_text = format!("cert-authority,principals=\"alice,ops\" {ca_pub_line}\n");
        let entries = parse_authorized_keys_entries(&ak_text);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].options.cert_authority);
        let cas: Vec<&AuthorizedKeyEntry> = entries.iter().collect();

        let now = 1_800_000_000u64;
        let challenge = build_keyauth2_challenge(&[0x77; 16], "nsh-fp:cert-test");
        let user_kp = Ed25519KeyPair::from_seed_unchecked(&user_seed).unwrap();
        let mut user_sig = Vec::new();
        write_ssh_string(&mut user_sig, SSH_ED25519_KEYTYPE);
        write_ssh_string(&mut user_sig, user_kp.sign(&challenge).as_ref());

        // 1. Valid user cert with force-command and source-address.
        let mut spec = UserCertSpec::new(
            "alice-ephemeral-1",
            vec!["alice".to_owned(), "deploy".to_owned()],
            now - 60,
            now + 3600,
        );
        spec.force_command = Some("/usr/local/bin/deploy-only".to_owned());
        spec.source_address = Some("10.20.0.0/16,127.0.0.1".to_owned());
        let cert_blob = build_ed25519_user_cert(&user_pub, &ca_seed, &spec).unwrap();

        // Cross-check wire format with real `ssh-keygen -L` if available!
        let dir = temp_dir("cert-ssh-keygen");
        let cert_file = dir.join("id_ed25519-cert.pub");
        fs::write(
            &cert_file,
            format!(
                "ssh-ed25519-cert-v01@openssh.com {} alice-cert\n",
                BASE64_STANDARD.encode(&cert_blob)
            ),
        )
        .unwrap();
        if let Ok(out) = std::process::Command::new("ssh-keygen")
            .args(["-L", "-f"])
            .arg(&cert_file)
            .output()
            && out.status.success()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("alice-ephemeral-1"), "ssh-keygen -L output: {stdout}");
            assert!(stdout.contains("force-command /usr/local/bin/deploy-only"));
            assert!(stdout.contains("source-address 10.20.0.0/16,127.0.0.1"));
        }
        let _ = fs::remove_dir_all(&dir);

        let (parsed, policy) = verify_ssh_user_cert(
            &cert_blob,
            &user_sig,
            &challenge,
            &cas,
            Some("alice"),
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 9))),
            now,
        )
        .expect("valid cert must verify");
        assert_eq!(parsed.key_id, "alice-ephemeral-1");
        assert_eq!(policy.authenticated_user.as_deref(), Some("alice"));
        assert_eq!(
            policy.forced_command.as_deref(),
            Some("/usr/local/bin/deploy-only")
        );
        assert_eq!(policy.auth_method, "cert-ed25519");
        assert!(policy.allow_pty);

        // 2. Wrong source IP -> rejected!
        assert!(
            verify_ssh_user_cert(
                &cert_blob,
                &user_sig,
                &challenge,
                &cas,
                Some("alice"),
                Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))),
                now,
            )
            .is_err()
        );

        // 3. Principal not permitted by CA line ("deploy" is in cert, not in CA principals="alice,ops") -> rejected!
        assert!(
            verify_ssh_user_cert(
                &cert_blob,
                &user_sig,
                &challenge,
                &cas,
                Some("deploy"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                now,
            )
            .is_err()
        );

        // 4. Expired cert -> rejected!
        assert!(
            verify_ssh_user_cert(
                &cert_blob,
                &user_sig,
                &challenge,
                &cas,
                Some("alice"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                now + 7200,
            )
            .is_err()
        );

        // 5. Unknown critical option -> fail closed!
        let mut crit_spec = UserCertSpec::new("bad-crit", vec!["alice".to_owned()], now - 60, now + 60);
        crit_spec
            .extra_critical_options
            .push(("unknown-critical@example.com".to_owned(), Vec::new()));
        let bad_crit_cert = build_ed25519_user_cert(&user_pub, &ca_seed, &crit_spec).unwrap();
        assert!(
            verify_ssh_user_cert(
                &bad_crit_cert,
                &user_sig,
                &challenge,
                &cas,
                Some("alice"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                now,
            )
            .is_err()
        );

        // 6. Host certificate (cert_type = 2) -> rejected!
        let mut host_spec = UserCertSpec::new("host-cert", vec!["alice".to_owned()], now - 60, now + 60);
        host_spec.cert_type = 2;
        let host_cert = build_ed25519_user_cert(&user_pub, &ca_seed, &host_spec).unwrap();
        assert!(
            verify_ssh_user_cert(
                &host_cert,
                &user_sig,
                &challenge,
                &cas,
                Some("alice"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                now,
            )
            .is_err()
        );

        // 7. Rogue CA -> rejected!
        let rogue_cert = build_ed25519_user_cert(&user_pub, &rogue_ca_seed, &spec).unwrap();
        assert!(
            verify_ssh_user_cert(
                &rogue_cert,
                &user_sig,
                &challenge,
                &cas,
                Some("alice"),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn authorized_keys_full_options_from_expiry_and_unknown_fail_closed() {
        let (_, pub1, _, _) = make_synthetic_openssh_ed25519_keypair("k1@nsh");
        let (_, pub2, _, _) = make_synthetic_openssh_ed25519_keypair("k2@nsh");
        let (_, pub3, _, _) = make_synthetic_openssh_ed25519_keypair("k3@nsh");

        let content = format!(
            "restrict,pty,command=\"echo \\\"hello, world\\\"\",from=\"10.0.0.0/8,!10.0.0.5,2001:db8::/32\",expiry-time=\"20990101120000Z\" {pub1}\n\
             unknown-future-option,no-pty {pub2}\n\
             no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-user-rc {pub3}\n"
        );
        let entries = parse_authorized_keys_entries(&content);
        // k2 MUST be rejected (fail closed on unknown option).
        assert_eq!(entries.len(), 2);

        let e1 = &entries[0];
        assert!(e1.options.restrict);
        assert!(e1.options.allow_pty);
        assert!(!e1.options.allow_port_forwarding);
        assert!(!e1.options.allow_agent_forwarding);
        assert_eq!(
            e1.options.forced_command.as_deref(),
            Some("echo \"hello, world\"")
        );
        assert!(e1.options.expiry_time_unix.unwrap() > 4_000_000_000);
        let pats = e1.options.from_patterns.as_ref().unwrap();
        assert!(matches_from_patterns(
            pats,
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
        ));
        assert!(!matches_from_patterns(
            pats,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        ));
        assert!(matches_from_patterns(
            pats,
            Some(IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().unwrap()))
        ));
        assert!(!matches_from_patterns(pats, None));

        let e3 = &entries[1];
        assert!(!e3.options.allow_pty);
        assert!(!e3.options.allow_port_forwarding);
        assert!(!e3.options.allow_agent_forwarding);
        assert!(!e3.options.allow_x11_forwarding);
        assert!(!e3.options.allow_user_rc);
    }

    #[test]
    fn rate_limiter_lockout_reset_and_bounded_memory() {
        let limiter =
            AuthRateLimiter::with_capacity(3, Duration::from_secs(60), Duration::from_secs(30), 5);
        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

        assert!(limiter.check_allowed(attacker).is_ok());
        limiter.record_failure(attacker);
        limiter.record_failure(attacker);
        assert!(limiter.check_allowed(attacker).is_ok());
        limiter.record_failure(attacker);
        assert!(limiter.check_allowed(attacker).is_err());

        // Success resets lockout/failures.
        limiter.record_success(attacker);
        assert!(limiter.check_allowed(attacker).is_ok());

        // Bounded capacity prevents OOM under IP-spoofing flood.
        for i in 0..20u8 {
            limiter.record_failure(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)));
        }
        assert!(limiter.tracked_ip_count() <= 5);
    }

    #[cfg(unix)]
    #[test]
    fn strict_modes_and_os_user_lookup() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = temp_dir("strict-modes");
        let ssh_dir = dir.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        let ak = ssh_dir.join("authorized_keys");
        fs::write(&ak, "").unwrap();

        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&ak, fs::Permissions::from_mode(0o600)).unwrap();
        check_strict_modes(&ak).expect("0700 dir + 0600 file must pass StrictModes");

        // Group-writable file -> rejected.
        fs::set_permissions(&ak, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(check_strict_modes(&ak).is_err());

        // Restore file, make parent dir world-writable -> rejected.
        fs::set_permissions(&ak, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_strict_modes(&ak).is_err());

        let _ = fs::remove_dir_all(&dir);

        // OS user lookup for current user succeeds; nonexistent user fails.
        let current_uid = nix::unistd::Uid::current();
        let current_user = nix::unistd::User::from_uid(current_uid).unwrap().unwrap();
        let info = lookup_os_user(&current_user.name).expect("lookup current OS user");
        assert_eq!(info.uid, current_uid.as_raw());
        assert_eq!(info.username, current_user.name);
        assert!(lookup_os_user("definitely_nonexistent_nsh_user_99999").is_err());
        assert!(lookup_os_user("../root").is_err());
    }

    #[test]
    fn peer_auth_hook_end_to_end_with_mock_agent_and_user_cert() {
        let dir = temp_dir("peer-hook-e2e");
        let ssh_dir = dir.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        let ak_path = ssh_dir.join("authorized_keys");

        let (_, ca_pub_line, ca_seed, _) = make_synthetic_openssh_ed25519_keypair("ca@nsh");
        let (_, _, user_seed, user_pub) = make_synthetic_openssh_ed25519_keypair("alice@nsh");
        let (_, direct_pub_line, direct_seed, _) =
            make_synthetic_openssh_ed25519_keypair("direct@nsh");

        fs::write(
            &ak_path,
            format!(
                "cert-authority,principals=\"alice\" {ca_pub_line}\n\
                 restrict,command=\"/bin/date\",from=\"127.0.0.1\" {direct_pub_line}\n"
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let limiter = Arc::new(AuthRateLimiter::new(
            2,
            Duration::from_secs(60),
            Duration::from_secs(60),
        ));
        let (hook, policies) = build_nshd_peer_auth_hook(PeerAuthConfig {
            token: None,
            authorized_keys_path: Some(ak_path.clone()),
            server_fp: "nsh-fp:enterprise".to_owned(),
            strict_modes: true,
            multi_user: false,
            default_user: None,
            rate_limiter: Some(Arc::clone(&limiter)),
        });

        // 1. Authenticate via MockSshAgent holding a signed Ed25519 user certificate.
        let now = now_unix_secs();
        let mut cert_spec = UserCertSpec::new(
            "alice-agent-cert",
            vec!["alice".to_owned()],
            now.saturating_sub(60),
            now + 3600,
        );
        cert_spec.force_command = Some("/usr/bin/env".to_owned());
        let cert_blob = build_ed25519_user_cert(&user_pub, &ca_seed, &cert_spec).unwrap();

        let agent = MockSshAgent::start().unwrap();
        agent
            .add_ed25519_cert(user_seed, cert_blob, "alice-cert")
            .unwrap();

        let sid1 = generate_session_id();
        let term1 = sign_session_via_agent_socket_or_key(
            "xterm-256color",
            Some("alice"),
            Some(agent.socket_path()),
            &[],
            &sid1,
            "nsh-fp:enterprise",
        )
        .expect("sign via mock agent");

        let peer_lo = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000));
        hook(&sid1, &term1, peer_lo).expect("cert login via mock agent must succeed");
        let pol1 = policies.lock().unwrap().get(&sid1).cloned().unwrap();
        assert_eq!(pol1.authenticated_user.as_deref(), Some("alice"));
        assert_eq!(pol1.forced_command.as_deref(), Some("/usr/bin/env"));
        assert_eq!(pol1.auth_method, "cert-ed25519");

        // 2. Direct key via MockSshAgent: allowed from 127.0.0.1 with restrict+command, denied from other IP.
        let agent2 = MockSshAgent::start().unwrap();
        agent2.add_ed25519_key(direct_seed, "direct@nsh").unwrap();
        let sid2 = generate_session_id();
        let term2 = sign_session_via_agent_socket_or_key(
            "xterm-256color",
            None,
            Some(agent2.socket_path()),
            &[],
            &sid2,
            "nsh-fp:enterprise",
        )
        .unwrap();

        let peer_other = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)), 50001));
        assert!(hook(&sid2, &term2, peer_other).is_err());
        assert!(hook(&sid2, &term2, peer_other).is_err());
        // 3rd attempt from peer_other must be rate-limited!
        let rl_err = hook(&sid2, &term2, peer_other).unwrap_err();
        assert!(rl_err.contains("rate limited"));

        // From 127.0.0.1 it succeeds and resolves PeerAuthPolicy with forced_command & restrict!
        hook(&sid2, &term2, peer_lo).expect("direct key from 127.0.0.1 must succeed");
        let pol2 = policies.lock().unwrap().get(&sid2).cloned().unwrap();
        assert_eq!(pol2.forced_command.as_deref(), Some("/bin/date"));
        assert!(!pol2.allow_pty);
        assert!(!pol2.allow_port_forwarding);
        assert!(!pol2.allow_agent_forwarding);
        assert_eq!(pol2.auth_method, "ed25519");

        // 3. Attempting to use CA key directly for login MUST fail!
        let ca_agent = MockSshAgent::start().unwrap();
        ca_agent.add_ed25519_key(ca_seed, "ca-direct").unwrap();
        let sid3 = generate_session_id();
        let term3 = sign_session_via_agent_socket_or_key(
            "xterm-256color",
            Some("alice"),
            Some(ca_agent.socket_path()),
            &[],
            &sid3,
            "nsh-fp:enterprise",
        )
        .unwrap();
        assert!(
            hook(&sid3, &term3, peer_lo).is_err(),
            "cert-authority key must NEVER be accepted for direct login"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
