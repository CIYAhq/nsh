//! Day-0 Unprivileged Auto-Bootstrap & Legacy SSH-2.0 Fallback.
//!
//! Computes BLAKE3 digests of local static `nshd` binaries, builds compact POSIX
//! probe & atomic remote installation commands (`$XDG_RUNTIME_DIR/nsh` ->
//! `$XDG_CACHE_HOME/nsh` -> `$HOME/.nsh/bin` -> `/tmp/nsh-$USER`), verifies digests
//! in constant time before execution, and constructs Mode 0a legacy `/usr/bin/ssh`
//! fallback invocations when `AutoBootstrap=no`.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::forward::ForwardSpec;
use crate::ssh_config::SshHostConfig;

/// Errors produced by Day-0 auto-bootstrap preparation or verification.
#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("auto-bootstrap is disabled for this host (use legacy SSH fallback)")]
    Disabled,

    #[error("invalid BLAKE3 hex digest '{0}': expected 64 hex characters")]
    InvalidDigestHex(String),

    #[error("binary BLAKE3 digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },

    #[error("failed to parse remote probe output: {0}")]
    InvalidProbeOutput(String),
}

/// Specification describing a static `nshd` binary prepared for Day-0 unprivileged bootstrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapSpec {
    /// Target platform triple/tag (e.g., `"Linux x86_64"`, `"Linux aarch64"`).
    pub target_platform: String,
    /// Expected lowercase 64-character hex BLAKE3 digest of the static binary.
    pub expected_blake3_hex: String,
    /// Exact size of the static binary in bytes.
    pub binary_size: u64,
    /// NSH version tag included in the remote cache filename.
    pub version: String,
    /// Whether auto-bootstrap is enabled.
    pub enabled: bool,
}

/// Parsed result of running [`BootstrapSpec::build_probe_command`] on a remote host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteProbeResult {
    pub os: String,
    pub arch: String,
    pub cache_dir: String,
    pub bin_path: String,
    pub cached: bool,
}

impl BootstrapSpec {
    /// Construct a [`BootstrapSpec`] directly from in-memory binary bytes, computing its BLAKE3 digest.
    pub fn from_binary_bytes(
        bytes: &[u8],
        target_platform: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        let digest = blake3::hash(bytes).to_hex().to_string();
        Self {
            target_platform: target_platform.into(),
            expected_blake3_hex: digest,
            binary_size: bytes.len() as u64,
            version: version.into(),
            enabled: true,
        }
    }

    /// Stream a local static binary file and compute its BLAKE3 digest and exact byte size.
    pub fn from_binary_path(
        path: impl AsRef<Path>,
        target_platform: impl Into<String>,
        version: impl Into<String>,
    ) -> Result<Self, BootstrapError> {
        let file = File::open(path.as_ref())?;
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_size: u64 = 0;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total_size += n as u64;
        }

        Ok(Self {
            target_platform: target_platform.into(),
            expected_blake3_hex: hasher.finalize().to_hex().to_string(),
            binary_size: total_size,
            version: version.into(),
            enabled: true,
        })
    }

    /// Short 12-hex-char fingerprint prefix used in remote cached binary filenames.
    pub fn short_digest(&self) -> &str {
        let end = self.expected_blake3_hex.len().min(12);
        &self.expected_blake3_hex[..end]
    }

    /// Return the remote cached binary filename (e.g. `nshd-0.1.0-a1b2c3d4e5f6`).
    pub fn remote_binary_name(&self) -> String {
        let safe_ver: String = self
            .version
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        format!("nshd-{safe_ver}-{}", self.short_digest())
    }

    /// Build the compact POSIX `sh` probe command run over SSH-2.0.
    ///
    /// Probes `uname -sm`, resolves the first writable cache directory in priority order:
    /// 1. `$XDG_RUNTIME_DIR/nsh`
    /// 2. `$XDG_CACHE_HOME/nsh`
    /// 3. `$HOME/.nsh/bin`
    /// 4. `/tmp/nsh-$USER`
    ///
    /// Reports whether the exact digest-pinned binary is already cached and executable.
    pub fn build_probe_command(&self) -> String {
        let bin_name = shell_single_quote(&self.remote_binary_name());
        format!(
            "sh -c '\
            set -e; \
            PLAT=$(uname -sm); \
            U=${{USER:-$(id -un)}}; \
            DIR=\"\"; \
            for D in \
                \"${{XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/nsh}}\" \
                \"${{XDG_CACHE_HOME:+$XDG_CACHE_HOME/nsh}}\" \
                \"${{HOME:+$HOME/.nsh/bin}}\" \
                \"/tmp/nsh-$U\"; do \
                [ -n \"$D\" ] || continue; \
                if (mkdir -p \"$D\" && chmod 700 \"$D\" && [ -w \"$D\" ]) 2>/dev/null; then \
                    DIR=\"$D\"; break; \
                fi; \
            done; \
            [ -n \"$DIR\" ] || exit 1; \
            BIN=\"$DIR/\"{bin_name}; \
            CACHED=0; \
            if [ -x \"$BIN\" ]; then CACHED=1; fi; \
            printf \"PLATFORM=%s\\nCACHE_DIR=%s\\nBIN_PATH=%s\\nCACHED=%s\\n\" \"$PLAT\" \"$DIR\" \"$BIN\" \"$CACHED\"\
            '"
        )
    }

    /// Build the compact POSIX `sh` command that reads the static binary from stdin into a
    /// temporary file inside `remote_cache_dir`, verifies its BLAKE3 hash (using `b3sum` when
    /// available, plus exact byte count check) BEFORE atomic `chmod 700 && mv`, and cleans up
    /// on any mismatch.
    pub fn build_install_command(&self, remote_cache_dir: &str) -> Result<String, BootstrapError> {
        if !self.enabled {
            return Err(BootstrapError::Disabled);
        }
        validate_blake3_hex(&self.expected_blake3_hex)?;

        let dir_q = shell_single_quote(remote_cache_dir);
        let dest_q = shell_single_quote(&format!(
            "{}/{}",
            remote_cache_dir.trim_end_matches('/'),
            self.remote_binary_name()
        ));
        let expected_hex = self.expected_blake3_hex.to_ascii_lowercase();
        let expected_size = self.binary_size;

        Ok(format!(
            "sh -c '\
            set -e; \
            DIR={dir_q}; \
            DEST={dest_q}; \
            TMP=\"$DIR/.nshd.tmp.$$\"; \
            trap \"rm -f \\\"$TMP\\\"\" EXIT INT TERM; \
            mkdir -p \"$DIR\" && chmod 700 \"$DIR\"; \
            dd bs=65536 iflag=fullblock count=0 2>/dev/null || true; \
            head -c {expected_size} > \"$TMP\"; \
            ACTUAL_SZ=$(wc -c < \"$TMP\" | tr -d \" \"); \
            if [ \"$ACTUAL_SZ\" != \"{expected_size}\" ]; then exit 21; fi; \
            if command -v b3sum >/dev/null 2>&1; then \
                ACTUAL_HASH=$(b3sum --no-names \"$TMP\" 2>/dev/null || b3sum \"$TMP\" | awk \"{{print \\$1}}\"); \
                if [ \"$ACTUAL_HASH\" != \"{expected_hex}\" ]; then exit 22; fi; \
            fi; \
            chmod 700 \"$TMP\" && mv -f \"$TMP\" \"$DEST\"; \
            trap - EXIT INT TERM; \
            printf \"INSTALLED=%s\\n\" \"$DEST\"\
            '"
        ))
    }
}

/// Verify in constant time that `bytes` has the exact lowercase/uppercase hex BLAKE3 digest
/// `expected_hex`. Rejects malformed hex and any single-bit tampering.
pub fn verify_binary_digest(bytes: &[u8], expected_hex: &str) -> Result<(), BootstrapError> {
    let expected_bytes = validate_blake3_hex(expected_hex)?;
    let computed = blake3::hash(bytes);
    let computed_bytes = computed.as_bytes();

    // Constant-time 32-byte equality comparison.
    let mut diff: u8 = 0;
    for (a, b) in computed_bytes.iter().zip(expected_bytes.iter()) {
        diff |= a ^ b;
    }

    if diff != 0 {
        return Err(BootstrapError::DigestMismatch {
            expected: expected_hex.to_ascii_lowercase(),
            actual: computed.to_hex().to_string(),
        });
    }
    Ok(())
}

/// Parse structured stdout from [`BootstrapSpec::build_probe_command`].
pub fn parse_probe_output(output: &str) -> Result<RemoteProbeResult, BootstrapError> {
    let mut platform = None;
    let mut cache_dir = None;
    let mut bin_path = None;
    let mut cached = None;

    for line in output.lines() {
        if let Some(val) = line.strip_prefix("PLATFORM=") {
            platform = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("CACHE_DIR=") {
            cache_dir = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("BIN_PATH=") {
            bin_path = Some(val.trim().to_owned());
        } else if let Some(val) = line.strip_prefix("CACHED=") {
            cached = Some(val.trim() == "1");
        }
    }

    let plat = platform
        .ok_or_else(|| BootstrapError::InvalidProbeOutput("missing PLATFORM field".into()))?;
    let mut parts = plat.split_whitespace();
    let os = parts
        .next()
        .ok_or_else(|| BootstrapError::InvalidProbeOutput("empty PLATFORM OS".into()))?
        .to_owned();
    let arch = parts
        .next()
        .ok_or_else(|| BootstrapError::InvalidProbeOutput("empty PLATFORM arch".into()))?
        .to_owned();

    Ok(RemoteProbeResult {
        os,
        arch,
        cache_dir: cache_dir
            .ok_or_else(|| BootstrapError::InvalidProbeOutput("missing CACHE_DIR field".into()))?,
        bin_path: bin_path
            .ok_or_else(|| BootstrapError::InvalidProbeOutput("missing BIN_PATH field".into()))?,
        cached: cached
            .ok_or_else(|| BootstrapError::InvalidProbeOutput("missing CACHED field".into()))?,
    })
}

/// Returns `true` if Day-0 auto-bootstrap should be attempted for `config` and `spec`.
pub fn should_bootstrap(config: &SshHostConfig, spec: &BootstrapSpec) -> bool {
    spec.enabled && config.auto_bootstrap_enabled()
}

/// Construct the argv for transparent Mode 0a legacy SSH-2.0 fallback (`ssh ...`) when
/// `AutoBootstrap=no` or the remote endpoint does not support NSH.
pub fn build_legacy_ssh_fallback_cmd(
    config: &SshHostConfig,
    remote_command: &[String],
) -> Vec<String> {
    let mut argv = vec!["ssh".to_owned()];

    if config.port != 22 {
        argv.push("-p".into());
        argv.push(config.port.to_string());
    }
    if let Some(user) = &config.user {
        argv.push("-l".into());
        argv.push(user.clone());
    }
    for identity in &config.identity_files {
        argv.push("-i".into());
        argv.push(identity.to_string_lossy().into_owned());
    }
    if let Some(jump) = &config.proxy_jump {
        argv.push("-J".into());
        argv.push(jump.clone());
    }
    if let Some(proxy_cmd) = &config.proxy_command {
        argv.push("-o".into());
        argv.push(format!("ProxyCommand={proxy_cmd}"));
    }
    if config.forward_agent {
        argv.push("-A".into());
    }
    if let Some(interval) = config.server_alive_interval {
        argv.push("-o".into());
        argv.push(format!("ServerAliveInterval={interval}"));
    }

    for fwd in &config.local_forwards {
        match fwd {
            ForwardSpec::LocalTcp { .. } | ForwardSpec::LocalUnix { .. } => {
                argv.push("-L".into());
                argv.push(fwd.to_string());
            }
            _ => {}
        }
    }
    for fwd in &config.remote_forwards {
        if matches!(fwd, ForwardSpec::RemoteTcp { .. }) {
            argv.push("-R".into());
            argv.push(fwd.to_string());
        }
    }
    for fwd in &config.dynamic_forwards {
        if matches!(fwd, ForwardSpec::DynamicSocks5 { .. }) {
            argv.push("-D".into());
            argv.push(fwd.to_string());
        }
    }

    argv.push("--".into());
    argv.push(config.hostname.clone());
    argv.extend(remote_command.iter().cloned());
    argv
}

fn validate_blake3_hex(hex_str: &str) -> Result<[u8; 32], BootstrapError> {
    if hex_str.len() != 64 {
        return Err(BootstrapError::InvalidDigestHex(hex_str.to_owned()));
    }
    let decoded = hex::decode(hex_str)
        .map_err(|_| BootstrapError::InvalidDigestHex(hex_str.to_owned()))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| BootstrapError::InvalidDigestHex(hex_str.to_owned()))?;
    Ok(arr)
}

/// Safely wrap a string in POSIX single quotes (`'` -> `'\''`).
fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_config::parse_ssh_config_str;

    #[test]
    fn verify_valid_and_tampered_binary_digest() {
        let binary = b"\x7fELF\x02\x01\x01\x00fake-static-musl-nshd-payload-0123456789";
        let spec = BootstrapSpec::from_binary_bytes(binary, "Linux x86_64", "0.1.0");

        // Exact match succeeds (both lowercase and uppercase hex).
        verify_binary_digest(binary, &spec.expected_blake3_hex).unwrap();
        verify_binary_digest(binary, &spec.expected_blake3_hex.to_uppercase()).unwrap();

        // Single-bit flip is rejected!
        let mut tampered = binary.to_vec();
        tampered[10] ^= 0x01;
        let err = verify_binary_digest(&tampered, &spec.expected_blake3_hex).unwrap_err();
        assert!(matches!(err, BootstrapError::DigestMismatch { .. }));

        // Truncated/malformed hex is rejected!
        assert!(matches!(
            verify_binary_digest(binary, "deadbeef"),
            Err(BootstrapError::InvalidDigestHex(_))
        ));
    }

    #[test]
    fn probe_command_install_command_and_legacy_fallback() {
        let binary = b"static-nshd-test-binary";
        let spec = BootstrapSpec::from_binary_bytes(binary, "Linux x86_64", "0.1.0");

        let probe_cmd = spec.build_probe_command();
        assert!(probe_cmd.contains("uname -sm"));
        assert!(probe_cmd.contains("XDG_RUNTIME_DIR"));
        assert!(probe_cmd.contains("XDG_CACHE_HOME"));
        assert!(probe_cmd.contains("$HOME/.nsh/bin"));
        assert!(probe_cmd.contains("/tmp/nsh-"));

        let parsed = parse_probe_output(
            "PLATFORM=Linux x86_64\nCACHE_DIR=/run/user/1000/nsh\nBIN_PATH=/run/user/1000/nsh/nshd-0.1.0-abc\nCACHED=0\n",
        )
        .unwrap();
        assert_eq!(parsed.os, "Linux");
        assert_eq!(parsed.arch, "x86_64");
        assert_eq!(parsed.cache_dir, "/run/user/1000/nsh");
        assert!(!parsed.cached);

        let install_cmd = spec.build_install_command(&parsed.cache_dir).unwrap();
        assert!(install_cmd.contains(&spec.expected_blake3_hex));
        assert!(install_cmd.contains("chmod 700"));
        assert!(install_cmd.contains("mv -f"));

        // AutoBootstrap=no triggers legacy SSH fallback.
        let cfg = parse_ssh_config_str(
            "router1",
            "Host router1\n  HostName 10.1.2.3\n  User netops\n  Port 2222\n  ProxyJump gw\n  AutoBootstrap no\n",
            None,
            None,
        )
        .unwrap();
        assert!(!should_bootstrap(&cfg, &spec));

        let argv = build_legacy_ssh_fallback_cmd(&cfg, &["show".into(), "version".into()]);
        assert_eq!(
            argv,
            vec![
                "ssh", "-p", "2222", "-l", "netops", "-J", "gw", "--", "10.1.2.3", "show",
                "version"
            ]
        );

        let mut disabled_spec = spec.clone();
        disabled_spec.enabled = false;
        assert!(matches!(
            disabled_spec.build_install_command("/tmp/nsh-u"),
            Err(BootstrapError::Disabled)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn posix_probe_and_install_commands_execute_cleanly_in_sh() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let tmp = std::env::temp_dir().join(format!(
            "nsh-transfer-bootstrap-sh-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let fake_bin = b"#!/bin/sh\necho nshd-ok\n";
        let spec = BootstrapSpec::from_binary_bytes(fake_bin, "Linux x86_64", "0.1.0");

        // 1. Run probe command with XDG_RUNTIME_DIR pointing to our temp dir.
        let probe_cmd = spec.build_probe_command();
        let probe_out = Command::new("sh")
            .arg("-c")
            .arg(&probe_cmd)
            .env("XDG_RUNTIME_DIR", &tmp)
            .output()
            .unwrap();
        assert!(
            probe_out.status.success(),
            "probe failed: {}",
            String::from_utf8_lossy(&probe_out.stderr)
        );
        let probe_res = parse_probe_output(&String::from_utf8_lossy(&probe_out.stdout)).unwrap();
        assert!(!probe_res.cached);
        assert_eq!(probe_res.cache_dir, format!("{}/nsh", tmp.display()));

        // 2. Stream binary over stdin into the install command.
        let install_cmd = spec.build_install_command(&probe_res.cache_dir).unwrap();
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&install_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(fake_bin).unwrap();
        let install_out = child.wait_with_output().unwrap();
        assert!(
            install_out.status.success(),
            "install failed: {}",
            String::from_utf8_lossy(&install_out.stderr)
        );

        // 3. Re-run probe: binary should now be reported as CACHED=1 and match digest!
        let probe_out2 = Command::new("sh")
            .arg("-c")
            .arg(&probe_cmd)
            .env("XDG_RUNTIME_DIR", &tmp)
            .output()
            .unwrap();
        assert!(probe_out2.status.success());
        let probe_res2 = parse_probe_output(&String::from_utf8_lossy(&probe_out2.stdout)).unwrap();
        assert!(probe_res2.cached);

        let installed_bytes = std::fs::read(&probe_res2.bin_path).unwrap();
        verify_binary_digest(&installed_bytes, &spec.expected_blake3_hex).unwrap();

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
