//! OpenSSH `~/.ssh/config` Pure-Rust Parser & `ssh -G` Oracle.
//!
//! Implements OpenSSH **first-match-wins** semantics for `Host` (supporting `*`/`?` globs
//! and `!` negation), `HostName`, `User`, `Port`, `IdentityFile` (with `~` expansion),
//! `ProxyJump`, `ProxyCommand`, `LocalForward`, `RemoteForward`, `DynamicForward`,
//! `ForwardAgent`, `Include` (with globbing), `ServerAliveInterval`, the NSH extension
//! `AutoBootstrap`, and `%h`/`%p`/`%r`/`%n`/`%%` token expansion.
//!
//! When complex `Match` blocks are encountered, [`resolve_host_with_oracle`] falls back
//! to `ssh -G <host>` while preserving NSH-specific directives.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::forward::ForwardSpec;

const MAX_INCLUDE_DEPTH: usize = 16;

/// Errors returned while parsing or resolving an OpenSSH config file.
#[derive(Debug, Error)]
pub enum SshConfigError {
    #[error("I/O error reading ssh config '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("maximum Include recursion depth ({MAX_INCLUDE_DEPTH}) exceeded at '{0}'")]
    IncludeDepthExceeded(PathBuf),

    #[error("invalid directive '{keyword}' value '{value}': {reason}")]
    InvalidDirective {
        keyword: String,
        value: String,
        reason: String,
    },

    #[error("ssh -G oracle failed: {0}")]
    OracleFailed(String),
}

/// Resolved SSH / NSH host connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostConfig {
    /// Original host alias requested by the user (`%n`).
    pub host_alias: String,
    /// Resolved remote hostname (`%h`), defaulting to `host_alias`.
    pub hostname: String,
    /// Resolved remote username (`%r`), if configured.
    pub user: Option<String>,
    /// Resolved remote port (`%p`), defaulting to `22`.
    pub port: u16,
    /// Identity files accumulated in order of first appearance.
    pub identity_files: Vec<PathBuf>,
    /// Resolved `ProxyJump` directive, if any.
    pub proxy_jump: Option<String>,
    /// Resolved `ProxyCommand` directive (with tokens expanded), if any.
    pub proxy_command: Option<String>,
    /// Accumulated `LocalForward` entries.
    pub local_forwards: Vec<ForwardSpec>,
    /// Accumulated `RemoteForward` entries.
    pub remote_forwards: Vec<ForwardSpec>,
    /// Accumulated `DynamicForward` entries.
    pub dynamic_forwards: Vec<ForwardSpec>,
    /// Whether agent forwarding (`ForwardAgent yes`) is enabled.
    pub forward_agent: bool,
    /// `ServerAliveInterval` in seconds, if configured.
    pub server_alive_interval: Option<u32>,
    /// NSH extension `AutoBootstrap yes|no` (`None` means default enabled).
    pub auto_bootstrap: Option<bool>,
    /// `true` if a complex `Match` block was encountered that may require `ssh -G`.
    pub encountered_match_block: bool,
}

impl SshHostConfig {
    /// Returns whether Day-0 auto-bootstrap is permitted for this host (default `true`).
    pub fn auto_bootstrap_enabled(&self) -> bool {
        self.auto_bootstrap.unwrap_or(true)
    }
}

/// Internal accumulator preserving `Option<T>` so OpenSSH first-match-wins works accurately.
#[derive(Default)]
struct ConfigAccumulator {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    local_forwards: Vec<ForwardSpec>,
    remote_forwards: Vec<ForwardSpec>,
    dynamic_forwards: Vec<ForwardSpec>,
    forward_agent: Option<bool>,
    server_alive_interval: Option<u32>,
    auto_bootstrap: Option<bool>,
    encountered_match_block: bool,
}

impl ConfigAccumulator {
    fn finalize(self, host_alias: &str, home_dir: Option<&Path>) -> SshHostConfig {
        let port = self.port.unwrap_or(22);

        // In OpenSSH, `%h` inside `HostName` expands to the original host alias.
        let hostname = match self.hostname {
            Some(raw) => expand_tokens(&raw, host_alias, host_alias, port, self.user.as_deref()),
            None => host_alias.to_owned(),
        };

        let user = self.user;
        let user_ref = user.as_deref();

        let identity_files = self
            .identity_files
            .into_iter()
            .map(|raw| {
                let expanded = expand_tokens(&raw, &hostname, host_alias, port, user_ref);
                expand_tilde(&expanded, home_dir)
            })
            .collect();

        let proxy_jump = self
            .proxy_jump
            .filter(|v| !v.eq_ignore_ascii_case("none"))
            .map(|raw| expand_tokens(&raw, &hostname, host_alias, port, user_ref));

        let proxy_command = self
            .proxy_command
            .filter(|v| !v.eq_ignore_ascii_case("none"))
            .map(|raw| expand_tokens(&raw, &hostname, host_alias, port, user_ref));

        SshHostConfig {
            host_alias: host_alias.to_owned(),
            hostname,
            user,
            port,
            identity_files,
            proxy_jump,
            proxy_command,
            local_forwards: self.local_forwards,
            remote_forwards: self.remote_forwards,
            dynamic_forwards: self.dynamic_forwards,
            forward_agent: self.forward_agent.unwrap_or(false),
            server_alive_interval: self.server_alive_interval,
            auto_bootstrap: self.auto_bootstrap,
            encountered_match_block: self.encountered_match_block,
        }
    }
}

/// Parse an OpenSSH config file on disk for `host` using pure-Rust first-match-wins semantics.
pub fn parse_ssh_config(
    host: &str,
    config_path: impl AsRef<Path>,
) -> Result<SshHostConfig, SshConfigError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    parse_ssh_config_with_home(host, config_path.as_ref(), home.as_deref())
}

/// Parse an OpenSSH config file with an explicit `home_dir` override (useful for deterministic tests).
pub fn parse_ssh_config_with_home(
    host: &str,
    config_path: &Path,
    home_dir: Option<&Path>,
) -> Result<SshHostConfig, SshConfigError> {
    let mut acc = ConfigAccumulator::default();
    parse_file_into(host, config_path, home_dir, 0, &mut acc)?;
    Ok(acc.finalize(host, home_dir))
}

/// Parse OpenSSH config text directly from a string, resolving relative `Include` globs against
/// `base_dir` (if provided).
pub fn parse_ssh_config_str(
    host: &str,
    content: &str,
    base_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<SshHostConfig, SshConfigError> {
    let mut acc = ConfigAccumulator::default();
    parse_str_into(host, content, base_dir, home_dir, 0, &mut acc)?;
    Ok(acc.finalize(host, home_dir))
}

/// Resolve `host` using the pure-Rust parser and automatically fall back to the `ssh -G <host>`
/// oracle if complex `Match` blocks are encountered.
pub fn resolve_host_with_oracle(
    host: &str,
    config_path_opt: Option<&Path>,
) -> Result<SshHostConfig, SshConfigError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let default_path = home.as_ref().map(|h| h.join(".ssh").join("config"));
    let chosen_path = config_path_opt
        .map(PathBuf::from)
        .or(default_path);

    let mut parsed = match &chosen_path {
        Some(path) if path.exists() => parse_ssh_config_with_home(host, path, home.as_deref())?,
        Some(path) if config_path_opt.is_some() => {
            return Err(SshConfigError::Io {
                path: path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "explicit ssh config file not found",
                ),
            });
        }
        _ => ConfigAccumulator::default().finalize(host, home.as_deref()),
    };

    if parsed.encountered_match_block {
        match run_ssh_g_oracle(host, config_path_opt, home.as_deref()) {
            Ok(mut oracle_cfg) => {
                // Preserve NSH-specific AutoBootstrap setting from pure-Rust pass.
                oracle_cfg.auto_bootstrap = parsed.auto_bootstrap;
                oracle_cfg.encountered_match_block = true;
                parsed = oracle_cfg;
            }
            Err(err) => {
                warn!(
                    host,
                    error = %err,
                    "ssh -G oracle unavailable or failed; continuing with pure-Rust ssh config"
                );
            }
        }
    }

    Ok(parsed)
}

fn run_ssh_g_oracle(
    host: &str,
    config_path_opt: Option<&Path>,
    home_dir: Option<&Path>,
) -> Result<SshHostConfig, SshConfigError> {
    let mut cmd = Command::new("ssh");
    cmd.arg("-G");
    if let Some(cfg) = config_path_opt {
        cmd.arg("-F").arg(cfg);
    }
    cmd.arg("--").arg(host);

    let output = cmd
        .output()
        .map_err(|e| SshConfigError::OracleFailed(e.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SshConfigError::OracleFailed(format!(
            "exit {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_ssh_g_output(host, &stdout, home_dir))
}

/// Parse the stdout produced by `ssh -G <host>` into an [`SshHostConfig`].
pub fn parse_ssh_g_output(host: &str, output: &str, home_dir: Option<&Path>) -> SshHostConfig {
    let mut acc = ConfigAccumulator::default();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((keyword, value)) = split_directive(trimmed) else {
            continue;
        };
        apply_directive(&keyword, value, &mut acc);
    }
    acc.finalize(host, home_dir)
}

fn parse_file_into(
    host: &str,
    path: &Path,
    home_dir: Option<&Path>,
    depth: usize,
    acc: &mut ConfigAccumulator,
) -> Result<(), SshConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(SshConfigError::IncludeDepthExceeded(path.to_path_buf()));
    }
    let content = fs::read_to_string(path).map_err(|source| SshConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let base_dir = path.parent();
    parse_str_into(host, &content, base_dir, home_dir, depth, acc)
}

fn parse_str_into(
    host: &str,
    content: &str,
    base_dir: Option<&Path>,
    home_dir: Option<&Path>,
    depth: usize,
    acc: &mut ConfigAccumulator,
) -> Result<(), SshConfigError> {
    // Top-level directives before any Host/Match apply unconditionally.
    let mut active = true;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some((keyword, value)) = split_directive(line) else {
            continue;
        };

        match keyword.as_str() {
            "host" => {
                let patterns = split_args(value);
                active = host_patterns_match(host, &patterns);
            }
            "match" => {
                let tokens = split_args(value);
                if let Some(simple_match) = try_eval_simple_match(host, &tokens) {
                    active = simple_match;
                } else {
                    acc.encountered_match_block = true;
                    active = false;
                }
            }
            "include" => {
                if active {
                    for pattern in split_args(value) {
                        let resolved_paths = expand_include_pattern(&pattern, base_dir, home_dir);
                        for inc_path in resolved_paths {
                            if inc_path.is_file() {
                                parse_file_into(host, &inc_path, home_dir, depth + 1, acc)?;
                            }
                        }
                    }
                }
            }
            _ => {
                if active {
                    apply_directive(&keyword, value, acc);
                }
            }
        }
    }

    Ok(())
}

fn apply_directive(keyword: &str, value: &str, acc: &mut ConfigAccumulator) {
    match keyword {
        "hostname" => {
            if acc.hostname.is_none()
                && let Some(first) = split_args(value).into_iter().next()
            {
                acc.hostname = Some(first);
            }
        }
        "user" => {
            if acc.user.is_none()
                && let Some(first) = split_args(value).into_iter().next()
            {
                acc.user = Some(first);
            }
        }
        "port" => {
            if acc.port.is_none()
                && let Some(first) = split_args(value).into_iter().next()
                && let Ok(p) = first.parse::<u16>()
            {
                acc.port = Some(p);
            }
        }
        "identityfile" => {
            if let Some(first) = split_args(value).into_iter().next()
                && !first.eq_ignore_ascii_case("none")
            {
                acc.identity_files.push(first);
            }
        }
        "proxyjump" => {
            if acc.proxy_jump.is_none() {
                acc.proxy_jump = Some(unquote(value.trim()).to_owned());
            }
        }
        "proxycommand" => {
            if acc.proxy_command.is_none() {
                acc.proxy_command = Some(unquote(value.trim()).to_owned());
            }
        }
        "localforward" => {
            let args = split_args(value);
            if args.len() >= 2
                && let Ok(spec) = ForwardSpec::parse_config_local(&args[0], &args[1])
            {
                acc.local_forwards.push(spec);
            }
        }
        "remoteforward" => {
            let args = split_args(value);
            if args.len() >= 2
                && let Ok(spec) = ForwardSpec::parse_config_remote(&args[0], &args[1])
            {
                acc.remote_forwards.push(spec);
            }
        }
        "dynamicforward" => {
            if let Some(first) = split_args(value).into_iter().next()
                && let Ok(spec) = ForwardSpec::parse_dynamic(&first)
            {
                acc.dynamic_forwards.push(spec);
            }
        }
        "forwardagent" => {
            if acc.forward_agent.is_none()
                && let Some(first) = split_args(value).into_iter().next()
                && let Some(b) = parse_bool(&first)
            {
                acc.forward_agent = Some(b);
            }
        }
        "serveraliveinterval" => {
            if acc.server_alive_interval.is_none()
                && let Some(first) = split_args(value).into_iter().next()
                && let Ok(secs) = first.parse::<u32>()
            {
                acc.server_alive_interval = Some(secs);
            }
        }
        "autobootstrap" => {
            if acc.auto_bootstrap.is_none()
                && let Some(first) = split_args(value).into_iter().next()
                && let Some(b) = parse_bool(&first)
            {
                acc.auto_bootstrap = Some(b);
            }
        }
        _ => {}
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// Evaluate simple `Match all` directly; return `None` for complex `Match` predicates so the
/// oracle flag is raised.
fn try_eval_simple_match(host: &str, tokens: &[String]) -> Option<bool> {
    match tokens {
        [single] if single.eq_ignore_ascii_case("all") => Some(true),
        [kw, pattern_csv] if kw.eq_ignore_ascii_case("host") => {
            let patterns: Vec<String> = pattern_csv.split(',').map(str::to_owned).collect();
            Some(host_patterns_match(host, &patterns))
        }
        _ => None,
    }
}

/// Split an SSH config line into `(lowercase_keyword, raw_value)` supporting both whitespace and `=`.
fn split_directive(line: &str) -> Option<(String, &str)> {
    let mut kw_end = None;
    for (i, ch) in line.char_indices() {
        if ch.is_ascii_whitespace() || ch == '=' {
            kw_end = Some(i);
            break;
        }
    }
    let idx = kw_end?;
    let keyword = line[..idx].to_ascii_lowercase();
    let mut rest = line[idx..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    if keyword.is_empty() || rest.is_empty() {
        return None;
    }
    Some((keyword, rest))
}

/// Split whitespace-separated arguments honoring double quotes.
fn split_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(s)
}

/// OpenSSH `Host` pattern matcher: returns `true` iff at least one positive pattern matches
/// `host` AND no negated (`!pattern`) pattern matches `host`.
pub fn host_patterns_match(host: &str, patterns: &[String]) -> bool {
    let mut positive_matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if glob_match(neg, host) {
                return false;
            }
        } else if glob_match(pat, host) {
            positive_matched = true;
        }
    }
    positive_matched
}

/// Linear-time wildcard matcher supporting `*` (0+ chars) and `?` (any 1 char).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Expand OpenSSH `%h`, `%p`, `%r`, `%n`, and `%%` tokens.
pub fn expand_tokens(
    input: &str,
    hostname: &str,
    host_alias: &str,
    port: u16,
    user: Option<&str>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let fallback_user;
    let resolved_user = match user {
        Some(u) => u,
        None => {
            fallback_user = std::env::var("USER").unwrap_or_default();
            &fallback_user
        }
    };

    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                Some('h') => {
                    chars.next();
                    out.push_str(hostname);
                }
                Some('n') => {
                    chars.next();
                    out.push_str(host_alias);
                }
                Some('p') => {
                    chars.next();
                    out.push_str(&port.to_string());
                }
                Some('r') => {
                    chars.next();
                    out.push_str(resolved_user);
                }
                _ => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Expand leading `~` or `~/` using `home_dir`.
pub fn expand_tilde(path: &str, home_dir: Option<&Path>) -> PathBuf {
    if let Some(home) = home_dir {
        if path == "~" {
            return home.to_path_buf();
        }
        if let Some(rest) = path.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

/// Expand an `Include` pattern (supporting `~`, relative paths against `base_dir`, and `*`/`?`
/// filename globs) into a lexicographically sorted list of matching file paths.
fn expand_include_pattern(
    pattern: &str,
    base_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let expanded = expand_tilde(pattern, home_dir);
    let full = if expanded.is_absolute() {
        expanded
    } else if let Some(base) = base_dir {
        base.join(&expanded)
    } else if let Some(home) = home_dir {
        home.join(".ssh").join(&expanded)
    } else {
        expanded
    };

    let full_str = full.to_string_lossy();
    if !full_str.contains('*') && !full_str.contains('?') {
        return vec![full];
    }

    // Walk path components to expand globs cleanly without external dependencies.
    let mut candidates = Vec::new();
    let mut components = full.components().peekable();
    let mut current_roots = Vec::new();

    if let Some(first) = components.peek() {
        match first {
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                let c = components.next().unwrap();
                current_roots.push(PathBuf::from(c.as_os_str()));
            }
            _ => {
                current_roots.push(PathBuf::from("."));
            }
        }
    }

    for comp in components {
        let seg = comp.as_os_str().to_string_lossy();
        let mut next_roots = Vec::new();
        if seg.contains('*') || seg.contains('?') {
            for root in &current_roots {
                if let Ok(entries) = fs::read_dir(root) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if glob_match(&seg, &name.to_string_lossy()) {
                            next_roots.push(entry.path());
                        }
                    }
                }
            }
        } else {
            for root in &current_roots {
                next_roots.push(root.join(comp.as_os_str()));
            }
        }
        next_roots.sort();
        current_roots = next_roots;
    }

    candidates.extend(current_roots);
    candidates.sort();
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-transfer-sshcfg-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn first_match_wins_wildcards_negation_include_proxyjump_and_tokens() {
        let dir = make_temp_dir("full");
        let conf_d = dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        let fake_home = dir.join("home");
        fs::create_dir_all(&fake_home).unwrap();

        fs::write(
            conf_d.join("10-prod.conf"),
            r#"
Host app-*.prod
    HostName %h.internal.example.com
    User deploy
    Port 2222
    IdentityFile ~/.ssh/keys/%r_%h_ed25519
    ProxyJump bastion.prod
    LocalForward 8080 127.0.0.1:80
    AutoBootstrap yes
"#,
        )
        .unwrap();

        fs::write(
            conf_d.join("20-fallback.conf"),
            r#"
Host *.prod !bastion.prod
    User should_be_ignored
    Port 9999
    ServerAliveInterval 30
    ForwardAgent yes
    ProxyCommand ssh -W %h:%p jump-%r
    DynamicForward 1080
    IdentityFile ~/.ssh/id_fallback
"#,
        )
        .unwrap();

        let main_config = dir.join("config");
        fs::write(
            &main_config,
            r#"
# Top-level include
Include conf.d/*.conf

Host bastion.prod
    HostName 10.0.0.1
    User admin
    AutoBootstrap no

Host *
    User defaultuser
    Port 22
    ServerAliveInterval 60
"#,
        )
        .unwrap();

        // 1. app-1.prod matches 10-prod.conf FIRST, inherits ServerAliveInterval/ForwardAgent/ProxyCommand from 20-fallback.conf.
        let app = parse_ssh_config_with_home("app-1.prod", &main_config, Some(&fake_home)).unwrap();
        assert_eq!(app.host_alias, "app-1.prod");
        assert_eq!(app.hostname, "app-1.prod.internal.example.com");
        assert_eq!(app.user.as_deref(), Some("deploy")); // first-match wins!
        assert_eq!(app.port, 2222); // first-match wins!
        assert_eq!(app.proxy_jump.as_deref(), Some("bastion.prod"));
        assert_eq!(
            app.proxy_command.as_deref(),
            Some("ssh -W app-1.prod.internal.example.com:2222 jump-deploy")
        );
        assert_eq!(app.server_alive_interval, Some(30)); // 20-fallback beats Host *
        assert!(app.forward_agent);
        assert_eq!(app.auto_bootstrap, Some(true));
        assert!(app.auto_bootstrap_enabled());
        assert_eq!(
            app.identity_files,
            vec![
                fake_home.join(".ssh/keys/deploy_app-1.prod.internal.example.com_ed25519"),
                fake_home.join(".ssh/id_fallback"),
            ]
        );
        assert_eq!(
            app.local_forwards,
            vec![ForwardSpec::LocalTcp {
                bind_addr: "127.0.0.1".into(),
                bind_port: 8080,
                remote_host: "127.0.0.1".into(),
                remote_port: 80,
            }]
        );
        assert_eq!(
            app.dynamic_forwards,
            vec![ForwardSpec::DynamicSocks5 {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
            }]
        );

        // 2. bastion.prod is EXCLUDED by `!bastion.prod` in 20-fallback.conf!
        let bastion =
            parse_ssh_config_with_home("bastion.prod", &main_config, Some(&fake_home)).unwrap();
        assert_eq!(bastion.hostname, "10.0.0.1");
        assert_eq!(bastion.user.as_deref(), Some("admin"));
        assert_eq!(bastion.port, 22);
        assert!(!bastion.forward_agent); // skipped 20-fallback.conf due to !bastion.prod
        assert_eq!(bastion.server_alive_interval, Some(60)); // fell through to Host *
        assert_eq!(bastion.auto_bootstrap, Some(false));
        assert!(!bastion.auto_bootstrap_enabled());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_block_detection_and_ssh_g_output_parser() {
        let cfg = r#"
Host custom
    AutoBootstrap no

Match exec "test -f /tmp/corp"
    HostName corp.internal
    Port 2200
"#;
        let parsed = parse_ssh_config_str("custom", cfg, None, None).unwrap();
        assert!(parsed.encountered_match_block);
        assert_eq!(parsed.auto_bootstrap, Some(false));

        let simulated_ssh_g = "\
hostname 192.0.2.55
user ops
port 2200
identityfile ~/.ssh/id_ops
proxyjump gw.corp
forwardagent yes
serveraliveinterval 45
localforward 127.0.0.1:9090 10.0.0.2:9090
";
        let home = Path::new("/home/tester");
        let oracle = parse_ssh_g_output("custom", simulated_ssh_g, Some(home));
        assert_eq!(oracle.hostname, "192.0.2.55");
        assert_eq!(oracle.user.as_deref(), Some("ops"));
        assert_eq!(oracle.port, 2200);
        assert_eq!(oracle.identity_files, vec![PathBuf::from("/home/tester/.ssh/id_ops")]);
        assert_eq!(oracle.proxy_jump.as_deref(), Some("gw.corp"));
        assert!(oracle.forward_agent);
        assert_eq!(oracle.server_alive_interval, Some(45));
        assert_eq!(oracle.local_forwards.len(), 1);
    }

    #[test]
    fn glob_matcher_edge_cases() {
        assert!(glob_match("*.example.com", "a.b.example.com"));
        assert!(glob_match("web-?.prod", "web-3.prod"));
        assert!(!glob_match("web-?.prod", "web-33.prod"));
        assert!(glob_match("*", "anything"));
        assert!(host_patterns_match(
            "db1.prod",
            &["*.prod".into(), "!db2.prod".into()]
        ));
        assert!(!host_patterns_match(
            "db2.prod",
            &["*.prod".into(), "!db2.prod".into()]
        ));
    }

    #[test]
    fn resolve_host_with_oracle_explicit_config_file() {
        let dir = make_temp_dir("oracle");
        let cfg_path = dir.join("ssh_config");
        fs::write(
            &cfg_path,
            "Host api\n  HostName 10.20.30.40\n  User svc\n  Port 2202\n  AutoBootstrap no\n",
        )
        .unwrap();

        let resolved = resolve_host_with_oracle("api", Some(&cfg_path)).unwrap();
        assert_eq!(resolved.hostname, "10.20.30.40");
        assert_eq!(resolved.user.as_deref(), Some("svc"));
        assert_eq!(resolved.port, 2202);
        assert_eq!(resolved.auto_bootstrap, Some(false));
        assert!(!resolved.encountered_match_block);

        let _ = fs::remove_dir_all(&dir);
    }
}
