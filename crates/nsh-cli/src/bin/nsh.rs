//! `nsh` — Post-Quantum Next-Generation Shell CLI (OpenSSH-compatible + Dream UX + Agentic MCP).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use nsh_cli::agent::policy::AgentPolicy;
use nsh_cli::auto_connect::{
    SmartConnectOutcome, SmartConnection, connect_smart_with_guard, install_remote_server,
};
use nsh_cli::client::{
    BulkTransportPreference, DirSyncOptions, DirSyncStats, FileCopyOptions, FileCopyReport,
    TargetOverrides, TargetSpec, format_attach_pty_target, format_persist_pty_target,
    run_dir_copy, run_doctor, run_exec, run_file_copy_with_options, run_interactive_pty,
    run_kill_session, run_mcp_server, run_pq_rekey, split_cp_endpoint, start_local_forwards,
};
use nsh_cli::completions::{generate_completions, parse_shell_kind};
use nsh_cli::proxy_jump::run_stdio_forward;
use nsh_cli::rpc_wire::RemoteAgentBackend;
use nsh_cli::updater::{
    DEFAULT_FLEET_CONCURRENCY, InstallOutcome, LocalUpdateOpts, ManagedServer, RemoteUpdateOpts,
    load_fleet_servers, load_managed_servers, short_hash, update_fleet, update_local,
};
use nsh_crypto::{CapabilityScope, DEFAULT_DELEGATION_TTL_SECS, DelegationToken, HostIdentity};
use nsh_transfer::bootstrap::{BootstrapSpec, build_legacy_ssh_fallback_cmd, should_bootstrap};
use nsh_transfer::delta::ChunkProfile;
use nsh_transfer::forward::ForwardSpec;
use nsh_transfer::ssh_config::resolve_host_with_oracle;
use serde_json::json;

/// Shared connection override options across subcommands.
#[derive(Debug, Clone, Args)]
struct ConnOpts {
    /// Explicit QUIC (UDP) endpoint (`host:port`).
    #[arg(long)]
    quic: Option<String>,

    /// Explicit HTTP/2 Extended CONNECT (TCP) endpoint (`host:port`).
    #[arg(long)]
    h2: Option<String>,

    /// Pin expected server BLAKE3 certificate fingerprint (`nsh-fp:...`).
    #[arg(long)]
    fingerprint: Option<String>,

    /// Remote port (OpenSSH `-p` compatible).
    #[arg(short = 'p', long = "port")]
    port: Option<u16>,

    /// Remote login username (OpenSSH `-l` compatible).
    #[arg(short = 'l', long = "login")]
    user: Option<String>,

    /// Alternate OpenSSH configuration file (OpenSSH `-F` compatible).
    #[arg(short = 'F', long = "config")]
    ssh_config: Option<PathBuf>,

    /// ProxyJump host chain (OpenSSH `-J user@jump1,user@jump2` compatible).
    #[arg(short = 'J', long = "proxy-jump")]
    proxy_jump: Option<String>,
}

impl ConnOpts {
    fn to_overrides(&self) -> TargetOverrides {
        TargetOverrides {
            quic_addr: self.quic.clone(),
            h2_addr: self.h2.clone(),
            port: self.port,
            user: self.user.clone(),
            pinned_fp: self.fingerprint.clone(),
            ssh_config_path: self.ssh_config.clone(),
            identity_files: Vec::new(),
            proxy_jump: self.proxy_jump.clone(),
        }
    }
}

/// Shared connection override options for `nsh cp` (uses OpenSSH `scp`-compatible `-P`
/// for `--port` so `-p` is reserved for `--preserve`).
#[derive(Debug, Clone, Args)]
struct CpConnOpts {
    /// Explicit QUIC (UDP) endpoint (`host:port`).
    #[arg(long)]
    quic: Option<String>,

    /// Explicit HTTP/2 Extended CONNECT (TCP) endpoint (`host:port`).
    #[arg(long)]
    h2: Option<String>,

    /// Pin expected server BLAKE3 certificate fingerprint (`nsh-fp:...`).
    #[arg(long)]
    fingerprint: Option<String>,

    /// Remote port (OpenSSH `scp -P` compatible).
    #[arg(short = 'P', long = "port")]
    port: Option<u16>,

    /// Remote login username (OpenSSH `-l` compatible).
    #[arg(short = 'l', long = "login")]
    user: Option<String>,

    /// Alternate OpenSSH configuration file (OpenSSH `-F` compatible).
    #[arg(short = 'F', long = "config")]
    ssh_config: Option<PathBuf>,

    /// ProxyJump host chain (OpenSSH `-J user@jump1,user@jump2` compatible).
    #[arg(short = 'J', long = "proxy-jump")]
    proxy_jump: Option<String>,
}

impl CpConnOpts {
    fn to_overrides(&self) -> TargetOverrides {
        TargetOverrides {
            quic_addr: self.quic.clone(),
            h2_addr: self.h2.clone(),
            port: self.port,
            user: self.user.clone(),
            pinned_fp: self.fingerprint.clone(),
            ssh_config_path: self.ssh_config.clone(),
            identity_files: Vec::new(),
            proxy_jump: self.proxy_jump.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BulkTransportArg {
    Auto,
    Quic,
    Tcp,
}

impl From<BulkTransportArg> for BulkTransportPreference {
    fn from(arg: BulkTransportArg) -> Self {
        match arg {
            BulkTransportArg::Auto => BulkTransportPreference::Auto,
            BulkTransportArg::Quic => BulkTransportPreference::Quic,
            BulkTransportArg::Tcp => BulkTransportPreference::Tcp,
        }
    }
}

fn resolve_cp_bulk_transport(cli: Option<BulkTransportArg>) -> Result<BulkTransportPreference> {
    if let Some(arg) = cli {
        return Ok(arg.into());
    }
    match std::env::var("NSH_CP_TRANSPORT") {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(BulkTransportPreference::Auto),
            "quic" => Ok(BulkTransportPreference::Quic),
            "tcp" | "pq-tcp" => Ok(BulkTransportPreference::Tcp),
            other => bail!(
                "invalid NSH_CP_TRANSPORT='{other}' (expected 'auto', 'quic', or 'tcp')"
            ),
        },
        _ => Ok(BulkTransportPreference::Auto),
    }
}

fn resolve_cp_stripes(cli: Option<u16>) -> Result<Option<u16>> {
    if let Some(n) = cli {
        return Ok(Some(n));
    }
    match std::env::var("NSH_CP_STRIPES") {
        Ok(raw) if !raw.trim().is_empty() => {
            let n: u16 = raw
                .trim()
                .parse()
                .with_context(|| format!("invalid NSH_CP_STRIPES='{raw}' (expected integer 1..=8)"))?;
            if !(1..=8).contains(&n) {
                bail!("invalid NSH_CP_STRIPES={n} (must be in 1..=8)");
            }
            Ok(Some(n))
        }
        _ => Ok(None),
    }
}

/// Top-level subcommands (`nsh exec|cp|doctor|ls|mcp|rekey|token|bootstrap`).
#[derive(Debug, Parser)]
#[command(
    name = "nsh",
    version,
    about = "NSH — Post-Quantum Carrier-Agile Shell, Delta Transfer & Agentic MCP Client"
)]
struct SubcommandCli {
    #[command(subcommand)]
    command: NshSubcommand,
}

#[derive(Debug, Subcommand)]
enum NshSubcommand {
    /// Execute a command remotely with 8-bit clean stdio or `--json` NDJSON streaming.
    Exec {
        #[command(flatten)]
        conn: ConnOpts,
        /// Emit single-line NDJSON StreamEvent records instead of raw stdio.
        #[arg(long)]
        json: bool,
        /// Target host (`host`, `host:quic_port`, `host:quic_port,h2_port`, or ~/.ssh/config alias).
        target: String,
        /// Command and arguments to execute remotely.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// FastCDC + BLAKE3 resumable delta file and recursive directory copy (`nsh cp [opts] <src...> <dst>`).
    Cp {
        #[command(flatten)]
        conn: CpConnOpts,
        /// Recursively synchronize directories (`-r` / `-R` / `--recursive`).
        #[arg(short = 'r', short_alias = 'R', long = "recursive")]
        recursive: bool,
        /// Preserve POSIX file permissions and modification timestamps (`-p` / `--preserve`).
        #[arg(short = 'p', long = "preserve")]
        preserve: bool,
        /// Delete extraneous files/directories in destination not present in source (`-r`).
        #[arg(long)]
        delete: bool,
        /// Exclude files/directories matching glob pattern (repeatable, e.g. `--exclude target`).
        #[arg(long = "exclude", value_name = "PATTERN")]
        excludes: Vec<String>,
        /// Use smaller 32 KiB average FastCDC chunks (faster dedup for small files).
        #[arg(long)]
        small_chunks: bool,
        /// Emit transfer stats and telemetry as JSON.
        #[arg(long)]
        json: bool,
        /// Print per-phase timing and transport telemetry after transfer.
        #[arg(long)]
        stats: bool,
        /// Verbose output (prints detailed transport telemetry).
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Bulk data-plane transport (`auto`, `quic`, `tcp`; falls back to `NSH_CP_TRANSPORT`).
        #[arg(long, value_enum)]
        bulk_transport: Option<BulkTransportArg>,
        /// Parallel bulk stripe count (`1..=8`; falls back to `NSH_CP_STRIPES`).
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=8))]
        stripes: Option<u16>,
        /// Source path(s) followed by destination path (local paths or `target:/remote/path`).
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
    },

    /// Attach to an existing persistent remote PTY session (`~d` to detach).
    Attach {
        #[command(flatten)]
        conn: ConnOpts,
        /// Target host (`[user@]host[:quic_port[,h2_port]]` or ~/.ssh/config alias).
        target: String,
        /// Optional session ID, name, or unique ID prefix (defaults to most recently detached).
        session: Option<String>,
    },

    /// Terminate a persistent remote PTY session by ID, name, or unique ID prefix.
    KillSession {
        #[command(flatten)]
        conn: ConnOpts,
        /// Emit result as JSON.
        #[arg(long)]
        json: bool,
        /// Target host.
        target: String,
        /// Persistent session ID, name, or unique ID prefix.
        session: String,
    },

    /// Generate standalone shell completion scripts (`bash`, `zsh`, or `fish`).
    Completions {
        /// Target shell (`bash`, `zsh`, or `fish`).
        shell: String,
    },

    /// Inspect live PQ cipher suite, carrier status, RTT, server telemetry, and terminal capabilities.
    Doctor {
        #[command(flatten)]
        conn: ConnOpts,
        /// Emit diagnostic report as JSON.
        #[arg(long)]
        json: bool,
        /// Target host.
        target: String,
    },

    /// List active remote PTY sessions on the target daemon.
    Ls {
        #[command(flatten)]
        conn: ConnOpts,
        /// Emit session list as JSON.
        #[arg(long)]
        json: bool,
        /// Target host.
        target: String,
    },

    /// Launch built-in MCP JSON-RPC 2.0 server over stdio backed by a live PQ session.
    Mcp {
        #[command(flatten)]
        conn: ConnOpts,
        /// Path to an AgentPolicy JSON file enforcing least-privilege agent constraints.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Target host.
        target: String,
    },

    /// Trigger a live hybrid ML-KEM-768 + X25519 PQ-PCS asymmetric ratchet with the server.
    Rekey {
        #[command(flatten)]
        conn: ConnOpts,
        /// Target host.
        target: String,
    },

    /// Mint or inspect short-lived attenuated capability delegation tokens (replaces `ssh -A`).
    Token {
        #[command(subcommand)]
        action: TokenSubcommand,
    },

    /// Preview or execute Day-0 unprivileged `nshd` auto-bootstrap over legacy SSH-2.0.
    Bootstrap {
        /// Alternate OpenSSH config file (`-F`).
        #[arg(short = 'F', long = "config")]
        ssh_config: Option<PathBuf>,
        /// Path to local static `nshd` binary to checksum and deploy.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Execute the bootstrap probe over `ssh` (default prints commands cleanly).
        #[arg(long)]
        execute: bool,
        /// Target SSH host or alias.
        host: String,
    },

    /// Install `nshd` (+ `nsh`) on a remote host over SSH and configure a persistent daemon.
    InstallServer {
        /// Alternate OpenSSH config file (`-F`).
        #[arg(short = 'F', long = "config")]
        ssh_config: Option<PathBuf>,
        /// Path to local static `nshd` binary to upload.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Base URL serving `nsh-<os>-<arch>`, `nshd-<os>-<arch>`, and `BLAKE3SUMS` (overrides `NSH_UPDATE_URL`).
        #[arg(long)]
        from_url: Option<String>,
        /// Install system-wide into `/usr/local/bin` (uses `sudo` on remote host).
        #[arg(long)]
        system: bool,
        /// Target SSH host (`[user@]host` or `~/.ssh/config` alias).
        host: String,
    },

    /// 1-line self-update for local `nsh`/`nshd` and parallel remote server / `--all` fleet rollout.
    Update {
        /// Roll out updated binaries to every managed server in `~/.nsh/servers` + `~/.nsh/known_hosts`.
        #[arg(long)]
        all: bool,
        /// Skip updating local `nsh`/`nshd` (roll out existing local binaries to remote servers only).
        #[arg(long)]
        no_local: bool,
        /// Skip `git pull --ff-only` before building from a local source checkout.
        #[arg(long)]
        no_pull: bool,
        /// Local NSH source checkout directory (overrides `~/.nsh/source_dir`).
        #[arg(long)]
        source: Option<PathBuf>,
        /// Base URL serving `nsh-<os>-<arch>`, `nshd-<os>-<arch>`, and `BLAKE3SUMS` (overrides `NSH_UPDATE_URL`).
        #[arg(long)]
        from_url: Option<String>,
        /// Override local install prefix (default: writable current executable directory, else `~/.local/bin`).
        #[arg(long)]
        prefix: Option<PathBuf>,
        /// Install remote binaries system-wide into `/usr/local/bin` (uses `sudo` on remote host).
        #[arg(long)]
        system: bool,
        /// Preview planned local and remote updates without modifying any files or restarting services.
        #[arg(long)]
        dry_run: bool,
        /// Maximum number of remote servers updated in parallel.
        #[arg(long, default_value_t = DEFAULT_FLEET_CONCURRENCY)]
        concurrency: usize,
        /// Alternate OpenSSH config file (`-F`).
        #[arg(short = 'F', long = "config")]
        ssh_config: Option<PathBuf>,
        /// Optional remote hosts (`[user@]host` or `~/.ssh/config` aliases) to update after local build.
        hosts: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TokenSubcommand {
    /// Mint a short-lived Ed25519-signed attenuated capability delegation token.
    Mint {
        /// Fingerprint of the authorized intermediate/delegate host (`nsh-fp:...`).
        #[arg(long)]
        delegate: String,
        /// Fingerprint of the destination target host (`nsh-fp:...`).
        #[arg(long)]
        target: String,
        /// Attenuated scope (`exec:<cmd>`, `read:<path>`, `write:<path>`, `tcp:<host:port>`, `git:<repo>[:ro|:rw]`).
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// Token lifetime in seconds (1..=300).
        #[arg(long, default_value_t = DEFAULT_DELEGATION_TTL_SECS)]
        ttl: u64,
        /// Identity directory holding the delegator Ed25519 signing key.
        #[arg(long)]
        identity_dir: Option<PathBuf>,
        /// Print structured JSON including token metadata.
        #[arg(long)]
        json: bool,
    },
}

/// OpenSSH-compatible direct invocation (`nsh [opts] <target> [cmd...]`), seamlessly
/// supporting `git` (`GIT_SSH_COMMAND`) and `rsync -e "nsh ..."`.
#[derive(Debug, Parser)]
#[command(
    name = "nsh",
    version,
    about = "NSH — OpenSSH-compatible Post-Quantum Shell"
)]
struct DirectConnectArgs {
    #[command(flatten)]
    conn: ConnOpts,

    /// Identity file path (OpenSSH `-i` compatibility).
    #[arg(short = 'i')]
    identity: Vec<PathBuf>,

    /// Local TCP / UDP / Unix forward (`-L [bind:]port:host:port`, `udp://...`, `/a:/b`).
    #[arg(short = 'L')]
    local_forwards: Vec<String>,

    /// Remote TCP forward (`-R [bind:]port:host:port`).
    #[arg(short = 'R')]
    remote_forwards: Vec<String>,

    /// Dynamic SOCKS5 proxy (`-D [bind:]port`).
    #[arg(short = 'D')]
    dynamic_forwards: Vec<String>,

    /// OpenSSH `-o Key=Value` compatibility options (ignored or mapped cleanly).
    #[arg(short = 'o')]
    ssh_options: Vec<String>,

    /// Disable pseudo-terminal allocation (OpenSSH `-T`).
    #[arg(short = 'T')]
    disable_tty: bool,

    /// Force pseudo-terminal allocation (OpenSSH `-t`).
    #[arg(short = 't')]
    force_tty: bool,

    /// Do not execute a remote command; keep port forwards active (OpenSSH `-N`).
    #[arg(short = 'N')]
    no_command: bool,

    /// Quiet mode (OpenSSH `-q`).
    #[arg(short = 'q')]
    quiet: bool,

    /// Forward stdin and stdout to `host:port` over the target (OpenSSH `-W host:port`).
    #[arg(short = 'W')]
    stdio_forward: Option<String>,

    /// Create or attach to a persistent detachable remote PTY session (`~d` to detach).
    #[arg(long)]
    persist: bool,

    /// Named persistent session (implies `--persist`; OpenSSH `-S` compatible).
    #[arg(short = 'S', long = "session")]
    session: Option<String>,

    /// Emit NDJSON StreamEvents when executing a command.
    #[arg(long)]
    json: bool,

    /// Target host (`[user@]host[:quic_port[,h2_port]]` or `~/.ssh/config` alias).
    target: String,

    /// Optional remote command (interactive PTY if omitted).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    cmd: Vec<String>,
}

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "exec",
    "cp",
    "attach",
    "kill-session",
    "doctor",
    "ls",
    "mcp",
    "rekey",
    "token",
    "bootstrap",
    "install-server",
    "update",
    "completions",
    "help",
];

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();

    // Sub-10ms fast path for --version / -V before initializing Tokio or tracing.
    if raw_args.len() == 2 && (raw_args[1] == "--version" || raw_args[1] == "-V") {
        println!("nsh {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if raw_args.len() == 2 && (raw_args[1] == "--help" || raw_args[1] == "-h") {
        // Show rich top-level subcommand help.
        let _ = SubcommandCli::try_parse_from(&raw_args).map_err(|e| e.print());
        eprintln!(
            "\nDirect OpenSSH-compatible mode:\n  \
             nsh [-p PORT] [-l USER] [-i KEY] [-J JUMP] [-W HOST:PORT] [--persist] [-S NAME] [-L FWD] [-D SOCKS] [-F CFG] [--quic ADDR] [--h2 ADDR] <target> [cmd...]"
        );
        return ExitCode::SUCCESS;
    }

    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .try_init();

    let is_subcommand = raw_args
        .get(1)
        .is_some_and(|first| KNOWN_SUBCOMMANDS.contains(&first.as_str()));

    if is_subcommand {
        let parsed = SubcommandCli::parse_from(&raw_args);
        // `token` and `completions` run synchronously without needing Tokio (sub-5ms).
        if let NshSubcommand::Token { action } = parsed.command {
            return match handle_token(action) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("nsh token: {e:#}");
                    ExitCode::from(1)
                }
            };
        }
        if let NshSubcommand::Completions { shell } = parsed.command {
            return match parse_shell_kind(&shell) {
                Ok(kind) => {
                    print!("{}", generate_completions(kind));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("nsh completions: {e:#}");
                    ExitCode::from(1)
                }
            };
        }

        let rt = match build_runtime() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("nsh: runtime error: {e}");
                return ExitCode::from(255);
            }
        };

        let res = rt.block_on(run_subcommand(parsed.command));
        rt.shutdown_background();
        match res {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("nsh: {err:#}");
                ExitCode::from(255)
            }
        }
    } else {
        let direct = DirectConnectArgs::parse_from(&raw_args);
        let rt = match build_runtime() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("nsh: runtime error: {e}");
                return ExitCode::from(255);
            }
        };

        let res = rt.block_on(run_direct(direct));
        rt.shutdown_background();
        match res {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                if !raw_args.iter().any(|a| a == "-q") {
                    eprintln!("nsh: {err:#}");
                }
                ExitCode::from(255)
            }
        }
    }
}

fn build_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("build Tokio runtime")
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from((code & 0xFF) as u8)
    }
}

fn format_exec_target(cmd: &[String]) -> Result<String> {
    if cmd.len() == 1 {
        Ok(cmd[0].clone())
    } else {
        Ok(format!("argv:{}", serde_json::to_string(cmd)?))
    }
}

async fn connect_required(spec: &TargetSpec) -> Result<SmartConnection> {
    match connect_smart_with_guard(spec, false).await? {
        SmartConnectOutcome::Connected(conn) => Ok(*conn),
        SmartConnectOutcome::FallbackLegacySsh(reason) => {
            bail!("could not establish NSH session to {}: {reason}", spec.host)
        }
    }
}

async fn run_legacy_ssh_fallback(args: &DirectConnectArgs) -> Result<i32> {
    let ssh_bin = if std::path::Path::new("/usr/bin/ssh").is_file() {
        "/usr/bin/ssh"
    } else {
        "ssh"
    };

    let mut ssh_args: Vec<String> = Vec::new();
    if let Some(port) = args.conn.port {
        ssh_args.push("-p".into());
        ssh_args.push(port.to_string());
    }
    if let Some(ref user) = args.conn.user {
        ssh_args.push("-l".into());
        ssh_args.push(user.clone());
    }
    if let Some(ref cfg) = args.conn.ssh_config {
        ssh_args.push("-F".into());
        ssh_args.push(cfg.to_string_lossy().into_owned());
    }
    if let Some(ref jump) = args.conn.proxy_jump {
        ssh_args.push("-J".into());
        ssh_args.push(jump.clone());
    }
    if let Some(ref stdio_w) = args.stdio_forward {
        ssh_args.push("-W".into());
        ssh_args.push(stdio_w.clone());
    }
    for id in &args.identity {
        ssh_args.push("-i".into());
        ssh_args.push(id.to_string_lossy().into_owned());
    }
    for fwd in &args.local_forwards {
        ssh_args.push("-L".into());
        ssh_args.push(fwd.clone());
    }
    for fwd in &args.remote_forwards {
        ssh_args.push("-R".into());
        ssh_args.push(fwd.clone());
    }
    for fwd in &args.dynamic_forwards {
        ssh_args.push("-D".into());
        ssh_args.push(fwd.clone());
    }
    for opt in &args.ssh_options {
        ssh_args.push("-o".into());
        ssh_args.push(opt.clone());
    }
    if args.disable_tty {
        ssh_args.push("-T".into());
    }
    if args.force_tty {
        ssh_args.push("-t".into());
    }
    if args.no_command {
        ssh_args.push("-N".into());
    }
    if args.quiet {
        ssh_args.push("-q".into());
    }

    ssh_args.push("--".into());
    ssh_args.push(args.target.clone());
    ssh_args.extend(args.cmd.iter().cloned());

    let status = tokio::process::Command::new(ssh_bin)
        .args(&ssh_args)
        .status()
        .await
        .with_context(|| format!("execute legacy SSH fallback ({ssh_bin})"))?;

    Ok(status.code().unwrap_or(255))
}

async fn run_direct(args: DirectConnectArgs) -> Result<i32> {
    let mut overrides = args.conn.to_overrides();
    overrides.identity_files = args.identity.clone();
    let spec = TargetSpec::parse(&args.target, &overrides)?;

    let conn = match connect_smart_with_guard(&spec, true).await? {
        SmartConnectOutcome::Connected(conn) => *conn,
        SmartConnectOutcome::FallbackLegacySsh(reason) => {
            if !args.quiet {
                eprintln!("nsh: falling back to ssh ({reason})");
            }
            return run_legacy_ssh_fallback(&args).await;
        }
    };

    let mux = conn.mux.clone();
    let res: Result<i32> = async {
        // `-W host:port` OpenSSH stdio forward mode (e.g. `ProxyCommand nsh -W %h:%p bastion`).
        if let Some(ref target_hp) = args.stdio_forward {
            run_stdio_forward(mux.clone(), target_hp, tokio::io::stdin(), tokio::io::stdout())
                .await?;
            return Ok(0);
        }

        // Parse and bind any -L / -R / -D port forwards.
        let mut forward_specs = Vec::new();
        for s in &args.local_forwards {
            forward_specs.push(ForwardSpec::parse_local(s)?);
        }
        for s in &args.remote_forwards {
            forward_specs.push(ForwardSpec::parse_remote(s)?);
        }
        for s in &args.dynamic_forwards {
            forward_specs.push(ForwardSpec::parse_dynamic(s)?);
        }
        if let Some(ref cfg) = spec.ssh_config {
            forward_specs.extend(cfg.local_forwards.iter().cloned());
            forward_specs.extend(cfg.dynamic_forwards.iter().cloned());
        }
        let _forward_handles = if !forward_specs.is_empty() {
            start_local_forwards(mux.clone(), &forward_specs).await?
        } else {
            Vec::new()
        };

        if args.no_command {
            // Keep tunnel open until Ctrl-C.
            let _ = tokio::signal::ctrl_c().await;
            return Ok(0);
        }

        if args.persist || args.session.is_some() {
            let cmd_opt = if args.cmd.is_empty() {
                None
            } else {
                Some(args.cmd.join(" "))
            };
            let persist_target =
                format_persist_pty_target(args.session.as_deref(), cmd_opt.as_deref());
            return run_interactive_pty(mux.clone(), Some(&persist_target)).await;
        }

        if args.cmd.is_empty() || (args.force_tty && !args.disable_tty) {
            let shell_override = if args.cmd.is_empty() {
                None
            } else {
                Some(args.cmd.join(" "))
            };
            run_interactive_pty(mux.clone(), shell_override.as_deref()).await
        } else {
            let cmd_target = format_exec_target(&args.cmd)?;
            if stdin_is_background_tty() {
                run_exec(
                    mux.clone(),
                    &cmd_target,
                    args.json,
                    tokio::io::empty(),
                    tokio::io::stdout(),
                    tokio::io::stderr(),
                )
                .await
            } else {
                run_exec(
                    mux.clone(),
                    &cmd_target,
                    args.json,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                    tokio::io::stderr(),
                )
                .await
            }
        }
    }
    .await;

    conn.close().await;
    res
}

fn join_remote_path(base: &str, child_name: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{child_name}")
    } else {
        format!("{trimmed}/{child_name}")
    }
}

fn print_file_copy_report(report: &FileCopyReport, stats: bool, verbose: bool) {
    let t = &report.telemetry;
    let elapsed = (t.total_ms / 1000.0).max(1e-6);
    let transport_tag = if t.stripes > 0 {
        format!("[{} x{}]", t.bulk_transport, t.stripes)
    } else {
        format!("[{}]", t.bulk_transport)
    };
    println!(
        "transferred {} / {} bytes in {:.2}s ({:.1} MB/s {}; {} blocks sent, {} reused, {:.1}% wire savings)",
        report.stats.bytes_transferred,
        report.stats.total_bytes,
        elapsed,
        t.effective_mb_s,
        transport_tag,
        report.stats.chunks_sent,
        report.stats.chunks_reused,
        report.stats.savings_pct
    );
    if stats || verbose {
        println!(
            "telemetry: mode={} transport={} stripes={} wire={}B phases(hs={:.1}ms data={:.1}ms sync={:.1}ms total={:.1}ms) speed(eff={:.2}MB/s data={:.2}MB/s)",
            t.sync_mode,
            t.bulk_transport,
            t.stripes,
            t.wire_bytes,
            t.handshake_ms,
            t.data_ms,
            t.finalize_sync_ms,
            t.total_ms,
            t.effective_mb_s,
            t.data_mb_s,
        );
        if let Some(ref q) = t.quic {
            println!(
                "quic(conns={}): tx_ios={} tx_dgrams={} (batch={:.1}) rx_ios={} rx_dgrams={} (batch={:.1})",
                q.quic_connections,
                q.udp_tx_ios,
                q.udp_tx_datagrams,
                q.avg_tx_batch,
                q.udp_rx_ios,
                q.udp_rx_datagrams,
                q.avg_rx_batch,
            );
            println!(
                "path: sent_pkts={} lost_pkts={} ({:.2}%) cong_events={} cwnd={:.1}KiB rtt={:.1}ms min_rtt={:.1}ms mtu={}",
                q.sent_packets,
                q.lost_packets,
                q.loss_pct,
                q.congestion_events,
                q.cwnd_bytes as f64 / 1024.0,
                q.rtt_ms,
                q.min_rtt_ms,
                q.current_mtu,
            );
        }
    }
}

fn print_dir_sync_stats(dir_stats: &DirSyncStats) {
    let elapsed = (dir_stats.elapsed_ms as f64 / 1000.0).max(1e-6);
    let mb_s = (dir_stats.total_bytes as f64 / (1024.0 * 1024.0)) / elapsed;
    println!(
        "synced {} files ({} skipped, {} tiny-bundled, {} dirs, {} symlinks, {} deleted) — {} bytes ({} wire bytes) in {:.2}s ({:.1} MB/s)",
        dir_stats.files_transferred,
        dir_stats.files_skipped,
        dir_stats.tiny_bundled_files,
        dir_stats.dirs_created,
        dir_stats.symlinks_created,
        dir_stats.files_deleted,
        dir_stats.total_bytes,
        dir_stats.wire_bytes,
        elapsed,
        mb_s,
    );
}

async fn run_subcommand(cmd: NshSubcommand) -> Result<i32> {
    match cmd {
        NshSubcommand::Exec {
            conn,
            json,
            target,
            cmd,
        } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let cmd_target = format_exec_target(&cmd)?;
            let res = if stdin_is_background_tty() {
                run_exec(
                    smart.mux.clone(),
                    &cmd_target,
                    json,
                    tokio::io::empty(),
                    tokio::io::stdout(),
                    tokio::io::stderr(),
                )
                .await
            } else {
                run_exec(
                    smart.mux.clone(),
                    &cmd_target,
                    json,
                    tokio::io::stdin(),
                    tokio::io::stdout(),
                    tokio::io::stderr(),
                )
                .await
            };
            smart.close().await;
            res
        }
        NshSubcommand::Cp {
            conn,
            recursive,
            preserve,
            delete,
            excludes,
            small_chunks,
            json,
            stats,
            verbose,
            bulk_transport,
            stripes,
            paths,
        } => {
            if paths.len() < 2 {
                bail!("nsh cp requires at least one source and one destination");
            }
            let profile = if small_chunks {
                ChunkProfile::SMALL
            } else {
                ChunkProfile::DEFAULT
            };
            let copy_opts = FileCopyOptions {
                profile,
                bulk_transport: resolve_cp_bulk_transport(bulk_transport)?,
                stripes: resolve_cp_stripes(stripes)?,
            };
            let dir_opts = DirSyncOptions {
                preserve,
                delete,
                excludes,
                follow_symlinks: false,
                file_copy_opts: copy_opts,
                ..Default::default()
            };

            let dst_raw = &paths[paths.len() - 1];
            let srcs_raw = &paths[..paths.len() - 1];
            let multi_src = srcs_raw.len() > 1;
            let dst_remote = split_cp_endpoint(dst_raw);

            let mut json_outputs: Vec<serde_json::Value> = Vec::with_capacity(srcs_raw.len());

            if let Some((target_str, dst_remote_path)) = dst_remote {
                // Upload: all sources must be local paths.
                for src_raw in srcs_raw {
                    if split_cp_endpoint(src_raw).is_some() {
                        bail!(
                            "remote-to-remote copy is not supported; specify local source(s) and one remote destination"
                        );
                    }
                }

                let dst_remote_raw = dst_remote_path.to_string_lossy().into_owned();
                let dst_has_trailing_slash = dst_raw.ends_with('/');

                let spec = TargetSpec::parse(&target_str, &conn.to_overrides())?;
                let smart = connect_required(&spec).await?;
                let mux = smart.mux.clone();

                let op_res: Result<()> = async {
                    for src_raw in srcs_raw {
                        let local_src = PathBuf::from(src_raw);
                        let is_local_dir = local_src.is_dir();

                        let effective_remote = if multi_src || dst_has_trailing_slash {
                            let base_name = local_src
                                .file_name()
                                .and_then(|n| n.to_str())
                                .ok_or_else(|| {
                                    anyhow!(
                                        "cannot determine basename for local path '{}'",
                                        local_src.display()
                                    )
                                })?;
                            join_remote_path(&dst_remote_raw, base_name)
                        } else {
                            dst_remote_raw.clone()
                        };

                        if is_local_dir {
                            let dir_stats = run_dir_copy(
                                mux.clone(),
                                &local_src,
                                &effective_remote,
                                true,
                                &dir_opts,
                            )
                            .await?;
                            if json {
                                json_outputs.push(serde_json::to_value(&dir_stats)?);
                            } else {
                                print_dir_sync_stats(&dir_stats);
                            }
                        } else {
                            let report = run_file_copy_with_options(
                                mux.clone(),
                                &local_src,
                                Path::new(&effective_remote),
                                true,
                                copy_opts,
                            )
                            .await?;
                            if json {
                                json_outputs.push(serde_json::to_value(&report)?);
                            } else {
                                print_file_copy_report(&report, stats, verbose);
                            }
                        }
                    }
                    Ok(())
                }
                .await;

                smart.close().await;
                op_res?;
            } else {
                // Download: all sources must be remote (`target:/remote/path`).
                let mut remote_srcs: Vec<(String, PathBuf)> = Vec::with_capacity(srcs_raw.len());
                for src_raw in srcs_raw {
                    let Some(parsed) = split_cp_endpoint(src_raw) else {
                        bail!(
                            "neither src nor dst is remote (use host:/path or host:port,h2port:/path)"
                        );
                    };
                    remote_srcs.push(parsed);
                }

                let local_dst_root = PathBuf::from(dst_raw);
                let dst_has_trailing_slash = dst_raw.ends_with('/');
                if multi_src {
                    std::fs::create_dir_all(&local_dst_root).with_context(|| {
                        format!(
                            "create local destination directory {}",
                            local_dst_root.display()
                        )
                    })?;
                }

                // Reuse a single connection when consecutive sources share the same target.
                let mut active_conn: Option<(String, SmartConnection)> = None;
                let op_res: Result<()> = async {
                    for (src_target, remote_path) in remote_srcs {
                        let need_new = active_conn
                            .as_ref()
                            .is_none_or(|(prev_target, _)| prev_target != &src_target);
                        if need_new {
                            if let Some((_, old_conn)) = active_conn.take() {
                                old_conn.close().await;
                            }
                            let spec = TargetSpec::parse(&src_target, &conn.to_overrides())?;
                            let new_conn = connect_required(&spec).await?;
                            active_conn = Some((src_target, new_conn));
                        }
                        let mux = active_conn
                            .as_ref()
                            .expect("active_conn initialized")
                            .1
                            .mux
                            .clone();

                        let join_basename = multi_src
                            || dst_has_trailing_slash
                            || (!recursive && local_dst_root.is_dir());
                        let effective_local = if join_basename {
                            let base_name = remote_path
                                .file_name()
                                .ok_or_else(|| {
                                    anyhow!(
                                        "cannot determine basename for remote path '{}'",
                                        remote_path.display()
                                    )
                                })?;
                            local_dst_root.join(base_name)
                        } else {
                            local_dst_root.clone()
                        };

                        if recursive {
                            let remote_str = remote_path.to_string_lossy();
                            let dir_stats = run_dir_copy(
                                mux,
                                &effective_local,
                                &remote_str,
                                false,
                                &dir_opts,
                            )
                            .await?;
                            if json {
                                json_outputs.push(serde_json::to_value(&dir_stats)?);
                            } else {
                                print_dir_sync_stats(&dir_stats);
                            }
                        } else {
                            let report = run_file_copy_with_options(
                                mux,
                                &remote_path,
                                &effective_local,
                                false,
                                copy_opts,
                            )
                            .await?;
                            if json {
                                json_outputs.push(serde_json::to_value(&report)?);
                            } else {
                                print_file_copy_report(&report, stats, verbose);
                            }
                        }
                    }
                    Ok(())
                }
                .await;

                if let Some((_, last_conn)) = active_conn.take() {
                    last_conn.close().await;
                }
                op_res?;
            }

            if json {
                if json_outputs.len() == 1 {
                    println!("{}", serde_json::to_string(&json_outputs[0])?);
                } else {
                    println!("{}", serde_json::to_string(&json_outputs)?);
                }
            }
            Ok(0)
        }
        NshSubcommand::Attach {
            conn,
            target,
            session,
        } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let attach_target = format_attach_pty_target(session.as_deref());
            let res = run_interactive_pty(smart.mux.clone(), Some(&attach_target)).await;
            smart.close().await;
            res
        }
        NshSubcommand::KillSession {
            conn,
            json,
            target,
            session,
        } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let res = run_kill_session(smart.mux.clone(), &session).await;
            smart.close().await;
            let killed = res?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "target": target,
                        "session": session,
                        "killed": killed,
                    }))?
                );
            } else if killed {
                println!("Killed persistent session '{session}' on {target}.");
            } else {
                eprintln!("nsh: no persistent session matching '{session}' on {target}.");
            }
            Ok(if killed { 0 } else { 1 })
        }
        NshSubcommand::Completions { shell } => {
            let kind = parse_shell_kind(&shell)?;
            print!("{}", generate_completions(kind));
            Ok(0)
        }
        NshSubcommand::Doctor { conn, json, target } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let res = run_doctor(smart.mux.clone(), &target).await;
            smart.close().await;
            let report = res?;

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("{}", report.format_pretty());
            }
            Ok(if report.healthy { 0 } else { 1 })
        }
        NshSubcommand::Ls { conn, json, target } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let backend = RemoteAgentBackend::new(smart.mux.clone(), &target);
            let res = backend.list_sessions().await;
            smart.close().await;
            let sessions = res?;

            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else if sessions.is_empty() {
                println!("No active PTY sessions on {target}.");
            } else {
                println!(
                    "{:<10} {:<16} {:<14} {:<9} {:<24} TARGET",
                    "STATE", "NAME", "ID", "SIZE", "CWD"
                );
                for s in &sessions {
                    let state = s.state.as_deref().unwrap_or("live");
                    let name = s.name.as_deref().unwrap_or("-");
                    let short_id = &s.session_id[..s.session_id.len().min(12)];
                    let size = format!("{}x{}", s.rows, s.cols);
                    let cwd = s.cwd.as_deref().unwrap_or("-");
                    println!(
                        "{:<10} {:<16} {:<14} {:<9} {:<24} {}",
                        state, name, short_id, size, cwd, s.target
                    );
                }
            }
            Ok(0)
        }
        NshSubcommand::Mcp {
            conn,
            policy,
            target,
        } => {
            let agent_policy = match policy {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path)
                        .with_context(|| format!("read AgentPolicy from {}", path.display()))?;
                    serde_json::from_str::<AgentPolicy>(&raw)
                        .with_context(|| format!("parse AgentPolicy JSON {}", path.display()))?
                }
                None => default_mcp_policy(),
            };
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let res = run_mcp_server(smart.mux.clone(), &target, agent_policy).await;
            smart.close().await;
            res?;
            Ok(0)
        }
        NshSubcommand::Rekey { conn, target } => {
            let spec = TargetSpec::parse(&target, &conn.to_overrides())?;
            let smart = connect_required(&spec).await?;
            let res = run_pq_rekey(smart.mux.clone()).await;
            smart.close().await;
            let new_epoch = res?;
            println!(
                "PQ-PCS ratchet complete (ML-KEM-768 + X25519): active epoch = {new_epoch}"
            );
            Ok(0)
        }
        NshSubcommand::Bootstrap {
            ssh_config,
            binary,
            execute,
            host,
        } => {
            handle_bootstrap(&host, ssh_config.as_deref(), binary.as_deref(), execute).await?;
            Ok(0)
        }
        NshSubcommand::InstallServer {
            ssh_config,
            binary,
            from_url,
            system,
            host,
        } => {
            install_remote_server(
                &host,
                ssh_config.as_deref(),
                binary.as_deref(),
                from_url.as_deref(),
                system,
            )
            .await?;
            Ok(0)
        }
        NshSubcommand::Update {
            all,
            no_local,
            no_pull,
            source,
            from_url,
            prefix,
            system,
            dry_run,
            concurrency,
            ssh_config,
            hosts,
        } => {
            handle_update(UpdateCliArgs {
                all,
                no_local,
                no_pull,
                source,
                from_url,
                prefix,
                system,
                dry_run,
                concurrency,
                ssh_config,
                hosts,
            })
            .await
        }
        NshSubcommand::Token { action } => {
            handle_token(action)?;
            Ok(0)
        }
    }
}

fn default_mcp_policy() -> AgentPolicy {
    let now = now_unix_secs();
    AgentPolicy {
        agent_id: "nsh-mcp-default".into(),
        expires_at_unix: now.saturating_add(3600),
        allow_exec_prefixes: vec!["*".into()],
        deny_exec_patterns: vec!["rm -rf".into()],
        allowed_paths: vec!["/".into()],
        allow_writes: false,
        allow_port_forward: false,
        max_timeout_ms: 30_000,
    }
}

fn parse_capability_scope(raw: &str) -> Result<CapabilityScope> {
    let (kind, rest) = raw
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid scope '{raw}' (expected kind:value, e.g. exec:git status, read:/var/log, write:/tmp, tcp:127.0.0.1:5432, git:org/repo:ro)"))?;
    match kind {
        "exec" => {
            let cmds: Vec<String> = rest
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if cmds.is_empty() {
                bail!("exec scope requires at least one command");
            }
            Ok(CapabilityScope::ExecAllowlist(cmds))
        }
        "read" => Ok(CapabilityScope::FileRead(rest.to_owned())),
        "write" => Ok(CapabilityScope::FileWrite(rest.to_owned())),
        "tcp" => Ok(CapabilityScope::TcpForward(rest.to_owned())),
        "git" => {
            if let Some(repo) = rest.strip_suffix(":ro") {
                Ok(CapabilityScope::GitRepo {
                    repo: repo.to_owned(),
                    read_only: true,
                })
            } else if let Some(repo) = rest.strip_suffix(":rw") {
                Ok(CapabilityScope::GitRepo {
                    repo: repo.to_owned(),
                    read_only: false,
                })
            } else {
                Ok(CapabilityScope::GitRepo {
                    repo: rest.to_owned(),
                    read_only: true,
                })
            }
        }
        other => bail!("unknown capability scope kind '{other}'"),
    }
}

fn handle_token(action: TokenSubcommand) -> Result<()> {
    match action {
        TokenSubcommand::Mint {
            delegate,
            target,
            scopes,
            ttl,
            identity_dir,
            json,
        } => {
            let parsed_scopes: Vec<CapabilityScope> = scopes
                .iter()
                .map(|s| parse_capability_scope(s))
                .collect::<Result<Vec<_>>>()?;

            let id_dir = identity_dir.unwrap_or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir)
                    .join(".nsh")
                    .join("identity")
            });

            let identity = HostIdentity::load_or_generate(&id_dir, &["localhost", "127.0.0.1"])?;
            let keypair = identity.ed25519_key_pair()?;
            let now = now_unix_secs();

            let token = DelegationToken::mint(
                &keypair,
                delegate,
                target,
                parsed_scopes,
                now,
                ttl,
            )?;
            let encoded = token.to_base64()?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "token_b64": encoded,
                        "delegator_fp": token.delegator_fp,
                        "delegate_host_fp": token.delegate_host_fp,
                        "target_host_fp": token.target_host_fp,
                        "issued_at_unix": token.issued_at_unix,
                        "expires_at_unix": token.expires_at_unix,
                        "scopes": token.scopes,
                    }))?
                );
            } else {
                println!("{encoded}");
            }
            Ok(())
        }
    }
}

async fn handle_bootstrap(
    host: &str,
    ssh_config: Option<&std::path::Path>,
    binary_opt: Option<&std::path::Path>,
    execute: bool,
) -> Result<()> {
    let cfg = resolve_host_with_oracle(host, ssh_config)?;

    let bin_path = match binary_opt {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("nshd")))
            .filter(|p| p.exists())
            .ok_or_else(|| {
                anyhow!("could not locate local nshd binary; pass --binary /path/to/nshd")
            })?,
    };

    let target_platform = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    let spec =
        BootstrapSpec::from_binary_path(&bin_path, target_platform, env!("CARGO_PKG_VERSION"))?;

    if !should_bootstrap(&cfg, &spec) {
        let fallback = build_legacy_ssh_fallback_cmd(&cfg, &[]);
        println!("AutoBootstrap=no for {host}; legacy SSH-2.0 fallback command:");
        println!("  {}", fallback.join(" "));
        return Ok(());
    }

    let probe_cmd = spec.build_probe_command();
    let install_cmd = spec.build_install_command("$CACHE_DIR")?;

    println!("NSH Day-0 Unprivileged Auto-Bootstrap Plan for '{host}' ({}):", cfg.hostname);
    println!("  Local nshd:    {} ({} bytes)", bin_path.display(), spec.binary_size);
    println!("  BLAKE3:        {}", spec.expected_blake3_hex);
    println!("  Remote binary: {}", spec.remote_binary_name());
    println!("  Probe cmd:     {probe_cmd}");
    println!("  Install cmd:   {install_cmd}");

    if execute {
        let ssh_probe = build_legacy_ssh_fallback_cmd(&cfg, &[probe_cmd]);
        let output = tokio::process::Command::new(&ssh_probe[0])
            .args(&ssh_probe[1..])
            .output()
            .await
            .context("execute remote SSH bootstrap probe")?;
        if !output.status.success() {
            bail!(
                "remote probe failed (status={:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let stdout_s = String::from_utf8_lossy(&output.stdout);
        let parsed = nsh_transfer::bootstrap::parse_probe_output(&stdout_s)?;
        println!(
            "Remote probe result: os={} arch={} cache_dir={} cached={}",
            parsed.os, parsed.arch, parsed.cache_dir, parsed.cached
        );
    }

    Ok(())
}

/// Returns `true` if stdin is a TTY owned by a different foreground process group
/// (e.g., when invoked under `timeout` or as a background job), preventing POSIX `SIGTTIN` stops.
fn stdin_is_background_tty() -> bool {
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return false;
    }
    match nix::unistd::tcgetpgrp(&stdin) {
        Ok(fg_pgid) => fg_pgid != nix::unistd::getpgrp(),
        Err(_) => false,
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct UpdateCliArgs {
    all: bool,
    no_local: bool,
    no_pull: bool,
    source: Option<PathBuf>,
    from_url: Option<String>,
    prefix: Option<PathBuf>,
    system: bool,
    dry_run: bool,
    concurrency: usize,
    ssh_config: Option<PathBuf>,
    hosts: Vec<String>,
}

async fn handle_update(args: UpdateCliArgs) -> Result<i32> {
    if args.no_local && !args.all && args.hosts.is_empty() {
        bail!("--no-local requires --all or at least one target host");
    }

    let mut local_bin_dir: Option<PathBuf> = args.prefix.clone();

    if !args.no_local {
        let local_opts = LocalUpdateOpts {
            prefix: args.prefix.clone(),
            source_dir: args.source.clone(),
            from_url: args.from_url.clone(),
            no_pull: args.no_pull,
            dry_run: args.dry_run,
        };
        let report = update_local(&local_opts).await?;
        local_bin_dir = Some(report.install_dir.clone());

        if !report.dry_run {
            if let Some(ref outcome) = report.nsh_outcome {
                print_local_install_outcome("nsh", &report.install_dir, outcome);
            }
            if let Some(ref outcome) = report.nshd_outcome {
                print_local_install_outcome("nshd", &report.install_dir, outcome);
            }
            if report.service_restarted {
                println!("✓ local: restarted systemd --user nshd.service (KillMode=process)");
            }
        }
    }

    if !args.all && args.hosts.is_empty() {
        return Ok(0);
    }

    let mut targets: Vec<ManagedServer> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    if args.all {
        for entry in load_fleet_servers()? {
            let key = entry.host.trim().to_ascii_lowercase();
            if seen.insert(key) {
                targets.push(entry);
            }
        }
    }

    if !args.hosts.is_empty() {
        let saved = load_managed_servers().unwrap_or_default();
        for host in &args.hosts {
            let trimmed = host.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = trimmed.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let existing = saved
                .iter()
                .find(|s| s.host.eq_ignore_ascii_case(trimmed))
                .cloned();
            targets.push(ManagedServer {
                host: trimmed.to_owned(),
                system: args.system || existing.as_ref().is_some_and(|e| e.system),
                ssh_config: args
                    .ssh_config
                    .clone()
                    .or_else(|| existing.and_then(|e| e.ssh_config)),
                last_updated_unix: None,
            });
        }
    }

    if targets.is_empty() {
        println!(
            "No managed servers found in ~/.nsh/servers or ~/.nsh/known_hosts. \
             Run 'nsh install-server <host>' to register servers."
        );
        return Ok(0);
    }

    let remote_opts = RemoteUpdateOpts {
        ssh_config: args.ssh_config,
        system: args.system,
        dry_run: args.dry_run,
        concurrency: args.concurrency.max(1),
        binary_dir: local_bin_dir,
        from_url: args.from_url,
    };

    let reports = update_fleet(&targets, &remote_opts).await?;
    let failed = reports.iter().filter(|r| r.outcome.is_err()).count();
    let succeeded = reports.len().saturating_sub(failed);

    if reports.len() > 1 {
        println!(
            "Fleet update summary: {succeeded}/{} succeeded{}",
            reports.len(),
            if failed > 0 {
                format!(", {failed} failed")
            } else {
                String::new()
            }
        );
    }

    Ok(if failed == 0 { 0 } else { 1 })
}

fn print_local_install_outcome(name: &str, install_dir: &std::path::Path, outcome: &InstallOutcome) {
    let path = install_dir.join(name);
    match outcome {
        InstallOutcome::AlreadyUpToDate { blake3_hex } => {
            println!(
                "✓ local {name} ({}): already up to date ({})",
                path.display(),
                short_hash(blake3_hex)
            );
        }
        InstallOutcome::Updated { old_hash, new_hash } => {
            let old_s = old_hash
                .as_deref()
                .map(short_hash)
                .unwrap_or("new");
            println!(
                "✓ local {name} ({}): updated ({old_s} -> {})",
                path.display(),
                short_hash(new_hash)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_proxy_jump_stdio_forward_persist_and_new_subcommands() {
        use clap::CommandFactory;
        SubcommandCli::command().debug_assert();
        DirectConnectArgs::command().debug_assert();

        // Direct mode: -J, -W, --persist, -S
        let d1 = DirectConnectArgs::try_parse_from([
            "nsh",
            "-J",
            "user@jump1,jump2:4434",
            "--persist",
            "-S",
            "devbox",
            "prod.internal",
        ])
        .expect("parse direct persist + -J");
        assert_eq!(d1.conn.proxy_jump.as_deref(), Some("user@jump1,jump2:4434"));
        assert!(d1.persist);
        assert_eq!(d1.session.as_deref(), Some("devbox"));
        assert_eq!(d1.target, "prod.internal");

        let d2 = DirectConnectArgs::try_parse_from(["nsh", "-W", "10.0.0.5:4434", "bastion"])
            .expect("parse direct -W");
        assert_eq!(d2.stdio_forward.as_deref(), Some("10.0.0.5:4434"));
        assert_eq!(d2.target, "bastion");

        // Subcommands: attach, kill-session, completions, cp -r multi-source
        let s_attach = SubcommandCli::try_parse_from([
            "nsh",
            "attach",
            "-J",
            "jump1",
            "prod.internal",
            "work",
        ])
        .expect("parse attach");
        match s_attach.command {
            NshSubcommand::Attach {
                conn,
                target,
                session,
            } => {
                assert_eq!(conn.proxy_jump.as_deref(), Some("jump1"));
                assert_eq!(target, "prod.internal");
                assert_eq!(session.as_deref(), Some("work"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let s_kill = SubcommandCli::try_parse_from([
            "nsh",
            "kill-session",
            "--json",
            "prod.internal",
            "work",
        ])
        .expect("parse kill-session");
        match s_kill.command {
            NshSubcommand::KillSession {
                json,
                target,
                session,
                ..
            } => {
                assert!(json);
                assert_eq!(target, "prod.internal");
                assert_eq!(session, "work");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let s_comp = SubcommandCli::try_parse_from(["nsh", "completions", "zsh"])
            .expect("parse completions");
        match s_comp.command {
            NshSubcommand::Completions { shell } => assert_eq!(shell, "zsh"),
            other => panic!("unexpected command: {other:?}"),
        }

        let s_cp = SubcommandCli::try_parse_from([
            "nsh",
            "cp",
            "-J",
            "jump1",
            "-r",
            "-p",
            "--delete",
            "--exclude",
            "target",
            "--exclude",
            "*.tmp",
            "a.txt",
            "b.txt",
            "prod:/tmp/out",
        ])
        .expect("parse cp -r multi-source");
        match s_cp.command {
            NshSubcommand::Cp {
                conn,
                recursive,
                preserve,
                delete,
                excludes,
                paths,
                ..
            } => {
                assert_eq!(conn.proxy_jump.as_deref(), Some("jump1"));
                assert!(recursive);
                assert!(preserve);
                assert!(delete);
                assert_eq!(excludes, vec!["target", "*.tmp"]);
                assert_eq!(paths, vec!["a.txt", "b.txt", "prod:/tmp/out"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
