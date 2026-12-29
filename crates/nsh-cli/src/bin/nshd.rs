//! `nshd` — Post-Quantum Dual-Stack NSH Server Daemon (QUIC P0 + HTTP/2 P1 + `--stdio` P3).

#![forbid(unsafe_code)]

use std::io::{BufRead as _, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use nsh_cli::server::{NshdAuthOptions, NshdConfig, NshdHandle, run_stdio_server};
use serde_json::json;

/// Default initial wait timeout in `--ephemeral` mode if no client connects (30 s).
const EPHEMERAL_INITIAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default idle grace timeout in `--ephemeral` mode after all sessions close (10 s).
const EPHEMERAL_POST_SESSION_IDLE: Duration = Duration::from_secs(10);

/// NSH post-quantum dual-stack server daemon.
#[derive(Debug, Parser)]
#[command(name = "nshd", version, about = "NSH Post-Quantum Dual-Stack Server Daemon")]
struct NshdArgs {
    /// QUIC (UDP) listen address (Carrier P0).
    #[arg(long, default_value = "127.0.0.1:4433")]
    quic_listen: SocketAddr,

    /// HTTP/2 Extended CONNECT (TCP) listen address (Carrier P1).
    #[arg(long, default_value = "127.0.0.1:4434")]
    h2_listen: SocketAddr,

    /// Directory storing the persistent Ed25519 host identity & self-signed certificate.
    #[arg(long)]
    identity_dir: Option<PathBuf>,

    /// Optional JSONL file path to persist tamper-evident signed AuditChain entries.
    #[arg(long)]
    audit_log: Option<PathBuf>,

    /// Run as a framed Stdio carrier over stdin/stdout (Day-0 SSH-2.0 / OpenSSH Subsystem mode).
    #[arg(long)]
    stdio: bool,

    /// Run as an unprivileged user daemon (defaults identity dir to ~/.nsh/identity).
    #[arg(long)]
    user_daemon: bool,

    /// Print a single-line JSON readiness announcement to stdout once bound and listening.
    #[arg(long)]
    print_ready: bool,

    /// Read a single-line secret bearer auth token from stdin before binding (hidden from `ps`).
    #[arg(long)]
    auth_token_stdin: bool,

    /// Path to an OpenSSH `authorized_keys` file containing allowed `ssh-ed25519` public keys.
    #[arg(long)]
    authorized_keys: Option<PathBuf>,

    /// Run in ephemeral single-use mode: announce JSON readiness and auto-exit cleanly after
    /// 30s with no client or 10s after the last active session closes.
    #[arg(long)]
    ephemeral: bool,

    /// In `--ephemeral` (or `--print-ready`) mode, detach stdio after flushing the JSON ready
    /// line so an invoking `ssh` command returns immediately while `nshd` stays alive.
    #[arg(long)]
    daemonize: bool,

    /// Enable multi-user mode: resolve per-user `~/.ssh/authorized_keys`, enforce StrictModes,
    /// and apply user environment / UID execution.
    #[arg(long)]
    multi_user: bool,

    /// Enforce OpenSSH StrictModes permissions on authorized_keys and its parent directory
    /// (defaults to enabled when `--multi-user` is set).
    #[arg(long, conflicts_with = "no_strict_modes")]
    strict_modes: bool,

    /// Disable OpenSSH StrictModes permission enforcement on authorized_keys.
    #[arg(long, conflicts_with = "strict_modes")]
    no_strict_modes: bool,

    /// Failed authentication attempts per 60 s per IP before temporary lockout (0 disables).
    #[arg(long, default_value_t = 10, value_name = "N")]
    rate_limit: u32,

    /// Idle session TTL in seconds.
    #[arg(long, default_value_t = 3600)]
    session_ttl_secs: u64,
}

fn default_identity_dir(user_daemon: bool) -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".nsh");
    if user_daemon {
        base.join("user-daemon-identity")
    } else {
        base.join("identity")
    }
}

fn read_auth_token_from_stdin() -> Result<String> {
    let mut line = String::new();
    let mut stdin = std::io::stdin().lock();
    let bytes = stdin
        .read_line(&mut line)
        .context("read auth token line from stdin")?;
    if bytes == 0 {
        bail!("--auth-token-stdin: reached EOF before reading auth token");
    }
    let token = line.trim().to_owned();
    if token.is_empty() {
        bail!("--auth-token-stdin: auth token line was empty");
    }
    Ok(token)
}

#[cfg(unix)]
fn detach_stdio_to_devnull() {
    if let Ok(devnull) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
    {
        let _ = nix::unistd::dup2_stdout(&devnull);
        let _ = nix::unistd::dup2_stderr(&devnull);
        let _ = nix::unistd::dup2_stdin(&devnull);
    }
}

#[cfg(not(unix))]
fn detach_stdio_to_devnull() {}

fn main() -> ExitCode {
    // Sub-10ms fast path for --version / -V before spinning up Tokio runtime.
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 && (raw_args[1] == "--version" || raw_args[1] == "-V") {
        println!("nshd {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let args = NshdArgs::parse();

    // Send logs strictly to stderr so --stdio, --ephemeral, and --print-ready stdout stay clean.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .try_init();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nshd: failed to start async runtime: {e}");
            return ExitCode::from(1);
        }
    };

    let res = rt.block_on(async_main(args));
    rt.shutdown_background();
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nshd: {err:#}");
            ExitCode::from(1)
        }
    }
}

async fn async_main(args: NshdArgs) -> Result<()> {
    if args.stdio && args.auth_token_stdin {
        bail!("--auth-token-stdin cannot be combined with --stdio");
    }

    let auth_token = if args.auth_token_stdin {
        Some(read_auth_token_from_stdin()?)
    } else {
        None
    };

    let identity_dir = args
        .identity_dir
        .unwrap_or_else(|| default_identity_dir(args.user_daemon));

    let cfg = NshdConfig {
        quic_listen: args.quic_listen,
        h2_listen: args.h2_listen,
        identity_dir,
        audit_log: args.audit_log,
        stdio_mode: args.stdio,
        session_ttl_secs: args.session_ttl_secs,
    };

    if cfg.stdio_mode {
        return run_stdio_server(cfg).await;
    }

    let strict_modes = if args.no_strict_modes {
        false
    } else if args.strict_modes {
        true
    } else {
        args.multi_user
    };

    let rate_limit_max_failures = if args.rate_limit == 0 {
        None
    } else {
        Some(args.rate_limit)
    };

    let auth_opts = NshdAuthOptions {
        auth_token,
        authorized_keys: args.authorized_keys,
        ephemeral: args.ephemeral,
        multi_user: args.multi_user,
        strict_modes,
        enforce_key_options: true,
        rate_limit_max_failures,
    };

    let handle = NshdHandle::start_with_auth(cfg, auth_opts).await?;

    if args.ephemeral || args.print_ready {
        let ready = json!({
            "ready": true,
            "quic_port": handle.quic_addr.port(),
            "h2_port": handle.h2_addr.port(),
            "quic_addr": handle.quic_addr.to_string(),
            "h2_addr": handle.h2_addr.to_string(),
            "fingerprint": handle.fingerprint,
            "audit_pubkey": handle.audit_pubkey_hex(),
            "pid": std::process::id(),
        });
        println!("{ready}");
        let _ = std::io::stdout().flush();

        if args.daemonize {
            // Keep SIGHUP ignored so closing the invoking SSH channel never kills daemonized nshd.
            #[cfg(unix)]
            let _sighup_guard =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
            detach_stdio_to_devnull();

            if args.ephemeral {
                tokio::select! {
                    _ = wait_for_shutdown_signal() => {}
                    _ = handle.wait_ephemeral_exit(
                        EPHEMERAL_INITIAL_CONNECT_TIMEOUT,
                        EPHEMERAL_POST_SESSION_IDLE,
                    ) => {}
                }
            } else {
                wait_for_shutdown_signal().await;
            }
            drop(_sighup_guard);
            handle.shutdown();
            return Ok(());
        }
    } else {
        eprintln!(
            "nshd {} listening: quic={} h2={} fp={}",
            env!("CARGO_PKG_VERSION"),
            handle.quic_addr,
            handle.h2_addr,
            handle.fingerprint
        );
    }

    if args.ephemeral {
        tokio::select! {
            _ = wait_for_shutdown_signal() => {}
            _ = handle.wait_ephemeral_exit(
                EPHEMERAL_INITIAL_CONNECT_TIMEOUT,
                EPHEMERAL_POST_SESSION_IDLE,
            ) => {}
        }
    } else {
        wait_for_shutdown_signal().await;
    }

    handle.shutdown();
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
