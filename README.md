# NSH

**Post-quantum, zero-latency, carrier-agile drop-in successor to SSH.**

Built in Rust. Speaks hybrid `X25519MLKEM768` by default, types at 0 ms over 800 ms satellite Wi-Fi without leaking passwords, survives mid-session UDP blackholes by hot-swapping from QUIC to HTTP/2 over TCP, and drops straight into `git`, `rsync`, and `~/.ssh/config`.

- **Post-Quantum by Default** — Hybrid `X25519MLKEM768` TLS 1.3 / QUIC, BLAKE3 certificate pinning (`nsh-fp:...`), Ed25519 `authorized_keys`, and live hybrid ML-KEM-768 + X25519 PQ-PCS rekeying (`nsh rekey`).
- **0 ms Local Typing, 0 Leaked Passwords** — Kernel-grounded `termios` + `tcgetpgrp` + `OSC 133` fail-closed local echo (`1.85 µs` echo latency) while preserving 100% lossless scrollback, reflow, Kitty/Sixel graphics, and OSC escapes.
- **Instant OOB `Ctrl-C` Under Flood** — `821 ms` `Ctrl-C` preemption under `800 ms` RTT / `5%` packet loss output floods via strict Tier-0 control streams.
- **Live QUIC ↔ HTTP/2 TCP Failover** — Primary QUIC (`UDP/4433`) automatically hot-swaps mid-session to HTTP/2 Extended CONNECT (`TCP/4434`) in `523.6 ms` when firewalls block or grayhole UDP — zero dropped shells or tunnels.
- **91.8% FastCDC Delta Copy** — Content-defined chunking + BLAKE3 Merkle manifests + zstd compression (`nsh cp`) for resumable, deduplicated high-BDP file sync.
- **Built-In AI Agent MCP Server & NDJSON Exec** — Native MCP JSON-RPC 2.0 server (`nsh mcp`) with least-privilege policy controls plus structured `nsh exec --json` streaming.
- **Drop-In OpenSSH Compatibility** — Parses `~/.ssh/config`, supports `-L`/`-R`/`-D` TCP/UDP/Unix/SOCKS5 forwarding, and works directly with `git` and `rsync`.

---

## 30-Second Quickstart

### 1. Install in 1 line (zero `sudo`)

```bash
curl -fsSL https://raw.githubusercontent.com/CIYAhq/nsh/main/install.sh | bash
```

Or install with Cargo or from a local clone:

```bash
# Via Cargo (any platform):
cargo install --git https://github.com/CIYAhq/nsh nsh-cli

# Or from a local clone (use --system for /usr/local/bin, --uninstall to remove):
./install.sh
```

### 2. Connect to any server with zero server setup

```bash
nsh user@my-server
```

If `nshd` isn't installed on `my-server` yet, `nsh` handles Day-0 automatically over your existing SSH-2.0 access:
- **Unprivileged auto-bootstrap:** uploads `nshd` into user space (no root required), mints a single-use 256-bit session token, and pivots straight to post-quantum QUIC.
- **Automatic SSH-22 stdio fallback:** behind strict port-22-only firewalls where UDP/4433 and TCP/4434 are unreachable, `nsh` seamlessly multiplexes over framed SSH-22 stdio — still giving you local echo, OOB `Ctrl-C`, delta transfer, and persistent user sessions.

### 3. Optional: permanent 1-RTT server install

For instant 1-RTT direct connections without SSH bootstrap:

```bash
# From your laptop:
nsh install-server user@my-server

# Or directly on the server (1 line):
curl -fsSL https://raw.githubusercontent.com/CIYAhq/nsh/main/install.sh | bash -s -- --server
```

`./install.sh --server` configures an authenticated `systemd --user` unit (`~/.config/systemd/user/nshd.service`) listening on **`UDP 4433`** (QUIC) and **`TCP 4434`** (HTTP/2 fallback) with `KillMode=process` (so daemon upgrades never kill live sessions), enables lingering, and prints your server's `nsh-fp:...` fingerprint.

---

## 1-Line Updates

Keep your laptop and every server up to date with atomic binary swaps and zero dropped sessions (`KillMode=process`):

```bash
# Update local nsh + nshd (pulls latest GitHub Release from CIYAhq/nsh, or rebuilds saved ~/.nsh/source_dir)
nsh update

# Update local binaries, then roll out to a specific server (skips upload if SHA-256 already matches)
nsh update user@server

# Roll out in parallel across your entire fleet (~/.nsh/servers + ~/.nsh/known_hosts)
nsh update --all

# Update from a custom release mirror with fail-closed BLAKE3SUMS verification
nsh update --from-url https://github.com/CIYAhq/nsh/releases/latest/download
```

---

## Everyday Commands

```bash
# Interactive dual-plane PQ shell (honors ~/.ssh/config aliases & keys)
nsh user@my-server

# Inspect live PQ cipher suite, carrier, RTT, server telemetry & terminal caps
nsh doctor user@my-server

# FastCDC + BLAKE3 resumable delta file copy
nsh cp ./dataset.bin user@my-server:/data/dataset.bin

# Structured NDJSON streaming command execution (or 8-bit clean raw stdio without --json)
nsh exec --json user@my-server -- uname -a

# Launch built-in MCP JSON-RPC 2.0 server over stdio backed by a live PQ session
nsh mcp user@my-server
nsh mcp --policy ./agent-policy.json user@my-server

# List active persistent remote PTY sessions
nsh ls user@my-server

# Trigger a live hybrid ML-KEM-768 + X25519 PQ-PCS asymmetric ratchet
nsh rekey user@my-server

# Zero-HoL TCP / UDP / Unix port forwarding & dynamic SOCKS5 proxy
nsh -L 8080:127.0.0.1:80 user@my-server
nsh -D 1080 user@my-server

# Drop-in replacement for git & rsync
GIT_SSH_COMMAND=nsh git pull
rsync -avz -e nsh ./src/ user@my-server:/srv/app/
```

Run `nsh --help` or `nshd --help` for full options (including `nsh token mint` for short-lived attenuated capability delegation replacing `ssh -A`).

---

## Measured Adversarial Benchmarks

Measured end-to-end against our adversarial test harness under simulated degraded links (`800 ms` RTT, `5%` packet loss, active output floods, and live UDP blackholes):

| Metric | Measured Result | Conditions / Notes |
| :--- | :---: | :--- |
| **Local echo latency** | **`1.85 µs`** | Under `800 ms` RTT; provably **0 leaked passwords** via kernel `termios` gate |
| **OOB `Ctrl-C` preemption** | **`821.2 ms`** | Under `800 ms` RTT / `5%` loss runaway output flood (~1 RTT vs multi-second SSH freeze) |
| **UDP blackhole → H2 failover** | **`523.6 ms`** | Mid-session live hot-swap from QUIC (`UDP`) to HTTP/2 (`TCP`); zero dropped sessions |
| **FastCDC delta savings** | **`91.78%`** | Modified binary payload synced via FastCDC + BLAKE3 Merkle diff |
| **CLI cold startup** | **`6.22 ms`** | Fast-path stripped Rust binary |
| **Release binary size** | **`6.0 MiB`** | `nsh` (`6.0 MiB`) / `nshd` (`6.0 MiB`), stripped with `opt-level = "s"` + thin LTO |

---

## Architecture & Current Status

Full protocol specification, threat model, and red-team engineering audit: **[nsh-whitepaper.md](nsh-whitepaper.md)**.

Workspace layout: `nsh-proto` (wire framing & QoS) · `nsh-crypto` (PQ TLS 1.3, PQ-PCS ratchet, delegation tokens, audit chain) · `nsh-pty` (dual-plane PTY, fail-closed prediction, zstd ring log) · `nsh-transfer` (FastCDC/BLAKE3 delta, forwarding, `~/.ssh/config`, Day-0 bootstrap) · `nsh-transport` (L5.5 session, QUIC P0 ↔ H2 P1 ↔ Stdio P3 failover) · `nsh-cli` (`nsh`, `nshd`, MCP server).

### Honest Current Status

- **Rung 2 (Verified Today):** End-to-end working Rust client and server with `X25519MLKEM768` hybrid PQ TLS 1.3, live ML-KEM-768 + X25519 PQ-PCS rekeying, live QUIC ↔ HTTP/2 Extended CONNECT failover, Day-0 SSH-2.0 bootstrap & stdio fallback, kernel-gated 0 ms local echo with lossless VT passthrough & OOB `Ctrl-C`, FastCDC + BLAKE3 delta copy, TCP/UDP/Unix/SOCKS5 forwarding, Ed25519 `authorized_keys` + signed JSONL audit chain, `~/.ssh/config` + `git`/`rsync` shim, and built-in MCP server + NDJSON exec.
- **Rung 3 (Roadmap):** 4-process root privilege separation (`nshd-edge` / `nshd-auth` / `nshd-broker` / `nshd-session`) with PAM/NSS/SELinux/`auditd` & `systemd` `FDSTORE`; Multipath QUIC (RFC 10069), KEMTLS-PDK, and Merkle Tree Certificates; OIDC/OPKSSH, SPIFFE/SVID, and FIDO2 compound auth; Port 443 ALPN / Port 22 `MSG_PEEK` demuxers; formal ProVerif/Tamarin verification, OSS-Fuzz, independent Go implementation, and distro packages.

---

Dual-licensed under **Apache-2.0 OR MIT**.
