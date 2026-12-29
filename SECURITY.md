# NSH Security Architecture & Threat Model

This document describes the cryptographic architecture, security boundaries, threat model, and responsible vulnerability disclosure policy for **NSH (`nsh` / `nshd`)**.

---

## 1. Security Design Principles

NSH is engineered as a post-quantum, memory-safe drop-in successor to SSH under five core invariants:

1. **Post-Quantum by Default, Zero Downgrade:** Every transport handshake requires hybrid post-quantum key exchange (`X25519MLKEM768` / `SECP256R1MLKEM768` / `SECP384R1MLKEM1024`) over TLS 1.3 with 256-bit AEADs. Classical-only downgrade is rejected fail-closed.
2. **Fail-Closed Verification Everywhere:** Unknown `authorized_keys` options, malformed certificates, mismatched host fingerprints, expired delegation tokens, expired MCP policies, and replayed 0-RTT carrier-attach frames are rejected immediately rather than silently ignored.
3. **Minimal, Audited Unsafe Surface:** `#![forbid(unsafe_code)]` is enforced across every crate in the workspace except a single private FFI submodule (`crates/nsh-pty/src/server_pty.rs::ffi`) containing only minimal POSIX PTY `ioctl` and `pre_exec` syscalls.
4. **Defense in Depth Against Compromise:** Live hybrid PQ-PCS ratcheting (`nsh rekey`), short-lived attenuated delegation tokens (replacing unrestricted `ssh -A`), least-privilege MCP `AgentPolicy`, and Ed25519 hash-chained `AuditChain` logs limit blast radius and guarantee tamper detection.
5. **Cryptographic Supply-Chain Integrity:** Prebuilt release artifacts ship with `SHA256SUMS` and `BLAKE3SUMS`, verified fail-closed by `install.sh`, `nsh update`, and Homebrew (`Formula/nsh.rb`).

---

## 2. Mandatory Post-Quantum TLS 1.3 & Zero-Downgrade Verification

Implemented in [`crates/nsh-crypto/src/tls.rs`](crates/nsh-crypto/src/tls.rs) using `rustls` backed by `aws-lc-rs`:

- **Protocol Version:** Strictly TLS 1.3 (`rustls::version::TLS13`). TLS 1.2 is unreachable at configuration time and explicitly forbidden in `NshHostCertVerifier::verify_tls12_signature` (`Tls12ForbiddenError`).
- **Cipher Suites (128-bit PQ Grover Margin):** Restricted exclusively to 256-bit AEAD suites:
  - `TLS13_AES_256_GCM_SHA384`
  - `TLS13_CHACHA20_POLY1305_SHA256`
- **Mandatory Hybrid PQ Key Exchange:** In default mode (`pq_crypto_provider(false)`), only hybrid post-quantum key-exchange groups are enabled:
  - `X25519MLKEM768` (`SUITE_DEFAULT_PQ = 0x0101`) — primary default defending against Harvest-Now, Decrypt-Later (HNDL) adversaries while retaining classical X25519 security if ML-KEM were ever weakened.
  - `SECP256R1MLKEM768` (`SUITE_DEFAULT_PQ = 0x0101`)
  - `SECP384R1MLKEM1024` (`SUITE_HIGH_ASSURANCE_PQ = 0x0102`, CNSA 2.0 alignment)
- **Post-Handshake Zero-Downgrade Gate:** After every TLS handshake (QUIC `UDP/4433` or HTTP/2 Extended CONNECT `TCP/4434`), `verify_connection_pq` / `verify_pq_negotiated` inspects `negotiated_key_exchange_group()` and rejects any non-hybrid group with `TlsError::ClassicalDowngradeRejected` (or `TlsError::HandshakeIncomplete`).
- **TLS Early Data Disabled:** `ServerConfig::max_early_data_size = 0` prevents unconstrained TLS-layer 0-RTT replay; NSH handles carrier resumption explicitly at L5.5 with a bounded strike register (§8).

---

## 3. Live Hybrid `ML-KEM-768 + X25519` PQ-PCS Asymmetric Ratchet (`nsh rekey`)

Implemented in [`crates/nsh-crypto/src/ratchet.rs`](crates/nsh-crypto/src/ratchet.rs):

Long-lived remote shells survive days or weeks across laptop sleeps and network transitions. To provide **Post-Quantum Post-Compromise Security (PQ-PCS)** and **Forward Secrecy** on live sessions, NSH implements a dual-tier ratchet:

- **Tier 1 — Fast Symmetric Ratchet:** BLAKE3 domain-separated KDF chaining (`nsh-sym-ratchet-v1`) advances epoch keys for forward secrecy without a round trip.
- **Tier 2 — Live Asymmetric PQ-PCS Ratchet (`nsh rekey`):**
  1. Initiator generates a fresh NIST FIPS 203 `ML-KEM-768` keypair (`1184`-byte encapsulation key) and ephemeral `X25519` keypair (`32`-byte public key), sending a `RekeyOffer` bound to a strictly monotonic `epoch`.
  2. Responder validates exact key lengths (`MLKEM768_PUBLIC_KEY_LEN == 1184`), encapsulates against the initiator's ML-KEM-768 key (`1088`-byte ciphertext), performs ephemeral X25519 agreement, and returns a `RekeyAnswer`.
  3. Both peers combine the shared secrets through an IND-CCA2 transcript-bound BLAKE3 combiner:
     ```text
     KDF("nsh-pq-pcs-combiner-v1" || ss_pq || ss_cl || ct_pq || pk_pq || pk_cl_init || pk_cl_resp)
     ```
  4. `PendingRekey` is consumed on completion (preventing ephemeral secret reuse), `RatchetError::EpochMismatch` enforces strict epoch monotonicity, and all superseded keys and ephemeral secrets are wiped from memory via `zeroize` / `ZeroizeOnDrop`.

---

## 4. BLAKE3 Host Fingerprint Pinning & Key Continuity (`~/.nsh/known_hosts`)

- **Host Identity:** Each `nshd` server maintains a persistent Ed25519 host keypair and compact self-signed X.509 certificate (`HostIdentity` in `crates/nsh-crypto/src/tls.rs`).
- **Canonical Fingerprint Format:** `nsh-fp:<64-lowercase-hex>` computed as `BLAKE3(cert_der)`.
- **Constant-Time Verification:** `NshHostCertVerifier` compares the peer's certificate fingerprint against the expected pin using `aws_lc_rs::constant_time::verify_slices_are_equal` and rejects mismatches fail-closed (`FingerprintMismatchError`).
- **Continuity & Zero-TOFU Pinning:**
  - `~/.nsh/known_hosts` records verified `(host, port) -> nsh-fp:...` bindings and enforces strict key continuity on every reconnect, blocking silent MITM substitution.
  - Explicit `--fingerprint nsh-fp:...` pinning bypasses TOFU completely for automated, high-assurance, and CI/CD deployments.

---

## 5. Client Authentication Architecture

NSH authenticates clients inside the PQ-encrypted L5.5 session handshake, binding every proof to both the unique 128-bit `session_id` and the verified `server_fp` (`blake3("nsh-key-auth-v1" || session_id || server_fp)`), preventing cross-server credential relay and man-in-the-middle forwarding attacks.

### Supported Credentials & Key Stores
- **`ssh-agent` Integration (`SSH_AUTH_SOCK`):** Delegates signing to the user's running SSH agent so long-lived private keys never enter `nsh` process memory.
- **Passphrase-Encrypted `openssh-key-v1` Keys:** Supports standard encrypted OpenSSH private key files decrypted in memory using `bcrypt_pbkdf`, with immediate `zeroize` erasure of passphrases and decrypted key material after signing.
- **Modern Key Algorithms (Zero SHA-1):**
  - `ssh-ed25519` (recommended default)
  - ECDSA: `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`
  - RSA-SHA2: `rsa-sha2-256`, `rsa-sha2-512` (**legacy `ssh-rsa` / SHA-1 signatures are strictly rejected**)
  - FIDO2 / WebAuthn Hardware Keys: `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com` (user-presence / hardware-backed signing)
  - OpenSSH User Certificates (`cert-authority`): `*-cert-v01@openssh.com` verified against trusted CA public keys, checking certificate signature, valid principals, `valid_after`/`valid_before` window, and critical options.
- **Day-0 Unprivileged Bootstrap Token:** When bootstrapping `nshd` over legacy SSH-2.0, `nsh` mints a single-use 256-bit CSPRNG token (`aws_lc_rs::rand::fill`) verified in constant time and invalidated immediately on first use.
- **Attenuated Capability Delegation (`nsh token mint`):** Replaces unsafe `ssh -A` unrestricted agent forwarding with short-lived (60 s default, 300 s hard cap), CBOR-encoded, Ed25519-signed `DelegationToken` records (`crates/nsh-crypto/src/delegation.rs`) bound to `(delegator_fp, delegate_host_fp, target_host_fp, scopes)` (`ExecAllowlist`, `FileRead`, `FileWrite`, `TcpForward`, `GitRepo`). A compromised jump host cannot replay the token against another host or escalate beyond the attenuated scope.

---

## 6. `authorized_keys` Live Reload & Fail-Closed Option Enforcement

- **Live Reload:** `nshd` monitors `authorized_keys` changes and reloads authorized keys and options dynamically without restarting the daemon or terminating active user sessions.
- **Enforced OpenSSH Key Options:**
  - `from="<pattern/CIDR>"` — restricts authentication to matching client source IP/CIDR allowlists and `!` denylists.
  - `expiry-time="YYYYMMDD[HHMM[SS]]"` — rejects keys automatically once expired.
  - `command="<cmd>"` — forces execution of the specified command regardless of client-requested command or PTY.
  - `restrict` — denies all optional session capabilities (PTY, port forwarding, agent/delegation) unless explicitly re-enabled.
  - `no-pty` — forbids interactive PTY allocation for that key.
  - `no-port-forwarding` — forbids `-L`, `-R`, and `-D` forwarding tunnels for that key.
  - `cert-authority` — designates a CA public key permitted to sign user certificates (never accepted as a raw user key).
- **Fail-Closed on Unknown Options:** Any unrecognized, ambiguous, or syntactically malformed key option causes the entire `authorized_keys` line to be rejected rather than silently parsed with unrestricted privileges.

---

## 7. Multi-User `nshd` Hardening: `StrictModes`, Privilege Dropping & Rate Limiting

- **`StrictModes` Validation:** Before reading a user's `~/.ssh/authorized_keys`, `nshd` verifies filesystem ownership and permissions on the user's home directory, `~/.ssh`, and `authorized_keys`, rejecting files or parent directories owned by another non-root user or writable by group/others (`mode & 0o022 != 0`).
- **Privilege Dropping:** When running as a multi-user daemon, `nshd` drops privileges to the authenticated target account (`initgroups`, `setgid`, `setuid`) and sanitizes the child environment before spawning shells, commands, or file operations. Systemd units run with `KillMode=process` so atomic binary upgrades never kill live user sessions.
- **Per-IP Brute-Force Rate Limiting:** `nshd` enforces per-source-IP authentication failure rate limiting with bounded tracking state, throttling repeated failed authentication attempts and preventing credential-stuffing or memory-exhaustion DoS attacks.

---

## 8. 0-RTT Zero-Mutation Replay Protection & Carrier-Binding MACs

Live carrier failover (hot-swapping mid-session between QUIC `UDP/4433` and HTTP/2 Extended CONNECT `TCP/4434`) is protected against replay and session-hijacking attacks by two coupled mechanisms:

### Carrier-Binding MACs (`crates/nsh-crypto/src/tls.rs`)
1. On initial session establishment, both peers derive a 32-byte durable `session_resume_secret` via RFC 8446 §7.5 `TLS-Exporter("EXPORTER-nsh-session-v1", session_id, 32)`.
2. When migrating to a new carrier, both peers complete a fresh mandatory-PQ TLS 1.3 handshake and derive `new_carrier_exporter` via `TLS-Exporter("EXPORTER-nsh-carrier-v1", session_id, 32)`.
3. The client proves continuity by computing an `HMAC-SHA256` carrier-binding MAC:
   ```text
   HMAC-SHA256(
       session_resume_secret,
       "nsh-carrier-bind-v1" || len(session_id) || session_id || carrier_epoch || new_carrier_exporter
   )
   ```
4. The server verifies the MAC in constant time (`verify_carrier_binding_mac`), cryptographically binding the newly negotiated PQ carrier to the authenticated L5.5 session.

### Zero-Mutation 0-RTT Strike Register (`crates/nsh-crypto/src/replay.rs`)
`ZeroRttStrikeRegister` enforces strict anti-replay invariants on every `CARRIER_ATTACH` frame:
- **Time-Bucketed Deduplication:** Computes `blake3("nsh-0rtt-strike-v1" || session_id || carrier_epoch || binding_mac)` and rejects any duplicate within the active retention window (default: `10` buckets × `60 s` = `10 min`) with `ReplayError::DuplicateToken`.
- **Strict Monotonicity:** Tracks the highest seen `carrier_epoch` per `session_id` and rejects any `received <= last_seen` with `ReplayError::NonMonotonicEpoch`.
- **Bounded Memory, Fail-Closed:** Caps active strike entries (`100,000` default) and tracked sessions (`100,000` default), returning `ReplayError::RegisterFull` or `ReplayError::SessionTableFull` rather than growing unboundedly under flood.
- **Zero-Mutation Guarantee:** 0-RTT early frames are restricted strictly to idempotent carrier attachment; state-mutating operations (`exec`, file writes, port forwards, rekeys) require authenticated, replay-checked session state.

---

## 9. Memory Safety Boundary

NSH is written in Rust (Edition 2024) with `#![forbid(unsafe_code)]` enforced across:
- `crates/nsh-proto` (wire codec & QoS framing)
- `crates/nsh-crypto` (PQ TLS 1.3, PQ-PCS ratchet, delegation tokens, audit chain, strike register)
- `crates/nsh-transfer` (FastCDC/BLAKE3 delta sync, port forwarding, `~/.ssh/config` parser, Day-0 bootstrap)
- `crates/nsh-transport` (L5.5 session mux, QUIC/H2/Stdio carriers, agile failover)
- `crates/nsh-cli` (`nsh`, `nshd`, authentication, MCP server, policy engine, updater, shell completions)
- `crates/nsh-pty` (dual-plane PTY state, fail-closed local echo predictor, VT observer, zstd ring log)

**Sole Audited `unsafe` Exception:**
All `unsafe` code in the entire workspace is isolated inside the single private submodule [`crates/nsh-pty/src/server_pty.rs::ffi`](crates/nsh-pty/src/server_pty.rs), containing only four narrowly scoped POSIX/Linux kernel calls:
1. `AsyncFd::register` on an exclusively owned `OwnedFd`.
2. `libc::ioctl(fd, TIOCPKT, &val)` to enable PTY packet mode (`TIOCPKT` status events).
3. `libc::ioctl(fd, TIOCSWINSZ, &ws)` to propagate terminal window resizes.
4. `CommandExt::pre_exec` invoking only async-signal-safe POSIX syscalls (`close`, `signal(SIGPIPE, SIG_DFL)`, `setsid`, `ioctl(TIOCSCTTY)`, `dup2`) in the forked PTY child before `exec`.

Zero `unsafe` code exists in any network parser, wire decoder, cryptographic wrapper, authentication handler, file-transfer engine, or MCP RPC processor.

---

## 10. Agentic MCP Least-Privilege `AgentPolicy` & Tamper-Evident `AuditChain`

### Least-Privilege `AgentPolicy` (`crates/nsh-cli/src/agent/policy.rs`)
When exposing remote hosts to AI agents via `nsh mcp --policy <policy.json>`, every RPC request is gated fail-closed:
- **Mandatory Expiration:** Policies with `expires_at_unix == 0` or past timestamps deny all calls.
- **Command Allowlists & Denylists:** Empty `allow_exec_prefixes` denies all `exec` requests. `deny_exec_patterns` always overrides `allow_exec_prefixes`.
- **Shell-Metacharacter Smuggling Prevention:** Inspects shell binaries (`sh`, `bash`, `dash`, `zsh`, `fish`, `pwsh`, etc.) and blocks metacharacter smuggling sequences (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>(`, `<(`).
- **Canonical Path Containment:** All file read/write targets are canonicalized and verified to stay within `allowed_paths`, blocking `../` traversal and symlink escapes. Empty `allowed_paths` denies all file operations.
- **Explicit Capability Gates:** `allow_writes` and `allow_port_forward` default to `false`; command execution time is capped by `max_timeout_ms`.

### Tamper-Evident `AuditChain` (`crates/nsh-crypto/src/audit.rs`)
`nshd` emits structured JSONL audit records (`--audit-log ~/.nsh/audit.jsonl`) covering `SessionStart`, `AuthResult`, `PqSuiteNegotiated`, `PqRekey`, `CarrierMigration`, `ExecCommand`, `PortForward`, `FileTransfer`, `DelegationUsed`, and `SessionEnd`:
- **Hash Chaining:** Each entry computes:
  ```text
  H_i = BLAKE3(H_{i-1} || CBOR(seq, timestamp_unix, event))
  ```
  anchored at `GENESIS_HASH = [0u8; 32]` for `seq == 0`.
- **Ed25519 Signing:** Each entry hash is signed under domain separator `"nsh-audit-v1\0"` with the host's Ed25519 audit key.
- **Tamper Detection:** Offline verification (`verify_chain` / `verify_chain_with_head`) cryptographically detects any record modification, reordering, sequence gap, middle deletion, or prefix/tail truncation.

### Fail-Closed Local Echo Password Protection (`crates/nsh-pty`)
NSH's 0 ms local echo engine never guesses password prompts from screen regexes. It reads kernel-ground-truth `termios` (`ECHO` / `ICANON`) and `tcgetpgrp` via `TIOCPKT` / inline kernel probes, and fails closed to zero local echo whenever `ECHO` is disabled (e.g., `sudo`, `passwd`, `ssh-add`), guaranteeing zero leaked passwords on screen.

---

## 11. Threat Model Summary

| Threat | Mitigation |
| :--- | :--- |
| **Harvest-Now, Decrypt-Later (CRQC)** | Mandatory hybrid `X25519MLKEM768` TLS 1.3 + 256-bit AEAD + zero-downgrade verification |
| **Long-lived session key compromise** | Live hybrid `ML-KEM-768 + X25519` PQ-PCS ratchet (`nsh rekey`) + `zeroize` erasure |
| **Active MITM / host impersonation** | BLAKE3 certificate pinning (`nsh-fp:...`), `~/.nsh/known_hosts` continuity, constant-time checks |
| **Credential relay / `ssh -A` abuse** | Session+server-bound auth proofs; short-lived host-scoped `DelegationToken`s |
| **0-RTT / carrier-migration replay** | `ZeroRttStrikeRegister` (time-bucketed + monotonic epoch) + `HMAC-SHA256` carrier-binding MACs |
| **Memory corruption / RCE via wire input** | Workspace-wide `#![forbid(unsafe_code)]` on all parsers, crypto, and network code |
| **Prompt-injected / rogue AI agent** | Fail-closed `AgentPolicy` (path canonicalization, metacharacter defense, expiry, R/O default) |
| **Post-compromise log tampering** | Ed25519-signed BLAKE3 hash-chained `AuditChain` |
| **Password shoulder-surfing via prediction** | Kernel `termios` `ECHO` gate; fail-closed local echo suppression |
| **Compromised release mirror** | Fail-closed `SHA256SUMS` & `BLAKE3SUMS` verification in `install.sh`, `nsh update`, and Homebrew |

**Out of Scope:** Physical compromise of the client or server hardware, a malicious local OS kernel/hypervisor with full memory access to active processes, or side-channel attacks executed by co-resident root processes.

---

## 12. Responsible Vulnerability Disclosure

If you discover a security vulnerability in NSH, **please do not open a public GitHub issue or pull request**.

### How to Report
1. **Preferred — GitHub Private Vulnerability Reporting:** Submit a confidential advisory directly at:
   <https://github.com/CIYAhq/nsh/security/advisories/new>
2. Include as much detail as possible to help us reproduce and assess impact rapidly:
   - Affected component (`nsh`, `nshd`, `nsh-crypto`, `nsh-transport`, `nsh-pty`, `install.sh`, etc.) and version (`nsh --version`)
   - Step-by-step reproduction instructions or minimal proof-of-concept
   - Impact assessment and any suggested mitigation or patch

### What to Expect
- **Acknowledgment:** Within **48 hours** of receipt.
- **Triage & Remediation Plan:** Within **5 business days**, including severity classification and target release timeline.
- **Coordinated Disclosure:** We will work with you on a coordinated release date (typically within 30–90 days depending on severity and patch complexity) and credit you in the security advisory and release notes unless you prefer to remain anonymous.
- **Safe Harbor:** Good-faith security research conducted on systems you own or have explicit permission to test, following this disclosure process, will not face legal action from the NSH maintainers.
