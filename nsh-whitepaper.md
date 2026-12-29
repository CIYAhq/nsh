# NSH: Next-Generation Secure Shell Protocol

**A Post-Quantum, Zero-Latency, Transport-Agile, Drop-In Successor to SSH**

> **Document Status:** Architecture & Protocol Design Whitepaper (v1.0 Draft)  
> **Date:** December 2026  
> **Target Specification:** Open, Vendor-Neutral Wire Protocol (Dual-Licensed `Apache-2.0 OR MIT`)  
> **Scope:** Transport & Firewall Traversal, Post-Quantum Cryptography & Identity, Dual-Plane Terminal UX, Zero-Friction Infrastructure Integration, and Red-Team Engineering Audit

---

## Executive Summary

OpenSSH is one of the most successful pieces of infrastructure software ever written. As of late 2026, OpenSSH (10.0–10.7) has *already* shipped hybrid post-quantum key exchange by default (`mlkem768x25519-sha256`, standardized in **RFC 10042**), split pre-authentication handling into an isolated `sshd-auth` process, and begun rolling out hybrid post-quantum signatures (`ssh-mldsa44-ed25519`). Any credible successor must begin by acknowledging that **OpenSSH is not a broken 1990s relic—it is a hardened, actively modernized protocol trapped inside a 1995 wire architecture.**

What OpenSSH *structurally cannot fix* without breaking SSHv2 (RFC 4251–4254) are six foundational constraints:
1. **IP-Bound, Connection-Coupled TCP Sessions:** Changing Wi-Fi/cellular networks, traversing CGNAT rebinding, or closing a laptop lid breaks the TCP 4-tuple and kills active shells and tunnels.
2. **Transport Head-of-Line (HoL) Blocking & Kernel Bufferbloat:** Multiplexing PTYs, SFTP, agent forwarding, and TCP port forwards onto a single ordered TCP byte stream means one lost packet stalls everything, TCP-over-TCP triggers throughput collapse, and a runaway `cat` or `scp` starves `Ctrl-C`.
3. **Multi-RTT Cold Starts & Remote-Echo Typing Lag:** TCP + SSH banner + KEX + UserAuth + channel open costs 3–4 RTTs (~2.5–4 seconds on in-flight satellite Wi-Fi), and every keystroke incurs a full round-trip echo delay.
4. **No Native UDP Forwarding or Modern High-BDP File Sync:** Static SSH channel windows and SFTP request pipelining cap throughput over high Bandwidth-Delay Product (BDP) links, and UDP forwarding is absent.
5. **Legacy Negotiation, TOFU, and Agent-Forwarding Debt:** Combinatorial cipher/MAC/KEX negotiation (which enabled Terrapin, CVE-2023-48795), static `~/.ssh/authorized_keys`, click-through `known_hosts` TOFU, and unrestricted `ssh -A` signing-oracle forwarding remain operational liabilities.
6. **The False Binary of Existing Alternatives:** Every prior replacement traded away a vital property—**Mosh** delivered instant typing and roaming at the cost of broken scrollback, stripped escape sequences/graphics, zero port/file forwarding, and blocked UDP 60000–61000 ports; **Eternal Terminal** kept scrollback but lacked local echo, UDP/443 traversal, and non-interactive tooling compatibility; **SSH3** brought QUIC/HTTP/3 but died on UDP-blocked networks and broke `git`/`rsync`/`scp`/OpenSSH configs; **Tailscale SSH / Teleport / SSM** improved auth and NAT traversal at the cost of control-plane lock-in.

**NSH (Next-Generation Secure Shell)** eliminates these avoidable tradeoffs through five integrated architectural pillars:

| Pillar | Core Innovation | Eliminated Tradeoff |
| :--- | :--- | :--- |
| **1. Carrier-Agnostic L5.5 Session Layer** | Decouples persistent session state from L4/L7 carriers. Runs natively over **QUIC + Multipath QUIC (RFC 10069)** on UDP/443 with **mid-session, zero-drop automatic migration** to **HTTP/2 Capsules (TCP/443)** when firewalls block or grayhole-throttle UDP—and make-before-break upgrade back to QUIC when UDP returns. | Solves SSH's roaming/HoL failures *and* Mosh/SSH3's UDP-firewall failure simultaneously. |
| **2. Wire-Budgeted Post-Quantum Security** | Monolithic hybrid PQ suites (`X25519MLKEM768` RFC 10024 + `ML-DSA-65/Ed25519`, with non-lattice `HQC` contingency), **KEMTLS-PDK** (1,320 B Server Flight 1) & **Merkle Tree Certificates** (3,166 B cold Server Flight 1) that fit strictly inside QUIC's 3× anti-amplification budget without UDP fragmentation; dual-tier symmetric + asymmetric PCS ratcheting; strict zero-mutation 0-RTT; FIDO2/OIDC/SPIFFE + scoped capability delegation replacing `ssh -A`. | Achieves 1-RTT PQ mutual auth with zero amplification stalls, heals from memory compromise, and eliminates static keys & agent hijacking. |
| **3. Dual-Plane Terminal UX** | **Plane A:** Lossless, zero-filter raw VT byte stream + bounded zstd scrollback ring log (preserving 100% of scrollback, resize reflow, OSC 52/8/133, Kitty graphics/keyboard, Sixel, DEC 2026/2027 on *any* terminal emulator). **Plane B:** Kernel-grounded PTY state introspection (`termios` + `tcgetpgrp` + passive `libghostty-vt` + `OSC 133`) driving fail-closed 4-tier local line editing, out-of-band `Ctrl-C` preemption, flood coalescing with lazy backfill, and 0 ms CWD/Git tab-completion. | Mosh's 0 ms typing feel + Eternal Terminal's 100% VT/scrollback fidelity + provable password safety + instant `Ctrl-C` under flood. |
| **4. 4-Process Privilege Separation & Zero-Downtime Upgrades** | Memory-safe Rust sans-I/O core split into `nshd-edge` (sandboxed net), `nshd-auth` (ephemeral PAM/NSS), `nshd-broker` (<1,500 LOC root + tamper-evident audit sink), and per-user `nshd-session` (`cgroup v2` bounded). `systemd` `FileDescriptorStore` + decoupled Unix sockets allow daemon security upgrades without killing live sessions. | Matches OpenSSH 10.x's pre-auth isolation while supporting persistent sessions safely at enterprise fleet scale. |
| **5. Zero-Friction 3-Stage Adoption** | **Day 0a:** Full `~/.ssh/config`, `known_hosts`, RFC 9987 `ssh-agent`, and CLI shim parity (`git`, `rsync`, `scp`, Ansible, VS Code, Zed) with transparent SSH-2.0 fallback. **Day 0b:** Unprivileged auto-bootstrap over SSH-2.0 (verified static musl binary, no root needed). **Day 1:** Port 443 ALPN coexistence (`nsh/1`), UDP/22 + smart TCP/22 demux, or OpenSSH `Subsystem`, with native PAM/NSS/SELinux/`auditd`/OTLP. | Eliminates the chicken-and-egg deployment barrier that killed every prior SSH replacement. |

> **A Note on Intellectual Honesty ("No Tradeoffs" vs. Physics):** No protocol can outrun the speed of light ($c$) for remote computation, nor bypass a network that physically drops every packet. Where prior designs accepted *architectural* tradeoffs (e.g., breaking scrollback to get local echo, or failing completely when UDP is blocked), NSH replaces them with **explicitly bounded, fail-safe mechanisms with automatic fallback**—documented candidly throughout this paper and stress-tested in Section 7.

---

## 1. Landscape Analysis: Why OpenSSH Persists and Where Every Alternative Breaks

### 1.1 The 2026 Competitive Matrix

| Dimension | **OpenSSH (10.0–10.7)** | **Mosh (1.4+)** | **Eternal Terminal (`et`)** | **SSH3 (`francoismichel/ssh3`)** | **Tailscale SSH (v1.106+)** | **Zero-Trust Proxies (Teleport / SSM / CF)** | **WezTerm Mux / `tmux` + SSH** | **NSH (Proposed)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Transport** | Single TCP/22 stream | UDP 60000–61000 (SSP) | Persistent TCP/2022 | HTTP/3 + QUIC (UDP/443) | WireGuard UDP (DERP TCP/443) + SSH | Outbound HTTPS/443 proxy | SSH-2 TCP (or TLS) | **QUIC + MP-QUIC (UDP/443, 22) + live H2/TCP-443 & stdio fallback** |
| **Cold Start / Resume** | 3–4 RTT cold; dies on roam | 2–3 RTT (SSH bootstrap); 0-RTT roam | 3–4 RTT cold; fast TCP resume | 1-RTT cold; CID roam only | 1–2 RTT (P2P); higher via DERP | +10–80 ms control-plane hop | 3–4 RTT + manual reattach | **1-RTT cold PQ; 0-RTT idempotent resume; 0 ms MP-QUIC roam** |
| **Typing Latency (800 ms Wi-Fi)** | 800+ ms (remote echo) | **0 ms** (heuristic echo) | 800+ ms (remote echo) | 800+ ms (remote echo) | 800+ ms (remote echo) | 850+ ms (remote echo) | 800+ ms (remote echo) | **0 ms (fail-closed kernel-gated local echo + 0 ms CWD/Git tab cache)** |
| **Scrollback, Reflow & Modern VT / Graphics** | 100% passthrough | **Broken** (no scrollback, no Kitty/Sixel, strips OSC 133/DEC 2026) | 100% passthrough | 100% passthrough | 100% passthrough | Mostly passthrough (web UIs strip) | Full scrollback; WezTerm lock-in; `tmux` HoL & passthrough friction | **100% lossless passthrough + zstd ring log + sideband large OSC52/graphics (any terminal)** |
| **`Ctrl-C` Under Output Flood** | **Freezes** (bufferbloat) | Instant (coalesced) | **Freezes** (TCP HoL) | Partial (stream-level) | **Freezes** (inner TCP) | **Freezes** (inner TCP) | **Freezes** (`tmux -CC` HoL) | **0.5–1 RTT OOB Stream 0 + QUIC Datagram + adaptive coalescing** |
| **Firewall / Airplane Wi-Fi** | Good on 443; blocked on 22 | **Fails** (high UDP range) | Blocked on 2022 | **Fails** on UDP blocks/grayholes | Excellent (DERP fallback) | Best-in-class (outbound 443) | Inherits SSH | **Automatic HEv3 + live mid-session UDP-grayhole → H2/TCP-443 migration** |
| **Post-Quantum (2026)** | **Hybrid ML-KEM default (RFC 10042)**; `ssh-mldsa44-ed25519` (10.6) | Classical data plane (AES-128-OCB) | Classical data plane (NaCl/X25519) | Go TLS 1.3 ML-KEM; no PQ auth spec | Hybrid ML-KEM-768 data plane | ML-KEM hybrid TLS/SSH | Inherits SSH | **Hybrid `X25519MLKEM768` + KEMTLS-PDK / MTCs + `ML-DSA-65/Ed25519` + HQC failover + PQ-PCS ratchet** |
| **Auth & Identity** | Static keys, FIDO2, manual CA; no OIDC | SSH bootstrap | SSH bootstrap | OIDC/OAuth2, X.509, SSH keys | Zero-key SSO/OIDC (tailnet) | Enterprise SSO/MFA/JIT | Inherits SSH | **OIDC/OPKSSH, SPIFFE/SVID, FIDO2 compound, Org CA/MTC, DNSSEC/DANE + legacy SSH key compat** |
| **Port / UDP / Agent / File Sync** | TCP + Unix fwd; SFTP/SCP (slow high-BDP); unsafe `-A` | **None** | TCP fwd only; no SFTP/UDP | TCP + UDP fwd; no SFTP/rsync | Full SSH (inner TCP HoL) | Vendor-specific forwarding | None / limited | **Zero-HoL TCP, native UDP (RFC 9221), mux-safe Unix sockets, scoped delegation, FastCDC+BLAKE3 delta transfer + SFTP** |
| **Drop-In Compat & Footprint** | Universal baseline (~1–2 MB; Dropbear ~200 KB) | Breaks `git`/`scp`/pipes | Breaks `git`/`scp`/Ansible; root daemon | Zero compat; custom Go server | Stock `ssh` on tailnet; requires mesh agent | Vendor agent/cluster lock-in | Remote `tmux`/WezTerm binary | **Full `~/.ssh/config` + `git`/`rsync`/`scp`/IDE shim, Day-0 SSH fallback & zero-root bootstrap, static Rust binary** |

### 1.2 Why Every Prior Replacement Stalled
1. **The Chicken-and-Egg Deployment Paradox:** Enterprises operate heterogeneous fleets (bare metal, LTS distros, Alpine containers, HPC clusters, network appliances). Requiring root daemon installation before delivering client value guarantees perpetual niche status.
2. **Ecosystem CLI Gravity:** `git`, `rsync`, `scp` (SFTP-backed since OpenSSH 9.0), Ansible (`ControlMaster` + pipelining), Terraform, VS Code Remote-SSH, JetBrains Gateway, and Zed all `fork()/exec()` local `ssh`, depend on exact `~/.ssh/config` semantics (`Host`, `Match`, `Include`, `ProxyJump`, `ProxyCommand`), and require clean 8-bit stdio pipes and exact exit-code propagation (`255` = transport failure).
3. **Enterprise OS Integration:** Production Linux fleets require native **NSS** (SSSD/LDAP/AD), **PAM** (MFA/Kerberos), **Linux `auditd`** (immutable `/proc/self/loginuid`), **SELinux/MLS**, and **`systemd-logind`** session tracking.
4. **The UDP Illusion:** Global consumer UDP/443 reachability is high, yet enterprise NGFWs (Palo Alto/Zscaler), hotel captive portals, and in-flight satellite Wi-Fi routinely block—or worse, *grayhole-throttle*—UDP/443 to force TLS inspection or conserve RF bandwidth.

---

## 2. Transport, Roaming, and Mid-Session Firewall Agility

### 2.1 Core Architectural Principle: Decouple L5.5 Session State from L4/L7 Carriers

Just as QUIC decoupled connections from IP 4-tuples using Connection IDs (CIDs), NSH inserts a lightweight, cryptographically bound **Logical Session Layer (L5.5)** *above* the transport carrier. All durable state—PTY master file descriptors, scrollback ring logs, channel IDs, byte offsets, and forwarded socket tables—resides in L5.5. Underlying QUIC, HTTP/2, WebSocket, or SSH-stdio connections become **disposable, hot-swappable carriers**.

```text
+-----------------------------------------------------------------------------+
|  L7 Applications: Dual-Plane PTY | FastCDC/SFTP | TCP/UDP/Unix Fwd | RPC    |
+-----------------------------------------------------------------------------+
|  L5.5 Logical Session Layer (Survives IP Roam, Carrier Swap & Laptop Sleep) |
|   • 128-bit Session ID + Monotonic Carrier Epoch (uint64)                   |
|   • Per-Channel Replay Ring Buffers & Byte/Message Watermarks               |
|   • Tier 0–5 Strict Priority + Weighted DRR Scheduler (RFC 9218)            |
|   • Unified QUIC-Varint / RFC 9297 Capsule Wire Framing                     |
|   • Session Resumption Secret via TLS 1.3 Exporter (RFC 8446 §7.5)          |
+=============================================================================+
|  Carrier Abstraction Layer (Zero-Drop Hot-Swap / Make-Before-Break)         |
+-----------------------+------------------------+----------------------------+
| Carrier P0 (Primary)  | Carrier P1 (Fallback)  | Carrier P2 / P3 (Deep)     |
| QUIC v1/v2 (RFC 9000, | HTTP/2 Extended CONNECT| P2: MASQUE CONNECT-UDP     |
| 9369) + Multipath QUIC| + RFC 9297 Capsules    |     (RFC 9298) / H1.1 WS   |
| (RFC 10069) + RFC 9221| over TLS 1.3 / TCP 443 |     via HTTPS_PROXY        |
| UDP/443 (ALPN nsh/1   | (TCP_NOTSENT_LOWAT =   | P3: Raw TLS/TCP-22 or      |
| or H3 WebTransport)   |  16–32 KiB, NODELAY=1) |     Day-0 SSH-2.0 stdio    |
+-----------------------+------------------------+----------------------------+
```

### 2.2 Zero-Config Connection Establishment: Happy Eyeballs v3
1. **DNS Discovery (RFC 9460):** Client queries `SVCB`/`HTTPS` alongside `AAAA`/`A` to discover `alpn="nsh/1,h3,h2"`, ECH keys, and optional KEMTLS host public-key hashes—never blocking if a legacy local resolver mishandles Type 65.
2. **Staggered Transport Racing (`draft-ietf-happy-happyeyeballs-v3`):**
   - $t = 0\text{ ms}$: Initiate QUIC on UDP/443 (or UDP/22), IPv6 first (IPv4 staggered +50 ms).
   - $t = \min(250\text{ ms}, 1.5 \times \text{cached\_RTT})$ (or $t = 0\text{ ms}$ if the current Wi-Fi SSID/BSSID has a cached "UDP-blocked" hint): Race TLS 1.3 + HTTP/2 Extended CONNECT (`draft-ietf-webtrans-http2`) on TCP/443 (or explicit `HTTPS_PROXY`).
   - Whichever carrier completes first immediately attaches the session; if TCP/H2 wins first on a high-RTT satellite link (>250 ms), the QUIC probe stays alive for 1 s so a healthy slow UDP path can cleanly take over.

### 2.3 Multipath QUIC & Mid-Session Transport Agility (Solving the "10 kbps Grayhole")
- **Make-Before-Break Mobile Roaming (RFC 10069, Nov 2026):** On dual-homed devices (Wi-Fi + 5G/tether), NSH negotiates Multipath QUIC (`initial_max_path_id`), maintaining a warm secondary path (`PATH_STANDBY` / `PATH_AVAILABLE`). When Wi-Fi RSSI drops or loss spikes, interactive streams shift to 5G in **0 ms handoff time**, and tiny Tier-0 frames (keystrokes, `Ctrl-C`) can be opportunistically duplicated across both paths during degraded radio periods.
- **Continuous Post-Handshake Grayhole Detector:** Airline Wi-Fi and enterprise NGFWs often allow the initial QUIC handshake to succeed, then police UDP flows down to 10–50 kbps. NSH runs a live transport health monitor:
  - **Downgrade Trigger (QUIC → H2/TCP):** 2–3 consecutive QUIC PTOs with zero ACKs while link is up (~1.0–1.5 s), ICMP Unreachable, OR sustained QUIC loss >15% / RTT inflation >3× baseline for >3 s while a lightweight background TCP/443 probe shows clean RTT/loss.
  - **Cryptographic Carrier Handover (`CARRIER_ATTACH`):** Client opens a fresh TLS 1.3 + HTTP/2 carrier and computes a binding proof tied to both the durable session secret and the *new* carrier's TLS handshake (preventing token theft across MITM boundaries):
    $$\text{session\_resume\_secret} = \text{TLS-Exporter}(\text{"EXPORTER-nsh-session-v1"},\; \text{session\_id},\; 32)$$
    $$\text{proof} = \text{HMAC-SHA256}\big(\text{session\_resume\_secret},\; \text{session\_id} \parallel \text{epoch}_{\text{new}} \parallel \text{tls\_exporter}_{\text{new\_carrier}}\big)$$
  - **Atomic Zero-Drop Swap:** Server verifies `proof` and `epoch_new > current_epoch`, freezes writes to the dead QUIC socket, inspects `channel_ack_watermarks[]`, and replays unacknowledged frames from per-channel L5.5 ring buffers onto the new H2/TCP carrier. Active PTYs, `vim`, SFTP transfers, and TCP forwards survive untouched; active UDP forwards shift seamlessly from QUIC `DATAGRAM` frames (RFC 9221) to RFC 9297 `DATAGRAM` Capsules (with drop-oldest queue bounds).
  - **Make-Before-Break Upgrade (H2/TCP → QUIC):** Triggered on OS network/SSID change or exponential backoff (15 s → 45 s → 120 s → 600 s). Completing a QUIC handshake is *not* enough—the client sends 2–3 probe datagrams to verify `QUIC_RTT <= 1.25 * TCP_RTT` and 0% loss before promoting QUIC and sending `CARRIER_DRAIN` on TCP (0 ms interruption).
- **Zero-Battery Sleep Survival:** Rather than hammering mobile radios with aggressive keepalives, NSH permits NAT bindings to expire during long idle/sleep and re-attaches via 0-RTT/1-RTT `CARRIER_ATTACH` on the first wake event or keystroke.

### 2.4 Stream Multiplexing, Tier 0–5 QoS, and Congestion Tuning

| QoS Tier | RFC 9218 Priority | Traffic Class | QUIC Mapping | H2/TCP Fallback Mapping | Delivery Semantics |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 0** | `u=0, i=1` (Strict) | Control, `Ctrl-C`/`SIGWINCH`, carrier migration, **client keystrokes** | Control Bidi Stream 0 **+ redundant RFC 9221 `DATAGRAM` shadow** | Priority H2 Stream / Capsule queue | Reliable ordered + 0-RTT loss shadow (`last k=4` unacked keystrokes) |
| **Tier 1** | `u=1, i=1` | Interactive PTY output, `PtyStateFrame` introspection | Per-PTY Bidi Stream (initial tier) | Capsule sub-stream (DRR P1) | Reliable ordered |
| **Tier 2** | `u=2, i=1` | Scoped signing RPC, OSC-52/asset sideband, IDE LSP | 1:1 Bidi Stream per RPC | Capsule sub-stream (DRR P2) | Reliable ordered |
| **Tier 3** | `u=3, i=1` | **TCP & Unix Port Forwarding** (`-L`/`-R`/`-D`) | **1:1 QUIC Bidi Stream per conn** (eliminates TCP-over-TCP) | Capsule sub-stream (DRR P3) | Reliable ordered |
| **Tier 3u** | `u=3, i=1` | **UDP Port Forwarding** | **QUIC `DATAGRAM` (RFC 9221)** | RFC 9297 `DATAGRAM` Capsule (drop-oldest cap) | Unreliable unordered |
| **Tier 4** | `u=5, i=1` | **Auto-demoted Bulk PTY stdout** (`cat`, build floods) | Same PTY Stream, **dynamically demoted** (>64 KiB / 100 ms) | Capsule sub-stream (DRR P4) | Reliable ordered + adaptive coalescing |
| **Tier 5** | `u=7, i=1` | Scrollback backfill, CWD/Git shadow cache, FastCDC/SFTP sync | Dedicated Bulk QUIC Streams | Capsule sub-stream (DRR P5) | Reliable ordered, scavenger |

- **Preventing Starvation Across Both Carriers:**
  - **Strict Priority + Weighted DRR (RFC 9218 §10):** Tier 0 preempts all traffic (guarded by a 64 KiB/s token bucket); Tiers 1–5 share bandwidth via Weighted DRR. On QUIC, NSH reserves a **256 KiB connection-level `MAX_DATA` floor** exclusively for Tiers 0–2 so bulk SFTP cannot exhaust connection flow-control credit.
  - **Eliminating Kernel Bufferbloat on H2/TCP Fallback:** Sets **`TCP_NOTSENT_LOWAT` = 16–32 KiB** and `TCP_NODELAY = 1`, keeping queued bulk data inside user-space L5.5 DRR queues so Tier-0 `Ctrl-C` cuts to the front of the wire within milliseconds even over TCP/443.
- **BBRv3 (`draft-ietf-ccwg-bbr`) + L4S ECN (RFC 9330–9332) + Dynamic `ACK_FREQUENCY` (`draft-ietf-quic-ack-frequency`):**
  - Unlike loss-based CUBIC (which fills bottleneck queues and adds 100–500 ms bufferbloat during concurrent file transfers), BBRv3 paces at bottleneck delivery rate with a 2% loss cap and ECT(1) L4S support—keeping standing queues near zero during line-rate SFTP.
  - Dynamic `ACK_FREQUENCY` uses `threshold=1, max_ack_delay=2 ms` in interactive mode (instant RTT tracking and fast loss recovery) and relaxes to `threshold=8–10` in bulk mode (slashing asymmetric uplink ACK overhead on satellite/LTE by up to 80%).
  - Clamps Linux `UDP_SEGMENT` (GSO) bursts to ≤4–8 packets whenever interactive streams are active.

### 2.5 Unified Wire Framing (RFC 9000 Varints + RFC 9297 Capsules)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Frame Type (i)                       ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Frame Length (i)                      ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Channel ID (i) [opt]                   ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Stream Offset / Seq (i) [opt]             ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Payload (*)                         ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Core L5.5 control frames (`0x01` `SESSION_INIT`, `0x02` `CARRIER_ATTACH`, `0x03` `CARRIER_ATTACH_OK`, `0x04` `CARRIER_DRAIN`, `0x10` `PTY_SIGNAL`, `0x11` `PTY_STATE_FRAME`, `0x12` `KEYSTROKE_SHADOW`, `0x13` `CHANNEL_PRIORITY`, `0x20` `UDP_FLOW_OPEN`) use identical varint framing over native QUIC streams and RFC 9297 Capsules in HTTP/2 fallback—keeping transport logic cleanly decoupled from session state.

---

## 3. Post-Quantum Cryptography, Identity, and Zero-Trust Security

### 3.1 Monolithic Hybrid PQ Ciphersuites & Crypto-Agility

Following **NIST IR 8547** (October 2026: PQ key establishment by 2030, PQ signatures by 2031, classical disallowance by 2035) and **RFC 9794** (PQ/Traditional Hybrid terminology), NSH mandates PQ/T hybrid cryptography by default—defeating Harvest-Now-Decrypt-Later (HNDL) *today* while retaining full classical security if any new lattice scheme suffers a cryptanalytic or side-channel break.

NSH completely abolishes SSHv2's error-prone, 6-list a la carte `SSH_MSG_KEXINIT` negotiation (eliminating SHA-1, CBC, RC4, DSA, transport compression, and **Terrapin CVE-2023-48795** prefix-truncation bugs via full-transcript binding and epoch-isolated QUIC packet number spaces). Instead, NSH negotiates immutable 16-bit **monolithic suites**:

| Suite ID | Role | Hybrid KEM | Hybrid Signature / Auth | AEAD & KDF | Symmetric PQ Margin |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`0x0101`** *(Default)* | General fleet | `X25519MLKEM768` (RFC 10024 / FIPS 203) | `ML-DSA-65 + Ed25519` (FIPS 204) or **KEMTLS-PDK** | `AES-256-GCM` / `ChaCha20-Poly1305` + `SHA-384` | 128-bit Grover margin (256-bit keys) |
| **`0x0102`** *(High Assurance)* | CNSA 2.0 / FIPS | `SecP384r1MLKEM1024` | `ML-DSA-87 + ECDSA-P384` | `AES-256-GCM` + `SHA-384` | NIST Level 5 |
| **`0x0103`** *(Non-Lattice Contingency)* | Lattice-break failover | `X25519 + HQC-128` (NIST Round 4, Mar 2025) | `SLH-DSA-128s + Ed25519` (FIPS 205) | `AES-256-GCM` + `SHA-384` | Code-based + hash-based (zero lattice assumptions) |

**Strict Hybrid Combiner:** Secrets are never naively concatenated; NSH uses a provably IND-CCA2-preserving transcript-bound combiner (X-Wing / QSF / RFC 9954 style):
$$\text{ss}_{\text{hybrid}} = \text{KDF}\big(\text{domain\_sep} \parallel \text{ss}_{\text{pq}} \parallel \text{ss}_{\text{cl}} \parallel \text{ct}_{\text{pq}} \parallel \text{pk}_{\text{pq}} \parallel \text{pk}_{\text{cl}}\big)$$
Suite `0x0103` is compiled and CI-tested from Day 1 so a catastrophic break in Module-LWE becomes a configuration flip rather than a decade-long protocol emergency.

### 3.2 Solving the PQ Handshake vs. QUIC 3× Anti-Amplification Deadlock

Naive PQ-TLS over QUIC suffers a severe performance regression. Under **RFC 9000 §8.1**, an unvalidated server may send at most **$3 \times$ the bytes received** from a client before validating the client's IP. Meanwhile, `X25519MLKEM768` pushes `ClientHello` to ~1,450 B (spanning 2 × 1,200 B padded UDP datagrams without IP fragmentation → 7,200 B budget), while a naive `ML-DSA-65` server flight with a single CA cert reaches **~10,540 B** (or **~16,140 B** with a 2-cert X.509 chain)—causing the server to stall mid-flight for +1–2 extra RTTs!

NSH solves this with a **3-tier wire-budgeted authentication hierarchy** that fits strictly within QUIC anti-amplification limits without ever relying on IP fragmentation (`DF` bit always set, ≤1,200 B during handshake, followed by post-handshake DPLPMTUD RFC 8899):

| Handshake Path | When Used | Wire Components in Server Flight 1 | Server Flight 1 Size | Anti-Amplification Budget | Effective RTT |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **1. KEMTLS-PDK / Raw Public Key** *(Fast Path)* | Known/recurring hosts, DNS SVCB/TLSA, or org mesh cache | `X25519MLKEM768` eph CT (1,120 B) + `Finished` MAC + QUIC params (~200 B); **zero online ML-DSA signatures** | **~1,320 B** *(1 UDP pkt)* | 3,600 B (1 client pkt) — **Passes with 2.7× headroom** | **1-RTT** (0-RTT resume) |
| **2. Merkle Tree Certificates (MTCs) + KEM Leaf** *(Cold Ephemeral Cloud)* | First connect to autoscaled VM with org CA (no cached host key) | `X25519MLKEM768` eph CT (1,120 B) + compact binary leaf KEM pk (1,184 B) + `draft-ietf-plants-merkle-tree-certs` inclusion proof (~512 B) + framing (~350 B) | **~3,166 B** *(3 UDP pkts)* | 3,600 B (1 client pkt) / 7,200 B (2 padded pkts) — **Passes strictly** | **1-RTT** |
| **3. Explicit Composite Sig Fallback** (`ML-DSA-44/65 + Ed25519`) | Legacy PKI / uncached third-party hosts | Compressed leaf cert (RFC 8879 zstd) + composite sig + `NEW_TOKEN` (RFC 9000 §8.1.3) or 2–3 paced 1,200 B Client Initials | **~6,200–9,500 B** | Lifted immediately by `NEW_TOKEN` (returning) or 3-pkt paced Initial (10.8 KB budget) | **1-RTT** (paced per RFC 9002 §7.7) |

### 3.3 Forward Secrecy, Post-Compromise Security (PCS), and 0-RTT Replay Safety

- **Dual-Tier Ratcheting for Multi-Week Roaming Sessions:** Standard QUIC Key Update (RFC 9001 §6) uses a symmetric KDF ratchet, which provides Forward Secrecy (FS) but **zero Post-Compromise Security (PCS)**—a RAM snapshot of a suspended laptop on Day 1 would decrypt the entire remaining session. NSH layers:
  1. **Tier 1 (Fast Symmetric Ratchet):** QUIC Key Phase rotation every 15 minutes or $2^{20}$ packets (well inside AES-GCM's $2^{23}$ limit).
  2. **Tier 2 (Event-Driven & Periodic Hybrid PQ Asymmetric Ratchet):** Inspired by Signal SPQR, an asynchronous `X25519MLKEM768` ratchet executes on a dedicated `STREAM_REKEY` upon **OS wake-from-sleep**, **network path migration**, or **every 1–4 hours / 1 GiB**, mixing fresh PQ+classical entropy into the session master secret and triggering seamless key rotation with immediate `zeroize` erasure of prior keys. Even after full key compromise at $t_0$, the session cryptographically heals at $t_1$.
- **Hard 0-RTT Replay Invariant (RFC 8446 §8 / RFC 9001 §9.2):**
  - **STRICTLY FORBIDDEN in 0-RTT (Fatal Protocol Violation):** PTY stdin/keystrokes, remote `exec`, SFTP/file writes, agent/signing requests, or forwarded TCP/UDP payload writes. (Replaying a single `y\n` or `rm` is catastrophic.)
  - **PERMITTED in 0-RTT (Strictly Idempotent Only):** `CARRIER_ATTACH(session_id, carrier_epoch, binding_mac, rx_ack_watermarks)` and read-only missed-output/checkpoint retrieval, guarded by a single-use ticket strike register, rapid STEK rotation (10–30 min), and the session worker's monotonic `carrier_epoch` rejection check (`epoch <= current_epoch`).

### 3.4 Modern Identity, Hardware Bridge, and Replacing `ssh -A`

1. **Short-Lived Identity by Default (Zero Static `authorized_keys`):**
   - **Humans:** OIDC/SAML + WebAuthn MFA minting short-lived (1–12 h) PQ-signed or MTC certificates—or stateless **OpenPubkey (OPKSSH)** PK Tokens binding ephemeral keys directly to IdP ID tokens with zero online CA bottleneck.
   - **Workloads & CI/CD:** Native **SPIFFE/SVID** (`X.509-SVID` and `JWT-SVID`) verification, eliminating static deploy keys.
   - **FIDO2 Post-Quantum Silicon Bridge:** Because 2026 commercial FIDO2/TPM silicon executes Ed25519/ECDSA rather than ML-DSA, NSH supports **Compound Authentication**—hardware FIDO2 (`uv=required`) signs the handshake transcript inside the mandatory `X25519MLKEM768` tunnel alongside an ephemeral software/enclave ML-DSA key or short-lived PQ CA cert, upgrading seamlessly once PQ-native CTAP/TPM hardware ships.
   - **Layered Host Trust (No Click-Through TOFU):** Priority order: (1) Org Host CA / MTCs / SPIFFE Host SVIDs attested via cloud IMDS/TPM, (2) DNSSEC + DANE `TLSA` / `SVCB` KEMTLS keys + append-only Host Key Transparency logs, (3) Hardened continuity pinning with cryptographically chained host-key rotation proofs for homelabs/air-gapped hosts.
   - **Legacy Compatibility:** Existing `~/.ssh/id_ed25519`, `sk-ssh-ed25519`, OpenSSH CA certs, and RFC 9987 `ssh-agent` keys work natively inside the PQ tunnel, tagged `auth_tier=classical_compat` in audit logs so operators can ratchet fleets from `allow → warn → deny`.
2. **Attenuated Capabilities & Cryptographic Audit Logs:**
   - Replace binary Unix-UID shells with **CBOR/Biscuit-style capability extensions** inside user certs (`exec` argv allowlists, SFTP path chroots, explicit `tcp_forward` destination ACLs, dual-control break-glass threshold co-signatures).
   - Emit hash-chained (`H_i = SHA256(H_{i-1} || event_i)`), **TPM/hardware-sealed structured audit records** (OpenTelemetry + `asciinema` cast with `~ECHO` password redaction) directly from the privileged `nshd-broker` (outside the user's `nshd-session`) to an off-box SIEM—preserving E2E encryption through bastions while remaining tamper-evident even after local root compromise.
3. **Eliminating Unsafe `ssh -A` Agent Forwarding:**
   - **Multi-hop access:** Native E2E encrypted relaying via QUIC `CONNECT-UDP` / nested tunnels (the bastion forwards opaque ciphertext and never holds an agent socket).
   - **Remote-to-remote actions (e.g., `git pull` on Host B from Host C):** Local client mints a **single-action, 60-second attenuated capability token** bound to `(delegator, Host_B_pk, Host_C_pk, scope)`.
   - **Interactive commit signing escape hatch:** A structured, session-bound signing RPC proxy requiring local policy allowlists and an explicit **FIDO2 tap displaying exact host + operation** on the user's local terminal.

---

## 4. Dual-Plane Terminal UX: Instant Typing Without Mosh's Tradeoffs

Mosh feels instant because it trades away the byte stream for lossy 2D framebuffer diffing—destroying native scrollback, resize reflow, `OSC 133` semantic prompts, `Kitty` graphics/keyboard protocols, `Sixel`, `DEC 2026` synchronized output, and `OSC 52` payloads >MTU. Conversely, Eternal Terminal and SSH3 preserve 100% of escape sequences, but pay 1 RTT per keystroke and freeze `Ctrl-C` under stdout floods.

NSH breaks this false binary with a **Dual-Plane Terminal Synchronization Architecture**:

```text
                       QUIC / H2-Capsule Session (Tier 0–5 QoS)
┌──────────────────────────────────────┐          ┌──────────────────────────────────────────┐
│     CLIENT (Any Native Terminal)     │          │        SERVER (`nshd-session`)           │
│                                      │          │                                          │
│ [Ghostty / Kitty / WezTerm / iTerm2] │◄─Stream 1 (Lossless VT Stream / Coalesced View)─────┤
│                  ▲                   │          │  ┌────────────────────────────────────┐  │
│                  │ DEC 2026 Atomic   │          │  │ Segmented zstd PTY Byte Ring Log   │  │
│                  │ Shadow Overlay    │          │  │ (seq-indexed, 4–8 MiB RAM cap)     │  │
│ ┌────────────────┴────────────────┐  │          │  └───────────────▲────────────────────┘  │
│ │ Fail-Closed 4-Tier Prediction   │  │◄─Stream 2 (OOB Tier 1)──────┤                       │
│ │ Engine + Shadow Edit Line       │  │  PtyStateFrame (termios,    │ Tee (Zero-Filter!)    │
│ └────────────────▲────────────────┘  │  fg_pgid, vt_modes, OSC133) │  ┌─────────────────┐  │
│                  │ Keystrokes        │─Stream 3 (Input + Shadow)──►├──► Passive VT Obs. │  │
│ [Raw Stdin + Local CWD/Git Cache]    │─Stream 0 + RFC 9221 Dgram──►│  │ (libghostty-vt) │  │
│                                      │  (Urgent Ctrl-C / SIGWINCH) │  │ + termios Probe │  │
│                                      │◄─Stream 4 (Tier 5 Backfill  │  └────────▲────────┘  │
│                                      │  & Opportunistic CWD Cache) │           │           │
└──────────────────────────────────────┘          └──────────────────────────────┼───────────┘
                                                                                 ▼
                                                                    [PTY Master] ◄─► Shell/TUI
```

### 4.1 Plane A: Lossless Zero-Filter VT Stream & Hybrid Reconnect
- **Strict Design Rule:** The server's embedded VT parser (`libghostty-vt`, supporting DEC 2026/2027, Kitty graphics/keyboard, OSC 8/52/133) is **strictly a passive observer and checkpoint generator—never a filter in the data path.**
- Every byte read from `master_fd` is tee'd verbatim into a segmented, zstd-compressed ring log (8 KiB chunks, pre-trained ANSI/UTF-8 dictionary, 4–8× compression) indexed by 64-bit `seq`, and forwarded verbatim on Stream 1.
- **100% Fidelity on Any Terminal:** Native scrollback, resize reflow, OSC 52/8/133, Kitty graphics/keyboard, Sixel, DEC 2026/2027, and auto-provisioned custom `terminfo` (`xterm-ghostty`, `xterm-kitty`, etc.) work natively without locking the user to a single GUI terminal.
- **Instant Resume After Massive Disconnected Output:**
  - If missed bytes $\Delta \le 256\text{ KiB}$ compressed: replay exact raw bytes on Stream 1 (seamless native scrollback).
  - If $\Delta > 256\text{ KiB}$ (e.g., laptop slept during a 500 MB build): server emits the latest `libghostty-vt` viewport + mode-stack checkpoint in 1 RTT plus live tail bytes and a compact **Gap Descriptor** (`[seq_a .. seq_b]`). Missed scrollback remains zstd-compressed on the server and streams lazily on Tier-5 Stream 4 on demand (or search), eliminating multi-minute reconnect stalls.
- **Sideband Large Payloads:** Oversized `OSC 52` clipboard copies (>4 KiB) and repeated Kitty graphics assets are automatically promoted to a content-addressed, deduplicated QUIC asset stream—zero UDP MTU truncation and 0-byte transfer for repeated icons/images.

### 4.2 Plane B: Kernel-Grounded PTY Introspection & Fail-Closed 4-Tier Prediction

Because `nshd-session` owns `master_fd`, it replaces Mosh's fragile screen heuristics with ground-truth OS state—without breaking Linux `n_tty` semantics:
- Enables `TIOCPKT` (**never `EXTPROC`**, which would disable kernel line discipline) for instant flush/flow events, and queries `tcgetattr(master_fd)` + `tcgetpgrp(master_fd)` inline on PTY I/O (~150 ns on Linux; transient `O_RDONLY|O_NOCTTY|O_NONBLOCK` open on macOS/BSD so `SIGHUP`/`EOF` teardown stays intact).
- Pushes compact (~24 B) `PtyStateFrame` structs on OOB Stream 2 carrying `pt_seq`, `input_ack_seq`, `echo_epoch`, kernel flags (`ICANON`, `ECHO`, `ISIG`), passive VT modes (`ALT_SCREEN 1049`, `MOUSE_ANY`, `SYNC_OUT 2026`, `GRAPHEME 2027`, `KITTY_KBD_FLAGS`), `osc133_zone`, `fg_is_shell`, and control chars (`VINTR`, `VERASE`, `VWERASE`, `VKILL`).

**Solving the Shell Raw-Mode vs. Password-Prompt Paradox:** Modern shells (`bash`/readline, `zsh`/ZLE, `fish`, `nushell`) run with `ICANON=0, ECHO=0` and echo characters themselves, while password prompts (`sudo`, `ssh`, `passwd`) set `ICANON=1, ECHO=0` (or spawn a child process where `fg_is_shell == 0` and `osc133_zone != INPUT(B)`). Fusing these signals gives a **Deterministic 4-Tier Prediction Policy**:

| Tier | Authoritative Condition | Client Local Behavior | Security & UX Guarantee |
| :--- | :--- | :--- | :--- |
| **Tier 0: Hard Off** | `(ICANON && !ECHO)` **OR** `ALT_SCREEN` **OR** `MOUSE_ANY` **OR** `(!fg_is_shell && !ECHO)` **OR** `KITTY_KBD_REPORT_ALL` **OR** post-`Enter`/`Esc`/`Ctrl-C` fail-closed barrier active | Zero local echo; keystrokes ship immediately on Stream 3. | **Provably prevents the `sudo` type-ahead password leak race** (speculation halts on `\r`/`\n` and stays locked until server confirms a new post-exec `echo_epoch` with echo active). **Zero `vim`/`fzf`/`htop` TUI corruption.** |
| **Tier 1: Canonical Cooked** | `ICANON && ECHO && !ALT_SCREEN` | Full `n_tty`-exact local line editing (`VERASE`, `VWERASE`, `VKILL`, UAX #29 grapheme width). | Exact semantic match with kernel cooked mode. |
| **Tier 2: Semantic Shell Editor** | `!ALT_SCREEN && osc133_zone == INPUT(B) && fg_is_shell` | Full local line editing anchored at `OSC 133;B`: insert, backspace, `Left`/`Right`, `Ctrl-A`/`E`, `Alt-B`/`F` word jumps, `Ctrl-W`/`U`/`K`, and instant local history prefix search. | `fg_is_shell` drops to `0` and zone shifts to `OUTPUT(C)` the instant `sudo` starts; never leaks child passwords. |
| **Tier 3: Cooperative TUI** *(Opt-In)* | `ALT_SCREEN` + app emits explicit bounding-box capability (`predict=insert;bbox=x0,y0,x1,y1`, e.g., Neovim Insert Mode) | Single-line local typing strictly within `bbox`; halts instantaneously on `Esc`/newline/popup. | Instant code/prose typing on 800 ms Wi-Fi inside remote editors with zero normal-mode artifacts. |

- **Flicker-Free Rendering & Scrollback Protection:** Every prediction draw and server reconciliation is wrapped in **DEC 2026 Synchronized Output (`CSI ? 2026 h ... l`)** (falling back to `DECTCEM` cursor-hide on legacy terminals). Speculative overlays **never emit scrolling newlines**, ensuring zero speculative bytes ever pollute native scrollback. Unconfirmed glyphs render crisp for the first 100 ms (invisible on fast links) and subtly underline only when RTT > 100 ms.

### 4.3 Out-of-Band `Ctrl-C`, Adaptive Flood Coalescing, and 0 ms Tab-Completion

1. **0.5–1 RTT `Ctrl-C` Under Complete Link Saturation:** When `ISIG == 1`, pressing `Ctrl-C` sends `PTY_SIGNAL(SIGINT)` on **Tier-0 Stream 0 AND redundantly as an RFC 9221 QUIC Datagram**. The server immediately delivers `kill(-tcgetpgrp(master_fd), SIGINT)`, optionally calls `tcflush(TCOFLUSH)`, and issues a Stream-1 epoch reset discarding queued flood buffers—halting `cat /dev/urandom` in 1 RTT flat on a 300 kbps airplane link.
2. **Adaptive Flood Coalescing:** When wire backlog exceeds $H_{\text{flood}} = \max(64\text{ KiB}, 2 \times \text{BDP})$, `nshd-session` keeps draining `master_fd` at memory speed into the local zstd ring log, pauses raw Stream 1 forwarding, and emits `libghostty-vt` viewport snapshots at ≤20 Hz. Once output subsides (or `Ctrl-C` fires), it emits the authoritative frame + `[Skipped X MiB — fetch/search on demand]` tombstone and resumes lossless streaming.
3. **Opportunistic CWD / Git / `$PATH` Shadow Index (Hiding Tab-Completion RTT):** Upon `OSC 7` (CWD change) or `OSC 133;D` (command finish), the server asynchronously pushes a tiny (<16 KiB compressed) Tier-5 delta of `$CWD` entries (capped at 2,000), `$PATH` trie, shell history ring, and `.git/refs/heads/*`. On 800 ms airplane Wi-Fi, `cd src/pro<Tab>` and `git ch<Tab> feat<Tab>` resolve in **0 ms locally** (stale-while-revalidate against the server).
4. **Native Persistent Multiplexing & Typed Agent/IDE RPC:** Sessions, windows, and panes are first-class server objects mapped to independent QUIC streams (eliminating the mandatory `tmux` tax and `tmux -CC` single-pipe HoL blocking), alongside a dedicated structured **`ExecRPC`** stream (`argv`, `env`, `cwd`, split `stdout`/`stderr`, exit code) so AI coding agents, IDEs, and CI harnesses stop scraping ANSI prompts out of PTYs.

---

## 5. Server Architecture: Privilege Separation, Resource Safety, and Zero-Downtime Upgrades

Embedding QUIC, HTTP/2, TLS 1.3, post-quantum cryptography, OIDC/SPIFFE verification, persistent PTYs, and a passive VT observer inside a single root daemon would create a massive CVE magnet. NSH adopts a **memory-safe Rust sans-I/O core** (`#![forbid(unsafe_code)]` across all wire, crypto, and config parsers) combined with an **OpenSSH 10.x-grade 4-process privilege-separated architecture**:

```text
                       Network (UDP/TCP 443, UDP/TCP 22)
                                      │
                                      ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ 1. `nshd-edge` (Unprivileged, seccomp/Landlock/Capsicum sandboxed)      │
  │    • Terminates QUIC/MP-QUIC/TLS 1.3/H2; 3× anti-amp & stateless Retry  │
  │    • Holds ZERO user credentials, ZERO PAM access, ZERO filesystem RW   │
  │    • Upgradeable w/ zero dropped sessions via systemd FDSTORE           │
  └───────────────┬─────────────────────────────────────────┬───────────────┘
                  │ Typed IPC (Pre-Auth)                    │ Unix Sockets (/run/user/$UID/nsh/)
                  ▼                                         ▼
  ┌───────────────────────────────────┐    ┌────────────────────────────────┐
  │ 2. `nshd-auth` (Ephemeral/Conn)   │    │ 4. `nshd-session` (Target UID) │
  │  • Dynamically linked to host     │    │  • Runs in cgroup v2 user scope│
  │    libpam / NSS / libselinux      │    │    (MemoryMax, PidsMax)        │
  │  • Verifies PQ sigs/OIDC/SPIFFE   │    │  • Owns PTY, bounded 4–8 MiB   │
  │  • Unloaded immediately post-auth │    │    zstd ring log, passive      │
  └───────────────┬───────────────────┘    │    libghostty-vt, & forwards   │
                  │ Signed IPC Grant       │  • Survives `nshd-edge` restart│
                  ▼                        └────────────────▲───────────────┘
  ┌─────────────────────────────────────────────────────────┴───────────────┐
  │ 3. `nshd-broker` (Minimal <1,500 LOC Root Process)                      │
  │    • NEVER touches raw network bytes, QUIC, TLS, or VT escape data      │
  │    • Sets immutable auditd loginuid, SELinux context, allocates PTY,    │
  │      spawns `nshd-session`, passes FDs via SCM_RIGHTS                   │
  │    • Owns TPM-signed tamper-evident audit sink (unforgeable by user)    │
  └─────────────────────────────────────────────────────────────────────────┘
```

### Key Operational Properties
- **Zero-Downtime Security Upgrades Without Killing Live Sessions:** Because `nshd-session` processes are independent per-user daemons bound via Unix sockets (with systemd unit **`KillMode=process`**—explicitly avoiding the `KillMode=control-group` bug that kills detached `tmux` sessions on upgrade), restarting `nshd-edge` during a QUIC/TLS CVE patch hands listening sockets cleanly via **`systemd` `FileDescriptorStore=yes`** and drops zero developer sessions; clients auto-reattach to their untouched `nshd-session` within 1 RTT.
- **Bounded Server Memory & Zombie Prevention:** Non-interactive `exec` commands (`git`, `rsync`, `scp`, Ansible) never allocate persistent session state. Interactive persistent sessions run inside `cgroup v2` scopes with a fixed **4–8 MiB compressed in-RAM scrollback ring** (optional encrypted `O_TMPFILE` disk spill with hard quota) and server-enforced detached idle TTL ceilings (e.g., 24–72 h).
- **Static `musl` vs. Dynamic `glibc` Build Split:** The client and Day-0 user-space bootstrap binary ship as **100% static single `musl` binaries** (~3–6 MB, running everywhere from CentOS 7 to Alpine/distroless). On Day-1 native Linux servers, only the tiny isolated `nshd-auth` helper links dynamically to host `glibc`/`libpam`/`libaudit`/`libselinux` so `dlopen()`-based SSSD/LDAP/SELinux modules work seamlessly.
- **Pluggable FIPS 140-3 Crypto Backend:** Default builds use audited pure-Rust / formally verified (`libcrux`/HACL*) primitives; regulated enterprise builds link dynamically against a **CMVP-validated FIPS 140-3 provider** (**OpenSSL 3.5+ FIPS Provider** or **AWS-LC FIPS**) with ML-KEM/ML-DSA POST/PCT support out of the box.

---

## 6. Zero-Friction Infrastructure Integration & 3-Stage Adoption Path

No flag-day protocol migration has ever succeeded against OpenSSH. NSH is engineered to deliver value on **Day 0 with zero server changes**, coexist invisibly on **Day 1**, and act as a strict superset for decades of existing tooling.

### 6.1 Stage 0 (Day 0): Zero Server Changes
1. **100% `~/.ssh/config` & CLI Shim Parity:** `nsh` parses `~/.ssh/config`, `/etc/ssh/ssh_config`, `Include`, `Host`, `Match`, `CanonicalizeHostname`, `ProxyJump`, `ProxyCommand`, `IdentityFile`, `CertificateFile`, `known_hosts`, and RFC 9987 `SSH_AUTH_SOCK`. A multicall binary (`nsh` / `ssh` / `scp` / `sftp` shims) preserves exact OpenSSH flags, clean 8-bit stdio, exit code `255` semantics, and optional `PROTOCOL.mux` (`SCM_RIGHTS`) compatibility—working out of the box with **`git`** (`core.sshCommand`), **`rsync -e`**, **`scp`**, **Ansible** (10× faster task fan-out without 108-byte `sun_path` `ControlPath` limits), **Terraform**, **VS Code Remote-SSH**, **JetBrains Gateway**, and **Zed Remote**.
2. **Mode 0a (Transparent Legacy SSH-2.0 Fallback):** Against routers, switches, Dropbear IoT devices, or Git forges that only speak SSH-2.0, `nsh` transparently speaks modern SSH-2.0 (including RFC 10042 PQ KEX) or `exec`s local `/usr/bin/ssh`—zero broken hosts from Day 0.
3. **Mode 0b (Unprivileged Auto-Bootstrap Over SSH-2.0 — No Root Required):**
   - Connects via existing SSH-2.0 (inheriting `ProxyJump`, PAM/MFA, SELinux, and `auditd` `loginuid`), probes `uname -sm`, and streams a compressed static `musl` `nshd --user-daemon` over authenticated SSH stdin (air-gap safe; no outbound internet needed on the server) into `$XDG_RUNTIME_DIR`/`$XDG_CACHE_HOME` (or `memfd_create` fallback on `noexec` mounts).
   - Verifies BLAKE3/SHA-256 digest against a **Sigstore + SSHSIG manifest compiled into the signed client binary** (SLSA Level 3 reproducible builds) before atomic rename + exec.
   - Performs an authenticated handoff over stdout: pivots directly to **QUIC** if UDP is reachable (150 ms Happy Eyeballs probe), OR pivots to **in-band multiplexed framing over TCP/22 SSH stdio** behind strict port-22-only firewalls—still delivering persistent user-space sessions, OOB `Ctrl-C`, local prediction, and fast chunked file sync without root access!

### 6.2 Stage 1 (Day 1): Native Coexistence on Existing Infrastructure
- **Port 443 ALPN Multiplexing (`nsh/1`) Behind Existing Proxies (Zero TLS Termination at Edge):**
  ```nginx
  # Nginx stream L4 passthrough (coexists with HTTPS on TCP/443; preserves real IP)
  stream {
      map $ssl_preread_alpn_protocol $upstream {
          "nsh/1"  127.0.0.1:22443;
          default  127.0.0.1:8443;
      }
      server {
          listen 443;
          ssl_preread on;
          proxy_pass $upstream;
          proxy_protocol on;
      }
  }
  ```
  Equivalent L4 ALPN routing works natively in **HAProxy** (`req.ssl_alpn -i nsh/1`), **Envoy** (`tls_inspector`), and **Caddy** (`caddy-l4`), while UDP/443 can be shared with HTTP/3 via QUIC ALPN or Linux eBPF `BPF_PROG_TYPE_SK_LOOKUP`.
- **Port 22 Coexistence (Three Zero-Conflict Options):**
  1. **UDP/22 + TCP/22 Split:** OpenSSH owns TCP/22; `nshd` binds UDP/22 natively (0 ms conflict).
  2. **Smart TCP/22 `MSG_PEEK` Demuxer:** Inspects first client bytes (`SSH-2.0-` → immediate 0 ms handoff to `sshd`; TLS ClientHello `0x16 0x03` with `nsh/1` → immediate 0 ms handoff to `nshd`; silent >250 ms for legacy server-speaks-first clients → `sshd`).
  3. **OpenSSH `Subsystem` Handoff:** Single line `Subsystem nsh /usr/libexec/nshd --openssh-subsystem` in `sshd_config`, delegating port 22 and auth entirely to OpenSSH 10.x while upgrading the post-auth session to NSH.
- **High-Speed Chunked/Delta File Transfer + SFTP Parity:** Implements built-in SFTP v3/v6 for legacy clients (`scp`, SSHFS, Ansible) while transparently upgrading NSH-to-NSH transfers (`nsh cp` / `scp` shim) to **FastCDC content-defined chunking (64 KiB–1 MiB) + SIMD BLAKE3 Merkle manifests + parallel striped QUIC streams + BBRv3 + stateless chunk-level resumption**—achieving near-line-rate throughput over high-BDP links with built-in `rsync`-class delta deduplication.
- **Zero-Reload IDEs & Mux-Safe Unix Sockets:** Native bidirectional `AF_UNIX` forwarding works *with* connection multiplexing (fixing OpenSSH + VS Code Remote-SSH's current limitation), and L5.5 roaming keeps VS Code, JetBrains, Zed, and remote AI agents alive across laptop sleeps and VPN switches.

### 6.3 Open Implementation, SDKs, Standardization & Governance
- **Embeddable Polyglot SDKs:** Built on the sans-I/O Rust core: native Rust crates, stable C-ABI (`libnsh`), Node.js/TypeScript (`napi-rs` + Wasm/WebTransport for browsers/Electron/IDEs), Python (`PyO3` for Ansible/MLOps/agents), and a **second independent pure-Go implementation** (both serving cloud-native Go tooling and satisfying the IETF two-implementation interoperability gate before freezing v1.0).
- **Licensing & Governance:** Dual-licensed **`Apache-2.0 OR MIT`** (explicit patent grant + universal GPL/BSD/commercial compatibility), housed under an independent vendor-neutral foundation (e.g., Linux Foundation / OpenSSF / CNCF) with open IETF-aligned RFC tracks (`sshm`/`quic`/`masque`).
- **Verification & Supply Chain:** Formal symbolic proofs of the PQ handshake, KEMTLS-PDK, PCS ratchet, and 0-RTT anti-replay bounds in **ProVerif / Tamarin** before v1.0; continuous **OSS-Fuzz** coverage across all wire/config/SFTP parsers; reproducible SLSA Level 3 builds with multi-party Sigstore + SSHSIG threshold signing.

---

## 7. Red-Team Audit & Honest Boundaries

To withstand scrutiny from senior systems and security engineers, every hard failure mode and physical boundary is confronted explicitly:

| # | Red-Team Attack / Failure Mode | Architectural Defense in NSH | Residual Honest Boundary |
| :---: | :--- | :--- | :--- |
| **1** | **Speed of Light ($c$) & Password-Echo Race** | Kernel `termios` + `fg_is_shell` + `OSC 133` + fail-closed barrier after `\r`/`\n`/`Esc` until server confirms a fresh `echo_epoch` (zero `sudo` password leaks); Stream-4 CWD/Git shadow cache hides ~80–90% of navigation tab-completions. | Truly remote computation (`pytest`, `git diff`, LSP, dynamic remote state) remains physically bound by $\ge 1\text{ RTT}$ (~480–800 ms on GEO satellite). |
| **2** | **UDP "10 kbps Grayhole" Throttling** | Connect-time HEv3 *plus* continuous live health monitor (>15% loss or >3× RTT inflation vs TCP probe triggers automatic zero-drop `CARRIER_ATTACH` migration to H2/TCP-443). | While on TCP fallback, single-stream TCP HoL returns at L4, though `TCP_NOTSENT_LOWAT` + user-space DRR keeps interactive control & `Ctrl-C` responsive. |
| **3** | **PQ Packet Bloat & QUIC 3× Anti-Amplification Stall** | KEMTLS-PDK (1,320 B Server Flight 1) for known hosts; Merkle Tree Certificates + KEM leaf (3,166 B < 3,600 B) for cold CA hosts; `NEW_TOKEN` + RFC 8879 compression + 2–3 paced 1,200 B Client Initials (`DF` set) for legacy ML-DSA chains. | First-ever cold connect to a host using an uncached legacy multi-cert X.509 ML-DSA chain (without MTCs or `NEW_TOKEN`) still incurs 2–3 paced Client Initial datagrams. |
| **4** | **Daemon Complexity & Attack Surface Bloat** | Memory-safe Rust (`#![forbid(unsafe_code)]` in parsers/crypto) + 4-process privilege separation (`nshd-edge` / `nshd-auth` / <1,500 LOC `nshd-broker` / per-UID `nshd-session`) + zero VT parsing in privileged code. | Binary footprint (~3–6 MB) is larger than Dropbear (~200 KB); NSH explicitly concedes 4 MB embedded flash/initramfs routers via transparent SSH-2.0 client fallback. |
| **5** | **Server RAM Exhaustion & Upgrade Paradox** | Per-session `cgroup v2` limits, bounded 4–8 MiB zstd ring buffers, zero persistent state for non-interactive `exec`, detached idle TTL ceilings, and `systemd` `FDSTORE` + decoupled `nshd-session` Unix sockets (`KillMode=process`). | Extreme scrollback bursts (>ring cap) without disk spill evict oldest FIFO lines (emitting a clear tombstone). |
| **6** | **0-RTT Replay Attacks** | Hard protocol invariant: **zero mutating payload** (stdin, `exec`, writes, agent, forwards) allowed in 0-RTT (fatal error if received). 0-RTT restricted solely to idempotent `CARRIER_ATTACH` + read-only missed-output sync, backed by monotonic `carrier_epoch` and strike register. | First new keystroke after cold disconnect still requires 1-RTT confirmation before remote execution (though typed instantaneously locally via Tier 1–2 prediction). |
| **7** | **Air-Gapped Networks, Bastions & FIPS 140-3** | Zero mandatory cloud control plane (peer-to-peer keys, offline CA certs, FIDO2 work 100% air-gapped); Day-0 stdin upload works with zero server internet; pluggable FIPS 140-3 backend links CMVP-validated OpenSSL 3.5+ / AWS-LC FIPS. | Enterprise FIPS builds inherit C/assembly FFI boundary of the CMVP module (isolated inside `nshd-edge`/`nshd-auth`). |
| **8** | **Break-Glass Lockout During IdP/CA Outage** | Offline hardware-backed (YubiKey/HSM) emergency break-glass principals verified against locally pinned host keys/CAs, bypassing OIDC/CA completely while firing high-severity tamper-evident audit alerts. | Requires disciplined offline break-glass key custody and periodic drills by operations teams. |
| **9** | **Terminal Desync Under Runaway Output Floods** | Lossless raw stream in normal regime; automatic switch to ≤20 Hz `libghostty-vt` coalesced viewport snapshots when backlog $> H_{\text{flood}}$, keeping raw bytes in zstd log for lazy backfill + OOB Stream-0/Datagram `Ctrl-C`. | Proprietary unknown escape sequences emitted *during* an active flood coalescing window are preserved in the raw zstd log for backfill, though omitted from the temporary coalesced viewport snapshot. |
| **10** | **Supply-Chain Risk of Day-0 Auto-Bootstrap** | Mandatory compiled-in BLAKE3 digest verification + multi-party Sigstore/SSHSIG manifest + reproducible SLSA Level 3 builds + opt-out `AutoBootstrap=no` policy flag for locked-down environments. | Strict CIS hosts with `noexec` + SELinux blocking `memfd_create` gracefully degrade to Mode 0a (legacy SSH-2.0) until native Day-1 packaging is installed. |

---

## 8. Implementation Roadmap & Milestones

| Phase | Target Deliverables | Verification / Exit Gate |
| :--- | :--- | :--- |
| **Phase 1: Wire Spec & Sans-I/O Core** | Publish modular RFC drafts (L5.5 Session/Carrier, PQ-KEMTLS/MTC Handshake, Dual-Plane PTY, FastCDC Transfer); Rust `nsh-core` sans-I/O engine + deterministic network simulator (loss, GEO RTT, grayholes, roaming). | ProVerif/Tamarin formal handshake & 0-RTT anti-replay proofs; OSS-Fuzz active on all parsers. |
| **Phase 2: Day-0 Client & User-Space Daemon** | Static `musl` `nsh` client + unprivileged `nshd --user-daemon` auto-bootstrap; full `~/.ssh/config`, OpenSSH CLI shim, SSH-2.0 fallback, QUIC ↔ H2/TCP grayhole migration, Dual-Plane PTY (Tiers 0–2), OOB `Ctrl-C`, SFTP + FastCDC transfer. | Drop-in CI test suite green for `git`, `rsync`, `scp`, Ansible, VS Code Remote-SSH, and Zed Remote across simulated 800 ms/5% loss airplane Wi-Fi & UDP-blocked proxies. |
| **Phase 3: Day-1 Native Server & Enterprise Parity** | 4-process privilege-separated `nshd` with PAM, NSS, SELinux, `auditd`, OTLP, `systemd` `FDSTORE`, Port-443 ALPN / Port-22 demux, OIDC/OPKSSH, SPIFFE/SVID, FIDO2 compound auth, capability tokens, FIPS 140-3 backend. | Independent third-party security audit of pre-auth, IPC broker, and PQ crypto boundaries; zero-downtime upgrade stress tests. |
| **Phase 4: Ecosystem & v1.0 Freeze** | Second independent Go implementation; C-ABI / `napi-rs` / `PyO3` / Wasm SDKs; native terminal mux plugins (Ghostty, Kitty, WezTerm, iTerm2); Tier-3 Neovim cooperative prediction; packages in Homebrew, Nix, Debian, Ubuntu, Fedora, Arch, Alpine. | Full wire-level interoperability pass between Rust and Go implementations; v1.0 wire specification freeze. |

---

## 9. Standards & Technical References

- **IETF Transport, QUIC, HTTP & MASQUE:** RFC 7250 (TLS Raw Public Keys), RFC 7301 (ALPN), RFC 8441 / RFC 9220 (Extended CONNECT for H2/H3), RFC 8446 (TLS 1.3), RFC 8470 (0-RTT Replay), RFC 8879 (TLS Cert Compression), RFC 8899 (DPLPMTUD), RFC 9000 / 9001 / 9002 (QUIC v1, TLS, Loss/Congestion), RFC 9113 / 9114 (HTTP/2 & HTTP/3), RFC 9218 (Extensible Prioritization), RFC 9221 (QUIC Datagrams), RFC 9297 / 9298 / 9484 (MASQUE Capsules, `CONNECT-UDP`, `CONNECT-IP`), RFC 9330–9332 (L4S ECN), RFC 9369 (QUIC v2), RFC 9460 (`SVCB`/`HTTPS` DNS), **RFC 10069** (Multipath QUIC, Nov 2026); active drafts `draft-ietf-webtrans-{overview,http3,http2}`, `draft-ietf-ccwg-bbr` (BBRv3), `draft-ietf-happy-happyeyeballs-v3`, `draft-ietf-quic-ack-frequency`, `draft-ietf-quic-extended-key-update`.
- **Post-Quantum Cryptography & SSH Modernization:** NIST **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), **FIPS 205** (SLH-DSA), NIST HQC Round 4 Selection (Mar 2025), **NIST IR 8547** (PQC Transition Roadmap, Oct 2026); **RFC 9794** (PQ/T Hybrid Terminology), **RFC 9941** (`sntrup761x25519-sha512`), **RFC 9954** (TLS 1.3 Hybrid Design), **RFC 9987** (SSH Agent Protocol), **RFC 10024** (`X25519MLKEM768` TLS 1.3), **RFC 10042** (`mlkem768x25519-sha256` SSH); active drafts `draft-ietf-sshm-strict-kex`, `draft-ietf-sshm-composite-sigs`, `draft-ietf-plants-merkle-tree-certs`.
- **Prior Art & Foundations:** OpenSSH 9.8–10.7 (`sshd-auth`, `mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`, `session-bind@openssh.com`); Winstein & Balakrishnan, *Mosh: An Interactive Remote Shell for Mobile Clients* (USENIX ATC 2012); Schwabe et al., *KEMTLS* (CCS 2020) & *KEMTLS-PDK* (USENIX Security 2021); Michel & Bonaventure, *SSH3* (`draft-michel-remote-terminal-http3`); Eternal Terminal (`et`); Signal SPQR; SPIFFE/SVID; OpenPubkey (OPKSSH); `libghostty-vt`, OSC 52/8/133, Kitty Graphics & Keyboard Protocols, DEC 2026/2027.
