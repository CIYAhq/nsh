//! Persistent detachable & reattachable server-side PTY manager (`PersistentPtyManager`)
//! and client-side OpenSSH tilde escape state machine (`TildeEscapeFilter`).
//!
//! Turns `nshd` into a built-in zero-config terminal multiplexer: PTY sessions keep running
//! cleanly in the background while detached (continuously feeding `PassiveVtObserver` and
//! the 4 MiB zstd `ScrollbackRingLog` without ever blocking child processes), and reattaching
//! immediately replays recent scrollback + live kernel/VT state while displacing any prior client.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use nix::sys::signal::Signal;
use nsh_crypto::generate_session_id;
use nsh_pty::{
    DEFAULT_SEGMENT_BYTES, KernelPtyFlags, PassiveVtObserver, PtyAsyncWriter, PtyReadEvent,
    PtyStateSnapshot, ScrollbackRingLog, ServerPty, VtModeFlags,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::debug;

use crate::agent::exec_rpc::strip_ansi_escapes;

/// Default maximum compressed RAM budget per persistent PTY scrollback ring (4 MiB).
pub const DEFAULT_PERSISTENT_RING_BYTES: usize = 4 * 1024 * 1024;

/// Maximum raw tail bytes replayed immediately upon reattaching to a persistent PTY (64 KiB).
pub const DEFAULT_REATTACH_REPLAY_BYTES: usize = 64 * 1024;

/// Bounded event channel capacity per attached client subscriber.
const SUBSCRIBER_CHANNEL_CAPACITY: usize = 512;

/// Summary metadata for a live persistent PTY session hosted by `nshd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentPtySummary {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub state: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub rows: u16,
    pub cols: u16,
    pub fg_is_shell: bool,
    pub started_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_since_unix: Option<u64>,
    pub scrollback_bytes: usize,
}

/// Live events delivered from a persistent PTY to its currently attached client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistentPtyEvent {
    /// Verbatim raw PTY output bytes (Plane A).
    Output(Bytes),
    /// Immediate termios / `TIOCPKT` / `fg_pgid` / VT mode transition snapshot.
    StateChanged(PtyStateSnapshot),
    /// Current working directory updated via `OSC 7`.
    CwdChanged(String),
    /// Child process exited with status code.
    Exited(i32),
}

/// Subscriber attachment slot protected by a short-lived synchronous mutex so `Drop` and
/// `detach()` are completely race-free and never evict a newer reattached client.
struct SubscriberSlot {
    generation: u64,
    tx: Option<mpsc::Sender<PersistentPtyEvent>>,
    detached_since_unix: Option<u64>,
    detached_since_instant: Option<Instant>,
}

/// Internal state for a single live persistent PTY hosted by [`PersistentPtyManager`].
///
/// Lock ordering invariant (strictly enforced across all call sites to prevent deadlocks):
/// `observer` -> `ring_log` -> `subscriber`.
struct PersistentPtyEntry {
    id: String,
    name: Option<String>,
    target: String,
    created_seq: u64,
    started_at_unix: u64,
    pty: Arc<ServerPty>,
    pty_writer: PtyAsyncWriter,
    observer: Mutex<PassiveVtObserver>,
    ring_log: Mutex<ScrollbackRingLog>,
    subscriber: StdMutex<SubscriberSlot>,
    rows: AtomicU16,
    cols: AtomicU16,
    fg_is_shell: AtomicBool,
    pt_seq: AtomicU64,
    input_ack_seq: AtomicU64,
    echo_epoch: AtomicU64,
    exited: AtomicBool,
    reader_abort: StdMutex<Option<tokio::task::AbortHandle>>,
}

impl PersistentPtyEntry {
    /// Probe the current kernel PTY state and build a [`PtyStateSnapshot`] using `obs`.
    fn build_snapshot(&self, obs: &PassiveVtObserver) -> PtyStateSnapshot {
        let pt_seq = self.pt_seq.load(Ordering::Relaxed);
        let input_ack = self.input_ack_seq.load(Ordering::Relaxed);
        let epoch = self.echo_epoch.load(Ordering::Relaxed);
        match self.pty.probe_kernel_state() {
            Ok(ks) => {
                self.fg_is_shell.store(ks.fg_is_shell, Ordering::Relaxed);
                ks.to_snapshot(obs, pt_seq, input_ack, epoch)
            }
            Err(_) => {
                let (cursor_x, cursor_y) = obs.cursor_xy();
                let (prompt_end_x, prompt_end_y) = obs.prompt_end_xy();
                PtyStateSnapshot {
                    pt_seq,
                    input_ack_seq: input_ack,
                    echo_epoch: epoch,
                    kernel_flags: KernelPtyFlags::empty(),
                    vt_modes: obs.vt_modes(),
                    osc133_zone: obs.osc133_zone(),
                    fg_is_shell: self.fg_is_shell.load(Ordering::Relaxed),
                    cursor_x,
                    cursor_y,
                    prompt_end_x,
                    prompt_end_y,
                    ..PtyStateSnapshot::default()
                }
            }
        }
    }

    /// Detach the subscriber matching `expected_gen`, transitioning the entry to `"detached"`.
    fn detach_generation(&self, expected_gen: u64) {
        let mut sub = self
            .subscriber
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sub.generation == expected_gen && sub.tx.is_some() {
            sub.tx = None;
            sub.detached_since_unix = Some(now_unix_secs());
            sub.detached_since_instant = Some(Instant::now());
        }
    }

    /// Clone the currently attached event sender alongside its generation counter.
    fn current_subscriber(&self) -> Option<(u64, mpsc::Sender<PersistentPtyEvent>)> {
        let sub = self
            .subscriber
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sub.tx.as_ref().map(|tx| (sub.generation, tx.clone()))
    }

    /// Forward an event to the currently attached client (if any) without blocking indefinitely
    /// if the client stalls or disconnects.
    async fn notify_subscriber(&self, event: PersistentPtyEvent) {
        let Some((gen_id, tx)) = self.current_subscriber() else {
            return;
        };
        match tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.detach_generation(gen_id);
            }
            Err(mpsc::error::TrySendError::Full(ev)) => {
                // Allow a brief window for active consumers to drain backpressure without
                // stalling the background PTY reader when a client is frozen.
                match tokio::time::timeout(Duration::from_millis(50), tx.send(ev)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => self.detach_generation(gen_id),
                    Err(_) => {
                        debug!(
                            pty_id = %self.id,
                            "dropping live event for slow attached client (data preserved in ring log)"
                        );
                    }
                }
            }
        }
    }

    /// Terminate the underlying PTY process cleanly (`SIGHUP`, brief grace wait, then `SIGKILL`)
    /// and notify any attached client of exit.
    async fn terminate_and_reap(&self) {
        let already_exited = self.exited.swap(true, Ordering::AcqRel);
        let exit_code = if !already_exited {
            let _ = self.pty.send_oob_signal(Signal::SIGHUP, false);
            let mut waited_status: Option<ExitStatus> = None;
            for _ in 0..10 {
                match self.pty.try_wait() {
                    Ok(Some(st)) => {
                        waited_status = Some(st);
                        break;
                    }
                    Ok(None) => tokio::time::sleep(Duration::from_millis(15)).await,
                    Err(_) => break,
                }
            }
            let status = match waited_status {
                Some(st) => Some(st),
                None => self.pty.kill_and_wait().ok(),
            };
            status.map(status_to_exit_code).unwrap_or(0)
        } else {
            0
        };

        // Abort the background reader task if still running.
        if let Some(abort) = self
            .reader_abort
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            abort.abort();
        }

        // Notify and clear any currently attached subscriber.
        let tx_opt = {
            let mut sub = self
                .subscriber
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sub.tx.take()
        };
        if let Some(tx) = tx_opt {
            let _ = tx.try_send(PersistentPtyEvent::Exited(exit_code));
        }
    }
}

/// Active client attachment handle to a persistent server-side PTY session.
///
/// Dropping this handle (or explicitly calling [`AttachedPtyHandle::detach`]) detaches this
/// client cleanly **without** killing the remote PTY or child process, and uses a monotonic
/// attach generation counter so a stale dropped handle can never evict a newer reattached client.
pub struct AttachedPtyHandle {
    pub id: String,
    pub name: Option<String>,
    pub initial_replay: Bytes,
    pub initial_snapshot: PtyStateSnapshot,
    pub rx: mpsc::Receiver<PersistentPtyEvent>,
    entry: Arc<PersistentPtyEntry>,
    generation: u64,
    detached: AtomicBool,
}

impl std::fmt::Debug for AttachedPtyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedPtyHandle")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("generation", &self.generation)
            .field("initial_replay_len", &self.initial_replay.len())
            .finish()
    }
}

impl AttachedPtyHandle {
    /// Write client keystrokes / input bytes to the persistent PTY master.
    pub async fn write_input(&self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.entry
            .pty_writer
            .write_all(data)
            .await
            .context("write input to persistent PTY")?;
        self.entry.input_ack_seq.fetch_add(1, Ordering::Relaxed);
        if data.contains(&b'\r') || data.contains(&b'\n') {
            self.entry.echo_epoch.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Resize the persistent PTY (`TIOCSWINSZ` + `SIGWINCH`) and passive VT viewport model.
    pub async fn resize(&self, rows: u16, cols: u16, xpixel: u16, ypixel: u16) -> Result<()> {
        let r = rows.max(1);
        let c = cols.max(1);
        self.entry
            .pty
            .resize(r, c, xpixel, ypixel)
            .context("resize persistent PTY")?;
        self.entry.observer.lock().await.resize(r, c);
        self.entry.rows.store(r, Ordering::Relaxed);
        self.entry.cols.store(c, Ordering::Relaxed);
        Ok(())
    }

    /// Deliver `Ctrl-C` / `SIGINT` cleanly according to live kernel PTY state:
    /// - Writes literal `0x03` if `!ISIG` (raw-mode TUI) or `fg_is_shell` (canonical shell line edit).
    /// - Fires OOB `pty.send_oob_signal(Signal::SIGINT, true)` (with `TCIOFLUSH`) for runaway
    ///   foreground child processes!
    pub async fn send_sigint(&self) -> Result<()> {
        let ks_opt = self.entry.pty.probe_kernel_state().ok();
        let isig_enabled = ks_opt
            .as_ref()
            .map(|ks| ks.flags.contains(KernelPtyFlags::ISIG))
            .unwrap_or(true);
        let fg_is_shell = ks_opt.as_ref().is_some_and(|ks| ks.fg_is_shell);

        self.entry.input_ack_seq.fetch_add(1, Ordering::Relaxed);
        if !isig_enabled || fg_is_shell {
            self.entry
                .pty_writer
                .write_all(&[0x03])
                .await
                .context("write 0x03 to persistent PTY")?;
        } else {
            self.entry
                .pty
                .send_oob_signal(Signal::SIGINT, true)
                .context("send OOB SIGINT to persistent PTY")?;
        }

        if isig_enabled {
            self.entry.echo_epoch.fetch_add(1, Ordering::Relaxed);
            let snap = {
                let obs = self.entry.observer.lock().await;
                self.entry.build_snapshot(&obs)
            };
            self.entry
                .notify_subscriber(PersistentPtyEvent::StateChanged(snap))
                .await;
        }
        Ok(())
    }

    /// Cleanly detach this client subscriber without killing the PTY or child process.
    pub async fn detach(self) {
        self.detach_inner();
    }

    fn detach_inner(&self) {
        if !self.detached.swap(true, Ordering::AcqRel) {
            self.entry.detach_generation(self.generation);
        }
    }
}

impl Drop for AttachedPtyHandle {
    fn drop(&mut self) {
        self.detach_inner();
    }
}

struct PersistentPtyManagerInner {
    sessions: RwLock<HashMap<String, Arc<PersistentPtyEntry>>>,
    next_created_seq: AtomicU64,
    idle_ttl: Duration,
}

/// Server-side manager for persistent detachable & reattachable PTY sessions.
///
/// Cheaply cloneable via `Arc`.
#[derive(Clone)]
pub struct PersistentPtyManager {
    inner: Arc<PersistentPtyManagerInner>,
}

impl std::fmt::Debug for PersistentPtyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentPtyManager")
            .field("idle_ttl", &self.inner.idle_ttl)
            .finish()
    }
}

impl Default for PersistentPtyManager {
    fn default() -> Self {
        Self::new(Duration::from_secs(3600))
    }
}

impl PersistentPtyManager {
    /// Create a new persistent PTY manager. Detached sessions older than `idle_ttl` are eligible
    /// for reaping via [`Self::reap_expired`] when `idle_ttl > Duration::ZERO`.
    #[must_use]
    pub fn new(idle_ttl: Duration) -> Self {
        Self {
            inner: Arc::new(PersistentPtyManagerInner {
                sessions: RwLock::new(HashMap::new()),
                next_created_seq: AtomicU64::new(1),
                idle_ttl,
            }),
        }
    }

    /// Spawn a new persistent PTY session and attach to it immediately.
    ///
    /// Rejects duplicate active `name` values cleanly.
    pub async fn create(
        &self,
        name: Option<String>,
        target_cmd: &str,
        rows: u16,
        cols: u16,
        term: &str,
    ) -> Result<AttachedPtyHandle> {
        let normalized_name = name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());

        // Fast-fail duplicate name check before spawning the child process.
        if let Some(ref req_name) = normalized_name {
            let map = self.inner.sessions.read().await;
            if map
                .values()
                .any(|e| e.name.as_deref() == Some(req_name.as_str()) || e.id == *req_name)
            {
                bail!("persistent PTY session '{req_name}' already exists");
            }
        }

        let rows = rows.max(1);
        let cols = cols.max(1);
        let term_val = if term.trim().is_empty() {
            "xterm-256color"
        } else {
            term.trim()
        };

        let id = self.allocate_unique_id().await;
        let (spawn_program, spawn_args, target_label) = resolve_spawn_command(target_cmd);

        let mut env_vars: Vec<(&str, &str)> = vec![
            ("TERM", term_val),
            ("NSH_SESSION", "1"),
            ("NSH_PERSISTENT_ID", id.as_str()),
        ];
        if let Some(ref n) = normalized_name {
            env_vars.push(("NSH_PERSISTENT_NAME", n.as_str()));
        }

        let pty = Arc::new(
            ServerPty::spawn(&spawn_program, &spawn_args, env_vars, rows, cols)
                .with_context(|| format!("spawn persistent PTY ({target_label})"))?,
        );
        let (pty_reader, pty_writer) = pty.split_io();

        let observer = PassiveVtObserver::new(rows, cols);
        let ring_log = ScrollbackRingLog::new(DEFAULT_PERSISTENT_RING_BYTES, DEFAULT_SEGMENT_BYTES);
        let (tx, rx) = mpsc::channel::<PersistentPtyEvent>(SUBSCRIBER_CHANNEL_CAPACITY);
        let created_seq = self.inner.next_created_seq.fetch_add(1, Ordering::Relaxed);

        let entry = Arc::new(PersistentPtyEntry {
            id: id.clone(),
            name: normalized_name.clone(),
            target: target_label,
            created_seq,
            started_at_unix: now_unix_secs(),
            pty,
            pty_writer,
            observer: Mutex::new(observer),
            ring_log: Mutex::new(ring_log),
            subscriber: StdMutex::new(SubscriberSlot {
                generation: 1,
                tx: Some(tx),
                detached_since_unix: None,
                detached_since_instant: None,
            }),
            rows: AtomicU16::new(rows),
            cols: AtomicU16::new(cols),
            fg_is_shell: AtomicBool::new(true),
            pt_seq: AtomicU64::new(0),
            input_ack_seq: AtomicU64::new(0),
            echo_epoch: AtomicU64::new(1),
            exited: AtomicBool::new(false),
            reader_abort: StdMutex::new(None),
        });

        let initial_snapshot = {
            let obs = entry.observer.lock().await;
            entry.build_snapshot(&obs)
        };

        // Insert atomically, re-checking duplicate name under the write lock to prevent races.
        {
            let mut map = self.inner.sessions.write().await;
            if let Some(ref req_name) = normalized_name
                && map
                    .values()
                    .any(|e| e.name.as_deref() == Some(req_name.as_str()) || e.id == *req_name)
            {
                drop(map);
                let _ = entry.pty.kill_and_wait();
                bail!("persistent PTY session '{req_name}' already exists");
            }
            map.insert(id.clone(), Arc::clone(&entry));
        }

        // Spawn dedicated background reader task that continuously drains ServerPty into
        // PassiveVtObserver + ScrollbackRingLog whether attached or detached.
        let reader_entry = Arc::clone(&entry);
        let reader_inner = Arc::clone(&self.inner);
        let abort_handle = tokio::spawn(async move {
            run_persistent_pty_reader(reader_entry, pty_reader, reader_inner).await;
        })
        .abort_handle();

        *entry
            .reader_abort
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(abort_handle);

        Ok(AttachedPtyHandle {
            id,
            name: normalized_name,
            initial_replay: Bytes::new(),
            initial_snapshot,
            rx,
            entry,
            generation: 1,
            detached: AtomicBool::new(false),
        })
    }

    /// Attach to an existing persistent PTY session by exact `id`, `name`, or unique `id` prefix.
    ///
    /// When `id_or_name` is `None`, automatically selects the most recently detached session
    /// (falling back to the most recently created active session). Cleanly displaces any prior
    /// attached client, resizes the PTY to `(rows, cols)`, and replays recent scrollback.
    pub async fn attach(
        &self,
        id_or_name: Option<&str>,
        rows: u16,
        cols: u16,
    ) -> Result<AttachedPtyHandle> {
        let entry = match id_or_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(key) => self
                .find_entry(key)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no persistent PTY session matching '{key}'"))?,
            None => self.pick_default_entry().await.ok_or_else(|| {
                anyhow::anyhow!("no persistent PTY sessions available to attach")
            })?,
        };

        if entry.exited.load(Ordering::Acquire) {
            bail!("persistent PTY session '{}' has already exited", entry.id);
        }

        let r = rows.max(1);
        let c = cols.max(1);
        let _ = entry.pty.resize(r, c, 0, 0);
        entry.rows.store(r, Ordering::Relaxed);
        entry.cols.store(c, Ordering::Relaxed);

        // Enforce strict lock order (`observer` -> `ring_log` -> `subscriber`) so the handoff
        // from `initial_replay` to live `rx` events is atomic, gap-free, and deadlock-free.
        let (tx, rx) = mpsc::channel::<PersistentPtyEvent>(SUBSCRIBER_CHANNEL_CAPACITY);
        let (initial_replay, initial_snapshot, new_gen) = {
            let mut obs = entry.observer.lock().await;
            obs.resize(r, c);
            let snapshot = entry.build_snapshot(&obs);

            let ring = entry.ring_log.lock().await;
            let replay = build_reattach_replay(&ring, &obs);

            let mut sub = entry
                .subscriber
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            sub.generation = sub.generation.saturating_add(1);
            let new_gen = sub.generation;
            // Displace any prior attached client immediately by replacing the sender slot.
            sub.tx = Some(tx);
            sub.detached_since_unix = None;
            sub.detached_since_instant = None;

            (replay, snapshot, new_gen)
        };

        Ok(AttachedPtyHandle {
            id: entry.id.clone(),
            name: entry.name.clone(),
            initial_replay,
            initial_snapshot,
            rx,
            entry,
            generation: new_gen,
            detached: AtomicBool::new(false),
        })
    }

    /// Reattach to an existing named persistent PTY session if it exists, or create a new one.
    ///
    /// Returns `(handle, was_reattached)`.
    pub async fn create_or_attach(
        &self,
        name: &str,
        target_cmd: &str,
        rows: u16,
        cols: u16,
        term: &str,
    ) -> Result<(AttachedPtyHandle, bool)> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("persistent PTY session name must not be empty");
        }

        if self.find_exact_entry(trimmed).await.is_some() {
            let handle = self.attach(Some(trimmed), rows, cols).await?;
            return Ok((handle, true));
        }

        match self
            .create(Some(trimmed.to_owned()), target_cmd, rows, cols, term)
            .await
        {
            Ok(handle) => Ok((handle, false)),
            Err(create_err) => {
                // Handle concurrent creation race cleanly by attaching to the winner.
                if self.find_exact_entry(trimmed).await.is_some() {
                    let handle = self.attach(Some(trimmed), rows, cols).await?;
                    Ok((handle, true))
                } else {
                    Err(create_err)
                }
            }
        }
    }

    /// List summaries of all live persistent PTY sessions, sorted deterministically.
    pub async fn list(&self) -> Vec<PersistentPtySummary> {
        let entries: Vec<Arc<PersistentPtyEntry>> = {
            let map = self.inner.sessions.read().await;
            map.values().cloned().collect()
        };

        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let cwd = entry.observer.lock().await.cwd().map(ToOwned::to_owned);
            let scrollback_bytes = {
                let ring = entry.ring_log.lock().await;
                let (oldest, newest) = ring.available_seq_range();
                newest.saturating_sub(oldest) as usize
            };
            let (is_attached, detached_since_unix) = {
                let sub = entry
                    .subscriber
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                (sub.tx.is_some(), sub.detached_since_unix)
            };

            out.push(PersistentPtySummary {
                id: entry.id.clone(),
                name: entry.name.clone(),
                state: if is_attached {
                    "attached".to_owned()
                } else {
                    "detached".to_owned()
                },
                target: entry.target.clone(),
                cwd,
                rows: entry.rows.load(Ordering::Relaxed),
                cols: entry.cols.load(Ordering::Relaxed),
                fg_is_shell: entry.fg_is_shell.load(Ordering::Relaxed),
                started_at_unix: entry.started_at_unix,
                detached_since_unix,
                scrollback_bytes,
            });
        }

        out.sort_by(|a, b| {
            a.started_at_unix
                .cmp(&b.started_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Capture a plain-text viewport snapshot for `SessionSnapshot` RPC integration:
    /// returns `Ok(Some((viewport_text, cwd, fg_is_shell, rows, cols)))` if found,
    /// or `Ok(None)` if no persistent session matches `id_or_name`.
    pub async fn snapshot(
        &self,
        id_or_name: &str,
        max_lines: usize,
    ) -> Result<Option<(String, Option<String>, bool, u16, u16)>> {
        let trimmed = id_or_name.trim();
        let entry = if trimmed.is_empty() {
            match self.pick_default_entry().await {
                Some(e) => e,
                None => return Ok(None),
            }
        } else {
            match self.find_entry(trimmed).await? {
                Some(e) => e,
                None => return Ok(None),
            }
        };

        let (viewport, cwd) = {
            let obs = entry.observer.lock().await;
            let raw_contents = obs.screen().contents();
            let clean = strip_ansi_escapes(&raw_contents);
            let viewport = if max_lines > 0 {
                let lines: Vec<&str> = clean.lines().collect();
                if lines.len() <= max_lines {
                    clean
                } else {
                    lines[lines.len() - max_lines..].join("\n")
                }
            } else {
                clean
            };
            (viewport, obs.cwd().map(ToOwned::to_owned))
        };

        Ok(Some((
            viewport,
            cwd,
            entry.fg_is_shell.load(Ordering::Relaxed),
            entry.rows.load(Ordering::Relaxed),
            entry.cols.load(Ordering::Relaxed),
        )))
    }

    /// Terminate a persistent PTY session cleanly (`SIGHUP` -> brief wait -> `SIGKILL`) and
    /// remove it from the manager. Returns `Ok(true)` if a session was killed, `Ok(false)` if not found.
    pub async fn kill(&self, id_or_name: &str) -> Result<bool> {
        let trimmed = id_or_name.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }

        let Some(entry) = self.find_entry(trimmed).await? else {
            return Ok(false);
        };

        let removed = {
            let mut map = self.inner.sessions.write().await;
            map.remove(&entry.id)
        };
        let Some(entry) = removed else {
            return Ok(false);
        };

        entry.terminate_and_reap().await;
        Ok(true)
    }

    /// Reap detached sessions whose idle duration exceeds `idle_ttl` (no-op when `idle_ttl == 0`).
    pub async fn reap_expired(&self) {
        let ttl = self.inner.idle_ttl;
        if ttl.is_zero() {
            return;
        }

        let candidates: Vec<Arc<PersistentPtyEntry>> = {
            let map = self.inner.sessions.read().await;
            map.values().cloned().collect()
        };

        let mut to_reap = Vec::new();
        {
            let mut map = self.inner.sessions.write().await;
            for entry in candidates {
                let expired = {
                    let sub = entry
                        .subscriber
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    sub.tx.is_none()
                        && sub
                            .detached_since_instant
                            .is_some_and(|since| since.elapsed() >= ttl)
                };
                if expired
                    && let Some(removed) = map.remove(&entry.id)
                {
                    to_reap.push(removed);
                }
            }
        }

        for entry in to_reap {
            debug!(pty_id = %entry.id, "reaping expired detached persistent PTY session");
            entry.terminate_and_reap().await;
        }
    }

    /// Gracefully terminate all active persistent PTY sessions during daemon shutdown.
    pub async fn shutdown_all(&self) {
        let entries: Vec<Arc<PersistentPtyEntry>> = {
            let mut map = self.inner.sessions.write().await;
            map.drain().map(|(_, entry)| entry).collect()
        };

        for entry in entries {
            entry.terminate_and_reap().await;
        }
    }

    async fn allocate_unique_id(&self) -> String {
        let map = self.inner.sessions.read().await;
        loop {
            let raw = generate_session_id();
            let candidate = hex::encode(&raw[..4]);
            if !map.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    async fn find_exact_entry(&self, key: &str) -> Option<Arc<PersistentPtyEntry>> {
        let map = self.inner.sessions.read().await;
        if let Some(exact_id) = map.get(key) {
            return Some(Arc::clone(exact_id));
        }
        map.values()
            .find(|e| e.name.as_deref() == Some(key))
            .cloned()
    }

    async fn find_entry(&self, key: &str) -> Result<Option<Arc<PersistentPtyEntry>>> {
        let map = self.inner.sessions.read().await;
        if let Some(exact_id) = map.get(key) {
            return Ok(Some(Arc::clone(exact_id)));
        }
        if let Some(exact_name) = map.values().find(|e| e.name.as_deref() == Some(key)) {
            return Ok(Some(Arc::clone(exact_name)));
        }

        let mut prefix_matches: Vec<Arc<PersistentPtyEntry>> = map
            .values()
            .filter(|e| e.id.starts_with(key))
            .cloned()
            .collect();

        match prefix_matches.len() {
            0 => Ok(None),
            1 => Ok(prefix_matches.pop()),
            n => bail!(
                "ambiguous persistent PTY ID prefix '{key}' matches {n} active sessions"
            ),
        }
    }

    async fn pick_default_entry(&self) -> Option<Arc<PersistentPtyEntry>> {
        let map = self.inner.sessions.read().await;
        if map.is_empty() {
            return None;
        }

        // Prefer the most recently detached session; fall back to the most recently created active session.
        let mut best_detached: Option<(Instant, u64, Arc<PersistentPtyEntry>)> = None;
        let mut best_active: Option<(u64, Arc<PersistentPtyEntry>)> = None;

        for entry in map.values() {
            let detached_instant = {
                let sub = entry
                    .subscriber
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if sub.tx.is_none() {
                    sub.detached_since_instant
                } else {
                    None
                }
            };

            if let Some(since) = detached_instant {
                let replace = match &best_detached {
                    None => true,
                    Some((best_since, best_seq, _)) => {
                        since > *best_since
                            || (since == *best_since && entry.created_seq > *best_seq)
                    }
                };
                if replace {
                    best_detached = Some((since, entry.created_seq, Arc::clone(entry)));
                }
            } else {
                let replace = match &best_active {
                    None => true,
                    Some((best_seq, _)) => entry.created_seq > *best_seq,
                };
                if replace {
                    best_active = Some((entry.created_seq, Arc::clone(entry)));
                }
            }
        }

        best_detached
            .map(|(_, _, e)| e)
            .or_else(|| best_active.map(|(_, e)| e))
    }
}

/// Dedicated background reader loop that keeps a persistent PTY draining continuously into
/// `PassiveVtObserver` + `ScrollbackRingLog` whether a client is attached or detached.
async fn run_persistent_pty_reader(
    entry: Arc<PersistentPtyEntry>,
    pty_reader: nsh_pty::PtyAsyncReader,
    manager_inner: Arc<PersistentPtyManagerInner>,
) {
    let mut last_state_sig: Option<(u32, u32, u8, bool, u64)> = None;
    let mut last_cwd: Option<String> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            ev = pty_reader.read_event() => {
                match ev {
                    Ok(PtyReadEvent::Data(chunk)) => {
                        let chunk_len = chunk.len() as u64;
                        entry.pt_seq.fetch_add(chunk_len, Ordering::Relaxed);

                        let (cwd_changed, state_changed) = {
                            let mut obs = entry.observer.lock().await;
                            obs.observe(&chunk);

                            let cwd_changed = obs.cwd().and_then(|c| {
                                if last_cwd.as_deref() != Some(c) {
                                    last_cwd = Some(c.to_owned());
                                    Some(c.to_owned())
                                } else {
                                    None
                                }
                            });

                            let _ = entry.ring_log.lock().await.append(&chunk);

                            let state_changed = probe_state_change(&entry, &obs, &mut last_state_sig);
                            (cwd_changed, state_changed)
                        };

                        entry
                            .notify_subscriber(PersistentPtyEvent::Output(chunk))
                            .await;
                        if let Some(snap) = state_changed {
                            entry
                                .notify_subscriber(PersistentPtyEvent::StateChanged(snap))
                                .await;
                        }
                        if let Some(new_cwd) = cwd_changed {
                            entry
                                .notify_subscriber(PersistentPtyEvent::CwdChanged(new_cwd))
                                .await;
                        }
                    }
                    Ok(PtyReadEvent::PacketStatus(_)) => {
                        entry.echo_epoch.fetch_add(1, Ordering::Relaxed);
                        let snap = {
                            let obs = entry.observer.lock().await;
                            let snap = entry.build_snapshot(&obs);
                            last_state_sig = Some(snapshot_sig(&snap));
                            snap
                        };
                        entry
                            .notify_subscriber(PersistentPtyEvent::StateChanged(snap))
                            .await;
                    }
                    Ok(PtyReadEvent::Eof) | Err(_) => break,
                }
            }
            _ = tick.tick() => {
                let state_changed = {
                    let obs = entry.observer.lock().await;
                    probe_state_change(&entry, &obs, &mut last_state_sig)
                };
                if let Some(snap) = state_changed {
                    entry
                        .notify_subscriber(PersistentPtyEvent::StateChanged(snap))
                        .await;
                }
            }
        }
    }

    // Child process has exited (EOF on master_fd). Reap exit code and clean up manager entry.
    let exit_code = match entry.pty.try_wait() {
        Ok(Some(st)) => status_to_exit_code(st),
        _ => {
            tokio::time::sleep(Duration::from_millis(25)).await;
            match entry.pty.try_wait() {
                Ok(Some(st)) => status_to_exit_code(st),
                _ => entry
                    .pty
                    .kill_and_wait()
                    .ok()
                    .map(status_to_exit_code)
                    .unwrap_or(0),
            }
        }
    };

    entry.exited.store(true, Ordering::Release);

    {
        let mut map = manager_inner.sessions.write().await;
        if map
            .get(&entry.id)
            .is_some_and(|existing| Arc::ptr_eq(existing, &entry))
        {
            map.remove(&entry.id);
        }
    }

    let tx_opt = {
        let mut sub = entry
            .subscriber
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sub.tx.take()
    };
    if let Some(tx) = tx_opt {
        let _ = tokio::time::timeout(
            Duration::from_millis(100),
            tx.send(PersistentPtyEvent::Exited(exit_code)),
        )
        .await;
    }
}

fn snapshot_sig(snap: &PtyStateSnapshot) -> (u32, u32, u8, bool, u64) {
    (
        snap.kernel_flags.bits(),
        snap.vt_modes.bits(),
        snap.osc133_zone as u8,
        snap.fg_is_shell,
        snap.echo_epoch,
    )
}

fn probe_state_change(
    entry: &PersistentPtyEntry,
    obs: &PassiveVtObserver,
    last_sig: &mut Option<(u32, u32, u8, bool, u64)>,
) -> Option<PtyStateSnapshot> {
    let ks = entry.pty.probe_kernel_state().ok()?;
    entry.fg_is_shell.store(ks.fg_is_shell, Ordering::Relaxed);
    let snap = ks.to_snapshot(
        obs,
        entry.pt_seq.load(Ordering::Relaxed),
        entry.input_ack_seq.load(Ordering::Relaxed),
        entry.echo_epoch.load(Ordering::Relaxed),
    );
    let sig = snapshot_sig(&snap);
    if *last_sig != Some(sig) {
        *last_sig = Some(sig);
        Some(snap)
    } else {
        None
    }
}

/// Build the initial replay buffer for a reattaching client: up to the last 64 KiB of
/// scrollback aligned to a valid UTF-8 boundary, plus a current viewport snapshot if the
/// terminal is inside an alternate-screen TUI.
fn build_reattach_replay(ring: &ScrollbackRingLog, obs: &PassiveVtObserver) -> Bytes {
    let (oldest, newest) = ring.available_seq_range();
    let start = newest
        .saturating_sub(DEFAULT_REATTACH_REPLAY_BYTES as u64)
        .max(oldest);
    let mut raw_tail = ring.read_range(start, newest).unwrap_or_default();
    if start > oldest {
        raw_tail = trim_to_utf8_boundary(raw_tail);
    }

    if obs.vt_modes().contains(VtModeFlags::ALT_SCREEN) {
        let viewport = obs.render_viewport_snapshot();
        raw_tail.extend_from_slice(&viewport);
    }

    Bytes::from(raw_tail)
}

/// Advance past any leading UTF-8 continuation bytes (`0b10xx_xxxx`) after slicing into the
/// middle of a scrollback byte stream.
fn trim_to_utf8_boundary(bytes: Vec<u8>) -> Vec<u8> {
    let mut skip = 0usize;
    while skip < bytes.len() && skip < 3 && (bytes[skip] & 0b1100_0000) == 0b1000_0000 {
        skip += 1;
    }
    if skip == 0 {
        bytes
    } else {
        bytes[skip..].to_vec()
    }
}

/// Resolve a `target_cmd` string into `(program, args, display_target)`.
fn resolve_spawn_command(target_cmd: &str) -> (String, Vec<String>, String) {
    let default_shell = || {
        std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty() && Path::new(s).exists())
            .unwrap_or_else(|| "/bin/sh".to_owned())
    };

    let trimmed = target_cmd.trim();
    if trimmed.is_empty() || trimmed == "shell" {
        return (default_shell(), Vec::new(), "shell".to_owned());
    }

    if !trimmed.chars().any(char::is_whitespace) && Path::new(trimmed).is_file() {
        return (trimmed.to_owned(), Vec::new(), trimmed.to_owned());
    }

    (
        "/bin/sh".to_owned(),
        vec!["-c".to_owned(), trimmed.to_owned()],
        trimmed.to_owned(),
    )
}

fn status_to_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        -1
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// Client-Side OpenSSH Tilde Escape State Machine (`TildeEscapeFilter`)
// ============================================================================

/// Action produced by [`TildeEscapeFilter::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TildeAction {
    /// Normal keystroke bytes to forward immediately to the remote PTY.
    Forward(Vec<u8>),
    /// `~.` after newline — terminate the remote connection immediately.
    Disconnect,
    /// `~d` after newline — detach from the persistent remote PTY cleanly.
    Detach,
    /// `~?` after newline — printable local escape-sequence help banner.
    Help(String),
}

/// Zero-latency OpenSSH-style tilde escape sequence filter for interactive client input.
///
/// Recognizes escape sequences strictly at the start of a line (immediately after `\r`, `\n`,
/// or session start):
/// - `~.` -> [`TildeAction::Disconnect`]
/// - `~d` -> [`TildeAction::Detach`]
/// - `~?` -> [`TildeAction::Help`]
/// - `~~` -> sends a single literal `~`
/// - `~<other>` -> forwards both `~` and `<other>` verbatim
///
/// Normal characters incur zero buffering latency; only a single escape character arriving
/// right after a newline is held until the following byte arrives (including across split reads).
#[derive(Debug, Clone)]
pub struct TildeEscapeFilter {
    escape_char: u8,
    after_newline: bool,
    pending_tilde: bool,
}

impl Default for TildeEscapeFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl TildeEscapeFilter {
    /// Create a new filter with the standard `~` escape character, starting at start-of-line.
    #[must_use]
    pub fn new() -> Self {
        Self::with_escape_char(b'~')
    }

    /// Create a new filter with a custom escape character, starting at start-of-line.
    #[must_use]
    pub fn with_escape_char(escape_char: u8) -> Self {
        Self {
            escape_char,
            after_newline: true,
            pending_tilde: false,
        }
    }

    /// Returns `true` if a leading escape character is currently buffered awaiting the next byte.
    #[inline]
    #[must_use]
    pub fn has_pending_tilde(&self) -> bool {
        self.pending_tilde
    }

    /// Reset the state machine back to start-of-line with no pending escape byte.
    pub fn reset(&mut self) {
        self.after_newline = true;
        self.pending_tilde = false;
    }

    /// Process a chunk of raw local stdin bytes and return the ordered list of actions to execute.
    pub fn feed(&mut self, input: &[u8]) -> Vec<TildeAction> {
        let mut actions = Vec::new();
        let mut forward_buf = Vec::with_capacity(input.len());

        for &b in input {
            if self.pending_tilde {
                self.pending_tilde = false;
                if b == b'.' {
                    if !forward_buf.is_empty() {
                        actions.push(TildeAction::Forward(std::mem::take(&mut forward_buf)));
                    }
                    self.after_newline = true;
                    actions.push(TildeAction::Disconnect);
                    return actions;
                } else if b == b'd' {
                    if !forward_buf.is_empty() {
                        actions.push(TildeAction::Forward(std::mem::take(&mut forward_buf)));
                    }
                    self.after_newline = true;
                    actions.push(TildeAction::Detach);
                    return actions;
                } else if b == b'?' {
                    if !forward_buf.is_empty() {
                        actions.push(TildeAction::Forward(std::mem::take(&mut forward_buf)));
                    }
                    self.after_newline = true;
                    actions.push(TildeAction::Help(self.help_banner()));
                } else if b == self.escape_char {
                    // `~~` sends a single literal escape character and leaves start-of-line.
                    forward_buf.push(self.escape_char);
                    self.after_newline = false;
                } else {
                    // Non-escape sequence (`~a`, `~\r`, etc.): forward both bytes verbatim.
                    forward_buf.push(self.escape_char);
                    forward_buf.push(b);
                    self.after_newline = b == b'\r' || b == b'\n';
                }
                continue;
            }

            if self.after_newline && b == self.escape_char {
                self.pending_tilde = true;
                self.after_newline = false;
                continue;
            }

            forward_buf.push(b);
            self.after_newline = b == b'\r' || b == b'\n';
        }

        if !forward_buf.is_empty() {
            actions.push(TildeAction::Forward(forward_buf));
        }

        actions
    }

    fn help_banner(&self) -> String {
        let esc = char::from(self.escape_char);
        format!(
            "\r\nSupported escape sequences:\r\n {esc}.  - terminate connection\r\n {esc}d  - detach persistent session\r\n {esc}?  - this message\r\n {esc}{esc}  - send the escape character by typing it twice\r\n(Note that escapes are only recognized immediately after newline.)\r\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    /// Read live `Output` events from `handle.rx` until `needle` appears in the accumulated stream.
    async fn read_live_until(
        handle: &mut AttachedPtyHandle,
        needle: &str,
        budget: Duration,
    ) -> String {
        let mut buf = Vec::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                panic!(
                    "timed out waiting for {needle:?}; collected: {:?}",
                    String::from_utf8_lossy(&buf)
                );
            }
            match timeout(deadline - now, handle.rx.recv()).await {
                Ok(Some(PersistentPtyEvent::Output(bytes))) => {
                    buf.extend_from_slice(&bytes);
                    let text = String::from_utf8_lossy(&buf);
                    if text.contains(needle) {
                        return text.into_owned();
                    }
                }
                Ok(Some(PersistentPtyEvent::StateChanged(_)))
                | Ok(Some(PersistentPtyEvent::CwdChanged(_))) => continue,
                Ok(Some(PersistentPtyEvent::Exited(code))) => {
                    let text = String::from_utf8_lossy(&buf);
                    if text.contains(needle) {
                        return text.into_owned();
                    }
                    panic!(
                        "PTY exited unexpectedly with code {code} while waiting for {needle:?}; collected: {text:?}"
                    );
                }
                Ok(None) => panic!(
                    "event channel closed while waiting for {needle:?}; collected: {:?}",
                    String::from_utf8_lossy(&buf)
                ),
                Err(_) => panic!(
                    "timed out waiting for {needle:?}; collected: {:?}",
                    String::from_utf8_lossy(&buf)
                ),
            }
        }
    }

    #[tokio::test]
    async fn persistent_pty_create_detach_background_output_reattach_and_kill() {
        let mgr = PersistentPtyManager::new(Duration::from_secs(3600));

        // 1. Create a real persistent shell session.
        let mut handle = mgr
            .create(Some("dev".into()), "/bin/sh", 24, 80, "xterm-256color")
            .await
            .expect("create persistent PTY");
        let id = handle.id.clone();
        assert_eq!(handle.name.as_deref(), Some("dev"));

        // Confirm shell is ready.
        handle
            .write_input(b"printf 'BOOT_%s\\n' 'READY'\n")
            .await
            .expect("write boot marker");
        read_live_until(&mut handle, "BOOT_READY", Duration::from_secs(5)).await;

        let listed_attached = mgr.list().await;
        assert_eq!(listed_attached.len(), 1);
        assert_eq!(listed_attached[0].id, id);
        assert_eq!(listed_attached[0].name.as_deref(), Some("dev"));
        assert_eq!(listed_attached[0].state, "attached");
        assert!(listed_attached[0].detached_since_unix.is_none());

        // 2. Schedule output that fires AFTER we detach (using printf split literal so the
        //    marker cannot appear in echoed input before execution!).
        handle
            .write_input(b"(sleep 0.2; printf 'DETACHED_%s\\n' 'ALIVE_MARKER') &\n")
            .await
            .expect("schedule background marker");

        // 3. Detach immediately and wait 400 ms while output arrives in background.
        handle.detach().await;
        tokio::time::sleep(Duration::from_millis(400)).await;

        // 4. Verify list() shows detached state with scrollback captured.
        let listed_detached = mgr.list().await;
        assert_eq!(listed_detached.len(), 1);
        assert_eq!(listed_detached[0].state, "detached");
        assert!(listed_detached[0].detached_since_unix.is_some());
        assert!(listed_detached[0].scrollback_bytes > 0);

        // Also verify SessionSnapshot integration while detached.
        let snap = mgr
            .snapshot("dev", 50)
            .await
            .expect("snapshot call")
            .expect("snapshot entry present");
        assert!(
            snap.0.contains("DETACHED_ALIVE_MARKER"),
            "snapshot viewport should contain detached output, got: {:?}",
            snap.0
        );

        // 5. Reattach and assert initial_replay contains DETACHED_ALIVE_MARKER.
        let mut reattached = mgr
            .attach(Some("dev"), 30, 100)
            .await
            .expect("reattach to dev");
        assert_eq!(reattached.id, id);
        let replay_text = String::from_utf8_lossy(&reattached.initial_replay);
        assert!(
            replay_text.contains("DETACHED_ALIVE_MARKER"),
            "initial_replay must contain DETACHED_ALIVE_MARKER, got: {replay_text:?}"
        );

        // Verify state flipped back to attached and dimensions updated.
        let listed_reattached = mgr.list().await;
        assert_eq!(listed_reattached[0].state, "attached");
        assert_eq!(listed_reattached[0].rows, 30);
        assert_eq!(listed_reattached[0].cols, 100);

        // 6. Send a new command and verify live output continues flowing seamlessly.
        reattached
            .write_input(b"printf 'LIVE_%s\\n' 'AFTER_REATTACH'\n")
            .await
            .expect("write live command");
        read_live_until(&mut reattached, "LIVE_AFTER_REATTACH", Duration::from_secs(5)).await;

        // 7. Kill the session and verify list() is empty.
        assert!(mgr.kill("dev").await.expect("kill dev"));
        assert!(!mgr.kill("dev").await.expect("second kill returns false"));
        assert!(mgr.list().await.is_empty());
    }

    #[tokio::test]
    async fn persistent_pty_create_or_attach_and_auto_pick() {
        let mgr = PersistentPtyManager::new(Duration::from_secs(3600));

        // 1. Named create_or_attach creates a fresh session (`was_reattached == false`).
        let (mut h1, reattached1) = mgr
            .create_or_attach("build", "/bin/sh", 24, 80, "xterm-256color")
            .await
            .expect("create_or_attach build");
        assert!(!reattached1);
        assert_eq!(h1.name.as_deref(), Some("build"));
        let build_id = h1.id.clone();

        // Duplicate `create` with the same name must fail cleanly.
        assert!(
            mgr.create(Some("build".into()), "/bin/sh", 24, 80, "xterm-256color")
                .await
                .is_err()
        );

        // 2. Second `create_or_attach("build", ...)` reattaches and displaces `h1` cleanly!
        let (mut h2, reattached2) = mgr
            .create_or_attach("build", "/bin/sh", 28, 90, "xterm-256color")
            .await
            .expect("reattach build");
        assert!(reattached2);
        assert_eq!(h2.id, build_id);

        // `h1` was displaced so its receiver closes immediately.
        assert!(
            timeout(Duration::from_millis(200), h1.rx.recv())
                .await
                .expect("displaced rx should not hang")
                .is_none()
        );
        // Dropping the displaced handle `h1` MUST NOT detach `h2` (generation counter protection)!
        drop(h1);

        // Even after creating a second session and dropping a displaced handle via normal `Drop`,
        // verify `build` stays attached!
        let list_now = mgr.list().await;
        assert_eq!(list_now.len(), 1);
        assert_eq!(list_now[0].state, "attached");

        // 3. Create another named session `"ops"`, detach `"build"` first then `"ops"` later,
        //    and verify `attach(None)` auto-picks the most recently detached session (`"ops"`).
        let (h_ops, ops_reattached) = mgr
            .create_or_attach("ops", "/bin/sh", 24, 80, "xterm-256color")
            .await
            .expect("create_or_attach ops");
        assert!(!ops_reattached);
        let ops_id = h_ops.id.clone();

        h2.write_input(b"printf 'BUILD_%s\\n' 'OK'\n")
            .await
            .expect("write build");
        read_live_until(&mut h2, "BUILD_OK", Duration::from_secs(5)).await;

        h2.detach().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        h_ops.detach().await;

        let auto_picked = mgr
            .attach(None, 24, 80)
            .await
            .expect("attach(None) auto-pick");
        assert_eq!(
            auto_picked.id, ops_id,
            "attach(None) must pick the most recently detached session"
        );
        assert_eq!(auto_picked.name.as_deref(), Some("ops"));

        // Verify unique ID prefix attach works AND dropping the old handle does not evict the new one.
        let prefix = &build_id[..4];
        let displaced = mgr
            .attach(Some(prefix), 24, 80)
            .await
            .expect("attach by prefix");
        let replacement = mgr
            .attach(Some(&build_id), 24, 80)
            .await
            .expect("displace prefix handle");
        drop(displaced);

        let summaries = mgr.list().await;
        let build_summary = summaries
            .iter()
            .find(|s| s.id == build_id)
            .expect("build summary");
        assert_eq!(
            build_summary.state, "attached",
            "dropping a displaced handle must never evict the newer client"
        );

        drop(replacement);
        drop(auto_picked);
        mgr.shutdown_all().await;
        assert!(mgr.list().await.is_empty());
    }

    #[tokio::test]
    async fn persistent_pty_reap_expired_cleans_only_idle_detached_sessions() {
        let mgr = PersistentPtyManager::new(Duration::from_millis(60));
        let h_keep = mgr
            .create(Some("attached-keep".into()), "/bin/sh", 24, 80, "xterm-256color")
            .await
            .expect("create keep");
        let h_expire = mgr
            .create(Some("detached-expire".into()), "/bin/sh", 24, 80, "xterm-256color")
            .await
            .expect("create expire");

        h_expire.detach().await;
        tokio::time::sleep(Duration::from_millis(90)).await;
        mgr.reap_expired().await;

        let remaining = mgr.list().await;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name.as_deref(), Some("attached-keep"));
        assert_eq!(remaining[0].state, "attached");

        drop(h_keep);
        mgr.shutdown_all().await;
    }

    #[test]
    fn tilde_escape_filter_handles_detach_disconnect_help_double_tilde_and_split_reads() {
        let mut filter = TildeEscapeFilter::new();

        // 1. At start of session (`after_newline == true`), `~d` triggers Detach.
        assert_eq!(filter.feed(b"~d"), vec![TildeAction::Detach]);
        assert!(!filter.has_pending_tilde());

        // 2. `~.` at start-of-line triggers Disconnect.
        assert_eq!(filter.feed(b"~."), vec![TildeAction::Disconnect]);

        // 3. `~?` at start-of-line returns Help banner.
        let help_actions = filter.feed(b"~?");
        assert_eq!(help_actions.len(), 1);
        match &help_actions[0] {
            TildeAction::Help(msg) => {
                assert!(msg.contains("~."));
                assert!(msg.contains("~d"));
                assert!(msg.contains("~?"));
                assert!(msg.contains("~~"));
            }
            other => panic!("expected Help, got {other:?}"),
        }

        // 4. `~~` at start-of-line sends a single literal `~`, and subsequent `.` is normal text
        //    (enabling nested `~~.` pass-through to inner sessions!).
        assert_eq!(filter.feed(b"~~."), vec![TildeAction::Forward(b"~.".to_vec())]);

        // 5. Mid-line `~` is forwarded immediately with zero buffering!
        filter.reset();
        assert_eq!(
            filter.feed(b"cd ~/.ssh"),
            vec![TildeAction::Forward(b"cd ~/.ssh".to_vec())]
        );
        assert!(!filter.has_pending_tilde());
        // Mid-line `~d` and `~.` are NOT escapes!
        assert_eq!(
            filter.feed(b"~d~."),
            vec![TildeAction::Forward(b"~d~.".to_vec())]
        );

        // 6. Split reads: `\r` then `~` in one read, then `d` in the next read.
        assert_eq!(
            filter.feed(b"ls -la\r~"),
            vec![TildeAction::Forward(b"ls -la\r".to_vec())]
        );
        assert!(filter.has_pending_tilde());
        assert_eq!(filter.feed(b"d"), vec![TildeAction::Detach]);
        assert!(!filter.has_pending_tilde());

        // 7. Split read for `~.`: `\n` then `~`, then `.`.
        assert_eq!(filter.feed(b"~"), Vec::<TildeAction>::new());
        assert!(filter.has_pending_tilde());
        assert_eq!(filter.feed(b"."), vec![TildeAction::Disconnect]);

        // 8. Non-escape sequence `~a` (both single read and split read) forwards both bytes verbatim.
        filter.reset();
        assert_eq!(
            filter.feed(b"~a"),
            vec![TildeAction::Forward(b"~a".to_vec())]
        );
        assert_eq!(filter.feed(b"\n~"), vec![TildeAction::Forward(b"\n".to_vec())]);
        assert!(filter.has_pending_tilde());
        assert_eq!(
            filter.feed(b"z"),
            vec![TildeAction::Forward(b"~z".to_vec())]
        );
        assert!(!filter.has_pending_tilde());

        // 9. `~\n~.` forwards `~\n` (restoring start-of-line) then immediately triggers Disconnect.
        filter.reset();
        assert_eq!(
            filter.feed(b"~\n~."),
            vec![
                TildeAction::Forward(b"~\n".to_vec()),
                TildeAction::Disconnect
            ]
        );

        // 10. Normal bytes followed by `\n~d` in a single read flushes prefix first then Detach.
        filter.reset();
        assert_eq!(
            filter.feed(b"echo hi\n~dextra"),
            vec![
                TildeAction::Forward(b"echo hi\n".to_vec()),
                TildeAction::Detach
            ]
        );
    }
}
