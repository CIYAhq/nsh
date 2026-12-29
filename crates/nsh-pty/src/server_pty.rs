//! Real POSIX/Linux server PTY spawner, `TIOCPKT` packet-mode async reader/writer,
//! inline `termios` + `tcgetpgrp` kernel state prober, window resizer, and OOB signal delivery.
//!
//! All `unsafe` FFI/ioctl calls are strictly isolated inside the private [`ffi`] submodule below.

use crate::observer::PassiveVtObserver;
use crate::state::{KernelPtyFlags, PtyStateSnapshot};
use crate::PtyError;
use bytes::Bytes;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl, open as nix_open};
use nix::pty::{Winsize, openpty};
use nix::sys::signal::{Signal, killpg};
use nix::sys::stat::Mode;
use nix::sys::termios::{FlushArg, InputFlags, LocalFlags, SpecialCharacterIndices, tcflush, tcgetattr};
use nix::unistd::{Pid, read as nix_read, tcgetpgrp, ttyname, write as nix_write};
use std::ffi::OsStr;
use std::io;
use std::ops::{BitOr, BitOrAssign};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::unix::AsyncFd;

/// Serializes `openpty` + `FD_CLOEXEC` + `Command::spawn` across threads so concurrent PTY
/// creation never leaks non-CLOEXEC slave descriptors into sibling child processes or races
/// `openpty()` against `fork()` on macOS/BSD.
static PTY_SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Linux/POSIX `TIOCPKT` packet-mode header byte values (`<asm-generic/ioctls.h>`).
const TIOCPKT_DATA_BYTE: u8 = 0x00;

/// Bitflags decoded from the 1-byte `TIOCPKT` status prefix when `prefix != 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct TiocpktFlags(u8);

impl TiocpktFlags {
    pub const FLUSHREAD: Self = Self(0x01);
    pub const FLUSHWRITE: Self = Self(0x02);
    pub const STOP: Self = Self(0x04);
    pub const START: Self = Self(0x08);
    pub const NOSTOP: Self = Self(0x10);
    pub const DOSTOP: Self = Self(0x20);
    pub const IOCTL: Self = Self(0x40);

    #[inline]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for TiocpktFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for TiocpktFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Event surfaced by the `TIOCPKT`-aware async PTY master reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyReadEvent {
    /// Verbatim PTY output payload (with the 1-byte `TIOCPKT_DATA` prefix cleanly stripped).
    Data(Bytes),
    /// Non-zero `TIOCPKT` packet-mode status notification (`FLUSHWRITE`, `STOP`, `START`, etc.).
    PacketStatus(TiocpktFlags),
    /// Slave side of the PTY closed (`EOF` / Linux `EIO`).
    Eof,
}

/// Ground-truth kernel PTY state read inline via `tcgetattr(master_fd)` + `tcgetpgrp(master_fd)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelState {
    pub flags: KernelPtyFlags,
    pub fg_pgid: Option<i32>,
    pub shell_pgid: i32,
    pub fg_is_shell: bool,
    pub extproc_enabled: bool,
    pub cc_vintr: u8,
    pub cc_verase: u8,
    pub cc_vkill: u8,
    pub cc_vwerase: u8,
    pub cc_veof: u8,
}

impl KernelState {
    /// Combine this kernel state with a [`PassiveVtObserver`] into a wire-ready [`PtyStateSnapshot`].
    #[must_use]
    pub fn to_snapshot(
        &self,
        observer: &PassiveVtObserver,
        pt_seq: u64,
        input_ack_seq: u64,
        echo_epoch: u64,
    ) -> PtyStateSnapshot {
        let (cursor_x, cursor_y) = observer.cursor_xy();
        let (prompt_end_x, prompt_end_y) = observer.prompt_end_xy();
        PtyStateSnapshot {
            pt_seq,
            input_ack_seq,
            echo_epoch,
            kernel_flags: self.flags,
            vt_modes: observer.vt_modes(),
            osc133_zone: observer.osc133_zone(),
            fg_is_shell: self.fg_is_shell,
            cc_vintr: self.cc_vintr,
            cc_verase: self.cc_verase,
            cc_vkill: self.cc_vkill,
            cc_vwerase: self.cc_vwerase,
            cc_veof: self.cc_veof,
            cursor_x,
            cursor_y,
            prompt_end_x,
            prompt_end_y,
        }
    }
}

/// Async reader handle wrapping the shared `TIOCPKT` PTY master `AsyncFd`.
#[derive(Clone)]
pub struct PtyAsyncReader {
    master: Arc<AsyncFd<OwnedFd>>,
}

impl PtyAsyncReader {
    /// Read the next `TIOCPKT` event asynchronously from `master_fd`, cleanly stripping
    /// the 1-byte packet header for data frames and surfacing control flags for status frames.
    pub async fn read_event(&self) -> Result<PtyReadEvent, PtyError> {
        read_tiocpkt_event(&self.master).await
    }
}

/// Async writer handle wrapping the shared PTY master `AsyncFd`.
#[derive(Clone)]
pub struct PtyAsyncWriter {
    master: Arc<AsyncFd<OwnedFd>>,
}

impl PtyAsyncWriter {
    /// Write up to `data.len()` bytes asynchronously to `master_fd`.
    pub async fn write(&self, data: &[u8]) -> Result<usize, PtyError> {
        write_master_once(&self.master, data).await
    }

    /// Write all bytes in `data` asynchronously to `master_fd`.
    pub async fn write_all(&self, mut data: &[u8]) -> Result<(), PtyError> {
        while !data.is_empty() {
            let n = self.write(data).await?;
            if n == 0 {
                return Err(PtyError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zero-byte write to PTY master",
                )));
            }
            data = &data[n..];
        }
        Ok(())
    }
}

/// Real POSIX/Linux server PTY owning `master_fd` (with `TIOCPKT`, explicitly WITHOUT `EXTPROC`)
/// and the spawned session-leader child process.
pub struct ServerPty {
    master: Arc<AsyncFd<OwnedFd>>,
    slave_path: Option<PathBuf>,
    child: Mutex<Child>,
    shell_pgid: Pid,
}

impl ServerPty {
    /// Allocate a real POSIX PTY (`openpty`), enable `TIOCPKT` (WITHOUT `EXTPROC`),
    /// set initial window dimensions (`TIOCSWINSZ`), and spawn `cmd` as session leader
    /// (`setsid` + `TIOCSCTTY`) with stdin/stdout/stderr attached to the PTY slave.
    pub fn spawn<S, A, I, K, V, E>(
        cmd: S,
        args: I,
        env: E,
        rows: u16,
        cols: u16,
    ) -> Result<Self, PtyError>
    where
        S: AsRef<OsStr>,
        A: AsRef<OsStr>,
        I: IntoIterator<Item = A>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
        E: IntoIterator<Item = (K, V)>,
    {
        let ws = Winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (pty_master, slave_path, child, shell_pgid) = {
            let _spawn_guard = PTY_SPAWN_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            let pty = openpty(Some(&ws), None).map_err(PtyError::Nix)?;

            // Ensure BOTH master_fd and slave_fd are FD_CLOEXEC immediately so sibling threads
            // spawning processes never inherit open PTY descriptors. (In `pre_exec`, `dup2`
            // clears FD_CLOEXEC on fds 0..=2 automatically.)
            fcntl(pty.master.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
                .map_err(PtyError::Nix)?;
            fcntl(pty.slave.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
                .map_err(PtyError::Nix)?;
            let cur_flags =
                fcntl(pty.master.as_fd(), FcntlArg::F_GETFL).map_err(PtyError::Nix)?;
            let new_flags = OFlag::from_bits_truncate(cur_flags) | OFlag::O_NONBLOCK;
            fcntl(pty.master.as_fd(), FcntlArg::F_SETFL(new_flags)).map_err(PtyError::Nix)?;

            // Record the slave TTY path before closing parent's slave FD (used as fallback on
            // macOS/BSD where `tcgetattr`/`tcgetpgrp` on `master_fd` may return `ENOTTY`).
            let slave_path = ttyname(pty.slave.as_fd()).ok();

            // Enable TIOCPKT on master_fd (explicitly WITHOUT EXTPROC so kernel n_tty stays intact).
            ffi::ioctl_tiocpkt(pty.master.as_fd(), true).map_err(PtyError::Io)?;

            // Apply initial winsize explicitly on master_fd as well.
            let libc_ws = libc::winsize {
                ws_row: rows.max(1),
                ws_col: cols.max(1),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            ffi::ioctl_tiocswinsz(pty.master.as_fd(), &libc_ws).map_err(PtyError::Io)?;

            let mut command = Command::new(cmd);
            command.args(args);
            command.envs(env);

            let slave_raw = pty.slave.as_raw_fd();
            let master_raw = pty.master.as_raw_fd();
            ffi::configure_child_pty_pre_exec(&mut command, slave_raw, master_raw);

            let child = command.spawn().map_err(PtyError::Io)?;
            let shell_pgid = Pid::from_raw(child.id() as i32);

            // Close parent's copy of slave_fd immediately so master observes EOF/EIO when child exits.
            drop(pty.slave);

            (pty.master, slave_path, child, shell_pgid)
        };

        let async_master = ffi::register_async_owned_fd(pty_master).map_err(PtyError::Io)?;
        tracing::debug!(
            pid = child.id(),
            rows,
            cols,
            "spawned ServerPty with TIOCPKT enabled"
        );

        Ok(Self {
            master: Arc::new(async_master),
            slave_path,
            child: Mutex::new(child),
            shell_pgid,
        })
    }

    /// Return the session-leader shell process group ID (`shell_pgid`).
    #[inline]
    #[must_use]
    pub fn shell_pgid(&self) -> Pid {
        self.shell_pgid
    }

    /// Return the child process ID.
    #[must_use]
    pub fn child_pid(&self) -> u32 {
        self.child
            .lock()
            .expect("child mutex poisoned")
            .id()
    }

    /// Create cloneable async reader and writer handles sharing the underlying `AsyncFd`.
    #[must_use]
    pub fn split_io(&self) -> (PtyAsyncReader, PtyAsyncWriter) {
        (
            PtyAsyncReader {
                master: Arc::clone(&self.master),
            },
            PtyAsyncWriter {
                master: Arc::clone(&self.master),
            },
        )
    }

    /// Read the next `TIOCPKT` event asynchronously from `master_fd`.
    pub async fn read_event(&self) -> Result<PtyReadEvent, PtyError> {
        read_tiocpkt_event(&self.master).await
    }

    /// Write all bytes in `data` asynchronously to `master_fd`.
    pub async fn write_all(&self, data: &[u8]) -> Result<(), PtyError> {
        let writer = PtyAsyncWriter {
            master: Arc::clone(&self.master),
        };
        writer.write_all(data).await
    }

    /// Transiently open the PTY slave device with `O_RDONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC`
    /// for platforms (macOS/BSD) where `tcgetattr`/`tcgetpgrp` on `master_fd` returns `ENOTTY`.
    /// The returned `OwnedFd` MUST be dropped immediately after probing so master EOF works.
    fn open_slave_transient(&self) -> Option<OwnedFd> {
        let path = self.slave_path.as_ref()?;
        nix_open(
            path,
            OFlag::O_RDONLY | OFlag::O_NOCTTY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .ok()
    }

    /// Inline kernel state probe (`tcgetattr` + `tcgetpgrp`), falling back transiently to the
    /// slave TTY device path on macOS/BSD when `master_fd` returns `ENOTTY`.
    pub fn probe_kernel_state(&self) -> Result<KernelState, PtyError> {
        let mut transient_slave: Option<OwnedFd> = None;
        let termios = match tcgetattr(self.master.as_fd()) {
            Ok(t) => t,
            Err(nix::errno::Errno::ENOTTY | nix::errno::Errno::EINVAL) => {
                let slave = self
                    .open_slave_transient()
                    .ok_or(PtyError::Nix(nix::errno::Errno::ENOTTY))?;
                let t = tcgetattr(slave.as_fd()).map_err(PtyError::Nix)?;
                transient_slave = Some(slave);
                t
            }
            Err(e) => return Err(PtyError::Nix(e)),
        };
        let lflags = termios.local_flags;
        let iflags = termios.input_flags;

        let mut flags = KernelPtyFlags::empty();
        flags.set(KernelPtyFlags::ICANON, lflags.contains(LocalFlags::ICANON));
        flags.set(KernelPtyFlags::ECHO, lflags.contains(LocalFlags::ECHO));
        flags.set(KernelPtyFlags::ECHOE, lflags.contains(LocalFlags::ECHOE));
        flags.set(KernelPtyFlags::ISIG, lflags.contains(LocalFlags::ISIG));
        flags.set(KernelPtyFlags::IEXTEN, lflags.contains(LocalFlags::IEXTEN));
        flags.set(KernelPtyFlags::IXON, iflags.contains(InputFlags::IXON));

        let extproc_enabled = lflags.contains(LocalFlags::EXTPROC);

        let fg_pgid = match tcgetpgrp(self.master.as_fd()) {
            Ok(p) if p.as_raw() > 0 => Some(p),
            Ok(_) => None,
            Err(
                nix::errno::Errno::ENOTTY
                | nix::errno::Errno::EPERM
                | nix::errno::Errno::EINVAL,
            ) => {
                if transient_slave.is_none() {
                    transient_slave = self.open_slave_transient();
                }
                match transient_slave.as_ref().map(|s| tcgetpgrp(s.as_fd())) {
                    Some(Ok(p)) if p.as_raw() > 0 => Some(p),
                    _ => None,
                }
            }
            Err(nix::errno::Errno::EIO) => None,
            Err(e) => return Err(PtyError::Nix(e)),
        };
        drop(transient_slave);

        let fg_is_shell = fg_pgid.map(|p| p == self.shell_pgid).unwrap_or(false);

        let cc = &termios.control_chars;
        Ok(KernelState {
            flags,
            fg_pgid: fg_pgid.map(Pid::as_raw),
            shell_pgid: self.shell_pgid.as_raw(),
            fg_is_shell,
            extproc_enabled,
            cc_vintr: cc[SpecialCharacterIndices::VINTR as usize],
            cc_verase: cc[SpecialCharacterIndices::VERASE as usize],
            cc_vkill: cc[SpecialCharacterIndices::VKILL as usize],
            cc_vwerase: cc[SpecialCharacterIndices::VWERASE as usize],
            cc_veof: cc[SpecialCharacterIndices::VEOF as usize],
        })
    }

    /// Deliver an out-of-band POSIX signal directly to the foreground process group
    /// (`killpg(fg_pgid, sig)`) and optionally flush queued PTY output (`tcflush(TCOFLUSH)`).
    pub fn send_oob_signal(&self, sig: Signal, flush_output: bool) -> Result<(), PtyError> {
        let target_pgid = match tcgetpgrp(self.master.as_fd()) {
            Ok(p) if p.as_raw() > 0 => p,
            _ => self
                .open_slave_transient()
                .and_then(|s| tcgetpgrp(s.as_fd()).ok())
                .filter(|p| p.as_raw() > 0)
                .unwrap_or(self.shell_pgid),
        };

        // Deliver signal to foreground process group; fall back to shell_pgid if fg group already exited.
        if let Err(err) = killpg(target_pgid, sig) {
            if err == nix::errno::Errno::ESRCH && target_pgid != self.shell_pgid {
                killpg(self.shell_pgid, sig).map_err(PtyError::Nix)?;
            } else {
                return Err(PtyError::Nix(err));
            }
        }

        if flush_output {
            // Flush both PTY read/write queues immediately so stale flood output waiting in
            // master_fd is discarded on SIGINT; fall back to slave on macOS ENOTTY and ignore EIO.
            match tcflush(self.master.as_fd(), FlushArg::TCIOFLUSH) {
                Ok(()) | Err(nix::errno::Errno::EIO) => {}
                Err(nix::errno::Errno::ENOTTY) => {
                    if let Some(slave) = self.open_slave_transient() {
                        let _ = tcflush(slave.as_fd(), FlushArg::TCIOFLUSH);
                    }
                }
                Err(e) => return Err(PtyError::Nix(e)),
            }
        }

        tracing::debug!(
            ?sig,
            pgid = target_pgid.as_raw(),
            flush_output,
            "delivered OOB signal to PTY foreground process group"
        );
        Ok(())
    }

    /// Update PTY window dimensions via `TIOCSWINSZ` (kernel delivers `SIGWINCH` to fg pgrp).
    pub fn resize(
        &self,
        rows: u16,
        cols: u16,
        xpixel: u16,
        ypixel: u16,
    ) -> Result<(), PtyError> {
        let ws = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: xpixel,
            ws_ypixel: ypixel,
        };
        ffi::ioctl_tiocswinsz(self.master.as_fd(), &ws).map_err(PtyError::Io)
    }

    /// Non-blocking poll for child exit status.
    pub fn try_wait(&self) -> Result<Option<ExitStatus>, PtyError> {
        self.child
            .lock()
            .expect("child mutex poisoned")
            .try_wait()
            .map_err(PtyError::Io)
    }

    /// Forcefully terminate the child process group (`SIGKILL`) and reap the child.
    pub fn kill_and_wait(&self) -> Result<ExitStatus, PtyError> {
        let _ = killpg(self.shell_pgid, Signal::SIGKILL);
        let mut child = self.child.lock().expect("child mutex poisoned");
        let _ = child.kill();
        child.wait().map_err(PtyError::Io)
    }
}

impl Drop for ServerPty {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            // Reap if already exited without blocking async executors.
            let _ = child.try_wait();
        }
    }
}

async fn read_tiocpkt_event(master: &AsyncFd<OwnedFd>) -> Result<PtyReadEvent, PtyError> {
    let mut buf = vec![0u8; 8192 + 1];
    loop {
        let mut guard = master.readable().await.map_err(PtyError::Io)?;
        match guard.try_io(|inner| match nix_read(inner.get_ref(), &mut buf) {
            Ok(n) => Ok(n),
            Err(nix::errno::Errno::EAGAIN) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
        }) {
            Ok(Ok(0)) => return Ok(PtyReadEvent::Eof),
            Ok(Ok(n)) => {
                let status = buf[0];
                if status == TIOCPKT_DATA_BYTE {
                    if n == 1 {
                        // Empty data packet; keep reading.
                        continue;
                    }
                    return Ok(PtyReadEvent::Data(Bytes::copy_from_slice(&buf[1..n])));
                }
                return Ok(PtyReadEvent::PacketStatus(TiocpktFlags::from_bits_truncate(
                    status,
                )));
            }
            Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => {
                // On Linux, master read returns EIO once all slave FDs close.
                return Ok(PtyReadEvent::Eof);
            }
            Ok(Err(e)) => return Err(PtyError::Io(e)),
            Err(_would_block) => continue,
        }
    }
}

async fn write_master_once(master: &AsyncFd<OwnedFd>, data: &[u8]) -> Result<usize, PtyError> {
    loop {
        // Attempt the non-blocking write directly first so we avoid unnecessary EVFILT_WRITE
        // waits on macOS/kqueue `/dev/ptmx` devices.
        match nix_write(master.get_ref(), data) {
            Ok(n) => return Ok(n),
            Err(nix::errno::Errno::EAGAIN) => {}
            Err(e) => return Err(PtyError::Io(io::Error::from_raw_os_error(e as i32))),
        }

        // Race kqueue/epoll writability against a short backoff timer so macOS XNU's
        // edge-triggered `EVFILT_WRITE` on `/dev/ptmx` can never stall indefinitely.
        match tokio::time::timeout(Duration::from_millis(20), master.writable()).await {
            Ok(Ok(mut guard)) => {
                match guard.try_io(|inner| match nix_write(inner.get_ref(), data) {
                    Ok(n) => Ok(n),
                    Err(nix::errno::Errno::EAGAIN) => {
                        Err(io::Error::from(io::ErrorKind::WouldBlock))
                    }
                    Err(e) => Err(io::Error::from_raw_os_error(e as i32)),
                }) {
                    Ok(Ok(n)) => return Ok(n),
                    Ok(Err(e)) => return Err(PtyError::Io(e)),
                    Err(_would_block) => continue,
                }
            }
            Ok(Err(e)) => return Err(PtyError::Io(e)),
            Err(_elapsed) => continue,
        }
    }
}

/// Strictly isolated `unsafe` FFI/ioctl helpers for Linux/POSIX PTY setup.
mod ffi {
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use tokio::io::unix::AsyncFd;

    /// Register an `OwnedFd` with Tokio's reactor via `AsyncFd::register`.
    pub(super) fn register_async_owned_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
        // SAFETY: `OwnedFd` owns the underlying file descriptor exclusively and guarantees it
        // remains open and valid until the `AsyncFd<OwnedFd>` itself is dropped.
        unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)
    }

    /// Enable or disable `TIOCPKT` packet mode on the PTY master FD.
    pub(super) fn ioctl_tiocpkt(master_fd: BorrowedFd<'_>, enable: bool) -> io::Result<()> {
        let val: libc::c_int = if enable { 1 } else { 0 };
        // SAFETY: `master_fd` is a valid open PTY master descriptor and `TIOCPKT` expects
        // a valid pointer to a `c_int` flag (`0` or `1`).
        let rc = unsafe { libc::ioctl(master_fd.as_raw_fd(), libc::TIOCPKT as _, &val) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Set window dimensions on a PTY FD via `TIOCSWINSZ`.
    pub(super) fn ioctl_tiocswinsz(fd: BorrowedFd<'_>, ws: &libc::winsize) -> io::Result<()> {
        // SAFETY: `fd` is a valid open PTY descriptor and `ws` is a properly initialized
        // `libc::winsize` struct passed by pointer to `TIOCSWINSZ`.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ as _, ws) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Attach a `pre_exec` hook configuring the child as a new session leader (`setsid`),
    /// acquiring `slave_raw` as its controlling terminal (`TIOCSCTTY`), wiring stdio to
    /// `slave_raw`, resetting `SIGPIPE` to default, and closing extra PTY FDs.
    pub(super) fn configure_child_pty_pre_exec(
        cmd: &mut Command,
        slave_raw: RawFd,
        master_raw: RawFd,
    ) {
        // SAFETY: The closure runs in the forked child before `exec` and invokes ONLY
        // async-signal-safe POSIX syscalls (`setsid`, `ioctl`, `dup2`, `close`, `signal`)
        // with zero heap allocation or locking.
        unsafe {
            cmd.pre_exec(move || {
                // Close master FD in child (belt-and-suspenders alongside FD_CLOEXEC).
                let _ = libc::close(master_raw);

                // Restore SIGPIPE default so child pipelines (e.g. `yes | head`) behave normally.
                let _ = libc::signal(libc::SIGPIPE, libc::SIG_DFL);

                // Create a new session and process group (pgid == child pid).
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }

                // Make the PTY slave the controlling terminal for this session.
                if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0 as libc::c_int) < 0 {
                    return Err(io::Error::last_os_error());
                }

                // Duplicate slave PTY onto stdin (0), stdout (1), stderr (2).
                for target_fd in 0..=2 {
                    if slave_raw != target_fd && libc::dup2(slave_raw, target_fd) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }

                if slave_raw > 2 {
                    let _ = libc::close(slave_raw);
                }

                Ok(())
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn read_until_contains(
        pty: &ServerPty,
        needle: &str,
        budget: Duration,
    ) -> String {
        let mut collected = Vec::new();
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                panic!(
                    "timed out waiting for {:?}; collected so far: {:?}",
                    needle,
                    String::from_utf8_lossy(&collected)
                );
            }
            let rem = deadline - now;
            match timeout(rem, pty.read_event()).await {
                Ok(Ok(PtyReadEvent::Data(bytes))) => {
                    collected.extend_from_slice(&bytes);
                    let s = String::from_utf8_lossy(&collected);
                    if s.contains(needle) {
                        return s.into_owned();
                    }
                }
                Ok(Ok(PtyReadEvent::PacketStatus(_))) => continue,
                Ok(Ok(PtyReadEvent::Eof)) => {
                    let s = String::from_utf8_lossy(&collected);
                    if s.contains(needle) {
                        return s.into_owned();
                    }
                    panic!("unexpected EOF waiting for {needle:?}; collected: {s:?}");
                }
                Ok(Err(e)) => panic!("read_event error: {e}"),
                Err(_) => panic!(
                    "timed out waiting for {needle:?}; collected: {:?}",
                    String::from_utf8_lossy(&collected)
                ),
            }
        }
    }

    #[tokio::test]
    async fn real_pty_detects_stty_minus_echo_and_never_enables_extproc() {
        // Use a non-interactive read/eval loop so macOS `/bin/sh` (bash 3.2) does not launch
        // GNU readline (which switches the PTY into raw `!ICANON !ECHO` mode at the prompt).
        let pty = ServerPty::spawn(
            "/bin/sh",
            ["-c", "while IFS= read -r line; do eval \"$line\"; done"],
            [("TERM", "xterm-256color")],
            24,
            80,
        )
        .expect("spawn /bin/sh");

        // Use printf with split literal so the marker only appears after execution (not in echoed input).
        pty.write_all(b"printf 'READY_%s\\n' 'MARKER'\n")
            .await
            .unwrap();
        read_until_contains(&pty, "READY_MARKER", Duration::from_secs(5)).await;

        let initial = pty.probe_kernel_state().unwrap();
        assert!(!initial.extproc_enabled, "EXTPROC must NEVER be enabled");
        assert!(initial.flags.contains(KernelPtyFlags::ICANON));
        assert!(initial.flags.contains(KernelPtyFlags::ECHO));
        assert!(initial.flags.contains(KernelPtyFlags::ISIG));
        // On Linux, `tcgetpgrp(master_fd)` returns the child session's foreground pgrp;
        // on macOS XNU, `TIOCGPGRP` from a different session may return `ENOTTY` (`fg_pgid == None`).
        if let Some(fg) = initial.fg_pgid {
            assert_eq!(fg, initial.shell_pgid);
            assert!(initial.fg_is_shell);
        } else {
            #[cfg(target_os = "linux")]
            panic!("Linux must report fg_pgid on PTY master");
        }

        // Simulate a password prompt disabling echo via `stty -echo`.
        pty.write_all(b"stty -echo && printf 'PW_%s\\n' 'MODE'\n")
            .await
            .unwrap();
        read_until_contains(&pty, "PW_MODE", Duration::from_secs(5)).await;

        let pw_state = pty.probe_kernel_state().unwrap();
        assert!(pw_state.flags.contains(KernelPtyFlags::ICANON));
        assert!(
            !pw_state.flags.contains(KernelPtyFlags::ECHO),
            "tcgetattr must immediately observe stty -echo"
        );

        // Re-enable echo and verify recovery.
        pty.write_all(b"stty echo && printf 'ECHO_%s\\n' 'BACK'\n")
            .await
            .unwrap();
        read_until_contains(&pty, "ECHO_BACK", Duration::from_secs(5)).await;

        let restored = pty.probe_kernel_state().unwrap();
        assert!(restored.flags.contains(KernelPtyFlags::ECHO));

        // Resize test.
        pty.resize(40, 120, 0, 0).unwrap();

        let _ = pty.kill_and_wait();
    }

    #[tokio::test]
    async fn oob_sigint_kills_yes_flood_immediately() {
        let pty = ServerPty::spawn(
            "/bin/sh",
            ["-c", "yes FLOOD_LINE_NSH"],
            [("TERM", "xterm-256color")],
            24,
            80,
        )
        .expect("spawn yes flood");

        // Confirm flood is actively producing bytes.
        let mut saw_flood = false;
        let start_read = tokio::time::Instant::now();
        while start_read.elapsed() < Duration::from_secs(3) {
            if let Ok(Ok(PtyReadEvent::Data(b))) =
                timeout(Duration::from_millis(500), pty.read_event()).await
                && b.windows(5).any(|w| w == b"FLOOD")
            {
                saw_flood = true;
                break;
            }
        }
        assert!(saw_flood, "expected `yes` to emit flood bytes");

        // Fire out-of-band SIGINT with TCOFLUSH immediately!
        let sig_at = tokio::time::Instant::now();
        pty.send_oob_signal(Signal::SIGINT, true).unwrap();

        // Drain until EOF (process terminated by SIGINT) — must finish well under 1 second!
        let mut got_eof = false;
        while sig_at.elapsed() < Duration::from_secs(2) {
            match timeout(Duration::from_millis(200), pty.read_event()).await {
                Ok(Ok(PtyReadEvent::Eof)) => {
                    got_eof = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => {
                    if let Ok(Some(_)) = pty.try_wait() {
                        got_eof = true;
                        break;
                    }
                }
            }
        }
        assert!(
            got_eof,
            "OOB SIGINT must terminate `yes` flood immediately (elapsed {:?})",
            sig_at.elapsed()
        );
        assert!(
            sig_at.elapsed() < Duration::from_secs(2),
            "SIGINT took too long: {:?}",
            sig_at.elapsed()
        );

        let _ = pty.kill_and_wait();
    }

    #[tokio::test]
    async fn tiocpkt_surfaces_stop_and_start_status_events() {
        let pty = ServerPty::spawn(
            "/bin/sh",
            ["-c", "while IFS= read -r line; do eval \"$line\"; done"],
            [("TERM", "xterm-256color")],
            24,
            80,
        )
        .expect("spawn /bin/sh");

        // Ensure IXON is active and send Ctrl-S (0x13) then Ctrl-Q (0x11) to trigger TIOCPKT_STOP / START.
        pty.write_all(b"stty ixon && printf 'IXON_%s\\n' 'OK'\n")
            .await
            .unwrap();
        read_until_contains(&pty, "IXON_OK", Duration::from_secs(5)).await;

        pty.write_all(b"\x13").await.unwrap();
        let mut saw_stop = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match timeout(Duration::from_millis(200), pty.read_event()).await {
                Ok(Ok(PtyReadEvent::PacketStatus(flags))) if flags.contains(TiocpktFlags::STOP) => {
                    saw_stop = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        assert!(saw_stop, "expected TIOCPKT_STOP status event on Ctrl-S");

        pty.write_all(b"\x11").await.unwrap();
        let mut saw_start = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match timeout(Duration::from_millis(200), pty.read_event()).await {
                Ok(Ok(PtyReadEvent::PacketStatus(flags)))
                    if flags.contains(TiocpktFlags::START) =>
                {
                    saw_start = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        assert!(saw_start, "expected TIOCPKT_START status event on Ctrl-Q");

        let _ = pty.kill_and_wait();
    }
}
