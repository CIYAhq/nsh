//! Wire envelopes for `ChannelKind::ExecRpc`, `PtyStateFrame`/`ShadowIndexDelta`
//! conversions, multiplexed client session demuxing (`ClientSessionMux`), and the
//! remote [`AgentBackend`] implementation (`RemoteAgentBackend`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use nsh_proto::{
    ChannelKind, Frame, KERNEL_FLAG_ECHO, KERNEL_FLAG_ICANON, KERNEL_FLAG_ISIG, OSC133_ZONE_DONE,
    OSC133_ZONE_INPUT, OSC133_ZONE_NONE, OSC133_ZONE_OUTPUT, OSC133_ZONE_PROMPT, QosTier,
    ShadowEntry as ProtoShadowEntry, VT_MODE_ALT_SCREEN, VT_MODE_GRAPHEME_2027,
    VT_MODE_KITTY_KBD_ALL, VT_MODE_MOUSE_ANY, VT_MODE_SYNC_OUT_2026,
};
use nsh_pty::{
    KernelPtyFlags, Osc133Zone as PtyOsc133Zone, PtyStateSnapshot, ShadowDelta,
    ShadowEntry as PtyShadowEntry, VtModeFlags,
};
use nsh_transport::{
    AcceptedBulkStream, AgileSessionClient, BulkDataStream, BulkStreamHeader, BulkTransportKind,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::agent::exec_rpc::{
    AgentBackend, AgentError, BoxFuture, DoctorReq, DoctorResp, ExecRequest, ExecResult,
    FileReadReq, FileReadResp, FileWriteReq, FileWriteResp, ListDirReq, ListDirResp,
    Osc133Zone as AgentOsc133Zone, SessionSnapshotReq, SessionSnapshotResp,
};
use crate::dir_sync::{
    DirApplyBundleReq, DirApplyBundleResp, DirBoxFuture, DirDeleteReq, DirDeleteResp,
    DirFetchBundleReq, DirFetchBundleResp, DirListReq, DirListResp, DirSyncRpcClient,
    LargeFileTransferOutcome,
};
use crate::file_sync::FileCopyOptions;

/// Maximum RPC envelope size over `ChannelKind::ExecRpc` (32 MiB).
pub const MAX_RPC_ENVELOPE_BYTES: usize = 32 * 1024 * 1024;

// Extended kernel/VT flag bits packed above `nsh-proto`'s canonical bits so no fidelity is lost.
const WIRE_KERNEL_FLAG_ECHOE: u32 = 1 << 3;
const WIRE_KERNEL_FLAG_IEXTEN: u32 = 1 << 4;
const WIRE_KERNEL_FLAG_IXON: u32 = 1 << 5;
const WIRE_VT_MODE_BRACKETED_PASTE: u32 = 1 << 5;
const WIRE_VT_MODE_DECCKM: u32 = 1 << 6;

/// Summary of an active remote session/channel returned by `nsh ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub channel_id: u64,
    pub kind: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub rows: u16,
    pub cols: u16,
    pub fg_is_shell: bool,
    pub started_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub persistent: bool,
}

/// Rich server diagnostic telemetry returned by `nshd` for `nsh doctor` and `DoctorPong`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerDoctorInfo {
    pub version: String,
    pub pq_suite: String,
    pub pq_suite_id: u16,
    pub kx_group: String,
    pub carrier: String,
    pub active_sessions: usize,
    pub audit_entries: usize,
    pub fingerprint: String,
    pub audit_pubkey_hex: String,
}

/// Typed request envelope transmitted over `ChannelKind::ExecRpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum AgentRpcRequest {
    Exec(ExecRequest),
    ReadFile(FileReadReq),
    WriteFile(FileWriteReq),
    ListDir(ListDirReq),
    SessionSnapshot(SessionSnapshotReq),
    Doctor(DoctorReq),
    ServerDoctor,
    ListSessions,
    DirList(DirListReq),
    DirApplyBundle(DirApplyBundleReq),
    DirFetchBundle(DirFetchBundleReq),
    DirDelete(DirDeleteReq),
    KillSession { id_or_name: String },
}

/// Typed error detail carried inside [`AgentRpcResponse::Error`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorPayload {
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl RpcErrorPayload {
    pub fn from_agent_error(err: &AgentError) -> Self {
        match err {
            AgentError::InvalidRequest(m) => Self {
                kind: "invalid_request".into(),
                message: m.clone(),
                path: None,
                expected: None,
                actual: None,
                exec_id: None,
                timeout_ms: None,
            },
            AgentError::PolicyDenied(m) => Self {
                kind: "policy_denied".into(),
                message: m.clone(),
                path: None,
                expected: None,
                actual: None,
                exec_id: None,
                timeout_ms: None,
            },
            AgentError::NotFound(m) => Self {
                kind: "not_found".into(),
                message: m.clone(),
                path: None,
                expected: None,
                actual: None,
                exec_id: None,
                timeout_ms: None,
            },
            AgentError::HashMismatch {
                path,
                expected,
                actual,
            } => Self {
                kind: "hash_mismatch".into(),
                message: err.to_string(),
                path: Some(path.clone()),
                expected: Some(expected.clone()),
                actual: Some(actual.clone()),
                exec_id: None,
                timeout_ms: None,
            },
            AgentError::Timeout { id, timeout_ms } => Self {
                kind: "timeout".into(),
                message: err.to_string(),
                path: None,
                expected: None,
                actual: None,
                exec_id: Some(id.clone()),
                timeout_ms: Some(*timeout_ms),
            },
            AgentError::Backend(m) => Self {
                kind: "backend".into(),
                message: m.clone(),
                path: None,
                expected: None,
                actual: None,
                exec_id: None,
                timeout_ms: None,
            },
            AgentError::Io(e) => Self {
                kind: "io".into(),
                message: e.to_string(),
                path: None,
                expected: None,
                actual: None,
                exec_id: None,
                timeout_ms: None,
            },
        }
    }

    pub fn into_agent_error(self) -> AgentError {
        match self.kind.as_str() {
            "invalid_request" => AgentError::InvalidRequest(self.message),
            "policy_denied" => AgentError::PolicyDenied(self.message),
            "not_found" => AgentError::NotFound(self.message),
            "hash_mismatch" => AgentError::HashMismatch {
                path: self.path.unwrap_or_default(),
                expected: self.expected.unwrap_or_default(),
                actual: self.actual.unwrap_or_default(),
            },
            "timeout" => AgentError::Timeout {
                id: self.exec_id.unwrap_or_default(),
                timeout_ms: self.timeout_ms.unwrap_or(0),
            },
            _ => AgentError::Backend(self.message),
        }
    }
}

/// Typed response envelope transmitted over `ChannelKind::ExecRpc`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum AgentRpcResponse {
    Exec(ExecResult),
    ReadFile(FileReadResp),
    WriteFile(FileWriteResp),
    ListDir(ListDirResp),
    SessionSnapshot(SessionSnapshotResp),
    Doctor(DoctorResp),
    ServerDoctor(ServerDoctorInfo),
    ListSessions(Vec<SessionSummary>),
    DirList(DirListResp),
    DirApplyBundle(DirApplyBundleResp),
    DirFetchBundle(DirFetchBundleResp),
    DirDelete(DirDeleteResp),
    KillSession { killed: bool },
    Error(RpcErrorPayload),
}

/// Encode a JSON-serializable RPC message with a 4-byte big-endian length prefix.
pub fn encode_rpc_envelope<T: Serialize>(value: &T) -> Result<Bytes> {
    let json = serde_json::to_vec(value).context("serialize RPC envelope")?;
    if json.len() > MAX_RPC_ENVELOPE_BYTES {
        bail!("RPC envelope exceeds maximum size ({} bytes)", json.len());
    }
    let mut buf = BytesMut::with_capacity(4 + json.len());
    buf.put_u32(json.len() as u32);
    buf.put_slice(&json);
    Ok(buf.freeze())
}

/// Try to decode one length-prefixed JSON RPC message from `buf`, advancing `buf` on success.
/// Returns `Ok(None)` when more bytes are needed.
pub fn try_decode_rpc_envelope<T: for<'de> Deserialize<'de>>(
    buf: &mut BytesMut,
) -> Result<Option<T>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_RPC_ENVELOPE_BYTES {
        bail!("incoming RPC envelope too large ({len} bytes)");
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    buf.advance(4);
    let body = buf.split_to(len);
    let decoded = serde_json::from_slice(&body).context("deserialize RPC envelope")?;
    Ok(Some(decoded))
}

// ============================================================================
// Wire Conversions: `nsh_pty` <-> `nsh_proto` & `agent::exec_rpc`
// ============================================================================

/// Encode `nsh_pty::KernelPtyFlags` into `nsh_proto::Frame::PtyStateFrame::kernel_flags`.
pub fn encode_kernel_flags(flags: KernelPtyFlags) -> u32 {
    let mut out = 0u32;
    if flags.contains(KernelPtyFlags::ICANON) {
        out |= KERNEL_FLAG_ICANON;
    }
    if flags.contains(KernelPtyFlags::ECHO) {
        out |= KERNEL_FLAG_ECHO;
    }
    if flags.contains(KernelPtyFlags::ISIG) {
        out |= KERNEL_FLAG_ISIG;
    }
    if flags.contains(KernelPtyFlags::ECHOE) {
        out |= WIRE_KERNEL_FLAG_ECHOE;
    }
    if flags.contains(KernelPtyFlags::IEXTEN) {
        out |= WIRE_KERNEL_FLAG_IEXTEN;
    }
    if flags.contains(KernelPtyFlags::IXON) {
        out |= WIRE_KERNEL_FLAG_IXON;
    }
    out
}

/// Decode `nsh_proto::Frame::PtyStateFrame::kernel_flags` into `nsh_pty::KernelPtyFlags`.
pub fn decode_kernel_flags(wire: u32) -> KernelPtyFlags {
    let mut out = KernelPtyFlags::empty();
    if wire & KERNEL_FLAG_ICANON != 0 {
        out.insert(KernelPtyFlags::ICANON);
    }
    if wire & KERNEL_FLAG_ECHO != 0 {
        out.insert(KernelPtyFlags::ECHO);
    }
    if wire & KERNEL_FLAG_ISIG != 0 {
        out.insert(KernelPtyFlags::ISIG);
    }
    if wire & WIRE_KERNEL_FLAG_ECHOE != 0 {
        out.insert(KernelPtyFlags::ECHOE);
    }
    if wire & WIRE_KERNEL_FLAG_IEXTEN != 0 {
        out.insert(KernelPtyFlags::IEXTEN);
    }
    if wire & WIRE_KERNEL_FLAG_IXON != 0 {
        out.insert(KernelPtyFlags::IXON);
    }
    out
}

/// Encode `nsh_pty::VtModeFlags` into `nsh_proto::Frame::PtyStateFrame::vt_modes`.
pub fn encode_vt_modes(modes: VtModeFlags) -> u32 {
    let mut out = 0u32;
    if modes.contains(VtModeFlags::ALT_SCREEN) {
        out |= VT_MODE_ALT_SCREEN;
    }
    if modes.contains(VtModeFlags::MOUSE_ANY) {
        out |= VT_MODE_MOUSE_ANY;
    }
    if modes.contains(VtModeFlags::SYNC_OUT_2026) {
        out |= VT_MODE_SYNC_OUT_2026;
    }
    if modes.contains(VtModeFlags::GRAPHEME_2027) {
        out |= VT_MODE_GRAPHEME_2027;
    }
    if modes.contains(VtModeFlags::KITTY_KBD_REPORT_ALL) {
        out |= VT_MODE_KITTY_KBD_ALL;
    }
    if modes.contains(VtModeFlags::BRACKETED_PASTE) {
        out |= WIRE_VT_MODE_BRACKETED_PASTE;
    }
    if modes.contains(VtModeFlags::DECCKM) {
        out |= WIRE_VT_MODE_DECCKM;
    }
    out
}

/// Decode `nsh_proto::Frame::PtyStateFrame::vt_modes` into `nsh_pty::VtModeFlags`.
pub fn decode_vt_modes(wire: u32) -> VtModeFlags {
    let mut out = VtModeFlags::empty();
    if wire & VT_MODE_ALT_SCREEN != 0 {
        out.insert(VtModeFlags::ALT_SCREEN);
    }
    if wire & VT_MODE_MOUSE_ANY != 0 {
        out.insert(VtModeFlags::MOUSE_ANY);
    }
    if wire & VT_MODE_SYNC_OUT_2026 != 0 {
        out.insert(VtModeFlags::SYNC_OUT_2026);
    }
    if wire & VT_MODE_GRAPHEME_2027 != 0 {
        out.insert(VtModeFlags::GRAPHEME_2027);
    }
    if wire & VT_MODE_KITTY_KBD_ALL != 0 {
        out.insert(VtModeFlags::KITTY_KBD_REPORT_ALL);
    }
    if wire & WIRE_VT_MODE_BRACKETED_PASTE != 0 {
        out.insert(VtModeFlags::BRACKETED_PASTE);
    }
    if wire & WIRE_VT_MODE_DECCKM != 0 {
        out.insert(VtModeFlags::DECCKM);
    }
    out
}

/// Encode `nsh_pty::Osc133Zone` to `nsh_proto` wire constant.
pub fn encode_osc133_zone(zone: PtyOsc133Zone) -> u8 {
    match zone {
        PtyOsc133Zone::Unknown => OSC133_ZONE_NONE,
        PtyOsc133Zone::PromptA => OSC133_ZONE_PROMPT,
        PtyOsc133Zone::InputB => OSC133_ZONE_INPUT,
        PtyOsc133Zone::OutputC => OSC133_ZONE_OUTPUT,
        PtyOsc133Zone::DoneD => OSC133_ZONE_DONE,
    }
}

/// Decode `nsh_proto` wire constant to `nsh_pty::Osc133Zone`.
pub fn decode_osc133_zone(wire: u8) -> PtyOsc133Zone {
    match wire {
        OSC133_ZONE_PROMPT => PtyOsc133Zone::PromptA,
        OSC133_ZONE_INPUT => PtyOsc133Zone::InputB,
        OSC133_ZONE_OUTPUT => PtyOsc133Zone::OutputC,
        OSC133_ZONE_DONE => PtyOsc133Zone::DoneD,
        _ => PtyOsc133Zone::Unknown,
    }
}

/// Convert `nsh_pty::Osc133Zone` to `agent::exec_rpc::Osc133Zone`.
pub fn pty_osc133_to_agent(zone: PtyOsc133Zone) -> AgentOsc133Zone {
    match zone {
        PtyOsc133Zone::PromptA => AgentOsc133Zone::Prompt,
        PtyOsc133Zone::InputB => AgentOsc133Zone::Input,
        PtyOsc133Zone::OutputC => AgentOsc133Zone::Output,
        PtyOsc133Zone::DoneD => AgentOsc133Zone::CommandExecuted,
        PtyOsc133Zone::Unknown => AgentOsc133Zone::Unknown,
    }
}

/// Convert a [`PtyStateSnapshot`] into a wire `Frame::PtyStateFrame`.
pub fn snapshot_to_pty_state_frame(channel_id: u64, snap: &PtyStateSnapshot) -> Frame {
    Frame::PtyStateFrame {
        channel_id,
        pt_seq: snap.pt_seq,
        input_ack_seq: snap.input_ack_seq,
        echo_epoch: snap.echo_epoch,
        kernel_flags: encode_kernel_flags(snap.kernel_flags),
        vt_modes: encode_vt_modes(snap.vt_modes),
        osc133_zone: encode_osc133_zone(snap.osc133_zone),
        fg_is_shell: snap.fg_is_shell,
        cc_vintr: snap.cc_vintr,
        cc_verase: snap.cc_verase,
        cc_vkill: snap.cc_vkill,
        cc_vwerase: snap.cc_vwerase,
        cc_veof: snap.cc_veof,
        cursor_x: snap.cursor_x,
        cursor_y: snap.cursor_y,
        prompt_end_x: snap.prompt_end_x,
        prompt_end_y: snap.prompt_end_y,
    }
}

/// Convert a wire `Frame::PtyStateFrame` into a [`PtyStateSnapshot`].
pub fn pty_state_frame_to_snapshot(frame: &Frame) -> Option<PtyStateSnapshot> {
    match *frame {
        Frame::PtyStateFrame {
            pt_seq,
            input_ack_seq,
            echo_epoch,
            kernel_flags,
            vt_modes,
            osc133_zone,
            fg_is_shell,
            cc_vintr,
            cc_verase,
            cc_vkill,
            cc_vwerase,
            cc_veof,
            cursor_x,
            cursor_y,
            prompt_end_x,
            prompt_end_y,
            ..
        } => Some(PtyStateSnapshot {
            pt_seq,
            input_ack_seq,
            echo_epoch,
            kernel_flags: decode_kernel_flags(kernel_flags),
            vt_modes: decode_vt_modes(vt_modes),
            osc133_zone: decode_osc133_zone(osc133_zone),
            fg_is_shell,
            cc_vintr,
            cc_verase,
            cc_vkill,
            cc_vwerase,
            cc_veof,
            cursor_x,
            cursor_y,
            prompt_end_x,
            prompt_end_y,
        }),
        _ => None,
    }
}

/// Convert an `nsh_pty::ShadowDelta` into a wire `Frame::ShadowIndexDelta`.
pub fn shadow_delta_to_frame(channel_id: u64, delta: &ShadowDelta) -> Frame {
    Frame::ShadowIndexDelta {
        channel_id,
        cwd: delta.cwd.clone(),
        entries: delta
            .cwd_entries
            .iter()
            .map(|e| ProtoShadowEntry {
                name: e.name.clone(),
                is_dir: e.is_dir,
                is_exec: e.is_exec,
            })
            .collect(),
        git_refs: delta.git_branches.clone(),
        path_bins: delta.path_executables.clone(),
    }
}

/// Convert a wire `Frame::ShadowIndexDelta` into an `nsh_pty::ShadowDelta`.
pub fn frame_to_shadow_delta(frame: &Frame) -> Option<ShadowDelta> {
    match frame {
        Frame::ShadowIndexDelta {
            cwd,
            entries,
            git_refs,
            path_bins,
            ..
        } => Some(ShadowDelta {
            cwd: cwd.clone(),
            cwd_entries: entries
                .iter()
                .map(|e| PtyShadowEntry {
                    name: e.name.clone(),
                    is_dir: e.is_dir,
                    is_exec: e.is_exec,
                })
                .collect(),
            git_branches: git_refs.clone(),
            path_executables: path_bins.clone(),
        }),
        _ => None,
    }
}

/// Derive the deterministic initial 256-bit PQ ratchet root key from a session ID.
pub fn derive_initial_ratchet_root(session_id: &[u8; 16]) -> [u8; 32] {
    blake3::derive_key("nsh-pq-pcs-initial-root-v1", session_id)
}

/// Compute the 32-byte keyed BLAKE3 confirmation MAC for a completed PQ-PCS rekey epoch.
pub fn compute_rekey_confirm_mac(
    session_id: &[u8; 16],
    epoch: u64,
    epoch_key: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(epoch_key);
    hasher.update(b"nsh-rekey-confirm-v1");
    hasher.update(session_id);
    hasher.update(&epoch.to_be_bytes());
    *hasher.finalize().as_bytes()
}

// ============================================================================
// ClientSessionMux: Concurrent Channel & Control Frame Multiplexer
// ============================================================================

struct MuxShared {
    channels: Mutex<HashMap<u64, mpsc::Sender<Frame>>>,
    rekey_waiters: Mutex<HashMap<u64, oneshot::Sender<Frame>>>,
    closed: AtomicBool,
}

/// Multiplexed handle over a live [`AgileSessionClient`], allowing concurrent PTY, Exec,
/// ExecRpc, FileSync, TCP/UDP/Unix forwarding, and PQ rekey operations over one L5.5 session.
pub struct ClientSessionMux {
    client: Arc<AgileSessionClient>,
    shared: Arc<MuxShared>,
    next_channel_id: AtomicU64,
    ratchet: Mutex<nsh_crypto::PqRatchetState>,
    demux_abort: tokio::task::AbortHandle,
    dgram_demux_abort: tokio::task::AbortHandle,
    self_weak: Weak<Self>,
}

impl ClientSessionMux {
    /// Wrap a connected [`AgileSessionClient`] and spawn its background frame demuxer.
    pub fn new(client: AgileSessionClient) -> Arc<Self> {
        let client = Arc::new(client);
        let sid = client.session_id();
        let ratchet = nsh_crypto::PqRatchetState::new(sid, derive_initial_ratchet_root(&sid));

        let shared = Arc::new(MuxShared {
            channels: Mutex::new(HashMap::new()),
            rekey_waiters: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        });

        let c_rx = Arc::clone(&client);
        let s_rx = Arc::clone(&shared);
        let demux_abort = tokio::spawn(async move {
            loop {
                match c_rx.recv_frame().await {
                    Ok(frame) => match &frame {
                        Frame::RekeyResp { rekey_epoch, .. } => {
                            let waiter = s_rx.rekey_waiters.lock().await.remove(rekey_epoch);
                            if let Some(tx) = waiter {
                                let _ = tx.send(frame);
                            }
                        }
                        Frame::ErrorFrame { .. } => {
                            // Broadcast fatal error to any pending rekey waiters and channels.
                            let waiters: Vec<_> = {
                                let mut map = s_rx.rekey_waiters.lock().await;
                                map.drain().map(|(_, tx)| tx).collect()
                            };
                            for tx in waiters {
                                let _ = tx.send(frame.clone());
                            }
                            let senders: Vec<_> = {
                                let map = s_rx.channels.lock().await;
                                map.values().cloned().collect()
                            };
                            for tx in senders {
                                let _ = tx.send(frame.clone()).await;
                            }
                        }
                        _ => {
                            if let Some(ch_id) = frame_routing_channel_id(&frame) {
                                let tx = s_rx.channels.lock().await.get(&ch_id).cloned();
                                if let Some(tx) = tx {
                                    let _ = tx.send(frame).await;
                                }
                            }
                        }
                    },
                    Err(_) => {
                        s_rx.closed.store(true, Ordering::Relaxed);
                        s_rx.channels.lock().await.clear();
                        s_rx.rekey_waiters.lock().await.clear();
                        break;
                    }
                }
            }
        })
        .abort_handle();

        // Receive OOB RFC 9221 / RFC 9297 datagrams (e.g., post-SIGINT PtyCoalescedSnapshot
        // fast-path) so urgent frames bypass any reliable-stream head-of-line blocking!
        let dg_client = Arc::clone(&client);
        let dg_shared = Arc::clone(&shared);
        let dgram_demux_abort = tokio::spawn(async move {
            while let Ok(raw) = dg_client.recv_datagram().await {
                if let Ok((frame, _)) = Frame::decode(&raw)
                    && let Some(ch_id) = frame_routing_channel_id(&frame)
                {
                    let tx = dg_shared.channels.lock().await.get(&ch_id).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.send(frame).await;
                    }
                }
            }
        })
        .abort_handle();

        Arc::new_cyclic(|weak| Self {
            client,
            shared,
            next_channel_id: AtomicU64::new(1),
            ratchet: Mutex::new(ratchet),
            demux_abort,
            dgram_demux_abort,
            self_weak: weak.clone(),
        })
    }

    /// Upgrade the internal self-reference to a strong `Arc<ClientSessionMux>`.
    fn self_arc(&self) -> Result<Arc<Self>> {
        self.self_weak
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("ClientSessionMux has already been dropped"))
    }

    /// Wrap this multiplexed session in an explicit [`MuxDirSyncClient`] adapter.
    pub fn into_dir_sync_client(self: &Arc<Self>) -> Arc<MuxDirSyncClient> {
        Arc::new(MuxDirSyncClient(Arc::clone(self)))
    }

    /// Execute a single typed [`AgentRpcRequest`] over an isolated `ChannelKind::ExecRpc` channel.
    pub async fn call_agent_rpc(
        &self,
        req: AgentRpcRequest,
        timeout: Duration,
    ) -> std::result::Result<AgentRpcResponse, AgentError> {
        let encoded = encode_rpc_envelope(&req)
            .map_err(|e| AgentError::Backend(format!("encode RPC request: {e}")))?;

        let (ch_id, mut rx) = self
            .open_channel(ChannelKind::ExecRpc, QosTier::Tier2Rpc, "agent-rpc")
            .await
            .map_err(|e| AgentError::Backend(format!("open ExecRpc channel: {e}")))?;

        let result = tokio::time::timeout(timeout, async {
            self.send_channel_data(ch_id, encoded)
                .await
                .map_err(|e| AgentError::Backend(format!("send ExecRpc request: {e}")))?;

            let mut buf = BytesMut::new();
            while let Some(frame) = rx.recv().await {
                match frame {
                    Frame::ChannelData { data, .. } => {
                        buf.extend_from_slice(&data);
                        if let Some(resp) = try_decode_rpc_envelope::<AgentRpcResponse>(&mut buf)
                            .map_err(|e| AgentError::Backend(format!("decode RPC response: {e}")))?
                        {
                            return Ok(resp);
                        }
                    }
                    Frame::ChannelClose { reason, .. } => {
                        if let Some(resp) = try_decode_rpc_envelope::<AgentRpcResponse>(&mut buf)
                            .map_err(|e| AgentError::Backend(format!("decode RPC response: {e}")))?
                        {
                            return Ok(resp);
                        }
                        return Err(AgentError::Backend(format!(
                            "ExecRpc channel closed before response: {reason}"
                        )));
                    }
                    Frame::ErrorFrame { code, message } => {
                        return Err(AgentError::Backend(format!(
                            "remote transport error ({code}): {message}"
                        )));
                    }
                    _ => {}
                }
            }
            Err(AgentError::Backend(
                "ExecRpc channel ended unexpectedly".into(),
            ))
        })
        .await;

        let _ = self
            .send_frame(Frame::ChannelClose {
                channel_id: ch_id,
                exit_code: Some(0),
                reason: "rpc_client_done".into(),
            })
            .await;
        self.unregister_channel(ch_id).await;

        match result {
            Ok(inner) => inner,
            Err(_) => Err(AgentError::Timeout {
                id: format!("rpc-{ch_id}"),
                timeout_ms: timeout.as_millis() as u64,
            }),
        }
    }

    /// List a remote directory tree for recursive `nsh cp -r` directory synchronization.
    pub async fn dir_list(&self, req: DirListReq) -> Result<DirListResp> {
        match self
            .call_agent_rpc(AgentRpcRequest::DirList(req), Duration::from_secs(120))
            .await?
        {
            AgentRpcResponse::DirList(resp) => Ok(resp),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for DirList: {other:?}"),
        }
    }

    /// Apply a Zstd mini-bundle of tiny files/directories/symlinks under a remote root.
    pub async fn dir_apply_bundle(&self, req: DirApplyBundleReq) -> Result<DirApplyBundleResp> {
        match self
            .call_agent_rpc(
                AgentRpcRequest::DirApplyBundle(req),
                Duration::from_secs(120),
            )
            .await?
        {
            AgentRpcResponse::DirApplyBundle(resp) => Ok(resp),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for DirApplyBundle: {other:?}"),
        }
    }

    /// Fetch a Zstd mini-bundle of tiny files/directories/symlinks from a remote root.
    pub async fn dir_fetch_bundle(&self, req: DirFetchBundleReq) -> Result<DirFetchBundleResp> {
        match self
            .call_agent_rpc(
                AgentRpcRequest::DirFetchBundle(req),
                Duration::from_secs(120),
            )
            .await?
        {
            AgentRpcResponse::DirFetchBundle(resp) => Ok(resp),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for DirFetchBundle: {other:?}"),
        }
    }

    /// Delete extraneous relative paths inside a remote sync root (`nsh cp -r --delete`).
    pub async fn dir_delete(&self, req: DirDeleteReq) -> Result<DirDeleteResp> {
        match self
            .call_agent_rpc(AgentRpcRequest::DirDelete(req), Duration::from_secs(120))
            .await?
        {
            AgentRpcResponse::DirDelete(resp) => Ok(resp),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for DirDelete: {other:?}"),
        }
    }

    /// Terminate a persistent remote PTY session by exact ID, name, or unique ID prefix.
    pub async fn kill_session(&self, id_or_name: &str) -> Result<bool> {
        match self
            .call_agent_rpc(
                AgentRpcRequest::KillSession {
                    id_or_name: id_or_name.to_owned(),
                },
                Duration::from_secs(30),
            )
            .await?
        {
            AgentRpcResponse::KillSession { killed } => Ok(killed),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for KillSession: {other:?}"),
        }
    }

    /// Access the underlying [`AgileSessionClient`].
    pub fn client(&self) -> &AgileSessionClient {
        &self.client
    }

    /// Allocate a unique logical channel ID, register its frame receiver, and open the channel.
    pub async fn open_channel(
        &self,
        kind: ChannelKind,
        qos_tier: QosTier,
        target: impl Into<String>,
    ) -> Result<(u64, mpsc::Receiver<Frame>)> {
        let ch_id = self.next_channel_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<Frame>(256);
        self.shared.channels.lock().await.insert(ch_id, tx);

        if let Err(err) = self.client.open_channel(ch_id, kind, qos_tier, target).await {
            self.shared.channels.lock().await.remove(&ch_id);
            return Err(err.into());
        }
        Ok((ch_id, rx))
    }

    /// Unregister a closed channel from the demuxer table.
    pub async fn unregister_channel(&self, channel_id: u64) {
        self.shared.channels.lock().await.remove(&channel_id);
    }

    /// Send reliable ordered data on `channel_id`.
    pub async fn send_channel_data(&self, channel_id: u64, data: Bytes) -> Result<u64> {
        Ok(self.client.send_channel_data(channel_id, data).await?)
    }

    /// Send an L5.5 control/application frame.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        Ok(self.client.send_frame(frame).await?)
    }

    /// Pipelined send: queues an L5.5 frame without waiting for per-frame `oneshot` acks.
    pub async fn send_frame_pipelined(&self, frame: Frame, tier: QosTier) -> Result<()> {
        Ok(self.client.send_frame_pipelined(frame, tier).await?)
    }

    /// Returns `true` if the active carrier is QUIC and supports raw dedicated bulk streams.
    #[inline]
    pub fn has_quic_bulk(&self) -> bool {
        self.client.has_quic_bulk()
    }

    /// Returns `true` if this session is open and can dial dedicated PQ-TLS-1.3 TCP bulk streams
    /// (`ALPN = nsh-bulk/1`) on the server's TCP listener (`h2_addr`).
    #[inline]
    pub fn has_tcp_bulk(&self) -> bool {
        self.client.has_tcp_bulk()
    }

    /// Returns a live [`quinn::ConnectionStats`] snapshot when the active carrier is QUIC,
    /// or `None` when running over H2/TCP or Stdio.
    pub async fn active_quic_stats(&self) -> Option<quinn::ConnectionStats> {
        self.client.active_quic_stats().await
    }

    /// Opens a dedicated raw bidirectional QUIC bulk stream (`STREAM_TAG_BULK = 0x02`) on the
    /// active QUIC carrier.
    pub async fn open_bulk_stream(&self, header: &BulkStreamHeader) -> Result<AcceptedBulkStream> {
        let (send, recv) = self.client.open_bulk_stream(header).await?;
        Ok(AcceptedBulkStream::from_streams(*header, send, recv))
    }

    /// Opens a raw bidirectional QUIC bulk stream using parallel multi-connection striping:
    /// stripe 0 reuses the warm primary QUIC carrier (0 ms cold start), while stripes `> 0`
    /// open dedicated parallel QUIC connections (with seamless fallback to the primary carrier).
    pub async fn open_parallel_bulk_stream(
        &self,
        header: &BulkStreamHeader,
    ) -> Result<AcceptedBulkStream> {
        Ok(self.client.open_parallel_bulk_stream(header).await?)
    }

    /// Opens a dedicated bulk data stream using the explicitly requested [`BulkTransportKind`]
    /// (`BulkTransportKind::PqTcp` or `BulkTransportKind::Quic`).
    pub async fn open_bulk_stream_with_transport(
        &self,
        header: &BulkStreamHeader,
        transport: BulkTransportKind,
    ) -> Result<BulkDataStream> {
        Ok(self
            .client
            .open_bulk_stream_with_transport(header, transport)
            .await?)
    }

    /// Send an unreliable RFC 9221 / RFC 9297 datagram.
    pub async fn send_datagram(&self, payload: Bytes) -> Result<()> {
        Ok(self.client.send_datagram(payload).await?)
    }

    /// Perform a live `ML-KEM-768 + X25519` asymmetric PQ-PCS rekey with `nshd`.
    pub async fn perform_pq_rekey(&self) -> Result<u64> {
        let mut ratchet = self.ratchet.lock().await;
        let (offer, pending) = ratchet
            .initiate_rekey()
            .map_err(|e| anyhow::anyhow!("initiate PQ rekey failed: {e}"))?;
        let target_epoch = offer.epoch;

        let (tx, rx) = oneshot::channel();
        self.shared
            .rekey_waiters
            .lock()
            .await
            .insert(target_epoch, tx);

        self.client
            .send_frame(Frame::RekeyInit {
                rekey_epoch: offer.epoch,
                x25519_pub: offer.x25519_public_key,
                mlkem_pub: offer.mlkem768_encap_key,
            })
            .await
            .context("send RekeyInit")?;

        let resp = tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for RekeyResp"))?
            .map_err(|_| anyhow::anyhow!("session closed while waiting for RekeyResp"))?;

        match resp {
            Frame::RekeyResp {
                rekey_epoch,
                x25519_pub,
                mlkem_ct,
                confirm_mac,
            } => {
                let answer = nsh_crypto::RekeyAnswer {
                    epoch: rekey_epoch,
                    mlkem768_ciphertext: mlkem_ct,
                    x25519_public_key: x25519_pub,
                };
                let new_key = ratchet
                    .finish_rekey(pending, &answer)
                    .map_err(|e| anyhow::anyhow!("finish PQ rekey failed: {e}"))?;
                let expected_mac = compute_rekey_confirm_mac(
                    &self.client.session_id(),
                    new_key.epoch(),
                    new_key.epoch_key_bytes(),
                );
                // Constant-time comparison of confirmation MAC.
                let mut diff = 0u8;
                for (a, b) in confirm_mac.iter().zip(expected_mac.iter()) {
                    diff |= a ^ b;
                }
                if diff != 0 {
                    bail!("PQ rekey confirmation MAC verification failed");
                }
                Ok(new_key.epoch())
            }
            Frame::ErrorFrame { code, message } => {
                bail!("server rejected PQ rekey ({code}): {message}")
            }
            other => bail!("unexpected frame during PQ rekey: {}", other.type_name()),
        }
    }

    /// Gracefully close the underlying session and stop the demuxer.
    pub async fn close(&self) {
        self.shared.closed.store(true, Ordering::Relaxed);
        self.demux_abort.abort();
        self.dgram_demux_abort.abort();
        self.client.close().await;
    }
}

impl Drop for ClientSessionMux {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Relaxed);
        self.demux_abort.abort();
        self.dgram_demux_abort.abort();
    }
}

impl DirSyncRpcClient for ClientSessionMux {
    fn dir_list(&self, req: DirListReq) -> DirBoxFuture<'_, Result<DirListResp>> {
        Box::pin(async move { ClientSessionMux::dir_list(self, req).await })
    }

    fn dir_apply_bundle(
        &self,
        req: DirApplyBundleReq,
    ) -> DirBoxFuture<'_, Result<DirApplyBundleResp>> {
        Box::pin(async move { ClientSessionMux::dir_apply_bundle(self, req).await })
    }

    fn dir_fetch_bundle(
        &self,
        req: DirFetchBundleReq,
    ) -> DirBoxFuture<'_, Result<DirFetchBundleResp>> {
        Box::pin(async move { ClientSessionMux::dir_fetch_bundle(self, req).await })
    }

    fn dir_delete(&self, req: DirDeleteReq) -> DirBoxFuture<'_, Result<DirDeleteResp>> {
        Box::pin(async move { ClientSessionMux::dir_delete(self, req).await })
    }

    fn upload_large_file<'a>(
        &'a self,
        local_src: &'a Path,
        remote_dst: &'a str,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
        Box::pin(async move {
            let mux = self.self_arc()?;
            let report = crate::file_sync::run_file_copy_with_options(
                mux,
                local_src,
                Path::new(remote_dst),
                true,
                opts,
            )
            .await?;
            Ok(LargeFileTransferOutcome {
                total_bytes: report.stats.total_bytes,
                wire_bytes: report.telemetry.wire_bytes,
            })
        })
    }

    fn download_large_file<'a>(
        &'a self,
        remote_src: &'a str,
        local_dst: &'a Path,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
        Box::pin(async move {
            let mux = self.self_arc()?;
            let report = crate::file_sync::run_file_copy_with_options(
                mux,
                Path::new(remote_src),
                local_dst,
                false,
                opts,
            )
            .await?;
            Ok(LargeFileTransferOutcome {
                total_bytes: report.stats.total_bytes,
                wire_bytes: report.telemetry.wire_bytes,
            })
        })
    }
}

/// Newtype wrapper around `Arc<ClientSessionMux>` implementing [`DirSyncRpcClient`].
#[derive(Clone)]
pub struct MuxDirSyncClient(pub Arc<ClientSessionMux>);

impl DirSyncRpcClient for MuxDirSyncClient {
    fn dir_list(&self, req: DirListReq) -> DirBoxFuture<'_, Result<DirListResp>> {
        Box::pin(async move { self.0.dir_list(req).await })
    }

    fn dir_apply_bundle(
        &self,
        req: DirApplyBundleReq,
    ) -> DirBoxFuture<'_, Result<DirApplyBundleResp>> {
        Box::pin(async move { self.0.dir_apply_bundle(req).await })
    }

    fn dir_fetch_bundle(
        &self,
        req: DirFetchBundleReq,
    ) -> DirBoxFuture<'_, Result<DirFetchBundleResp>> {
        Box::pin(async move { self.0.dir_fetch_bundle(req).await })
    }

    fn dir_delete(&self, req: DirDeleteReq) -> DirBoxFuture<'_, Result<DirDeleteResp>> {
        Box::pin(async move { self.0.dir_delete(req).await })
    }

    fn upload_large_file<'a>(
        &'a self,
        local_src: &'a Path,
        remote_dst: &'a str,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
        Box::pin(async move {
            let report = crate::file_sync::run_file_copy_with_options(
                Arc::clone(&self.0),
                local_src,
                Path::new(remote_dst),
                true,
                opts,
            )
            .await?;
            Ok(LargeFileTransferOutcome {
                total_bytes: report.stats.total_bytes,
                wire_bytes: report.telemetry.wire_bytes,
            })
        })
    }

    fn download_large_file<'a>(
        &'a self,
        remote_src: &'a str,
        local_dst: &'a Path,
        opts: FileCopyOptions,
    ) -> DirBoxFuture<'a, Result<LargeFileTransferOutcome>> {
        Box::pin(async move {
            let report = crate::file_sync::run_file_copy_with_options(
                Arc::clone(&self.0),
                Path::new(remote_src),
                local_dst,
                false,
                opts,
            )
            .await?;
            Ok(LargeFileTransferOutcome {
                total_bytes: report.stats.total_bytes,
                wire_bytes: report.telemetry.wire_bytes,
            })
        })
    }
}

/// Extract the logical channel/flow ID used to route a frame to a channel subscriber.
pub fn frame_routing_channel_id(frame: &Frame) -> Option<u64> {
    match frame {
        Frame::UdpDatagram { flow_id, .. } => Some(*flow_id),
        other => other.channel_id(),
    }
}

// ============================================================================
// RemoteAgentBackend: Live `AgentBackend` over `ChannelKind::ExecRpc`
// ============================================================================

/// Remote [`AgentBackend`] executing typed `AgentRpcRequest`s over a live post-quantum
/// NSH QUIC/H2 session (`ChannelKind::ExecRpc`).
#[derive(Clone)]
pub struct RemoteAgentBackend {
    mux: Arc<ClientSessionMux>,
    target: String,
    rpc_timeout: Duration,
}

impl RemoteAgentBackend {
    /// Create a new remote agent backend backed by `mux`.
    pub fn new(mux: Arc<ClientSessionMux>, target: impl Into<String>) -> Self {
        Self {
            mux,
            target: target.into(),
            rpc_timeout: Duration::from_secs(60),
        }
    }

    /// Override the per-RPC timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    /// Execute a single typed `AgentRpcRequest` on an isolated `ChannelKind::ExecRpc` channel.
    pub async fn call_rpc(&self, req: AgentRpcRequest) -> std::result::Result<AgentRpcResponse, AgentError> {
        self.mux.call_agent_rpc(req, self.rpc_timeout).await
    }

    /// Fetch rich server diagnostics (`ServerDoctorInfo`) from `nshd`.
    pub async fn server_doctor_info(&self) -> Result<ServerDoctorInfo> {
        match self.call_rpc(AgentRpcRequest::ServerDoctor).await? {
            AgentRpcResponse::ServerDoctor(info) => Ok(info),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for ServerDoctor: {other:?}"),
        }
    }

    /// Fetch active remote session summaries (`nsh ls`).
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        match self.call_rpc(AgentRpcRequest::ListSessions).await? {
            AgentRpcResponse::ListSessions(list) => Ok(list),
            AgentRpcResponse::Error(e) => Err(e.into_agent_error().into()),
            other => bail!("unexpected RPC response for ListSessions: {other:?}"),
        }
    }

    /// Terminate a persistent remote PTY session by exact ID, name, or unique ID prefix.
    pub async fn kill_session(&self, id_or_name: &str) -> Result<bool> {
        self.mux.kill_session(id_or_name).await
    }
}

impl AgentBackend for RemoteAgentBackend {
    fn exec(&self, req: ExecRequest) -> BoxFuture<'_, std::result::Result<ExecResult, AgentError>> {
        Box::pin(async move {
            match self.call_rpc(AgentRpcRequest::Exec(req)).await? {
                AgentRpcResponse::Exec(res) => Ok(res),
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for Exec: {other:?}"
                ))),
            }
        })
    }

    fn read_file(
        &self,
        req: FileReadReq,
    ) -> BoxFuture<'_, std::result::Result<FileReadResp, AgentError>> {
        Box::pin(async move {
            match self.call_rpc(AgentRpcRequest::ReadFile(req)).await? {
                AgentRpcResponse::ReadFile(res) => Ok(res),
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for ReadFile: {other:?}"
                ))),
            }
        })
    }

    fn write_file(
        &self,
        req: FileWriteReq,
    ) -> BoxFuture<'_, std::result::Result<FileWriteResp, AgentError>> {
        Box::pin(async move {
            match self.call_rpc(AgentRpcRequest::WriteFile(req)).await? {
                AgentRpcResponse::WriteFile(res) => Ok(res),
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for WriteFile: {other:?}"
                ))),
            }
        })
    }

    fn list_dir(
        &self,
        req: ListDirReq,
    ) -> BoxFuture<'_, std::result::Result<ListDirResp, AgentError>> {
        Box::pin(async move {
            match self.call_rpc(AgentRpcRequest::ListDir(req)).await? {
                AgentRpcResponse::ListDir(res) => Ok(res),
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for ListDir: {other:?}"
                ))),
            }
        })
    }

    fn session_snapshot(
        &self,
        req: SessionSnapshotReq,
    ) -> BoxFuture<'_, std::result::Result<SessionSnapshotResp, AgentError>> {
        Box::pin(async move {
            match self.call_rpc(AgentRpcRequest::SessionSnapshot(req)).await? {
                AgentRpcResponse::SessionSnapshot(res) => Ok(res),
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for SessionSnapshot: {other:?}"
                ))),
            }
        })
    }

    fn doctor(&self, req: DoctorReq) -> BoxFuture<'_, std::result::Result<DoctorResp, AgentError>> {
        Box::pin(async move {
            let started = std::time::Instant::now();
            match self.call_rpc(AgentRpcRequest::Doctor(req)).await? {
                AgentRpcResponse::Doctor(mut res) => {
                    let measured_rtt = started.elapsed().as_secs_f64() * 1000.0;
                    if res.rtt_ms.is_none() {
                        res.rtt_ms = Some(measured_rtt);
                    }
                    if res.target.is_empty() || res.target == "localhost" {
                        res.target = self.target.clone();
                    }
                    Ok(res)
                }
                AgentRpcResponse::Error(err) => Err(err.into_agent_error()),
                other => Err(AgentError::Backend(format!(
                    "unexpected RPC response for Doctor: {other:?}"
                ))),
            }
        })
    }
}
