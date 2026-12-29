//! High-Speed File Sync Engine (`nsh cp` upload & download).
//!
//! Wires together:
//! - Protocol v2 zero-scan streaming (`SYNC_MODE_STREAM`) with preallocated staging,
//!   parallel multi-stream QUIC bulk stripes (`STREAM_TAG_BULK`), adaptive Zstd
//!   compression, and order-independent BLAKE3 Merkle verification (`Blake3BlockTree`).
//! - FastCDC + BLAKE3 delta synchronization (`SYNC_MODE_DELTA`) with sliding-window
//!   parallel manifest computation (`compute_manifest_fast`), concurrent coalesced
//!   reusable-chunk disk copy (`DeltaReceiver::copy_reusable_chunks`), and zero-bloat
//!   preallocated staging + `.meta` checkpoint resume.
//! - Pipelined L5.5 fallback (`send_frame_pipelined`) over H2/TCP and `--stdio`.
//! - 100% backwards compatibility with legacy v1 clients and servers.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{self, File};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use nsh_crypto::AuditEvent;
use nsh_proto::{ChannelKind, Frame, QosTier};
use nsh_transfer::delta::{
    ChunkProfile, DeltaPlan, FILE_SYNC_PROTOCOL_V2, FILE_SYNC_PROTOCOL_VERSION, FileManifest,
    FileSyncChunk, FileSyncComplete, FileSyncHello, FileSyncManifest, FileSyncMessage,
    FileSyncNeedChunks, SYNC_FLAG_QUIC_BULK, SYNC_FLAG_ZSTD, SYNC_MODE_DELTA, SYNC_MODE_STREAM,
    TransferStats, compute_delta_plan, read_chunk_from_open_file,
};
use nsh_transfer::stream_io::{
    AdaptiveZstdCompressor, BULK_BLOCK_HEADER_LEN, BULK_DELTA_CHUNK_HEADER_LEN, BitSet,
    Blake3BlockTree, BlockDecompressor, BulkBlockHeader, BulkDeltaChunkHeader, CODEC_RAW,
    CODEC_ZSTD, DeltaReceiver, MAX_STREAM_BLOCK_SIZE, STREAM_BLOCK_SIZE, StreamReceiver,
    compute_manifest_fast, compute_quick_sig, decode_bulk_block_header,
    decode_bulk_delta_chunk_header, encode_bulk_block_header, encode_bulk_delta_chunk_header,
    expected_block_len, has_delta_partial, hash_blocks_parallel, read_exact_at,
    stream_staging_paths, write_all_at,
};
use nsh_transport::{AcceptedBulkStream, BulkStreamHeader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::debug;

use crate::rpc_wire::ClientSessionMux;
use crate::server::{SessionTransport, SharedServerState};

const BULK_STRIPE_COUNT_LARGE: u16 = 4;
const BULK_STREAM_MIN_MULTI_BYTES: u64 = 4 * 1024 * 1024;
const BULK_DELTA_MIN_MULTI_CHUNKS: usize = 16;
const BULK_DELTA_MIN_SINGLE_CHUNKS: usize = 4;
const STRIPE_PIPELINE_DEPTH: usize = 8;
const BULK_STREAM_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);

const BULK_FLAG_STREAM: u16 = 0;
const BULK_FLAG_DELTA: u16 = 1;

const MAX_BULK_STREAM_PAYLOAD: usize = MAX_STREAM_BLOCK_SIZE as usize + 65_536;
const MAX_BULK_DELTA_PAYLOAD: usize = (64 * 1024 * 1024) + 65_536;

/// Magic header for `.nsh-part-*.meta` sidecar files (mirrors `nsh_transfer::stream_io`).
const STREAM_META_MAGIC: &[u8; 8] = b"NSHPART1";

// ============================================================================
// Shared Helpers
// ============================================================================

fn random_bulk_credentials() -> Result<(u64, [u8; 16])> {
    let mut raw = [0u8; 24];
    aws_lc_rs::rand::fill(&mut raw)
        .map_err(|_| anyhow!("CSPRNG failed generating bulk transfer credentials"))?;
    let transfer_id = u64::from_be_bytes(raw[0..8].try_into().expect("8 bytes"));
    let mut token = [0u8; 16];
    token.copy_from_slice(&raw[8..24]);
    Ok((transfer_id, token))
}

fn validate_stream_block_size(block_size: u32) -> Result<()> {
    let min_bs = blake3::CHUNK_LEN as u32;
    if block_size < min_bs
        || block_size > MAX_STREAM_BLOCK_SIZE
        || !block_size.is_power_of_two()
        || !block_size.is_multiple_of(min_bs)
    {
        bail!("invalid stream block_size {block_size}");
    }
    Ok(())
}

fn choose_stream_stripe_count(
    use_quic_bulk: bool,
    file_size: u64,
    block_size: u32,
    missing_count: usize,
) -> u16 {
    if !use_quic_bulk || file_size == 0 || missing_count == 0 {
        return 0;
    }
    let missing_bytes = (missing_count as u64)
        .saturating_mul(u64::from(block_size))
        .min(file_size);
    if missing_bytes >= BULK_STREAM_MIN_MULTI_BYTES && missing_count >= BULK_STRIPE_COUNT_LARGE as usize
    {
        BULK_STRIPE_COUNT_LARGE
    } else {
        1
    }
}

fn choose_delta_stripe_count(use_quic_bulk: bool, max_stripes: u16, missing_count: usize) -> u16 {
    if !use_quic_bulk || max_stripes == 0 || missing_count == 0 {
        return 0;
    }
    if missing_count >= BULK_DELTA_MIN_MULTI_CHUNKS {
        max_stripes.min(missing_count as u16)
    } else if missing_count >= BULK_DELTA_MIN_SINGLE_CHUNKS {
        1
    } else {
        0
    }
}

fn partition_contiguous(items: &[u32], stripe_count: u16) -> Vec<Vec<u32>> {
    let k = usize::from(stripe_count);
    if k == 0 {
        return Vec::new();
    }
    let n = items.len();
    let mut parts = Vec::with_capacity(k);
    for s in 0..k {
        let start = s * n / k;
        let end = (s + 1) * n / k;
        parts.push(items[start..end].to_vec());
    }
    parts
}

fn read_magic_header(file: &File, file_size: u64) -> Vec<u8> {
    let len = (file_size as usize).min(64);
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; len];
    if read_exact_at(file, &mut buf, 0).is_ok() {
        buf
    } else {
        Vec::new()
    }
}

/// Inspect a local `.nsh-part-<name>.meta` + `.tmp` pair so a downloading client can advertise
/// its partial stream resume state in `HelloV2` with zero extra round-trips.
fn read_local_stream_meta(dst_path: &Path) -> Option<(u64, u32, [u8; 32], Vec<u8>)> {
    let (tmp_path, meta_path) = stream_staging_paths(dst_path);
    let tmp_meta = fs::metadata(&tmp_path).ok()?;
    let raw = fs::read(&meta_path).ok()?;
    const HEADER_LEN: usize = 8 + 8 + 4 + 32 + 4;
    if raw.len() < HEADER_LEN || &raw[0..8] != STREAM_META_MAGIC {
        return None;
    }
    let file_size = u64::from_be_bytes(raw[8..16].try_into().ok()?);
    let block_size = u32::from_be_bytes(raw[16..20].try_into().ok()?);
    if tmp_meta.len() != file_size || validate_stream_block_size(block_size).is_err() {
        return None;
    }
    let mut quick_sig = [0u8; 32];
    quick_sig.copy_from_slice(&raw[20..52]);
    let bitmap_len = u32::from_be_bytes(raw[52..56].try_into().ok()?) as usize;
    if raw.len() != HEADER_LEN + bitmap_len {
        return None;
    }
    let num_blocks = if file_size == 0 {
        0
    } else {
        usize::try_from(file_size.div_ceil(u64::from(block_size))).ok()?
    };
    let bitset = BitSet::from_bytes(raw[HEADER_LEN..].to_vec(), num_blocks).ok()?;
    Some((file_size, block_size, quick_sig, bitset.as_bytes().to_vec()))
}

fn should_fallback_to_v1(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("expected filesync hello")
        || msg.contains("wire decode")
        || msg.contains("unknown filesyncmessage tag")
        || msg.contains("unknown tag")
        || msg.contains("decode filesyncmessage")
        || msg.contains("unsupported protocol")
}

async fn recv_filesync_msg(rx: &mut mpsc::Receiver<Frame>) -> Result<FileSyncMessage> {
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::FileSyncMsg { payload, .. } => {
                return FileSyncMessage::decode(&payload).context("decode FileSyncMessage");
            }
            Frame::ChannelClose {
                exit_code, reason, ..
            } => {
                bail!("FileSync channel closed (code={exit_code:?}): {reason}");
            }
            Frame::ErrorFrame { code, message } => {
                bail!("FileSync remote error ({code}): {message}");
            }
            _ => {}
        }
    }
    bail!("FileSync channel ended unexpectedly")
}

fn compute_savings_pct(total_bytes: u64, bytes_transferred: u64) -> f64 {
    if total_bytes == 0 {
        100.0
    } else {
        ((1.0 - (bytes_transferred as f64 / total_bytes as f64)) * 100.0).clamp(0.0, 100.0)
    }
}

fn build_missing_and_skipped_blocks(
    file_size: u64,
    block_size: u32,
    have_bitmap: &[u8],
) -> Result<(Vec<u32>, Vec<u32>)> {
    let num_blocks = if file_size == 0 {
        0
    } else {
        usize::try_from(file_size.div_ceil(u64::from(block_size)))
            .map_err(|_| anyhow!("block count overflow"))?
    };
    let bitset = if have_bitmap.is_empty() {
        BitSet::new(num_blocks)
    } else {
        BitSet::from_bytes(have_bitmap.to_vec(), num_blocks)?
    };
    let mut missing = Vec::with_capacity(num_blocks);
    let mut skipped = Vec::new();
    for i in 0..num_blocks as u32 {
        if bitset.is_set(i as usize) {
            skipped.push(i);
        } else {
            missing.push(i);
        }
    }
    Ok((missing, skipped))
}

fn flush_stream_receiver_meta(receiver: &Arc<StdMutex<Option<StreamReceiver>>>) {
    if let Ok(guard) = receiver.lock()
        && let Some(r) = guard.as_ref()
    {
        let _ = r.flush_meta();
    }
}

fn flush_delta_receiver_meta(receiver: &Arc<StdMutex<Option<DeltaReceiver>>>) {
    if let Ok(guard) = receiver.lock()
        && let Some(r) = guard.as_ref()
    {
        let _ = r.flush_meta();
    }
}

/// Keeps server-side dedicated bulk QUIC connections alive in the background until the peer
/// closes them (or a short safety timeout elapses), preventing premature `CONNECTION_CLOSE`
/// frames from racing ahead of final FIN packets on unidirectional completion paths.
fn keep_bulk_handles_until_peer_closes(handles: Vec<AcceptedBulkStream>) {
    if handles.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut join_set = JoinSet::new();
        for h in handles {
            if let Some(conn) = h.dedicated_connection().cloned() {
                join_set.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
                    drop(h);
                });
            }
        }
        while join_set.join_next().await.is_some() {}
    });
}

// ============================================================================
// 2-Stage Overlapped QUIC Bulk Stripe Workers (Stream Mode)
// ============================================================================

/// Sends a contiguous slice of fixed-size blocks over one dedicated raw QUIC bulk stream.
///
/// Stage 1 (`spawn_blocking`): `pread` -> BLAKE3 block CV -> adaptive Zstd -> slab-backed `Bytes`.
/// Stage 2 (async): zero-copy `send.write_chunk(bytes)` -> sentinel -> `send.finish()`.
/// Returns `stream` so the caller can keep dedicated bulk QUIC connections alive until `Complete`.
async fn send_stream_blocks_bulk_stripe(
    mut stream: AcceptedBulkStream,
    src_file: Arc<File>,
    file_size: u64,
    block_size: u32,
    block_indices: Vec<u32>,
    use_zstd: bool,
    magic_hint: Vec<u8>,
) -> Result<(Vec<(u32, [u8; 32])>, u64, AcceptedBulkStream)> {
    let (tx, mut rx) = mpsc::channel::<(u32, [u8; 32], u64, Bytes)>(STRIPE_PIPELINE_DEPTH);
    let expected_len = block_indices.len();

    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut comp = if use_zstd {
            let mut c = AdaptiveZstdCompressor::with_default_config()?;
            if !magic_hint.is_empty() {
                c.hint_magic_header(&magic_hint);
            }
            Some(c)
        } else {
            None
        };
        let mut raw_buf = vec![0u8; block_size as usize];
        let mut comp_buf = Vec::new();
        let unit_cap = BULK_BLOCK_HEADER_LEN + block_size as usize;
        let slab_blocks = block_indices.len().clamp(1, STRIPE_PIPELINE_DEPTH);
        let slab_cap = slab_blocks * unit_cap;
        let mut wire_slab = BytesMut::with_capacity(slab_cap);

        for block_index in block_indices {
            let raw_len = expected_block_len(file_size, block_size, block_index)
                .ok_or_else(|| anyhow!("block_index {block_index} out of bounds"))?;
            let offset = u64::from(block_index) * u64::from(block_size);
            let raw_slice = &mut raw_buf[..raw_len as usize];
            read_exact_at(&src_file, raw_slice, offset)
                .with_context(|| format!("read block {block_index} at offset {offset}"))?;

            let cv = Blake3BlockTree::hash_block(file_size, block_size, block_index, raw_slice);
            let codec = match comp.as_mut() {
                Some(c) => c.compress_adaptive_into(raw_slice, &mut comp_buf),
                None => CODEC_RAW,
            };
            let payload: &[u8] = if codec == CODEC_ZSTD {
                &comp_buf
            } else {
                raw_slice
            };

            let hdr = BulkBlockHeader {
                block_index,
                offset,
                raw_len,
                codec,
                payload_len: payload.len() as u32,
            };
            let hdr_bytes = encode_bulk_block_header(&hdr);
            let frame_len = BULK_BLOCK_HEADER_LEN + payload.len();
            if wire_slab.capacity() < frame_len {
                wire_slab.reserve(slab_cap.max(frame_len));
            }
            wire_slab.put_slice(&hdr_bytes);
            wire_slab.put_slice(payload);
            let packet = wire_slab.split().freeze();

            if tx
                .blocking_send((block_index, cv, payload.len() as u64, packet))
                .is_err()
            {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut cvs = Vec::with_capacity(expected_len);
    let mut wire_bytes: u64 = 0;

    let write_res: Result<()> = async {
        while let Some((block_index, cv, wire_len, packet)) = rx.recv().await {
            stream
                .send
                .write_chunk(packet)
                .await
                .map_err(|e| anyhow!("bulk stream write error: {e}"))?;
            cvs.push((block_index, cv));
            wire_bytes = wire_bytes.saturating_add(wire_len);
        }
        let sentinel = encode_bulk_block_header(&BulkBlockHeader::sentinel());
        stream
            .send
            .write_chunk(Bytes::copy_from_slice(&sentinel))
            .await
            .map_err(|e| anyhow!("bulk stream sentinel write error: {e}"))?;
        stream
            .send
            .finish()
            .map_err(|e| anyhow!("bulk stream finish error: {e}"))?;
        Ok(())
    }
    .await;

    drop(rx);
    let prod_res = producer
        .await
        .map_err(|e| anyhow!("bulk stream sender worker panicked: {e}"))?;

    write_res?;
    prod_res?;
    Ok((cvs, wire_bytes, stream))
}

/// Receives fixed-size blocks from one dedicated raw QUIC bulk stream until the sentinel header.
///
/// Uses a bounded buffer-recycling pool (`STRIPE_PIPELINE_DEPTH + 1` pre-allocated `Vec<u8>`s)
/// to eliminate per-block 1 MiB `mmap`/`munmap` and page-fault churn.
/// Stage 1 (async): reads 21-byte `BulkBlockHeader` + `payload_len` bytes into a recycled buffer.
/// Stage 2 (`spawn_blocking`): adaptive decompress -> BLAKE3 block CV -> lock-free `pwrite` ->
/// brief mutex lock to record CV & bitmap bit -> returns buffer to pool.
async fn recv_stream_blocks_bulk_stripe(
    mut stream: AcceptedBulkStream,
    staging_file: Arc<File>,
    receiver: Arc<StdMutex<Option<StreamReceiver>>>,
    file_size: u64,
    block_size: u32,
) -> Result<AcceptedBulkStream> {
    let max_blocks_in_file = if file_size == 0 {
        1
    } else {
        usize::try_from(file_size.div_ceil(u64::from(block_size)))
            .unwrap_or(STRIPE_PIPELINE_DEPTH + 1)
    };
    let pool_size = (STRIPE_PIPELINE_DEPTH + 1).min(max_blocks_in_file.max(1));
    let (tx, mut rx) = mpsc::channel::<(BulkBlockHeader, Vec<u8>)>(STRIPE_PIPELINE_DEPTH);
    let (recycle_tx, mut recycle_rx) = mpsc::channel::<Vec<u8>>(pool_size);
    for _ in 0..pool_size {
        let _ = recycle_tx.try_send(Vec::with_capacity(block_size as usize));
    }

    let max_payload = (block_size as usize + 65_536).min(MAX_BULK_STREAM_PAYLOAD);

    let consumer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut decomp = BlockDecompressor::new()?;
        let mut decomp_buf = Vec::new();

        while let Some((hdr, payload)) = rx.blocking_recv() {
            let raw_slice: &[u8] = if hdr.codec == CODEC_RAW {
                if payload.len() != hdr.raw_len as usize {
                    bail!(
                        "bulk raw block {} length mismatch: expected {}, got {}",
                        hdr.block_index,
                        hdr.raw_len,
                        payload.len()
                    );
                }
                &payload
            } else {
                decomp.decompress_into(
                    hdr.codec,
                    &payload,
                    hdr.raw_len as usize,
                    block_size as usize,
                    &mut decomp_buf,
                )?;
                &decomp_buf
            };

            let cv = Blake3BlockTree::hash_block(file_size, block_size, hdr.block_index, raw_slice);
            write_all_at(&staging_file, raw_slice, hdr.offset)
                .with_context(|| format!("pwrite block {} at offset {}", hdr.block_index, hdr.offset))?;

            {
                let mut guard = receiver
                    .lock()
                    .map_err(|_| anyhow!("StreamReceiver mutex poisoned"))?;
                let r = guard
                    .as_mut()
                    .ok_or_else(|| anyhow!("StreamReceiver already finalized"))?;
                r.record_prewritten_block(hdr.block_index, cv, hdr.payload_len as u64)?;
            }

            // Return buffer to the async reader for zero-page-fault reuse.
            let _ = recycle_tx.try_send(payload);
        }
        Ok(())
    });

    let read_res: Result<()> = async {
        let mut hdr_buf = [0u8; BULK_BLOCK_HEADER_LEN];
        loop {
            stream
                .recv
                .read_exact(&mut hdr_buf)
                .await
                .map_err(|e| anyhow!("bulk stream header read error: {e}"))?;
            let hdr = decode_bulk_block_header(&hdr_buf);
            if hdr.is_sentinel() {
                break;
            }

            let expected_len = expected_block_len(file_size, block_size, hdr.block_index)
                .ok_or_else(|| {
                    anyhow!(
                        "bulk block_index {} out of bounds for file_size {file_size}",
                        hdr.block_index
                    )
                })?;
            let expected_offset = u64::from(hdr.block_index) * u64::from(block_size);
            if hdr.offset != expected_offset {
                bail!(
                    "bulk block {} offset mismatch: expected {expected_offset}, got {}",
                    hdr.block_index,
                    hdr.offset
                );
            }
            if hdr.raw_len != expected_len {
                bail!(
                    "bulk block {} raw_len mismatch: expected {expected_len}, got {}",
                    hdr.block_index,
                    hdr.raw_len
                );
            }
            if hdr.codec != CODEC_RAW && hdr.codec != CODEC_ZSTD {
                bail!("bulk block {} unsupported codec {}", hdr.block_index, hdr.codec);
            }
            let payload_len = hdr.payload_len as usize;
            if payload_len > max_payload {
                bail!(
                    "bulk block {} payload_len {payload_len} exceeds limit {max_payload}",
                    hdr.block_index
                );
            }

            let Some(mut payload) = recycle_rx.recv().await else {
                break;
            };
            payload.resize(payload_len, 0);
            stream
                .recv
                .read_exact(&mut payload)
                .await
                .map_err(|e| anyhow!("bulk stream payload read error: {e}"))?;

            if tx.send((hdr, payload)).await.is_err() {
                break;
            }
        }
        Ok(())
    }
    .await;

    drop(tx);
    drop(recycle_rx);
    let cons_res = consumer
        .await
        .map_err(|e| anyhow!("bulk stream receiver worker panicked: {e}"))?;

    read_res?;
    cons_res?;
    Ok(stream)
}

// ============================================================================
// 2-Stage Overlapped QUIC Bulk Stripe Workers (Delta Mode)
// ============================================================================

async fn send_delta_chunks_bulk_stripe(
    mut stream: AcceptedBulkStream,
    src_file: Arc<File>,
    manifest: Arc<FileManifest>,
    chunk_indices: Vec<u32>,
    use_zstd: bool,
    magic_hint: Vec<u8>,
) -> Result<(u64, AcceptedBulkStream)> {
    let (tx, mut rx) = mpsc::channel::<(u64, Bytes)>(STRIPE_PIPELINE_DEPTH);

    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut comp = if use_zstd {
            let mut c = AdaptiveZstdCompressor::with_default_config()?;
            if !magic_hint.is_empty() {
                c.hint_magic_header(&magic_hint);
            }
            Some(c)
        } else {
            None
        };
        let mut comp_buf = Vec::new();

        for idx in chunk_indices {
            let meta = manifest
                .chunks
                .get(idx as usize)
                .ok_or_else(|| anyhow!("delta chunk index {idx} out of bounds"))?;
            let raw = read_chunk_from_open_file(&src_file, meta, false)
                .with_context(|| format!("read delta chunk {idx}"))?;
            let codec = match comp.as_mut() {
                Some(c) => c.compress_adaptive_into(&raw, &mut comp_buf),
                None => CODEC_RAW,
            };
            let payload: &[u8] = if codec == CODEC_ZSTD {
                &comp_buf
            } else {
                &raw
            };
            let hdr = BulkDeltaChunkHeader {
                index: meta.index,
                offset: meta.offset,
                raw_len: meta.length,
                codec,
                hash: meta.hash,
                payload_len: payload.len() as u32,
            };
            let hdr_bytes = encode_bulk_delta_chunk_header(&hdr);
            let mut wire = BytesMut::with_capacity(BULK_DELTA_CHUNK_HEADER_LEN + payload.len());
            wire.put_slice(&hdr_bytes);
            wire.put_slice(payload);

            if tx.blocking_send((payload.len() as u64, wire.freeze())).is_err() {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut wire_bytes: u64 = 0;
    let write_res: Result<()> = async {
        while let Some((wire_len, packet)) = rx.recv().await {
            stream
                .send
                .write_chunk(packet)
                .await
                .map_err(|e| anyhow!("bulk delta write error: {e}"))?;
            wire_bytes = wire_bytes.saturating_add(wire_len);
        }
        let sentinel = encode_bulk_delta_chunk_header(&BulkDeltaChunkHeader::sentinel());
        stream
            .send
            .write_chunk(Bytes::copy_from_slice(&sentinel))
            .await
            .map_err(|e| anyhow!("bulk delta sentinel write error: {e}"))?;
        stream
            .send
            .finish()
            .map_err(|e| anyhow!("bulk delta finish error: {e}"))?;
        Ok(())
    }
    .await;

    drop(rx);
    let prod_res = producer
        .await
        .map_err(|e| anyhow!("bulk delta sender worker panicked: {e}"))?;

    write_res?;
    prod_res?;
    Ok((wire_bytes, stream))
}

async fn recv_delta_chunks_bulk_stripe(
    mut stream: AcceptedBulkStream,
    staging_file: Arc<File>,
    manifest: Arc<FileManifest>,
    receiver: Arc<StdMutex<Option<DeltaReceiver>>>,
) -> Result<(u32, AcceptedBulkStream)> {
    let pool_size = STRIPE_PIPELINE_DEPTH + 1;
    let init_cap = manifest
        .chunks
        .iter()
        .map(|c| c.length as usize)
        .max()
        .unwrap_or(256 * 1024)
        .clamp(64 * 1024, 1024 * 1024);
    let (tx, mut rx) = mpsc::channel::<(BulkDeltaChunkHeader, Vec<u8>)>(STRIPE_PIPELINE_DEPTH);
    let (recycle_tx, mut recycle_rx) = mpsc::channel::<Vec<u8>>(pool_size);
    for _ in 0..pool_size {
        let _ = recycle_tx.try_send(Vec::with_capacity(init_cap));
    }
    let manifest_for_worker = Arc::clone(&manifest);

    let consumer = tokio::task::spawn_blocking(move || -> Result<u32> {
        let mut decomp = BlockDecompressor::new()?;
        let mut decomp_buf = Vec::new();
        let mut count: u32 = 0;

        while let Some((hdr, payload)) = rx.blocking_recv() {
            let meta = manifest_for_worker
                .chunks
                .get(hdr.index as usize)
                .ok_or_else(|| anyhow!("bulk delta chunk {} out of bounds", hdr.index))?;
            let raw_slice: &[u8] = if hdr.codec == CODEC_RAW {
                if payload.len() != hdr.raw_len as usize {
                    bail!(
                        "bulk delta raw chunk {} length mismatch: expected {}, got {}",
                        hdr.index,
                        hdr.raw_len,
                        payload.len()
                    );
                }
                &payload
            } else {
                decomp.decompress_into(
                    hdr.codec,
                    &payload,
                    hdr.raw_len as usize,
                    meta.length as usize,
                    &mut decomp_buf,
                )?;
                &decomp_buf
            };

            let actual_hash = *blake3::hash(raw_slice).as_bytes();
            if actual_hash != hdr.hash {
                bail!(
                    "bulk delta chunk {} BLAKE3 mismatch: expected {}, got {}",
                    hdr.index,
                    hex::encode(hdr.hash),
                    hex::encode(actual_hash)
                );
            }

            write_all_at(&staging_file, raw_slice, hdr.offset)
                .with_context(|| format!("pwrite delta chunk {} at {}", hdr.index, hdr.offset))?;

            {
                let mut guard = receiver
                    .lock()
                    .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
                let r = guard
                    .as_mut()
                    .ok_or_else(|| anyhow!("DeltaReceiver already finalized"))?;
                r.record_prewritten_chunk(hdr.index, hdr.payload_len as u64)?;
            }
            count = count.saturating_add(1);

            if payload.capacity() > MAX_STREAM_BLOCK_SIZE as usize {
                let _ = recycle_tx.try_send(Vec::with_capacity(init_cap));
            } else {
                let _ = recycle_tx.try_send(payload);
            }
        }
        Ok(count)
    });

    let read_res: Result<()> = async {
        let mut hdr_buf = [0u8; BULK_DELTA_CHUNK_HEADER_LEN];
        loop {
            stream
                .recv
                .read_exact(&mut hdr_buf)
                .await
                .map_err(|e| anyhow!("bulk delta header read error: {e}"))?;
            let hdr = decode_bulk_delta_chunk_header(&hdr_buf);
            if hdr.is_sentinel() {
                break;
            }
            let meta = manifest
                .chunks
                .get(hdr.index as usize)
                .ok_or_else(|| anyhow!("bulk delta chunk index {} out of bounds", hdr.index))?;
            if hdr.offset != meta.offset || hdr.raw_len != meta.length || hdr.hash != meta.hash {
                bail!("bulk delta chunk {} metadata mismatch against manifest", hdr.index);
            }
            if hdr.codec != CODEC_RAW && hdr.codec != CODEC_ZSTD {
                bail!("bulk delta chunk {} unsupported codec {}", hdr.index, hdr.codec);
            }
            let payload_len = hdr.payload_len as usize;
            if payload_len > MAX_BULK_DELTA_PAYLOAD {
                bail!("bulk delta chunk {} payload_len {payload_len} exceeds limit", hdr.index);
            }

            let Some(mut payload) = recycle_rx.recv().await else {
                break;
            };
            payload.resize(payload_len, 0);
            stream
                .recv
                .read_exact(&mut payload)
                .await
                .map_err(|e| anyhow!("bulk delta payload read error: {e}"))?;

            if tx.send((hdr, payload)).await.is_err() {
                break;
            }
        }
        Ok(())
    }
    .await;

    drop(tx);
    drop(recycle_rx);
    let cons_res = consumer
        .await
        .map_err(|e| anyhow!("bulk delta receiver worker panicked: {e}"))?;

    read_res?;
    let count = cons_res?;
    Ok((count, stream))
}

// ============================================================================
// Multi-Stripe Bulk Coordinator Helpers
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn send_stream_blocks_all_stripes_client(
    mux: &Arc<ClientSessionMux>,
    transfer_id: u64,
    stream_token: [u8; 16],
    stripe_count: u16,
    src_file: Arc<File>,
    file_size: u64,
    block_size: u32,
    missing_blocks: &[u32],
    skipped_blocks: Vec<u32>,
    use_zstd: bool,
) -> Result<([u8; 32], u64, Vec<AcceptedBulkStream>)> {
    let magic_hint = read_magic_header(&src_file, file_size);
    let slices = partition_contiguous(missing_blocks, stripe_count);

    // Hash any already-resumed blocks in parallel while stripes stream over QUIC.
    let skipped_task = if !skipped_blocks.is_empty() {
        let f = Arc::clone(&src_file);
        Some(tokio::task::spawn_blocking(move || {
            hash_blocks_parallel(&f, file_size, block_size, &skipped_blocks)
        }))
    } else {
        None
    };

    // Spawn all stripes concurrently so stripe 0 starts pushing on the warm primary QUIC carrier
    // at t = 0 while stripes 1..N-1 perform parallel QUIC handshakes in 1 RTT!
    let mut join_set = JoinSet::new();
    for (stripe_idx, slice) in slices.into_iter().enumerate() {
        let hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx: stripe_idx as u16,
            flags: BULK_FLAG_STREAM,
            stream_token,
        };
        let mux_c = Arc::clone(mux);
        let f = Arc::clone(&src_file);
        let hint = magic_hint.clone();
        join_set.spawn(async move {
            let stream = mux_c.open_parallel_bulk_stream(&hdr).await?;
            send_stream_blocks_bulk_stripe(stream, f, file_size, block_size, slice, use_zstd, hint)
                .await
        });
    }

    let mut tree = Blake3BlockTree::new(file_size, block_size)?;
    let mut total_wire_bytes: u64 = 0;
    let mut bulk_handles = Vec::with_capacity(usize::from(stripe_count));

    while let Some(res) = join_set.join_next().await {
        let (cvs, wire, handle) =
            res.map_err(|e| anyhow!("upload bulk stripe panicked: {e}"))??;
        bulk_handles.push(handle);
        total_wire_bytes = total_wire_bytes.saturating_add(wire);
        for (idx, cv) in cvs {
            tree.set_block_cv(idx, cv)?;
        }
    }

    if let Some(handle) = skipped_task {
        let skipped_cvs = handle
            .await
            .map_err(|e| anyhow!("skipped-block hash worker panicked: {e}"))??;
        for (idx, cv) in skipped_cvs {
            tree.set_block_cv(idx, cv)?;
        }
    }

    let total_hash = tree.finalize()?;
    Ok((total_hash, total_wire_bytes, bulk_handles))
}

async fn accept_and_recv_stream_stripes_server(
    mut bulk_rx: mpsc::Receiver<AcceptedBulkStream>,
    stripe_count: u16,
    staging_file: Arc<File>,
    receiver: Arc<StdMutex<Option<StreamReceiver>>>,
    file_size: u64,
    block_size: u32,
) -> Result<()> {
    let mut seen = vec![false; usize::from(stripe_count)];
    let mut join_set = JoinSet::new();

    for _ in 0..stripe_count {
        let stream = tokio::time::timeout(BULK_STREAM_ACCEPT_TIMEOUT, bulk_rx.recv())
            .await
            .map_err(|_| anyhow!("timed out waiting for client QUIC bulk upload stripe"))?
            .ok_or_else(|| anyhow!("QUIC bulk stream acceptor closed before all stripes arrived"))?;
        let s_idx = usize::from(stream.header.stripe_idx);
        if s_idx >= usize::from(stripe_count) || seen[s_idx] {
            bail!("invalid or duplicate bulk stripe_idx {}", stream.header.stripe_idx);
        }
        seen[s_idx] = true;
        let sf = Arc::clone(&staging_file);
        let rx_ref = Arc::clone(&receiver);
        join_set.spawn(async move {
            recv_stream_blocks_bulk_stripe(stream, sf, rx_ref, file_size, block_size).await
        });
    }

    let mut _handles = Vec::with_capacity(usize::from(stripe_count));
    while let Some(res) = join_set.join_next().await {
        let handle = res.map_err(|e| anyhow!("server bulk upload stripe panicked: {e}"))??;
        _handles.push(handle);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_and_send_stream_stripes_server(
    mut bulk_rx: mpsc::Receiver<AcceptedBulkStream>,
    stripe_count: u16,
    src_file: Arc<File>,
    file_size: u64,
    block_size: u32,
    missing_blocks: &[u32],
    skipped_blocks: Vec<u32>,
    use_zstd: bool,
) -> Result<([u8; 32], u64, Vec<AcceptedBulkStream>)> {
    let magic_hint = read_magic_header(&src_file, file_size);
    let mut slices: Vec<Option<Vec<u32>>> = partition_contiguous(missing_blocks, stripe_count)
        .into_iter()
        .map(Some)
        .collect();

    let skipped_task = if !skipped_blocks.is_empty() {
        let f = Arc::clone(&src_file);
        Some(tokio::task::spawn_blocking(move || {
            hash_blocks_parallel(&f, file_size, block_size, &skipped_blocks)
        }))
    } else {
        None
    };

    let mut join_set = JoinSet::new();
    for _ in 0..stripe_count {
        let stream = tokio::time::timeout(BULK_STREAM_ACCEPT_TIMEOUT, bulk_rx.recv())
            .await
            .map_err(|_| anyhow!("timed out waiting for client QUIC bulk download stripe"))?
            .ok_or_else(|| anyhow!("QUIC bulk stream acceptor closed before all stripes arrived"))?;
        let s_idx = usize::from(stream.header.stripe_idx);
        let slice = slices
            .get_mut(s_idx)
            .and_then(Option::take)
            .ok_or_else(|| anyhow!("invalid or duplicate bulk stripe_idx {}", stream.header.stripe_idx))?;
        let f = Arc::clone(&src_file);
        let hint = magic_hint.clone();
        join_set.spawn(async move {
            send_stream_blocks_bulk_stripe(stream, f, file_size, block_size, slice, use_zstd, hint)
                .await
        });
    }

    let mut tree = Blake3BlockTree::new(file_size, block_size)?;
    let mut total_wire_bytes: u64 = 0;
    let mut bulk_handles = Vec::with_capacity(usize::from(stripe_count));

    while let Some(res) = join_set.join_next().await {
        let (cvs, wire, handle) =
            res.map_err(|e| anyhow!("server bulk download stripe panicked: {e}"))??;
        bulk_handles.push(handle);
        total_wire_bytes = total_wire_bytes.saturating_add(wire);
        for (idx, cv) in cvs {
            tree.set_block_cv(idx, cv)?;
        }
    }

    if let Some(handle) = skipped_task {
        let skipped_cvs = handle
            .await
            .map_err(|e| anyhow!("skipped-block hash worker panicked: {e}"))??;
        for (idx, cv) in skipped_cvs {
            tree.set_block_cv(idx, cv)?;
        }
    }

    let total_hash = tree.finalize()?;
    Ok((total_hash, total_wire_bytes, bulk_handles))
}

#[allow(clippy::too_many_arguments)]
async fn open_and_recv_stream_stripes_client(
    mux: &Arc<ClientSessionMux>,
    transfer_id: u64,
    stream_token: [u8; 16],
    stripe_count: u16,
    staging_file: Arc<File>,
    receiver: Arc<StdMutex<Option<StreamReceiver>>>,
    file_size: u64,
    block_size: u32,
) -> Result<Vec<AcceptedBulkStream>> {
    // Open all parallel bulk stripes concurrently (stripe 0 on warm primary carrier at t = 0,
    // stripes 1..N-1 on dedicated parallel QUIC connections in 1 RTT).
    let mut join_set = JoinSet::new();
    for stripe_idx in 0..stripe_count {
        let hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx,
            flags: BULK_FLAG_STREAM,
            stream_token,
        };
        let mux_c = Arc::clone(mux);
        let sf = Arc::clone(&staging_file);
        let rx_ref = Arc::clone(&receiver);
        join_set.spawn(async move {
            let mut stream = mux_c.open_parallel_bulk_stream(&hdr).await?;
            // Client sends only the 29-byte header on download bulk streams; clean half-close send side.
            let _ = stream.send.finish();
            recv_stream_blocks_bulk_stripe(stream, sf, rx_ref, file_size, block_size).await
        });
    }

    let mut bulk_handles = Vec::with_capacity(usize::from(stripe_count));
    while let Some(res) = join_set.join_next().await {
        let handle = res.map_err(|e| anyhow!("client bulk download stripe panicked: {e}"))??;
        bulk_handles.push(handle);
    }
    Ok(bulk_handles)
}

// ============================================================================
// Pipelined L5.5 Fallback Helpers (H2/TCP & `--stdio`)
// ============================================================================

/// Produces `StreamBlock` wire payloads in `spawn_blocking` and feeds them through a bounded
/// channel to an async frame sender callback (calling `send_frame_pipelined`).
async fn send_stream_blocks_pipelined<F, Fut>(
    src_file: Arc<File>,
    file_size: u64,
    block_size: u32,
    missing_blocks: Vec<u32>,
    skipped_blocks: Vec<u32>,
    use_zstd: bool,
    mut send_payload: F,
) -> Result<([u8; 32], u64)>
where
    F: FnMut(Bytes) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let magic_hint = read_magic_header(&src_file, file_size);
    let (tx, mut rx) = mpsc::channel::<(u32, [u8; 32], u64, Bytes)>(STRIPE_PIPELINE_DEPTH);
    let expected_len = missing_blocks.len();

    let skipped_task = if !skipped_blocks.is_empty() {
        let f = Arc::clone(&src_file);
        Some(tokio::task::spawn_blocking(move || {
            hash_blocks_parallel(&f, file_size, block_size, &skipped_blocks)
        }))
    } else {
        None
    };

    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut comp = if use_zstd {
            let mut c = AdaptiveZstdCompressor::with_default_config()?;
            if !magic_hint.is_empty() {
                c.hint_magic_header(&magic_hint);
            }
            Some(c)
        } else {
            None
        };
        let mut raw_buf = vec![0u8; block_size as usize];
        let mut comp_buf = Vec::new();

        for block_index in missing_blocks {
            let raw_len = expected_block_len(file_size, block_size, block_index)
                .ok_or_else(|| anyhow!("block_index {block_index} out of bounds"))?;
            let offset = u64::from(block_index) * u64::from(block_size);
            let raw_slice = &mut raw_buf[..raw_len as usize];
            read_exact_at(&src_file, raw_slice, offset)?;
            let cv = Blake3BlockTree::hash_block(file_size, block_size, block_index, raw_slice);
            let codec = match comp.as_mut() {
                Some(c) => c.compress_adaptive_into(raw_slice, &mut comp_buf),
                None => CODEC_RAW,
            };
            let payload_bytes = if codec == CODEC_ZSTD {
                Bytes::copy_from_slice(&comp_buf)
            } else {
                Bytes::copy_from_slice(raw_slice)
            };
            let wire_len = payload_bytes.len() as u64;
            let encoded = FileSyncMessage::StreamBlock {
                block_index,
                offset,
                raw_len,
                codec,
                payload: payload_bytes,
            }
            .encode();

            if tx.blocking_send((block_index, cv, wire_len, encoded)).is_err() {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut tree = Blake3BlockTree::new(file_size, block_size)?;
    let mut cvs = Vec::with_capacity(expected_len);
    let mut total_wire_bytes: u64 = 0;

    let send_res: Result<()> = async {
        while let Some((block_index, cv, wire_len, encoded)) = rx.recv().await {
            send_payload(encoded).await?;
            cvs.push((block_index, cv));
            total_wire_bytes = total_wire_bytes.saturating_add(wire_len);
        }
        Ok(())
    }
    .await;

    drop(rx);
    let prod_res = producer
        .await
        .map_err(|e| anyhow!("pipelined stream producer panicked: {e}"))?;

    send_res?;
    prod_res?;

    for (idx, cv) in cvs {
        tree.set_block_cv(idx, cv)?;
    }
    if let Some(handle) = skipped_task {
        let skipped_cvs = handle
            .await
            .map_err(|e| anyhow!("skipped-block hash worker panicked: {e}"))??;
        for (idx, cv) in skipped_cvs {
            tree.set_block_cv(idx, cv)?;
        }
    }

    Ok((tree.finalize()?, total_wire_bytes))
}

struct StreamEndInfo {
    total_hash: [u8; 32],
    total_bytes: u64,
}

async fn recv_stream_end(rx: &mut mpsc::Receiver<Frame>) -> Result<StreamEndInfo> {
    match recv_filesync_msg(rx).await? {
        FileSyncMessage::StreamEnd {
            total_hash,
            total_bytes,
            ..
        } => Ok(StreamEndInfo {
            total_hash,
            total_bytes,
        }),
        other => bail!("expected FileSync StreamEnd, got {other:?}"),
    }
}

/// Receives pipelined `StreamBlock` frames until `StreamEnd`, running decompression, BLAKE3
/// hashing, and `pwrite` in `spawn_blocking`. Always flushes `.meta` on early error/disconnect.
async fn recv_stream_blocks_pipelined(
    rx: &mut mpsc::Receiver<Frame>,
    receiver: StreamReceiver,
) -> Result<(StreamReceiver, StreamEndInfo)> {
    let (block_tx, mut block_rx) =
        mpsc::channel::<(u32, u64, u32, u8, Bytes)>(STRIPE_PIPELINE_DEPTH);

    let worker = tokio::task::spawn_blocking(move || -> (StreamReceiver, Result<()>) {
        let mut r = receiver;
        while let Some((block_index, offset, raw_len, codec, payload)) = block_rx.blocking_recv() {
            if let Err(err) = r.write_block(block_index, offset, raw_len, codec, &payload) {
                let _ = r.flush_meta();
                return (r, Err(err.into()));
            }
        }
        (r, Ok(()))
    });

    let mut end_info: Option<StreamEndInfo> = None;
    let recv_res: Result<()> = async {
        loop {
            match recv_filesync_msg(rx).await? {
                FileSyncMessage::StreamBlock {
                    block_index,
                    offset,
                    raw_len,
                    codec,
                    payload,
                } => {
                    if block_tx
                        .send((block_index, offset, raw_len, codec, payload))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                FileSyncMessage::StreamEnd {
                    total_hash,
                    total_bytes,
                    ..
                } => {
                    end_info = Some(StreamEndInfo {
                        total_hash,
                        total_bytes,
                    });
                    break;
                }
                other => bail!("expected StreamBlock or StreamEnd, got {other:?}"),
            }
        }
        Ok(())
    }
    .await;

    drop(block_tx);
    let (r, worker_res) = worker
        .await
        .map_err(|e| anyhow!("pipelined stream receiver worker panicked: {e}"))?;

    if recv_res.is_err() || worker_res.is_err() {
        let _ = r.flush_meta();
        recv_res?;
        worker_res?;
    }

    let info = end_info.ok_or_else(|| anyhow!("missing StreamEnd after pipelined blocks"))?;
    Ok((r, info))
}

/// Sends FastCDC delta chunks as pipelined `ChunkV2` frames using ONE shared `Arc<File>`.
async fn send_delta_chunks_pipelined<F, Fut>(
    src_file: Arc<File>,
    manifest: Arc<FileManifest>,
    missing_chunks: Vec<u32>,
    use_zstd: bool,
    mut send_payload: F,
) -> Result<u64>
where
    F: FnMut(Bytes) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let magic_hint = read_magic_header(&src_file, manifest.file_size);
    let (tx, mut rx) = mpsc::channel::<(u64, Bytes)>(STRIPE_PIPELINE_DEPTH);

    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut comp = if use_zstd {
            let mut c = AdaptiveZstdCompressor::with_default_config()?;
            if !magic_hint.is_empty() {
                c.hint_magic_header(&magic_hint);
            }
            Some(c)
        } else {
            None
        };
        let mut comp_buf = Vec::new();

        for idx in missing_chunks {
            let meta = manifest
                .chunks
                .get(idx as usize)
                .ok_or_else(|| anyhow!("delta chunk {idx} out of bounds"))?;
            let raw = read_chunk_from_open_file(&src_file, meta, false)?;
            let codec = match comp.as_mut() {
                Some(c) => c.compress_adaptive_into(&raw, &mut comp_buf),
                None => CODEC_RAW,
            };
            let payload_bytes = if codec == CODEC_ZSTD {
                Bytes::copy_from_slice(&comp_buf)
            } else {
                Bytes::from(raw)
            };
            let wire_len = payload_bytes.len() as u64;
            let encoded = FileSyncMessage::ChunkV2 {
                index: meta.index,
                offset: meta.offset,
                raw_len: meta.length,
                codec,
                hash: meta.hash,
                payload: payload_bytes,
            }
            .encode();
            if tx.blocking_send((wire_len, encoded)).is_err() {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut total_wire_bytes: u64 = 0;
    let send_res: Result<()> = async {
        while let Some((wire_len, encoded)) = rx.recv().await {
            send_payload(encoded).await?;
            total_wire_bytes = total_wire_bytes.saturating_add(wire_len);
        }
        Ok(())
    }
    .await;

    drop(rx);
    let prod_res = producer
        .await
        .map_err(|e| anyhow!("pipelined delta producer panicked: {e}"))?;
    send_res?;
    prod_res?;
    Ok(total_wire_bytes)
}

/// Receives `missing_chunks` via pipelined `ChunkV2` (or legacy `Chunk`) frames into `receiver`
/// in `spawn_blocking` while allowing concurrent `copy_reusable_chunks` on `staging_file`.
async fn recv_delta_chunks_pipelined(
    rx: &mut mpsc::Receiver<Frame>,
    staging_file: Arc<File>,
    manifest: Arc<FileManifest>,
    receiver: Arc<StdMutex<Option<DeltaReceiver>>>,
    missing_chunks: &[u32],
) -> Result<()> {
    let mut remaining: HashSet<u32> = missing_chunks.iter().copied().collect();
    if remaining.is_empty() {
        return Ok(());
    }

    let (chunk_tx, mut chunk_rx) =
        mpsc::channel::<(u32, u64, u32, u8, [u8; 32], Bytes)>(STRIPE_PIPELINE_DEPTH);
    let manifest_w = Arc::clone(&manifest);
    let recv_w = Arc::clone(&receiver);

    let worker = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut decomp = BlockDecompressor::new()?;
        let mut decomp_buf = Vec::new();

        while let Some((index, offset, raw_len, codec, expected_hash, payload)) =
            chunk_rx.blocking_recv()
        {
            let meta = manifest_w
                .chunks
                .get(index as usize)
                .ok_or_else(|| anyhow!("delta chunk {index} out of bounds"))?;
            if meta.offset != offset || meta.length != raw_len || meta.hash != expected_hash {
                bail!("delta chunk {index} metadata mismatch");
            }
            let raw_slice: &[u8] = if codec == CODEC_RAW {
                if payload.len() != raw_len as usize {
                    bail!(
                        "delta raw chunk {index} length mismatch: expected {raw_len}, got {}",
                        payload.len()
                    );
                }
                &payload
            } else {
                decomp.decompress_into(
                    codec,
                    &payload,
                    raw_len as usize,
                    meta.length as usize,
                    &mut decomp_buf,
                )?;
                &decomp_buf
            };

            let actual = *blake3::hash(raw_slice).as_bytes();
            if actual != expected_hash {
                bail!(
                    "delta chunk {index} BLAKE3 mismatch: expected {}, got {}",
                    hex::encode(expected_hash),
                    hex::encode(actual)
                );
            }
            write_all_at(&staging_file, raw_slice, offset)
                .with_context(|| format!("pwrite delta chunk {index} at {offset}"))?;

            let mut guard = recv_w
                .lock()
                .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
            let r = guard
                .as_mut()
                .ok_or_else(|| anyhow!("DeltaReceiver already finalized"))?;
            r.record_prewritten_chunk(index, payload.len() as u64)?;
        }
        Ok(())
    });

    let read_res: Result<()> = async {
        while !remaining.is_empty() {
            match recv_filesync_msg(rx).await? {
                FileSyncMessage::ChunkV2 {
                    index,
                    offset,
                    raw_len,
                    codec,
                    hash,
                    payload,
                } => {
                    remaining.remove(&index);
                    if chunk_tx
                        .send((index, offset, raw_len, codec, hash, payload))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                FileSyncMessage::Chunk(FileSyncChunk {
                    index,
                    offset,
                    hash,
                    data,
                }) => {
                    let raw_len = data.len() as u32;
                    remaining.remove(&index);
                    if chunk_tx
                        .send((index, offset, raw_len, CODEC_RAW, hash, Bytes::from(data)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                other => bail!("expected ChunkV2/Chunk, got {other:?}"),
            }
        }
        Ok(())
    }
    .await;

    drop(chunk_tx);
    let worker_res = worker
        .await
        .map_err(|e| anyhow!("pipelined delta receiver worker panicked: {e}"))?;

    if read_res.is_err() || worker_res.is_err() {
        flush_delta_receiver_meta(&receiver);
        read_res?;
        worker_res?;
    }
    Ok(())
}

type ReusableCopyHandle = tokio::task::JoinHandle<Result<Vec<(u32, u64)>>>;

/// Helper spawning `DeltaReceiver::copy_reusable_chunks` in `spawn_blocking` if there are
/// reusable chunks to copy from `existing_path`.
fn spawn_reusable_copy_if_needed(
    staging_file: Arc<File>,
    existing_path: &Path,
    manifest: Arc<FileManifest>,
    plan: &DeltaPlan,
) -> Option<ReusableCopyHandle> {
    if plan.reusable_chunks.is_empty() || !existing_path.exists() {
        return None;
    }
    let existing_buf = existing_path.to_path_buf();
    let reusable = plan.reusable_chunks.clone();
    let copy_plan = DeltaPlan {
        missing_chunks: Vec::new(),
        reusable_chunks: reusable.clone(),
        already_received_chunks: Vec::new(),
        total_bytes: plan.total_bytes,
        bytes_to_transfer: 0,
    };
    Some(tokio::task::spawn_blocking(move || -> Result<Vec<(u32, u64)>> {
        DeltaReceiver::copy_reusable_chunks(&staging_file, &existing_buf, &manifest, &copy_plan)?;
        Ok(reusable)
    }))
}

// ============================================================================
// Client Entrypoint (`nsh cp` Upload & Download)
// ============================================================================

/// Perform a high-speed upload (`is_upload = true`) or download (`is_upload = false`)
/// using Protocol v2 (zero-scan streaming + adaptive Zstd + parallel QUIC bulk stripes,
/// automatic FastCDC delta sync for existing targets, pipelined H2/stdio fallback) with
/// automatic backwards-compatible fallback to legacy v1 servers.
pub async fn run_file_copy(
    mux: Arc<ClientSessionMux>,
    src: &Path,
    dst: &Path,
    is_upload: bool,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    profile.validate()?;
    if is_upload {
        match run_file_upload_v2(Arc::clone(&mux), src, dst, profile).await {
            Ok(stats) => Ok(stats),
            Err((err, allow_v1_fallback)) if allow_v1_fallback && should_fallback_to_v1(&err) => {
                debug!(error = %err, "remote nshd rejected FileSync v2; falling back to legacy v1 upload");
                run_file_upload_v1(mux, src, dst, profile).await
            }
            Err((err, _)) => Err(err),
        }
    } else {
        match run_file_download_v2(Arc::clone(&mux), src, dst, profile).await {
            Ok(stats) => Ok(stats),
            Err((err, allow_v1_fallback)) if allow_v1_fallback && should_fallback_to_v1(&err) => {
                debug!(error = %err, "remote nshd rejected FileSync v2; falling back to legacy v1 download");
                run_file_download_v1(mux, src, dst, profile).await
            }
            Err((err, _)) => Err(err),
        }
    }
}

async fn run_file_upload_v2(
    mux: Arc<ClientSessionMux>,
    local_src: &Path,
    remote_dst: &Path,
    profile: ChunkProfile,
) -> std::result::Result<TransferStats, (anyhow::Error, bool)> {
    // Open local file once and compute <0.1 ms quick_sig (ZERO upfront full-file scan!).
    let src_path_owned = local_src.to_path_buf();
    let (src_file, file_size, quick_sig) = tokio::task::spawn_blocking(move || -> Result<_> {
        let f = File::open(&src_path_owned)
            .with_context(|| format!("open local source {}", src_path_owned.display()))?;
        let (size, sig) = compute_quick_sig(&f)?;
        Ok((Arc::new(f), size, sig))
    })
    .await
    .map_err(|e| (anyhow!("quick_sig worker panicked: {e}"), false))?
    .map_err(|e| (e, false))?;

    let target = format!("put:{}", remote_dst.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await
        .map_err(|e| (e, false))?;

    let client_flags = SYNC_FLAG_ZSTD | if mux.has_quic_bulk() { SYNC_FLAG_QUIC_BULK } else { 0 };

    let hello_res: Result<FileSyncMessage> = async {
        let hello = FileSyncMessage::HelloV2 {
            protocol_version: FILE_SYNC_PROTOCOL_V2,
            flags: client_flags,
            file_path: remote_dst.to_string_lossy().into_owned(),
            file_size,
            block_size: STREAM_BLOCK_SIZE,
            profile,
            quick_sig,
            dst_exists_hint: 0,
            have_bitmap: Vec::new(),
        };
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: hello.encode(),
        })
        .await?;
        recv_filesync_msg(&mut rx).await
    }
    .await;

    let mode_msg = match hello_res {
        Ok(m) => m,
        Err(err) => {
            mux.unregister_channel(ch_id).await;
            return Err((err, true));
        }
    };

    let result: Result<TransferStats> = async {
        let FileSyncMessage::ModeSelect {
            mode,
            flags: neg_flags,
            block_size,
            have_bitmap,
            transfer_id,
            stream_token,
            stripe_count,
            ..
        } = mode_msg
        else {
            bail!("expected ModeSelect from server, got {mode_msg:?}");
        };

        let use_zstd = (neg_flags & SYNC_FLAG_ZSTD) != 0;
        let use_quic_bulk = (neg_flags & SYNC_FLAG_QUIC_BULK) != 0 && mux.has_quic_bulk();

        match mode {
            SYNC_MODE_STREAM => {
                validate_stream_block_size(block_size)?;
                let (missing_blocks, skipped_blocks) =
                    build_missing_and_skipped_blocks(file_size, block_size, &have_bitmap)?;

                let (total_hash, wire_bytes_sent, _bulk_handles) = if file_size == 0 {
                    (*blake3::hash(b"").as_bytes(), 0u64, Vec::new())
                } else if missing_blocks.is_empty() {
                    // 100% of blocks already exist on server; just compute BLAKE3 tree hash.
                    let f = Arc::clone(&src_file);
                    let total_hash = tokio::task::spawn_blocking(move || -> Result<[u8; 32]> {
                        let mut tree = Blake3BlockTree::new(file_size, block_size)?;
                        let cvs = hash_blocks_parallel(&f, file_size, block_size, &skipped_blocks)?;
                        for (idx, cv) in cvs {
                            tree.set_block_cv(idx, cv)?;
                        }
                        Ok(tree.finalize()?)
                    })
                    .await
                    .map_err(|e| anyhow!("full-resume hash worker panicked: {e}"))??;
                    (total_hash, 0u64, Vec::new())
                } else if use_quic_bulk && stripe_count > 0 {
                    send_stream_blocks_all_stripes_client(
                        &mux,
                        transfer_id,
                        stream_token,
                        stripe_count,
                        Arc::clone(&src_file),
                        file_size,
                        block_size,
                        &missing_blocks,
                        skipped_blocks,
                        use_zstd,
                    )
                    .await?
                } else {
                    let (h, w) = send_stream_blocks_pipelined(
                        Arc::clone(&src_file),
                        file_size,
                        block_size,
                        missing_blocks,
                        skipped_blocks,
                        use_zstd,
                        |payload| {
                            let mux_ref = &mux;
                            async move {
                                mux_ref
                                    .send_frame_pipelined(
                                        Frame::FileSyncMsg {
                                            channel_id: ch_id,
                                            payload,
                                        },
                                        QosTier::Tier5Background,
                                    )
                                    .await
                            }
                        },
                    )
                    .await?;
                    (h, w, Vec::new())
                };

                mux.send_frame(Frame::FileSyncMsg {
                    channel_id: ch_id,
                    payload: FileSyncMessage::StreamEnd {
                        total_hash,
                        total_bytes: file_size,
                        wire_bytes_sent,
                    }
                    .encode(),
                })
                .await?;

                let complete = match recv_filesync_msg(&mut rx).await? {
                    FileSyncMessage::Complete(c) => c,
                    other => bail!("expected Complete from server, got {other:?}"),
                };
                // Dedicated bulk connections can now close cleanly after server confirmed 100% completion.
                drop(_bulk_handles);

                if complete.total_hash != total_hash {
                    bail!(
                        "uploaded file BLAKE3 mismatch: local {}, remote {}",
                        hex::encode(total_hash),
                        hex::encode(complete.total_hash)
                    );
                }

                Ok(TransferStats {
                    total_bytes: complete.total_bytes,
                    bytes_transferred: complete.bytes_transferred,
                    chunks_reused: complete.chunks_reused,
                    chunks_sent: complete.chunks_sent,
                    savings_pct: compute_savings_pct(
                        complete.total_bytes,
                        complete.bytes_transferred,
                    ),
                })
            }
            SYNC_MODE_DELTA => {
                // Server already kicked off existing-file manifest computation in parallel!
                let src_path_m = local_src.to_path_buf();
                let manifest = Arc::new(
                    tokio::task::spawn_blocking(move || compute_manifest_fast(&src_path_m, profile))
                        .await
                        .map_err(|e| anyhow!("manifest worker panicked: {e}"))??,
                );

                mux.send_frame(Frame::FileSyncMsg {
                    channel_id: ch_id,
                    payload: FileSyncMessage::Manifest(FileSyncManifest {
                        manifest: (*manifest).clone(),
                    })
                    .encode(),
                })
                .await?;

                let need = match recv_filesync_msg(&mut rx).await? {
                    FileSyncMessage::NeedChunks(n) => n,
                    other => bail!("expected NeedChunks from server, got {other:?}"),
                };

                let actual_stripes =
                    choose_delta_stripe_count(use_quic_bulk, stripe_count, need.missing_chunks.len());

                let mut bulk_handles = Vec::new();
                if actual_stripes > 0 {
                    let magic_hint = read_magic_header(&src_file, manifest.file_size);
                    let slices = partition_contiguous(&need.missing_chunks, actual_stripes);
                    let mut join_set = JoinSet::new();
                    for (stripe_idx, slice) in slices.into_iter().enumerate() {
                        let hdr = BulkStreamHeader {
                            transfer_id,
                            stripe_idx: stripe_idx as u16,
                            flags: BULK_FLAG_DELTA,
                            stream_token,
                        };
                        let mux_c = Arc::clone(&mux);
                        let f = Arc::clone(&src_file);
                        let m = Arc::clone(&manifest);
                        let hint = magic_hint.clone();
                        join_set.spawn(async move {
                            let stream = mux_c.open_parallel_bulk_stream(&hdr).await?;
                            send_delta_chunks_bulk_stripe(stream, f, m, slice, use_zstd, hint).await
                        });
                    }
                    while let Some(res) = join_set.join_next().await {
                        let (_, handle) =
                            res.map_err(|e| anyhow!("client delta bulk stripe panicked: {e}"))??;
                        bulk_handles.push(handle);
                    }
                } else if !need.missing_chunks.is_empty() {
                    send_delta_chunks_pipelined(
                        Arc::clone(&src_file),
                        Arc::clone(&manifest),
                        need.missing_chunks,
                        use_zstd,
                        |payload| {
                            let mux_ref = &mux;
                            async move {
                                mux_ref
                                    .send_frame_pipelined(
                                        Frame::FileSyncMsg {
                                            channel_id: ch_id,
                                            payload,
                                        },
                                        QosTier::Tier5Background,
                                    )
                                    .await
                            }
                        },
                    )
                    .await?;
                }

                let complete = match recv_filesync_msg(&mut rx).await? {
                    FileSyncMessage::Complete(c) => c,
                    other => bail!("expected Complete from server, got {other:?}"),
                };
                drop(bulk_handles);

                if complete.total_hash != manifest.total_hash {
                    bail!(
                        "delta uploaded file BLAKE3 mismatch: local {}, remote {}",
                        hex::encode(manifest.total_hash),
                        hex::encode(complete.total_hash)
                    );
                }

                Ok(TransferStats {
                    total_bytes: complete.total_bytes,
                    bytes_transferred: complete.bytes_transferred,
                    chunks_reused: complete.chunks_reused,
                    chunks_sent: complete.chunks_sent,
                    savings_pct: compute_savings_pct(
                        complete.total_bytes,
                        complete.bytes_transferred,
                    ),
                })
            }
            other => bail!("unsupported FileSync mode {other}"),
        }
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result.map_err(|e| (e, false))
}

async fn run_file_download_v2(
    mux: Arc<ClientSessionMux>,
    remote_src: &Path,
    local_dst: &Path,
    profile: ChunkProfile,
) -> std::result::Result<TransferStats, (anyhow::Error, bool)> {
    // Probe local destination state with zero full-file scan.
    let dst_probe = local_dst.to_path_buf();
    let (dst_exists_hint, hint_size, hint_block_size, hint_sig, hint_bitmap) =
        tokio::task::spawn_blocking(move || {
            if dst_probe.exists() || has_delta_partial(&dst_probe) {
                (1u8, 0u64, STREAM_BLOCK_SIZE, [0u8; 32], Vec::new())
            } else if let Some((sz, bs, sig, bm)) = read_local_stream_meta(&dst_probe) {
                (2u8, sz, bs, sig, bm)
            } else {
                (0u8, 0u64, STREAM_BLOCK_SIZE, [0u8; 32], Vec::new())
            }
        })
        .await
        .map_err(|e| (anyhow!("local destination probe panicked: {e}"), false))?;

    let target = format!("get:{}", remote_src.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await
        .map_err(|e| (e, false))?;

    let client_flags = SYNC_FLAG_ZSTD | if mux.has_quic_bulk() { SYNC_FLAG_QUIC_BULK } else { 0 };

    let hello_res: Result<FileSyncMessage> = async {
        let hello = FileSyncMessage::HelloV2 {
            protocol_version: FILE_SYNC_PROTOCOL_V2,
            flags: client_flags,
            file_path: remote_src.to_string_lossy().into_owned(),
            file_size: hint_size,
            block_size: hint_block_size,
            profile,
            quick_sig: hint_sig,
            dst_exists_hint,
            have_bitmap: hint_bitmap,
        };
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: hello.encode(),
        })
        .await?;
        recv_filesync_msg(&mut rx).await
    }
    .await;

    let mode_msg = match hello_res {
        Ok(m) => m,
        Err(err) => {
            mux.unregister_channel(ch_id).await;
            return Err((err, true));
        }
    };

    let result: Result<TransferStats> = async {
        let FileSyncMessage::ModeSelect {
            mode,
            flags: neg_flags,
            file_size,
            block_size,
            quick_sig,
            transfer_id,
            stream_token,
            stripe_count,
            ..
        } = mode_msg
        else {
            bail!("expected ModeSelect from server, got {mode_msg:?}");
        };

        let use_quic_bulk = (neg_flags & SYNC_FLAG_QUIC_BULK) != 0 && mux.has_quic_bulk();

        match mode {
            SYNC_MODE_STREAM => {
                validate_stream_block_size(block_size)?;
                let dst_open = local_dst.to_path_buf();
                let receiver = tokio::task::spawn_blocking(move || {
                    StreamReceiver::open_or_resume(&dst_open, file_size, block_size, quick_sig)
                })
                .await
                .map_err(|e| anyhow!("StreamReceiver open worker panicked: {e}"))??;

                let (final_receiver, end_info, _bulk_handles) = if use_quic_bulk && stripe_count > 0 {
                    let staging_file = receiver.staging_file();
                    let shared_rx = Arc::new(StdMutex::new(Some(receiver)));

                    let bulk_fut = open_and_recv_stream_stripes_client(
                        &mux,
                        transfer_id,
                        stream_token,
                        stripe_count,
                        staging_file,
                        Arc::clone(&shared_rx),
                        file_size,
                        block_size,
                    );
                    let end_fut = recv_stream_end(&mut rx);

                    let join_res = tokio::try_join!(bulk_fut, end_fut);
                    match join_res {
                        Ok((handles, info)) => {
                            let r = shared_rx
                                .lock()
                                .map_err(|_| anyhow!("StreamReceiver mutex poisoned"))?
                                .take()
                                .ok_or_else(|| anyhow!("StreamReceiver already taken"))?;
                            (r, info, handles)
                        }
                        Err(err) => {
                            flush_stream_receiver_meta(&shared_rx);
                            return Err(err);
                        }
                    }
                } else {
                    let (r, info) = recv_stream_blocks_pipelined(&mut rx, receiver).await?;
                    (r, info, Vec::new())
                };

                if end_info.total_bytes != file_size {
                    bail!(
                        "downloaded StreamEnd file_size mismatch: expected {file_size}, got {}",
                        end_info.total_bytes
                    );
                }

                let expected_hash = end_info.total_hash;
                let stats = tokio::task::spawn_blocking(move || {
                    final_receiver.finalize(expected_hash)
                })
                .await
                .map_err(|e| anyhow!("StreamReceiver finalize worker panicked: {e}"))??;

                // Notify server of verified receipt (pipelined so zero extra client RTT).
                let _ = mux
                    .send_frame_pipelined(
                        Frame::FileSyncMsg {
                            channel_id: ch_id,
                            payload: FileSyncMessage::Complete(FileSyncComplete {
                                total_hash: expected_hash,
                                total_bytes: stats.total_bytes,
                                bytes_transferred: stats.bytes_transferred,
                                chunks_reused: stats.chunks_reused,
                                chunks_sent: stats.chunks_sent,
                            })
                            .encode(),
                        },
                        QosTier::Tier5Background,
                    )
                    .await;

                Ok(stats)
            }
            SYNC_MODE_DELTA => {
                // Start scanning existing local_dst in parallel while waiting for server's Manifest!
                let existing_task = if local_dst.exists() {
                    let p = local_dst.to_path_buf();
                    Some(tokio::task::spawn_blocking(move || {
                        compute_manifest_fast(&p, profile).ok()
                    }))
                } else {
                    None
                };

                let src_manifest = Arc::new(match recv_filesync_msg(&mut rx).await? {
                    FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
                    other => bail!("expected Manifest from server, got {other:?}"),
                });

                let existing_manifest = match existing_task {
                    Some(h) => h
                        .await
                        .map_err(|e| anyhow!("existing manifest worker panicked: {e}"))?,
                    None => None,
                };

                let dst_open = local_dst.to_path_buf();
                let manifest_open = (*src_manifest).clone();
                let (receiver, already_have) = tokio::task::spawn_blocking(move || {
                    DeltaReceiver::open_or_resume(&dst_open, manifest_open)
                })
                .await
                .map_err(|e| anyhow!("DeltaReceiver open worker panicked: {e}"))??;

                let plan = compute_delta_plan(
                    &src_manifest,
                    existing_manifest.as_ref(),
                    &already_have,
                );

                mux.send_frame(Frame::FileSyncMsg {
                    channel_id: ch_id,
                    payload: FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                        missing_chunks: plan.missing_chunks.clone(),
                    })
                    .encode(),
                })
                .await?;

                let staging_file = receiver.staging_file();
                let shared_rx = Arc::new(StdMutex::new(Some(receiver)));

                // Copy reusable chunks from local_dst into staging IN PARALLEL with network!
                let copy_task = spawn_reusable_copy_if_needed(
                    Arc::clone(&staging_file),
                    local_dst,
                    Arc::clone(&src_manifest),
                    &plan,
                );

                let actual_stripes =
                    choose_delta_stripe_count(use_quic_bulk, stripe_count, plan.missing_chunks.len());

                let mut bulk_handles = Vec::new();
                let net_res: Result<()> = if actual_stripes > 0 {
                    let mut join_set = JoinSet::new();
                    for stripe_idx in 0..actual_stripes {
                        let hdr = BulkStreamHeader {
                            transfer_id,
                            stripe_idx,
                            flags: BULK_FLAG_DELTA,
                            stream_token,
                        };
                        let mux_c = Arc::clone(&mux);
                        let sf = Arc::clone(&staging_file);
                        let m = Arc::clone(&src_manifest);
                        let r_ref = Arc::clone(&shared_rx);
                        join_set.spawn(async move {
                            let mut stream = mux_c.open_parallel_bulk_stream(&hdr).await?;
                            let _ = stream.send.finish();
                            recv_delta_chunks_bulk_stripe(stream, sf, m, r_ref).await
                        });
                    }
                    let mut total_received: u32 = 0;
                    let mut err_opt: Option<anyhow::Error> = None;
                    while let Some(res) = join_set.join_next().await {
                        match res {
                            Ok(Ok((n, handle))) => {
                                total_received = total_received.saturating_add(n);
                                bulk_handles.push(handle);
                            }
                            Ok(Err(e)) => {
                                if err_opt.is_none() {
                                    err_opt = Some(e);
                                }
                            }
                            Err(e) => {
                                if err_opt.is_none() {
                                    err_opt = Some(anyhow!("delta download stripe panicked: {e}"));
                                }
                            }
                        }
                    }
                    if let Some(e) = err_opt {
                        Err(e)
                    } else if total_received as usize != plan.missing_chunks.len() {
                        Err(anyhow!(
                            "delta bulk download received {total_received} chunks, expected {}",
                            plan.missing_chunks.len()
                        ))
                    } else {
                        Ok(())
                    }
                } else {
                    recv_delta_chunks_pipelined(
                        &mut rx,
                        Arc::clone(&staging_file),
                        Arc::clone(&src_manifest),
                        Arc::clone(&shared_rx),
                        &plan.missing_chunks,
                    )
                    .await
                };

                let copy_res = match copy_task {
                    Some(h) => Some(
                        h.await
                            .map_err(|e| anyhow!("reusable chunk copy worker panicked: {e}"))?,
                    ),
                    None => None,
                };

                if let Err(err) = net_res {
                    flush_delta_receiver_meta(&shared_rx);
                    return Err(err);
                }

                if let Some(Ok(reused_list)) = copy_res {
                    let rx_for_rec = Arc::clone(&shared_rx);
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut guard = rx_for_rec
                            .lock()
                            .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
                        let r = guard
                            .as_mut()
                            .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
                        r.record_reused_chunks(&reused_list)?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| anyhow!("record_reused_chunks worker panicked: {e}"))??;
                } else if let Some(Err(e)) = copy_res {
                    flush_delta_receiver_meta(&shared_rx);
                    return Err(e);
                }

                // Consume server's Complete message (best-effort) before closing dedicated bulk handles.
                let _ = recv_filesync_msg(&mut rx).await;
                drop(bulk_handles);

                let final_rx = shared_rx
                    .lock()
                    .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?
                    .take()
                    .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;

                let stats = tokio::task::spawn_blocking(move || final_rx.finalize())
                    .await
                    .map_err(|e| anyhow!("DeltaReceiver finalize worker panicked: {e}"))??;
                Ok(stats)
            }
            other => bail!("unsupported FileSync mode {other}"),
        }
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result.map_err(|e| (e, false))
}

// ============================================================================
// Legacy v1 Client Fallback (New Client -> Old Server)
// ============================================================================

async fn run_file_upload_v1(
    mux: Arc<ClientSessionMux>,
    local_src: &Path,
    remote_dst: &Path,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    let src_path = local_src.to_path_buf();
    let (src_file, manifest) = tokio::task::spawn_blocking(move || -> Result<_> {
        let f = Arc::new(
            File::open(&src_path)
                .with_context(|| format!("open local source {}", src_path.display()))?,
        );
        let m = compute_manifest_fast(&src_path, profile)?;
        Ok((f, Arc::new(m)))
    })
    .await
    .map_err(|e| anyhow!("v1 upload manifest worker panicked: {e}"))??;

    let target = format!("put:{}", remote_dst.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await?;

    let result = async {
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Hello(FileSyncHello {
                protocol_version: FILE_SYNC_PROTOCOL_VERSION,
                file_path: remote_dst.to_string_lossy().into_owned(),
                file_size: manifest.file_size,
                profile,
            })
            .encode(),
        })
        .await?;

        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Manifest(FileSyncManifest {
                manifest: (*manifest).clone(),
            })
            .encode(),
        })
        .await?;

        let need = match recv_filesync_msg(&mut rx).await? {
            FileSyncMessage::NeedChunks(n) => n,
            other => bail!("expected NeedChunks from v1 server, got {other:?}"),
        };

        let (tx, mut chunk_rx) = mpsc::channel::<Bytes>(STRIPE_PIPELINE_DEPTH);
        let f_clone = Arc::clone(&src_file);
        let m_clone = Arc::clone(&manifest);
        let missing = need.missing_chunks;
        let producer = tokio::task::spawn_blocking(move || -> Result<()> {
            for idx in missing {
                let meta = m_clone
                    .chunks
                    .get(idx as usize)
                    .ok_or_else(|| anyhow!("v1 server requested out-of-bounds chunk {idx}"))?;
                let data = read_chunk_from_open_file(&f_clone, meta, false)?;
                let encoded = FileSyncMessage::Chunk(FileSyncChunk {
                    index: meta.index,
                    offset: meta.offset,
                    hash: meta.hash,
                    data,
                })
                .encode();
                if tx.blocking_send(encoded).is_err() {
                    return Ok(());
                }
            }
            Ok(())
        });

        while let Some(payload) = chunk_rx.recv().await {
            mux.send_frame_pipelined(
                Frame::FileSyncMsg {
                    channel_id: ch_id,
                    payload,
                },
                QosTier::Tier5Background,
            )
            .await?;
        }
        producer
            .await
            .map_err(|e| anyhow!("v1 upload producer panicked: {e}"))??;

        let complete = match recv_filesync_msg(&mut rx).await? {
            FileSyncMessage::Complete(c) => c,
            other => bail!("expected Complete from v1 server, got {other:?}"),
        };

        if complete.total_hash != manifest.total_hash {
            bail!(
                "v1 uploaded file BLAKE3 mismatch: local {}, remote {}",
                hex::encode(manifest.total_hash),
                hex::encode(complete.total_hash)
            );
        }

        Ok(TransferStats {
            total_bytes: complete.total_bytes,
            bytes_transferred: complete.bytes_transferred,
            chunks_reused: complete.chunks_reused,
            chunks_sent: complete.chunks_sent,
            savings_pct: compute_savings_pct(complete.total_bytes, complete.bytes_transferred),
        })
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result
}

async fn run_file_download_v1(
    mux: Arc<ClientSessionMux>,
    remote_src: &Path,
    local_dst: &Path,
    profile: ChunkProfile,
) -> Result<TransferStats> {
    let target = format!("get:{}", remote_src.to_string_lossy());
    let (ch_id, mut rx) = mux
        .open_channel(ChannelKind::FileSync, QosTier::Tier5Background, target)
        .await?;

    let result = async {
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Hello(FileSyncHello {
                protocol_version: FILE_SYNC_PROTOCOL_VERSION,
                file_path: remote_src.to_string_lossy().into_owned(),
                file_size: 0,
                profile,
            })
            .encode(),
        })
        .await?;

        let existing_task = if local_dst.exists() {
            let p = local_dst.to_path_buf();
            Some(tokio::task::spawn_blocking(move || {
                compute_manifest_fast(&p, profile).ok()
            }))
        } else {
            None
        };

        let src_manifest = Arc::new(match recv_filesync_msg(&mut rx).await? {
            FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
            other => bail!("expected Manifest from v1 server, got {other:?}"),
        });

        let existing_manifest = match existing_task {
            Some(h) => h
                .await
                .map_err(|e| anyhow!("v1 existing manifest worker panicked: {e}"))?,
            None => None,
        };

        let dst_open = local_dst.to_path_buf();
        let m_open = (*src_manifest).clone();
        let (receiver, already_have) = tokio::task::spawn_blocking(move || {
            DeltaReceiver::open_or_resume(&dst_open, m_open)
        })
        .await
        .map_err(|e| anyhow!("v1 DeltaReceiver open panicked: {e}"))??;

        let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &already_have);

        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                missing_chunks: plan.missing_chunks.clone(),
            })
            .encode(),
        })
        .await?;

        let staging_file = receiver.staging_file();
        let shared_rx = Arc::new(StdMutex::new(Some(receiver)));
        let copy_task = spawn_reusable_copy_if_needed(
            Arc::clone(&staging_file),
            local_dst,
            Arc::clone(&src_manifest),
            &plan,
        );

        let net_res = recv_delta_chunks_pipelined(
            &mut rx,
            Arc::clone(&staging_file),
            Arc::clone(&src_manifest),
            Arc::clone(&shared_rx),
            &plan.missing_chunks,
        )
        .await;

        let copy_res = match copy_task {
            Some(h) => Some(
                h.await
                    .map_err(|e| anyhow!("v1 reusable copy panicked: {e}"))?,
            ),
            None => None,
        };

        if let Err(err) = net_res {
            flush_delta_receiver_meta(&shared_rx);
            return Err(err);
        }
        if let Some(Ok(reused_list)) = copy_res {
            let r_ref = Arc::clone(&shared_rx);
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut guard = r_ref
                    .lock()
                    .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
                let r = guard
                    .as_mut()
                    .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
                r.record_reused_chunks(&reused_list)?;
                Ok(())
            })
            .await
            .map_err(|e| anyhow!("v1 record_reused_chunks panicked: {e}"))??;
        } else if let Some(Err(e)) = copy_res {
            flush_delta_receiver_meta(&shared_rx);
            return Err(e);
        }

        let _ = recv_filesync_msg(&mut rx).await;

        let final_rx = shared_rx
            .lock()
            .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?
            .take()
            .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
        let stats = tokio::task::spawn_blocking(move || final_rx.finalize())
            .await
            .map_err(|e| anyhow!("v1 DeltaReceiver finalize panicked: {e}"))??;
        Ok(stats)
    }
    .await;

    mux.unregister_channel(ch_id).await;
    result
}

// ============================================================================
// Server Entrypoint (`nshd` ChannelKind::FileSync)
// ============================================================================

pub(crate) async fn handle_file_sync_channel(
    channel_id: u64,
    target: String,
    mut rx: mpsc::Receiver<Frame>,
    transport: SessionTransport,
    shared: Arc<SharedServerState>,
    sid_hex: String,
) {
    let res = if let Some(remote_path) = target.strip_prefix("put:") {
        handle_server_upload(
            channel_id,
            Path::new(remote_path),
            &mut rx,
            &transport,
            &shared,
            &sid_hex,
        )
        .await
    } else if let Some(remote_path) = target.strip_prefix("get:") {
        handle_server_download(
            channel_id,
            Path::new(remote_path),
            &mut rx,
            &transport,
            &shared,
            &sid_hex,
        )
        .await
    } else {
        Err(anyhow!(
            "invalid FileSync target '{target}' (expected 'put:<path>' or 'get:<path>')"
        ))
    };

    match res {
        Ok(()) => {
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(0),
                    reason: "file_sync_ok".into(),
                })
                .await;
        }
        Err(err) => {
            debug!(channel_id, error = %err, "FileSync channel failed");
            let _ = transport
                .send_frame(Frame::ChannelClose {
                    channel_id,
                    exit_code: Some(1),
                    reason: err.to_string(),
                })
                .await;
        }
    }
}

async fn handle_server_upload(
    channel_id: u64,
    dst_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
) -> Result<()> {
    match recv_filesync_msg(rx).await? {
        FileSyncMessage::HelloV2 {
            flags,
            file_size,
            block_size,
            profile,
            quick_sig,
            ..
        } => {
            handle_server_upload_v2(
                channel_id, dst_path, rx, transport, shared, sid_hex, flags, file_size, block_size,
                profile, quick_sig,
            )
            .await
        }
        FileSyncMessage::Hello(hello) => {
            handle_server_upload_v1(
                channel_id, dst_path, rx, transport, shared, sid_hex, hello,
            )
            .await
        }
        other => bail!("expected FileSync Hello or HelloV2, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_upload_v2(
    channel_id: u64,
    dst_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
    client_flags: u32,
    file_size: u64,
    block_size: u32,
    profile: ChunkProfile,
    quick_sig: [u8; 32],
) -> Result<()> {
    profile.validate()?;
    validate_stream_block_size(block_size)?;

    let dst_check = dst_path.to_path_buf();
    let use_delta = tokio::task::spawn_blocking(move || {
        dst_check.exists() || has_delta_partial(&dst_check)
    })
    .await
    .map_err(|e| anyhow!("dst probe panicked: {e}"))?;

    let use_zstd = (client_flags & SYNC_FLAG_ZSTD) != 0;
    let use_quic_bulk = (client_flags & SYNC_FLAG_QUIC_BULK) != 0 && transport.has_quic_bulk();
    let negotiated_flags = (if use_zstd { SYNC_FLAG_ZSTD } else { 0 })
        | (if use_quic_bulk { SYNC_FLAG_QUIC_BULK } else { 0 });

    if !use_delta {
        // ---- SYNC_MODE_STREAM (Zero upfront scan!) ----
        let dst_open = dst_path.to_path_buf();
        let receiver = tokio::task::spawn_blocking(move || {
            StreamReceiver::open_or_resume(&dst_open, file_size, block_size, quick_sig)
        })
        .await
        .map_err(|e| anyhow!("StreamReceiver open worker panicked: {e}"))??;

        let have_bitmap = receiver.have_bitmap();
        let (missing_blocks, _) =
            build_missing_and_skipped_blocks(file_size, block_size, &have_bitmap)?;
        let stripe_count =
            choose_stream_stripe_count(use_quic_bulk, file_size, block_size, missing_blocks.len());

        let (transfer_id, stream_token, bulk_rx_opt) = if stripe_count > 0 {
            let (tid, tok) = random_bulk_credentials()?;
            let brx = transport.register_bulk_transfer(tid, tok).await?;
            (tid, tok, Some(brx))
        } else {
            (0u64, [0u8; 16], None)
        };

        let body_res: Result<(TransferStats, [u8; 32])> = async {
            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::ModeSelect {
                        mode: SYNC_MODE_STREAM,
                        flags: negotiated_flags,
                        file_size,
                        block_size,
                        quick_sig,
                        have_bitmap,
                        transfer_id,
                        stream_token,
                        stripe_count,
                    }
                    .encode(),
                })
                .await?;

            let (final_rx, end_info) = if let Some(bulk_rx) = bulk_rx_opt {
                let staging_file = receiver.staging_file();
                let shared_rx = Arc::new(StdMutex::new(Some(receiver)));

                let bulk_fut = accept_and_recv_stream_stripes_server(
                    bulk_rx,
                    stripe_count,
                    staging_file,
                    Arc::clone(&shared_rx),
                    file_size,
                    block_size,
                );
                let end_fut = recv_stream_end(rx);

                match tokio::try_join!(bulk_fut, end_fut) {
                    Ok(((), info)) => {
                        let r = shared_rx
                            .lock()
                            .map_err(|_| anyhow!("StreamReceiver mutex poisoned"))?
                            .take()
                            .ok_or_else(|| anyhow!("StreamReceiver already taken"))?;
                        (r, info)
                    }
                    Err(err) => {
                        flush_stream_receiver_meta(&shared_rx);
                        return Err(err);
                    }
                }
            } else {
                recv_stream_blocks_pipelined(rx, receiver).await?
            };

            if end_info.total_bytes != file_size {
                bail!(
                    "uploaded StreamEnd file_size mismatch: expected {file_size}, got {}",
                    end_info.total_bytes
                );
            }

            let expected_hash = end_info.total_hash;
            let stats = tokio::task::spawn_blocking(move || final_rx.finalize(expected_hash))
                .await
                .map_err(|e| anyhow!("StreamReceiver finalize panicked: {e}"))??;
            Ok((stats, expected_hash))
        }
        .await;

        if stripe_count > 0 {
            transport.unregister_bulk_transfer(transfer_id).await;
        }

        let (stats, total_hash) = body_res?;

        transport
            .send_frame(Frame::FileSyncMsg {
                channel_id,
                payload: FileSyncMessage::Complete(FileSyncComplete {
                    total_hash,
                    total_bytes: stats.total_bytes,
                    bytes_transferred: stats.bytes_transferred,
                    chunks_reused: stats.chunks_reused,
                    chunks_sent: stats.chunks_sent,
                })
                .encode(),
            })
            .await?;

        shared.record_audit(AuditEvent::FileTransfer {
            session_id: sid_hex.to_owned(),
            direction: "upload".into(),
            path: dst_path.to_string_lossy().into_owned(),
            bytes: stats.total_bytes,
            sha256_hex: hex::encode(total_hash),
        });
        Ok(())
    } else {
        // ---- SYNC_MODE_DELTA ----
        let max_stripes = if use_quic_bulk {
            BULK_STRIPE_COUNT_LARGE
        } else {
            0
        };
        let (transfer_id, stream_token, bulk_rx_opt) = if max_stripes > 0 {
            let (tid, tok) = random_bulk_credentials()?;
            let brx = transport.register_bulk_transfer(tid, tok).await?;
            (tid, tok, Some(brx))
        } else {
            (0u64, [0u8; 16], None)
        };

        let body_res: Result<(TransferStats, [u8; 32])> = async {
            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::ModeSelect {
                        mode: SYNC_MODE_DELTA,
                        flags: negotiated_flags,
                        file_size: 0,
                        block_size,
                        quick_sig: [0u8; 32],
                        have_bitmap: Vec::new(),
                        transfer_id,
                        stream_token,
                        stripe_count: max_stripes,
                    }
                    .encode(),
                })
                .await?;

            // Start computing existing destination manifest IN PARALLEL while client computes
            // and transmits source manifest!
            let existing_task = if dst_path.exists() {
                let p = dst_path.to_path_buf();
                Some(tokio::task::spawn_blocking(move || {
                    compute_manifest_fast(&p, profile).ok()
                }))
            } else {
                None
            };

            let src_manifest = Arc::new(match recv_filesync_msg(rx).await? {
                FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
                other => bail!("expected Manifest from client, got {other:?}"),
            });

            let existing_manifest = match existing_task {
                Some(h) => h
                    .await
                    .map_err(|e| anyhow!("existing manifest worker panicked: {e}"))?,
                None => None,
            };

            let dst_open = dst_path.to_path_buf();
            let m_open = (*src_manifest).clone();
            let (receiver, already_have) = tokio::task::spawn_blocking(move || {
                DeltaReceiver::open_or_resume(&dst_open, m_open)
            })
            .await
            .map_err(|e| anyhow!("DeltaReceiver open panicked: {e}"))??;

            let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &already_have);

            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                        missing_chunks: plan.missing_chunks.clone(),
                    })
                    .encode(),
                })
                .await?;

            let staging_file = receiver.staging_file();
            let shared_rx = Arc::new(StdMutex::new(Some(receiver)));

            // Overlap coalesced disk copy of reusable chunks with network reception of missing chunks!
            let copy_task = spawn_reusable_copy_if_needed(
                Arc::clone(&staging_file),
                dst_path,
                Arc::clone(&src_manifest),
                &plan,
            );

            let actual_stripes =
                choose_delta_stripe_count(use_quic_bulk, max_stripes, plan.missing_chunks.len());

            let net_res: Result<()> = if actual_stripes > 0 {
                let mut bulk_rx = bulk_rx_opt
                    .ok_or_else(|| anyhow!("missing bulk_rx for delta bulk upload"))?;
                let mut seen = vec![false; usize::from(actual_stripes)];
                let mut join_set = JoinSet::new();
                for _ in 0..actual_stripes {
                    let stream = tokio::time::timeout(BULK_STREAM_ACCEPT_TIMEOUT, bulk_rx.recv())
                        .await
                        .map_err(|_| anyhow!("timed out waiting for delta bulk upload stripe"))?
                        .ok_or_else(|| anyhow!("bulk acceptor closed during delta upload"))?;
                    let s_idx = usize::from(stream.header.stripe_idx);
                    if s_idx >= usize::from(actual_stripes) || seen[s_idx] {
                        bail!("invalid or duplicate delta bulk stripe_idx {}", stream.header.stripe_idx);
                    }
                    seen[s_idx] = true;
                    let sf = Arc::clone(&staging_file);
                    let m = Arc::clone(&src_manifest);
                    let r_ref = Arc::clone(&shared_rx);
                    join_set.spawn(async move {
                        recv_delta_chunks_bulk_stripe(stream, sf, m, r_ref).await
                    });
                }
                let mut total_received: u32 = 0;
                let mut err_opt: Option<anyhow::Error> = None;
                let mut _handles = Vec::with_capacity(usize::from(actual_stripes));
                while let Some(res) = join_set.join_next().await {
                    match res {
                        Ok(Ok((n, handle))) => {
                            total_received = total_received.saturating_add(n);
                            _handles.push(handle);
                        }
                        Ok(Err(e)) => {
                            if err_opt.is_none() {
                                err_opt = Some(e);
                            }
                        }
                        Err(e) => {
                            if err_opt.is_none() {
                                err_opt = Some(anyhow!("delta upload stripe panicked: {e}"));
                            }
                        }
                    }
                }
                if let Some(e) = err_opt {
                    Err(e)
                } else if total_received as usize != plan.missing_chunks.len() {
                    Err(anyhow!(
                        "delta bulk upload received {total_received} chunks, expected {}",
                        plan.missing_chunks.len()
                    ))
                } else {
                    Ok(())
                }
            } else {
                recv_delta_chunks_pipelined(
                    rx,
                    Arc::clone(&staging_file),
                    Arc::clone(&src_manifest),
                    Arc::clone(&shared_rx),
                    &plan.missing_chunks,
                )
                .await
            };

            let copy_res = match copy_task {
                Some(h) => Some(
                    h.await
                        .map_err(|e| anyhow!("reusable chunk copy panicked: {e}"))?,
                ),
                None => None,
            };

            if let Err(err) = net_res {
                flush_delta_receiver_meta(&shared_rx);
                return Err(err);
            }
            if let Some(Ok(reused_list)) = copy_res {
                let r_ref = Arc::clone(&shared_rx);
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let mut guard = r_ref
                        .lock()
                        .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
                    let r = guard
                        .as_mut()
                        .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
                    r.record_reused_chunks(&reused_list)?;
                    Ok(())
                })
                .await
                .map_err(|e| anyhow!("record_reused_chunks panicked: {e}"))??;
            } else if let Some(Err(e)) = copy_res {
                flush_delta_receiver_meta(&shared_rx);
                return Err(e);
            }

            let final_rx = shared_rx
                .lock()
                .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?
                .take()
                .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
            let stats = tokio::task::spawn_blocking(move || final_rx.finalize())
                .await
                .map_err(|e| anyhow!("DeltaReceiver finalize panicked: {e}"))??;
            Ok((stats, src_manifest.total_hash))
        }
        .await;

        if max_stripes > 0 {
            transport.unregister_bulk_transfer(transfer_id).await;
        }

        let (stats, total_hash) = body_res?;

        transport
            .send_frame(Frame::FileSyncMsg {
                channel_id,
                payload: FileSyncMessage::Complete(FileSyncComplete {
                    total_hash,
                    total_bytes: stats.total_bytes,
                    bytes_transferred: stats.bytes_transferred,
                    chunks_reused: stats.chunks_reused,
                    chunks_sent: stats.chunks_sent,
                })
                .encode(),
            })
            .await?;

        shared.record_audit(AuditEvent::FileTransfer {
            session_id: sid_hex.to_owned(),
            direction: "upload".into(),
            path: dst_path.to_string_lossy().into_owned(),
            bytes: stats.total_bytes,
            sha256_hex: hex::encode(total_hash),
        });
        Ok(())
    }
}

async fn handle_server_upload_v1(
    channel_id: u64,
    dst_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
    hello: FileSyncHello,
) -> Result<()> {
    let profile = hello.profile;
    profile.validate()?;

    let existing_task = if dst_path.exists() {
        let p = dst_path.to_path_buf();
        Some(tokio::task::spawn_blocking(move || {
            compute_manifest_fast(&p, profile).ok()
        }))
    } else {
        None
    };

    let src_manifest = Arc::new(match recv_filesync_msg(rx).await? {
        FileSyncMessage::Manifest(FileSyncManifest { manifest }) => manifest,
        other => bail!("expected FileSync Manifest, got {other:?}"),
    });

    let existing_manifest = match existing_task {
        Some(h) => h
            .await
            .map_err(|e| anyhow!("v1 existing manifest worker panicked: {e}"))?,
        None => None,
    };

    let dst_open = dst_path.to_path_buf();
    let m_open = (*src_manifest).clone();
    let (receiver, already_have) = tokio::task::spawn_blocking(move || {
        DeltaReceiver::open_or_resume(&dst_open, m_open)
    })
    .await
    .map_err(|e| anyhow!("v1 DeltaReceiver open panicked: {e}"))??;

    let plan = compute_delta_plan(&src_manifest, existing_manifest.as_ref(), &already_have);

    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: FileSyncMessage::NeedChunks(FileSyncNeedChunks {
                missing_chunks: plan.missing_chunks.clone(),
            })
            .encode(),
        })
        .await?;

    let staging_file = receiver.staging_file();
    let shared_rx = Arc::new(StdMutex::new(Some(receiver)));
    let copy_task = spawn_reusable_copy_if_needed(
        Arc::clone(&staging_file),
        dst_path,
        Arc::clone(&src_manifest),
        &plan,
    );

    let net_res = recv_delta_chunks_pipelined(
        rx,
        Arc::clone(&staging_file),
        Arc::clone(&src_manifest),
        Arc::clone(&shared_rx),
        &plan.missing_chunks,
    )
    .await;

    let copy_res = match copy_task {
        Some(h) => Some(
            h.await
                .map_err(|e| anyhow!("v1 reusable copy panicked: {e}"))?,
        ),
        None => None,
    };

    if let Err(err) = net_res {
        flush_delta_receiver_meta(&shared_rx);
        return Err(err);
    }
    if let Some(Ok(reused_list)) = copy_res {
        let r_ref = Arc::clone(&shared_rx);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut guard = r_ref
                .lock()
                .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?;
            let r = guard
                .as_mut()
                .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
            r.record_reused_chunks(&reused_list)?;
            Ok(())
        })
        .await
        .map_err(|e| anyhow!("v1 record_reused_chunks panicked: {e}"))??;
    } else if let Some(Err(e)) = copy_res {
        flush_delta_receiver_meta(&shared_rx);
        return Err(e);
    }

    let final_rx = shared_rx
        .lock()
        .map_err(|_| anyhow!("DeltaReceiver mutex poisoned"))?
        .take()
        .ok_or_else(|| anyhow!("DeltaReceiver already taken"))?;
    let stats = tokio::task::spawn_blocking(move || final_rx.finalize())
        .await
        .map_err(|e| anyhow!("v1 DeltaReceiver finalize panicked: {e}"))??;

    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: FileSyncMessage::Complete(FileSyncComplete {
                total_hash: src_manifest.total_hash,
                total_bytes: stats.total_bytes,
                bytes_transferred: stats.bytes_transferred,
                chunks_reused: stats.chunks_reused,
                chunks_sent: stats.chunks_sent,
            })
            .encode(),
        })
        .await?;

    shared.record_audit(AuditEvent::FileTransfer {
        session_id: sid_hex.to_owned(),
        direction: "upload".into(),
        path: dst_path.to_string_lossy().into_owned(),
        bytes: stats.total_bytes,
        sha256_hex: hex::encode(src_manifest.total_hash),
    });

    Ok(())
}

async fn handle_server_download(
    channel_id: u64,
    src_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
) -> Result<()> {
    match recv_filesync_msg(rx).await? {
        FileSyncMessage::HelloV2 {
            flags,
            file_size: hint_size,
            block_size,
            profile,
            quick_sig: hint_sig,
            dst_exists_hint,
            have_bitmap: hint_bitmap,
            ..
        } => {
            handle_server_download_v2(
                channel_id,
                src_path,
                rx,
                transport,
                shared,
                sid_hex,
                flags,
                hint_size,
                block_size,
                profile,
                hint_sig,
                dst_exists_hint,
                hint_bitmap,
            )
            .await
        }
        FileSyncMessage::Hello(hello) => {
            handle_server_download_v1(
                channel_id, src_path, rx, transport, shared, sid_hex, hello,
            )
            .await
        }
        other => bail!("expected FileSync Hello or HelloV2, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_download_v2(
    channel_id: u64,
    src_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
    client_flags: u32,
    hint_size: u64,
    block_size: u32,
    profile: ChunkProfile,
    hint_sig: [u8; 32],
    dst_exists_hint: u8,
    hint_bitmap: Vec<u8>,
) -> Result<()> {
    profile.validate()?;
    validate_stream_block_size(block_size)?;

    let src_open = src_path.to_path_buf();
    let (src_file, file_size, quick_sig) = tokio::task::spawn_blocking(move || -> Result<_> {
        let f = File::open(&src_open)
            .with_context(|| format!("open remote source {}", src_open.display()))?;
        let (size, sig) = compute_quick_sig(&f)?;
        Ok((Arc::new(f), size, sig))
    })
    .await
    .map_err(|e| anyhow!("remote source quick_sig worker panicked: {e}"))??;

    let use_zstd = (client_flags & SYNC_FLAG_ZSTD) != 0;
    let use_quic_bulk = (client_flags & SYNC_FLAG_QUIC_BULK) != 0 && transport.has_quic_bulk();
    let negotiated_flags = (if use_zstd { SYNC_FLAG_ZSTD } else { 0 })
        | (if use_quic_bulk { SYNC_FLAG_QUIC_BULK } else { 0 });

    if dst_exists_hint != 1 {
        // ---- SYNC_MODE_STREAM (Zero upfront scan!) ----
        let effective_bitmap = if dst_exists_hint == 2
            && hint_size == file_size
            && hint_sig == quick_sig
            && !hint_bitmap.is_empty()
        {
            let num_blocks = if file_size == 0 {
                0
            } else {
                usize::try_from(file_size.div_ceil(u64::from(block_size)))
                    .map_err(|_| anyhow!("block count overflow"))?
            };
            match BitSet::from_bytes(hint_bitmap, num_blocks) {
                Ok(bs) => bs.as_bytes().to_vec(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let (missing_blocks, skipped_blocks) =
            build_missing_and_skipped_blocks(file_size, block_size, &effective_bitmap)?;
        let stripe_count =
            choose_stream_stripe_count(use_quic_bulk, file_size, block_size, missing_blocks.len());

        let (transfer_id, stream_token, bulk_rx_opt) = if stripe_count > 0 {
            let (tid, tok) = random_bulk_credentials()?;
            let brx = transport.register_bulk_transfer(tid, tok).await?;
            (tid, tok, Some(brx))
        } else {
            (0u64, [0u8; 16], None)
        };

        let body_res: Result<[u8; 32]> = async {
            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::ModeSelect {
                        mode: SYNC_MODE_STREAM,
                        flags: negotiated_flags,
                        file_size,
                        block_size,
                        quick_sig,
                        have_bitmap: effective_bitmap,
                        transfer_id,
                        stream_token,
                        stripe_count,
                    }
                    .encode(),
                })
                .await?;

            let (total_hash, wire_bytes_sent, _bulk_handles) = if file_size == 0 {
                (*blake3::hash(b"").as_bytes(), 0u64, Vec::new())
            } else if missing_blocks.is_empty() {
                let f = Arc::clone(&src_file);
                let total_hash = tokio::task::spawn_blocking(move || -> Result<[u8; 32]> {
                    let mut tree = Blake3BlockTree::new(file_size, block_size)?;
                    let cvs = hash_blocks_parallel(&f, file_size, block_size, &skipped_blocks)?;
                    for (idx, cv) in cvs {
                        tree.set_block_cv(idx, cv)?;
                    }
                    Ok(tree.finalize()?)
                })
                .await
                .map_err(|e| anyhow!("full-resume download hash panicked: {e}"))??;
                (total_hash, 0u64, Vec::new())
            } else if let Some(bulk_rx) = bulk_rx_opt {
                accept_and_send_stream_stripes_server(
                    bulk_rx,
                    stripe_count,
                    Arc::clone(&src_file),
                    file_size,
                    block_size,
                    &missing_blocks,
                    skipped_blocks,
                    use_zstd,
                )
                .await?
            } else {
                let (h, w) = send_stream_blocks_pipelined(
                    Arc::clone(&src_file),
                    file_size,
                    block_size,
                    missing_blocks,
                    skipped_blocks,
                    use_zstd,
                    |payload| async move {
                        transport
                            .send_frame_pipelined(
                                Frame::FileSyncMsg {
                                    channel_id,
                                    payload,
                                },
                                QosTier::Tier5Background,
                            )
                            .await
                    },
                )
                .await?;
                (h, w, Vec::new())
            };

            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::StreamEnd {
                        total_hash,
                        total_bytes: file_size,
                        wire_bytes_sent,
                    }
                    .encode(),
                })
                .await?;

            // Wait briefly for client's Complete confirmation (or clean channel close) while
            // keeping dedicated bulk connections alive so final FIN packets flush cleanly.
            let _ = tokio::time::timeout(Duration::from_secs(30), recv_filesync_msg(rx)).await;
            drop(_bulk_handles);
            Ok(total_hash)
        }
        .await;

        if stripe_count > 0 {
            transport.unregister_bulk_transfer(transfer_id).await;
        }

        let total_hash = body_res?;
        shared.record_audit(AuditEvent::FileTransfer {
            session_id: sid_hex.to_owned(),
            direction: "download".into(),
            path: src_path.to_string_lossy().into_owned(),
            bytes: file_size,
            sha256_hex: hex::encode(total_hash),
        });
        Ok(())
    } else {
        // ---- SYNC_MODE_DELTA ----
        let max_stripes = if use_quic_bulk {
            BULK_STRIPE_COUNT_LARGE
        } else {
            0
        };
        let (transfer_id, stream_token, bulk_rx_opt) = if max_stripes > 0 {
            let (tid, tok) = random_bulk_credentials()?;
            let brx = transport.register_bulk_transfer(tid, tok).await?;
            (tid, tok, Some(brx))
        } else {
            (0u64, [0u8; 16], None)
        };

        let body_res: Result<Arc<FileManifest>> = async {
            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::ModeSelect {
                        mode: SYNC_MODE_DELTA,
                        flags: negotiated_flags,
                        file_size,
                        block_size,
                        quick_sig,
                        have_bitmap: Vec::new(),
                        transfer_id,
                        stream_token,
                        stripe_count: max_stripes,
                    }
                    .encode(),
                })
                .await?;

            let src_p = src_path.to_path_buf();
            let manifest = Arc::new(
                tokio::task::spawn_blocking(move || compute_manifest_fast(&src_p, profile))
                    .await
                    .map_err(|e| anyhow!("remote source manifest worker panicked: {e}"))??,
            );

            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::Manifest(FileSyncManifest {
                        manifest: (*manifest).clone(),
                    })
                    .encode(),
                })
                .await?;

            let need = match recv_filesync_msg(rx).await? {
                FileSyncMessage::NeedChunks(n) => n,
                other => bail!("expected NeedChunks from client, got {other:?}"),
            };

            let missing_len = need.missing_chunks.len();
            let actual_stripes =
                choose_delta_stripe_count(use_quic_bulk, max_stripes, missing_len);

            let mut bulk_handles = Vec::new();
            let bytes_sent = if actual_stripes > 0 {
                let mut bulk_rx = bulk_rx_opt
                    .ok_or_else(|| anyhow!("missing bulk_rx for delta bulk download"))?;
                let magic_hint = read_magic_header(&src_file, manifest.file_size);
                let mut slices: Vec<Option<Vec<u32>>> =
                    partition_contiguous(&need.missing_chunks, actual_stripes)
                        .into_iter()
                        .map(Some)
                        .collect();
                let mut join_set = JoinSet::new();
                for _ in 0..actual_stripes {
                    let stream = tokio::time::timeout(BULK_STREAM_ACCEPT_TIMEOUT, bulk_rx.recv())
                        .await
                        .map_err(|_| anyhow!("timed out waiting for delta bulk download stripe"))?
                        .ok_or_else(|| anyhow!("bulk acceptor closed during delta download"))?;
                    let s_idx = usize::from(stream.header.stripe_idx);
                    let slice = slices
                        .get_mut(s_idx)
                        .and_then(Option::take)
                        .ok_or_else(|| {
                            anyhow!("invalid or duplicate delta bulk stripe_idx {}", stream.header.stripe_idx)
                        })?;
                    let f = Arc::clone(&src_file);
                    let m = Arc::clone(&manifest);
                    let hint = magic_hint.clone();
                    join_set.spawn(async move {
                        send_delta_chunks_bulk_stripe(stream, f, m, slice, use_zstd, hint).await
                    });
                }
                let mut total: u64 = 0;
                while let Some(res) = join_set.join_next().await {
                    let (wire, handle) = res
                        .map_err(|e| anyhow!("server delta download stripe panicked: {e}"))??;
                    total = total.saturating_add(wire);
                    bulk_handles.push(handle);
                }
                total
            } else if missing_len > 0 {
                send_delta_chunks_pipelined(
                    Arc::clone(&src_file),
                    Arc::clone(&manifest),
                    need.missing_chunks,
                    use_zstd,
                    |payload| async move {
                        transport
                            .send_frame_pipelined(
                                Frame::FileSyncMsg {
                                    channel_id,
                                    payload,
                                },
                                QosTier::Tier5Background,
                            )
                            .await
                    },
                )
                .await?
            } else {
                0
            };

            transport
                .send_frame(Frame::FileSyncMsg {
                    channel_id,
                    payload: FileSyncMessage::Complete(FileSyncComplete {
                        total_hash: manifest.total_hash,
                        total_bytes: manifest.file_size,
                        bytes_transferred: bytes_sent,
                        chunks_reused: (manifest.chunks.len() as u32)
                            .saturating_sub(missing_len as u32),
                        chunks_sent: missing_len as u32,
                    })
                    .encode(),
                })
                .await?;

            keep_bulk_handles_until_peer_closes(bulk_handles);
            Ok(manifest)
        }
        .await;

        if max_stripes > 0 {
            transport.unregister_bulk_transfer(transfer_id).await;
        }

        let manifest = body_res?;
        shared.record_audit(AuditEvent::FileTransfer {
            session_id: sid_hex.to_owned(),
            direction: "download".into(),
            path: src_path.to_string_lossy().into_owned(),
            bytes: manifest.file_size,
            sha256_hex: hex::encode(manifest.total_hash),
        });
        Ok(())
    }
}

async fn handle_server_download_v1(
    channel_id: u64,
    src_path: &Path,
    rx: &mut mpsc::Receiver<Frame>,
    transport: &SessionTransport,
    shared: &SharedServerState,
    sid_hex: &str,
    hello: FileSyncHello,
) -> Result<()> {
    let profile = hello.profile;
    profile.validate()?;

    let src_p = src_path.to_path_buf();
    let (src_file, manifest) = tokio::task::spawn_blocking(move || -> Result<_> {
        let f = Arc::new(
            File::open(&src_p)
                .with_context(|| format!("open remote source {}", src_p.display()))?,
        );
        let m = compute_manifest_fast(&src_p, profile)?;
        Ok((f, Arc::new(m)))
    })
    .await
    .map_err(|e| anyhow!("v1 download manifest worker panicked: {e}"))??;

    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: FileSyncMessage::Manifest(FileSyncManifest {
                manifest: (*manifest).clone(),
            })
            .encode(),
        })
        .await?;

    let need = match recv_filesync_msg(rx).await? {
        FileSyncMessage::NeedChunks(n) => n,
        other => bail!("expected FileSync NeedChunks, got {other:?}"),
    };

    let missing_len = need.missing_chunks.len();
    let (tx, mut chunk_rx) = mpsc::channel::<(u64, Bytes)>(STRIPE_PIPELINE_DEPTH);
    let f_clone = Arc::clone(&src_file);
    let m_clone = Arc::clone(&manifest);
    let missing = need.missing_chunks;
    let producer = tokio::task::spawn_blocking(move || -> Result<()> {
        for idx in missing {
            let meta = m_clone
                .chunks
                .get(idx as usize)
                .ok_or_else(|| anyhow!("invalid requested chunk index {idx}"))?;
            let data = read_chunk_from_open_file(&f_clone, meta, false)?;
            let len = data.len() as u64;
            let encoded = FileSyncMessage::Chunk(FileSyncChunk {
                index: meta.index,
                offset: meta.offset,
                hash: meta.hash,
                data,
            })
            .encode();
            if tx.blocking_send((len, encoded)).is_err() {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut bytes_sent = 0u64;
    while let Some((len, payload)) = chunk_rx.recv().await {
        bytes_sent = bytes_sent.saturating_add(len);
        transport
            .send_frame_pipelined(
                Frame::FileSyncMsg {
                    channel_id,
                    payload,
                },
                QosTier::Tier5Background,
            )
            .await?;
    }
    producer
        .await
        .map_err(|e| anyhow!("v1 download producer panicked: {e}"))??;

    transport
        .send_frame(Frame::FileSyncMsg {
            channel_id,
            payload: FileSyncMessage::Complete(FileSyncComplete {
                total_hash: manifest.total_hash,
                total_bytes: manifest.file_size,
                bytes_transferred: bytes_sent,
                chunks_reused: (manifest.chunks.len() as u32).saturating_sub(missing_len as u32),
                chunks_sent: missing_len as u32,
            })
            .encode(),
        })
        .await?;

    shared.record_audit(AuditEvent::FileTransfer {
        session_id: sid_hex.to_owned(),
        direction: "download".into(),
        path: src_path.to_string_lossy().into_owned(),
        bytes: manifest.file_size,
        sha256_hex: hex::encode(manifest.total_hash),
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::RwLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    use nsh_transfer::delta::{
        FileSyncHello, FileSyncManifest, FileSyncMessage, FileSyncNeedChunks,
        compute_manifest_with_profile,
    };
    use nsh_transport::{AgileConfig, CarrierKind, ImpairmentConfig, UdpImpairmentProxy};

    use crate::client::connect_agile;
    use crate::server::{NshdConfig, NshdHandle};

    static FS_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = FS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "nsh-cli-filesync-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    async fn start_test_nshd(tag: &str) -> (NshdHandle, PathBuf) {
        let dir = temp_dir(tag);
        let cfg = NshdConfig {
            quic_listen: localhost_ephemeral(),
            h2_listen: localhost_ephemeral(),
            identity_dir: dir.join("identity"),
            audit_log: None,
            stdio_mode: false,
            session_ttl_secs: 600,
        };
        let handle = NshdHandle::start(cfg).await.expect("start nshd");
        (handle, dir)
    }

    fn prng_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let mut x = seed.max(1);
        for chunk in buf.chunks_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let b = x.to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        buf
    }

    #[tokio::test]
    async fn file_sync_empty_file_and_multi_stripe_upload_download() {
        let (handle, dir) = start_test_nshd("empty-multi").await;
        let cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = connect_agile(cfg).await.expect("connect");
        assert!(mux.has_quic_bulk());

        // 1. 0-byte upload & download.
        let empty_src = dir.join("empty.bin");
        let empty_remote = dir.join("empty_remote.bin");
        let empty_dl = dir.join("empty_dl.bin");
        fs::write(&empty_src, b"").unwrap();

        let st_up = run_file_copy(
            Arc::clone(&mux),
            &empty_src,
            &empty_remote,
            true,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("0-byte upload");
        assert_eq!(st_up.total_bytes, 0);
        assert_eq!(fs::read(&empty_remote).unwrap(), b"");

        let st_dl = run_file_copy(
            Arc::clone(&mux),
            &empty_remote,
            &empty_dl,
            false,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("0-byte download");
        assert_eq!(st_dl.total_bytes, 0);
        assert_eq!(fs::read(&empty_dl).unwrap(), b"");

        // 2. 5 MiB multi-stripe (4 QUIC bulk stripes) compressible upload & download.
        let big_src = dir.join("big_5m.jsonl");
        let big_remote = dir.join("big_5m_remote.jsonl");
        let big_dl = dir.join("big_5m_dl.jsonl");
        let line = b"{\"service\":\"nsh\",\"event\":\"stream_bulk\",\"ok\":true,\"seq\":123456}\n";
        let mut comp_data = Vec::with_capacity(5 * 1024 * 1024 + 123);
        while comp_data.len() < 5 * 1024 * 1024 + 123 {
            let take = line.len().min(5 * 1024 * 1024 + 123 - comp_data.len());
            comp_data.extend_from_slice(&line[..take]);
        }
        fs::write(&big_src, &comp_data).unwrap();

        let st_big_up = run_file_copy(
            Arc::clone(&mux),
            &big_src,
            &big_remote,
            true,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("5 MiB multi-stripe upload");
        assert_eq!(st_big_up.total_bytes, comp_data.len() as u64);
        assert!(st_big_up.savings_pct > 75.0, "expected adaptive zstd savings");
        assert_eq!(fs::read(&big_remote).unwrap(), comp_data);

        let st_big_dl = run_file_copy(
            Arc::clone(&mux),
            &big_remote,
            &big_dl,
            false,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("5 MiB multi-stripe download");
        assert_eq!(st_big_dl.total_bytes, comp_data.len() as u64);
        assert!(st_big_dl.savings_pct > 75.0, "expected adaptive zstd savings");
        assert_eq!(fs::read(&big_dl).unwrap(), comp_data);

        mux.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_sync_h2_pipelined_fallback_stream_and_delta() {
        let (handle, dir) = start_test_nshd("h2-fallback").await;

        // Force H2/TCP carrier via blackholed UDP proxy so `has_quic_bulk() == false`.
        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            blackhole: true,
            ..Default::default()
        }));
        let udp_proxy = UdpImpairmentProxy::start(handle.quic_addr, udp_cfg)
            .await
            .expect("start blackholed udp proxy");

        let mut cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        cfg.hev3_delay_ms = 80;
        let mux = connect_agile(cfg).await.expect("connect over H2");
        assert_eq!(mux.client().active_carrier_kind().await, CarrierKind::H2Tcp);
        assert!(!mux.has_quic_bulk());

        let src = dir.join("h2_src.bin");
        let remote = dir.join("h2_remote.bin");
        let dl = dir.join("h2_dl.bin");
        let mut data = prng_bytes(2 * 1024 * 1024 + 777, 0xABCD_1234);
        fs::write(&src, &data).unwrap();

        // 1. Fresh pipelined stream upload over H2.
        let st1 = run_file_copy(Arc::clone(&mux), &src, &remote, true, ChunkProfile::SMALL)
            .await
            .expect("H2 stream upload");
        assert_eq!(st1.total_bytes, data.len() as u64);
        assert_eq!(fs::read(&remote).unwrap(), data);

        // 2. Fresh pipelined stream download over H2.
        let st2 = run_file_copy(Arc::clone(&mux), &remote, &dl, false, ChunkProfile::SMALL)
            .await
            .expect("H2 stream download");
        assert_eq!(st2.total_bytes, data.len() as u64);
        assert_eq!(fs::read(&dl).unwrap(), data);

        // 3. Delta upload + delta download over H2 (edit 16 KiB in middle).
        for b in &mut data[1024 * 1024..1024 * 1024 + 16 * 1024] {
            *b ^= 0x55;
        }
        fs::write(&src, &data).unwrap();

        let st3 = run_file_copy(Arc::clone(&mux), &src, &remote, true, ChunkProfile::SMALL)
            .await
            .expect("H2 delta upload");
        assert!(st3.savings_pct > 80.0, "expected >80% delta savings over H2");
        assert_eq!(fs::read(&remote).unwrap(), data);

        let st4 = run_file_copy(Arc::clone(&mux), &remote, &dl, false, ChunkProfile::SMALL)
            .await
            .expect("H2 delta download");
        assert!(st4.savings_pct > 80.0, "expected >80% delta savings over H2 download");
        assert_eq!(fs::read(&dl).unwrap(), data);

        mux.close().await;
        udp_proxy.shutdown();
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_sync_stream_mode_resumes_partial_upload_and_download() {
        let (handle, dir) = start_test_nshd("stream-resume").await;
        let cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = connect_agile(cfg).await.expect("connect");

        let file_len = 4 * 1024 * 1024 + 4321; // 5 blocks of 1 MiB
        let payload = prng_bytes(file_len, 0xFACE_B00C_9999);
        let src = dir.join("resume_stream_src.bin");
        let remote = dir.join("resume_stream_remote.bin");
        let local_dl = dir.join("resume_stream_dl.bin");
        fs::write(&src, &payload).unwrap();

        let src_file = File::open(&src).unwrap();
        let (_, quick_sig) = compute_quick_sig(&src_file).unwrap();

        // Pre-populate 3 of 5 blocks in remote `.nsh-part-*` staging (simulating interrupted upload).
        {
            let mut partial = StreamReceiver::open_or_resume(
                &remote,
                file_len as u64,
                STREAM_BLOCK_SIZE,
                quick_sig,
            )
            .unwrap();
            for idx in [0u32, 2, 4] {
                let start = idx as usize * STREAM_BLOCK_SIZE as usize;
                let end = (start + STREAM_BLOCK_SIZE as usize).min(file_len);
                let slice = &payload[start..end];
                partial
                    .write_block(idx, start as u64, slice.len() as u32, CODEC_RAW, slice)
                    .unwrap();
            }
            partial.flush_meta().unwrap();
        }

        // Resume upload: server MUST reuse the 3 existing blocks and receive only 2!
        let st_up = run_file_copy(Arc::clone(&mux), &src, &remote, true, ChunkProfile::DEFAULT)
            .await
            .expect("resumed stream upload");
        assert_eq!(st_up.chunks_reused, 3);
        assert_eq!(st_up.chunks_sent, 2);
        assert_eq!(fs::read(&remote).unwrap(), payload);

        // Now pre-populate 2 of 5 blocks in local_dl `.nsh-part-*` staging for download resume!
        let remote_file = File::open(&remote).unwrap();
        let (_, remote_sig) = compute_quick_sig(&remote_file).unwrap();
        {
            let mut partial_dl = StreamReceiver::open_or_resume(
                &local_dl,
                file_len as u64,
                STREAM_BLOCK_SIZE,
                remote_sig,
            )
            .unwrap();
            for idx in [1u32, 3] {
                let start = idx as usize * STREAM_BLOCK_SIZE as usize;
                let end = (start + STREAM_BLOCK_SIZE as usize).min(file_len);
                let slice = &payload[start..end];
                partial_dl
                    .write_block(idx, start as u64, slice.len() as u32, CODEC_RAW, slice)
                    .unwrap();
            }
            partial_dl.flush_meta().unwrap();
        }

        let st_dl = run_file_copy(
            Arc::clone(&mux),
            &remote,
            &local_dl,
            false,
            ChunkProfile::DEFAULT,
        )
        .await
        .expect("resumed stream download");
        assert_eq!(st_dl.chunks_reused, 2);
        assert_eq!(st_dl.chunks_sent, 3);
        assert_eq!(fs::read(&local_dl).unwrap(), payload);

        mux.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_sync_legacy_v1_client_compat_upload_and_download() {
        let (handle, dir) = start_test_nshd("v1-compat").await;
        let cfg = AgileConfig::new(
            handle.quic_addr,
            handle.h2_addr,
            "localhost",
            Some(handle.fingerprint.clone()),
        );
        let mux = connect_agile(cfg).await.expect("connect");

        let src = dir.join("v1_src.bin");
        let remote = dir.join("v1_remote.bin");
        let dl = dir.join("v1_dl.bin");
        let data = prng_bytes(384 * 1024, 0x1122_3344_5566);
        fs::write(&src, &data).unwrap();

        // Exercise v1 client upload & download helpers against the v2 server!
        let st_up = run_file_upload_v1(Arc::clone(&mux), &src, &remote, ChunkProfile::SMALL)
            .await
            .expect("v1 upload against v2 server");
        assert_eq!(st_up.total_bytes, data.len() as u64);
        assert_eq!(fs::read(&remote).unwrap(), data);

        let st_dl = run_file_download_v1(Arc::clone(&mux), &remote, &dl, ChunkProfile::SMALL)
            .await
            .expect("v1 download against v2 server");
        assert_eq!(st_dl.total_bytes, data.len() as u64);
        assert_eq!(fs::read(&dl).unwrap(), data);

        // Also verify raw v1 Hello protocol directly on wire.
        let raw_dst = dir.join("v1_raw_dst.bin");
        let manifest = compute_manifest_with_profile(&src, ChunkProfile::SMALL).unwrap();
        let (ch_id, mut rx) = mux
            .open_channel(
                ChannelKind::FileSync,
                QosTier::Tier5Background,
                format!("put:{}", raw_dst.display()),
            )
            .await
            .unwrap();
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Hello(FileSyncHello {
                protocol_version: FILE_SYNC_PROTOCOL_VERSION,
                file_path: raw_dst.to_string_lossy().into_owned(),
                file_size: manifest.file_size,
                profile: ChunkProfile::SMALL,
            })
            .encode(),
        })
        .await
        .unwrap();
        mux.send_frame(Frame::FileSyncMsg {
            channel_id: ch_id,
            payload: FileSyncMessage::Manifest(FileSyncManifest {
                manifest: manifest.clone(),
            })
            .encode(),
        })
        .await
        .unwrap();
        let need = match recv_filesync_msg(&mut rx).await.unwrap() {
            FileSyncMessage::NeedChunks(FileSyncNeedChunks { missing_chunks }) => missing_chunks,
            other => panic!("expected NeedChunks, got {other:?}"),
        };
        assert_eq!(need.len(), manifest.chunks.len());
        mux.unregister_channel(ch_id).await;

        mux.close().await;
        handle.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
