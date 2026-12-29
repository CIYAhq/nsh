//! Plane A bounded, segmented zstd-compressed PTY byte ring log.
//!
//! Stores raw PTY output verbatim in 8 KiB chunks compressed with `zstd` and indexed by
//! 64-bit byte sequence numbers (`seq`), supporting lossless reconnect replay (<= 256 KiB)
//! and on-demand lazy scrollback backfill after > 256 KiB sleep-resume or flood coalescing.

use crate::PtyError;
use std::collections::VecDeque;

/// Default target uncompressed chunk size (8 KiB, matching whitepaper §4.1).
pub const DEFAULT_SEGMENT_BYTES: usize = 8 * 1024;
/// Default maximum compressed RAM budget (4 MiB).
pub const DEFAULT_RING_MAX_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;
/// Reconnect threshold above which server emits a viewport snapshot + Gap Descriptor.
pub const RECONNECT_RAW_THRESHOLD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct CompressedSegment {
    seq_start: u64,
    seq_end: u64,
    uncompressed_len: usize,
    zstd_bytes: Vec<u8>,
}

/// Bounded zstd-compressed ring log of raw Plane A PTY output bytes.
#[derive(Debug)]
pub struct ScrollbackRingLog {
    segments: VecDeque<CompressedSegment>,
    active_buf: Vec<u8>,
    active_seq_start: u64,
    next_seq: u64,
    max_compressed_bytes: usize,
    segment_target_bytes: usize,
    total_compressed_bytes: usize,
    compression_level: i32,
}

impl Default for ScrollbackRingLog {
    fn default() -> Self {
        Self::new(DEFAULT_RING_MAX_COMPRESSED_BYTES, DEFAULT_SEGMENT_BYTES)
    }
}

impl ScrollbackRingLog {
    /// Create a new bounded ring log with `max_compressed_bytes` RAM cap and `segment_target_bytes` chunk size.
    #[must_use]
    pub fn new(max_compressed_bytes: usize, segment_target_bytes: usize) -> Self {
        let seg_target = segment_target_bytes.max(512);
        Self {
            segments: VecDeque::new(),
            active_buf: Vec::with_capacity(seg_target),
            active_seq_start: 0,
            next_seq: 0,
            max_compressed_bytes: max_compressed_bytes.max(1024),
            segment_target_bytes: seg_target,
            total_compressed_bytes: 0,
            compression_level: 3,
        }
    }

    /// Append raw PTY bytes at the current stream sequence position, returning `(seq_start, seq_end)`.
    pub fn append(&mut self, raw: &[u8]) -> Result<(u64, u64), PtyError> {
        let start = self.next_seq;
        if raw.is_empty() {
            return Ok((start, start));
        }

        let mut remaining = raw;
        while !remaining.is_empty() {
            let space = self.segment_target_bytes.saturating_sub(self.active_buf.len());
            let take = remaining.len().min(space.max(1));
            self.active_buf.extend_from_slice(&remaining[..take]);
            self.next_seq = self.next_seq.saturating_add(take as u64);
            remaining = &remaining[take..];

            if self.active_buf.len() >= self.segment_target_bytes {
                self.seal_active_segment()?;
            }
        }

        Ok((start, self.next_seq))
    }

    /// Seal and zstd-compress the active buffer into the ring.
    fn seal_active_segment(&mut self) -> Result<(), PtyError> {
        if self.active_buf.is_empty() {
            return Ok(());
        }
        let uncompressed_len = self.active_buf.len();
        let seq_start = self.active_seq_start;
        let seq_end = seq_start + uncompressed_len as u64;
        let zstd_bytes = zstd::bulk::compress(&self.active_buf, self.compression_level)
            .map_err(|e| PtyError::Compression(e.to_string()))?;

        self.total_compressed_bytes += zstd_bytes.len();
        self.segments.push_back(CompressedSegment {
            seq_start,
            seq_end,
            uncompressed_len,
            zstd_bytes,
        });
        self.active_buf.clear();
        self.active_seq_start = seq_end;

        // Enforce compressed memory ceiling by evicting oldest segments.
        while self.total_compressed_bytes > self.max_compressed_bytes && self.segments.len() > 1 {
            if let Some(evicted) = self.segments.pop_front() {
                self.total_compressed_bytes =
                    self.total_compressed_bytes.saturating_sub(evicted.zstd_bytes.len());
            }
        }
        Ok(())
    }

    /// Read raw bytes covering `[seq_start..seq_end)` (clamped to currently retained range).
    pub fn read_range(&self, seq_start: u64, seq_end: u64) -> Result<Vec<u8>, PtyError> {
        if seq_end <= seq_start {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();

        for seg in &self.segments {
            if seg.seq_end <= seq_start {
                continue;
            }
            if seg.seq_start >= seq_end {
                break;
            }
            let raw = zstd::bulk::decompress(&seg.zstd_bytes, seg.uncompressed_len)
                .map_err(|e| PtyError::Compression(e.to_string()))?;
            let lo = seq_start.saturating_sub(seg.seq_start) as usize;
            let hi = (seq_end.min(seg.seq_end) - seg.seq_start) as usize;
            out.extend_from_slice(&raw[lo..hi]);
        }

        let active_end = self.active_seq_start + self.active_buf.len() as u64;
        if active_end > seq_start && self.active_seq_start < seq_end {
            let lo = seq_start.saturating_sub(self.active_seq_start) as usize;
            let hi = (seq_end.min(active_end) - self.active_seq_start) as usize;
            out.extend_from_slice(&self.active_buf[lo..hi]);
        }

        Ok(out)
    }

    /// Returns `(oldest_seq, newest_seq)` currently retained in the ring.
    #[must_use]
    pub fn available_seq_range(&self) -> (u64, u64) {
        let oldest = self
            .segments
            .front()
            .map(|s| s.seq_start)
            .unwrap_or(self.active_seq_start);
        (oldest, self.next_seq)
    }

    /// Current compressed bytes stored across sealed segments.
    #[inline]
    #[must_use]
    pub fn total_compressed_bytes(&self) -> usize {
        self.total_compressed_bytes
    }

    /// Current stream write head sequence number.
    #[inline]
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns `true` if missed compressed+unsealed bytes since `client_seq` exceed 256 KiB,
    /// signaling that reconnect should emit a `PassiveVtObserver::render_viewport_snapshot()`
    /// + Gap Descriptor instead of raw replay.
    #[must_use]
    pub fn should_use_snapshot_resume(&self, client_seq: u64) -> bool {
        let (oldest, newest) = self.available_seq_range();
        if client_seq < oldest {
            return true;
        }
        if client_seq >= newest {
            return false;
        }
        let mut compressed_delta = 0usize;
        for seg in &self.segments {
            if seg.seq_end > client_seq {
                compressed_delta += seg.zstd_bytes.len();
            }
        }
        compressed_delta += self.active_buf.len();
        compressed_delta > RECONNECT_RAW_THRESHOLD_BYTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_bounded_eviction() {
        let mut ring = ScrollbackRingLog::new(4096, 1024);
        let mut expected = Vec::new();
        for i in 0..10u32 {
            let line = format!("line-{i:04}: {}\n", "abcdef0123456789".repeat(20));
            expected.extend_from_slice(line.as_bytes());
            ring.append(line.as_bytes()).unwrap();
        }
        let (oldest, newest) = ring.available_seq_range();
        assert_eq!(newest, expected.len() as u64);
        let read_back = ring.read_range(oldest, newest).unwrap();
        assert_eq!(read_back, expected[oldest as usize..newest as usize]);
        assert!(ring.total_compressed_bytes() <= 4096);
    }
}
