//! Segmented `zstd`-compressed scrollback ring log (NSH Whitepaper §4.1).
//!
//! Stores lossless raw PTY bytes in 8 KiB compressed chunks indexed by 64-bit `seq`,
//! bounded by a configurable compressed RAM cap (default 4 MiB) with FIFO eviction,
//! [`GapDescriptor`] reporting, fast O(log N) range fetch for lazy Tier-5 backfill, and
//! cross-chunk byte search.

use std::collections::VecDeque;

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, Result};

/// Default raw chunk size before sealing and compressing with zstd (8 KiB).
pub const DEFAULT_SCROLLBACK_CHUNK_SIZE: usize = 8 * 1024;

/// Default maximum compressed RAM footprint for the scrollback ring (4 MiB).
pub const DEFAULT_SCROLLBACK_MAX_COMPRESSED: usize = 4 * 1024 * 1024;

/// Default zstd compression level (fast interactive level 3).
pub const DEFAULT_SCROLLBACK_ZSTD_LEVEL: i32 = 3;

/// Describes a contiguous byte range evicted from the scrollback ring due to RAM caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapDescriptor {
    /// Inclusive starting byte sequence number of the evicted region.
    pub seq_start: u64,
    /// Exclusive ending byte sequence number of the evicted region.
    pub seq_end: u64,
    /// Total raw bytes omitted (`seq_end - seq_start`).
    pub skipped_bytes: u64,
}

/// Result of fetching a `[seq_start .. seq_end)` range from [`ScrollbackRing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeFetch {
    /// Raw bytes covering `[actual_start .. actual_end)`.
    pub data: Bytes,
    /// Inclusive start sequence number of `data`.
    pub actual_start: u64,
    /// Exclusive end sequence number of `data`.
    pub actual_end: u64,
    /// Present if part or all of the requested range was previously evicted.
    pub gap: Option<GapDescriptor>,
}

#[derive(Debug, Clone)]
struct CompressedChunk {
    seq_start: u64,
    seq_end: u64,
    compressed: Bytes,
}

/// Segmented `zstd`-compressed scrollback ring log indexed by 64-bit byte sequence numbers.
#[derive(Debug, Clone)]
pub struct ScrollbackRing {
    chunks: VecDeque<CompressedChunk>,
    active: Vec<u8>,
    active_seq_start: u64,
    next_seq: u64,
    evicted_through_seq: u64,
    compressed_bytes: usize,
    chunk_size: usize,
    max_compressed_bytes: usize,
    zstd_level: i32,
}

impl Default for ScrollbackRing {
    fn default() -> Self {
        Self::new(DEFAULT_SCROLLBACK_MAX_COMPRESSED)
    }
}

impl ScrollbackRing {
    /// Creates a new scrollback ring with 8 KiB chunks and the given compressed RAM cap.
    pub fn new(max_compressed_bytes: usize) -> Self {
        Self::with_config(
            DEFAULT_SCROLLBACK_CHUNK_SIZE,
            max_compressed_bytes,
            DEFAULT_SCROLLBACK_ZSTD_LEVEL,
        )
    }

    /// Creates a scrollback ring with explicit chunk size, compressed RAM cap, and zstd level.
    pub fn with_config(
        chunk_size: usize,
        max_compressed_bytes: usize,
        zstd_level: i32,
    ) -> Self {
        let chunk_size = chunk_size.max(64);
        Self {
            chunks: VecDeque::new(),
            active: Vec::with_capacity(chunk_size),
            active_seq_start: 0,
            next_seq: 0,
            evicted_through_seq: 0,
            compressed_bytes: 0,
            chunk_size,
            max_compressed_bytes,
            zstd_level,
        }
    }

    /// Appends raw PTY bytes into the scrollback ring.
    ///
    /// Returns `(start_seq, evicted_gap)` where `start_seq` is the 64-bit sequence offset
    /// of the first appended byte, and `evicted_gap` describes any oldest chunks evicted
    /// during this append to remain within `max_compressed_bytes`.
    pub fn append(&mut self, data: &[u8]) -> Result<(u64, Option<GapDescriptor>)> {
        let start_seq = self.next_seq;
        if data.is_empty() {
            return Ok((start_seq, None));
        }

        let mut gap_start: Option<u64> = None;
        let mut gap_end: u64 = 0;

        let mut remaining = data;
        while !remaining.is_empty() {
            let space = self.chunk_size - self.active.len();
            let take = remaining.len().min(space);
            self.active.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];

            if self.active.len() == self.chunk_size
                && let Some(evicted) = self.seal_active_chunk()?
            {
                gap_start.get_or_insert(evicted.seq_start);
                gap_end = evicted.seq_end;
            }
        }

        self.next_seq = self.next_seq.saturating_add(data.len() as u64);
        let gap = gap_start.map(|s| GapDescriptor {
            seq_start: s,
            seq_end: gap_end,
            skipped_bytes: gap_end.saturating_sub(s),
        });
        Ok((start_seq, gap))
    }

    /// Seals the currently open uncompressed tail buffer into a compressed zstd chunk.
    pub fn flush(&mut self) -> Result<Option<GapDescriptor>> {
        if self.active.is_empty() {
            return Ok(None);
        }
        self.seal_active_chunk()
    }

    fn seal_active_chunk(&mut self) -> Result<Option<GapDescriptor>> {
        let raw_len = self.active.len() as u64;
        let compressed_vec = zstd::bulk::compress(&self.active, self.zstd_level)
            .map_err(|e| ProtocolError::Compression(e.to_string()))?;
        let compressed = Bytes::from(compressed_vec);
        let seq_start = self.active_seq_start;
        let seq_end = seq_start.saturating_add(raw_len);

        self.compressed_bytes += compressed.len();
        self.chunks.push_back(CompressedChunk {
            seq_start,
            seq_end,
            compressed,
        });
        self.active.clear();
        self.active_seq_start = seq_end;

        let mut evicted_start: Option<u64> = None;
        let mut evicted_end: u64 = 0;

        while self.compressed_bytes > self.max_compressed_bytes {
            let Some(oldest) = self.chunks.pop_front() else {
                break;
            };
            self.compressed_bytes = self.compressed_bytes.saturating_sub(oldest.compressed.len());
            evicted_start.get_or_insert(oldest.seq_start);
            evicted_end = oldest.seq_end;
            self.evicted_through_seq = oldest.seq_end;
        }

        Ok(evicted_start.map(|s| GapDescriptor {
            seq_start: s,
            seq_end: evicted_end,
            skipped_bytes: evicted_end.saturating_sub(s),
        }))
    }

    /// Fetches raw bytes in `[seq_start .. seq_end)` using O(log N) chunk lookup.
    ///
    /// If `seq_start` precedes the earliest retained byte, `RangeFetch::gap` reports the
    /// exact omitted [`GapDescriptor`] and `data` contains the remaining available portion.
    pub fn fetch_range(&self, seq_start: u64, seq_end: u64) -> Result<RangeFetch> {
        if seq_start > seq_end {
            return Err(ProtocolError::InvalidRange {
                start: seq_start,
                end: seq_end,
            });
        }

        let req_end = seq_end.min(self.next_seq);
        if seq_start >= req_end {
            let clamped = seq_start.min(self.next_seq);
            return Ok(RangeFetch {
                data: Bytes::new(),
                actual_start: clamped,
                actual_end: clamped,
                gap: None,
            });
        }

        let earliest = self.earliest_seq();
        let (effective_start, gap) = if seq_start < earliest {
            let gap_end = req_end.min(earliest);
            let gap = GapDescriptor {
                seq_start,
                seq_end: gap_end,
                skipped_bytes: gap_end - seq_start,
            };
            (earliest.min(req_end), Some(gap))
        } else {
            (seq_start, None)
        };

        let mut out = BytesMut::with_capacity((req_end - effective_start) as usize);

        if effective_start < req_end {
            // Binary search for the first chunk with chunk.seq_end > effective_start
            let start_idx = self
                .chunks
                .partition_point(|chunk| chunk.seq_end <= effective_start);

            for chunk in self.chunks.range(start_idx..) {
                if chunk.seq_start >= req_end {
                    break;
                }
                let raw_cap = (chunk.seq_end - chunk.seq_start) as usize;
                let decompressed = zstd::bulk::decompress(&chunk.compressed, raw_cap)
                    .map_err(|e| ProtocolError::Compression(e.to_string()))?;

                let lo = effective_start.saturating_sub(chunk.seq_start) as usize;
                let hi = (req_end.min(chunk.seq_end) - chunk.seq_start) as usize;
                out.extend_from_slice(&decompressed[lo..hi]);
            }

            // Append overlap from active uncompressed tail buffer
            if !self.active.is_empty() && req_end > self.active_seq_start {
                let lo = effective_start.saturating_sub(self.active_seq_start) as usize;
                let hi = (req_end - self.active_seq_start) as usize;
                out.extend_from_slice(&self.active[lo..hi]);
            }
        }

        Ok(RangeFetch {
            data: out.freeze(),
            actual_start: effective_start,
            actual_end: req_end,
            gap,
        })
    }

    /// Searches all retained scrollback bytes for `needle` (including across 8 KiB chunk
    /// boundaries), returning up to `max_matches` exact 64-bit starting `seq` offsets.
    pub fn search(&self, needle: &[u8], max_matches: usize) -> Result<Vec<u64>> {
        if needle.is_empty() || max_matches == 0 {
            return Ok(Vec::new());
        }

        let overlap_len = needle.len().saturating_sub(1);
        let mut matches = Vec::new();
        let mut carry: Vec<u8> = Vec::with_capacity(overlap_len);
        let mut carry_seq: u64 = self.earliest_seq();

        let mut scan_segment = |seg_seq: u64, seg: &[u8]| -> bool {
            if matches.len() >= max_matches {
                return true;
            }
            if carry.is_empty() {
                // Direct search inside segment
                for (pos, window) in seg.windows(needle.len()).enumerate() {
                    if window == needle {
                        matches.push(seg_seq + pos as u64);
                        if matches.len() >= max_matches {
                            return true;
                        }
                    }
                }
            } else {
                // Combine boundary carry + current segment
                let combined_seq = carry_seq;
                let mut combined = Vec::with_capacity(carry.len() + seg.len());
                combined.extend_from_slice(&carry);
                combined.extend_from_slice(seg);
                for (pos, window) in combined.windows(needle.len()).enumerate() {
                    if window == needle {
                        matches.push(combined_seq + pos as u64);
                        if matches.len() >= max_matches {
                            return true;
                        }
                    }
                }
            }

            if overlap_len > 0 {
                // Retain trailing `overlap_len` bytes for cross-chunk match continuity
                if seg.len() >= overlap_len {
                    carry.clear();
                    carry.extend_from_slice(&seg[seg.len() - overlap_len..]);
                    carry_seq = seg_seq + (seg.len() - overlap_len) as u64;
                } else {
                    carry.extend_from_slice(seg);
                    if carry.len() > overlap_len {
                        let excess = carry.len() - overlap_len;
                        carry.drain(..excess);
                        carry_seq += excess as u64;
                    }
                }
            }
            false
        };

        for chunk in &self.chunks {
            let raw_cap = (chunk.seq_end - chunk.seq_start) as usize;
            let decompressed = zstd::bulk::decompress(&chunk.compressed, raw_cap)
                .map_err(|e| ProtocolError::Compression(e.to_string()))?;
            if scan_segment(chunk.seq_start, &decompressed) {
                return Ok(matches);
            }
        }

        if !self.active.is_empty() {
            let _ = scan_segment(self.active_seq_start, &self.active);
        }

        Ok(matches)
    }

    /// Earliest byte sequence number currently available in the ring.
    #[inline]
    pub fn earliest_seq(&self) -> u64 {
        self.chunks
            .front()
            .map(|c| c.seq_start)
            .unwrap_or(self.active_seq_start)
    }

    /// Next byte sequence number (total raw bytes ever appended).
    #[inline]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Cumulative eviction gap from sequence `0`, if any chunks have been evicted.
    #[inline]
    pub fn evicted_gap(&self) -> Option<GapDescriptor> {
        if self.evicted_through_seq > 0 {
            Some(GapDescriptor {
                seq_start: 0,
                seq_end: self.evicted_through_seq,
                skipped_bytes: self.evicted_through_seq,
            })
        } else {
            None
        }
    }

    /// Total compressed bytes currently held by sealed zstd chunks.
    #[inline]
    pub fn compressed_bytes(&self) -> usize {
        self.compressed_bytes
    }

    /// Configured maximum compressed bytes cap.
    #[inline]
    pub fn max_compressed_bytes(&self) -> usize {
        self.max_compressed_bytes
    }

    /// Number of sealed compressed chunks currently in the ring.
    #[inline]
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Total uncompressed raw bytes currently retrievable (sealed + active buffer).
    #[inline]
    pub fn retained_raw_bytes(&self) -> u64 {
        self.next_seq.saturating_sub(self.earliest_seq())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_compress_and_exact_range_fetch() {
        let mut ring = ScrollbackRing::default();

        // Write 32 KiB + 500 B of realistic ANSI terminal lines (4 sealed 8 KiB chunks + tail)
        let mut expected = Vec::new();
        for i in 0..700 {
            let line = format!("\x1b[36mline-{i:04}\x1b[0m: building crates/nsh-proto...\r\n");
            let (seq, gap) = ring.append(line.as_bytes()).unwrap();
            assert_eq!(seq, expected.len() as u64);
            assert!(gap.is_none());
            expected.extend_from_slice(line.as_bytes());
        }

        assert!(ring.chunk_count() >= 4);
        assert!(ring.compressed_bytes() < expected.len() / 2);

        // Fetch full range
        let full = ring.fetch_range(0, expected.len() as u64).unwrap();
        assert!(full.gap.is_none());
        assert_eq!(full.actual_start, 0);
        assert_eq!(full.actual_end, expected.len() as u64);
        assert_eq!(&full.data[..], &expected[..]);

        // Fetch a slice straddling multiple 8 KiB chunk boundaries and into the active tail
        let start = 7_900u64;
        let end = expected.len() as u64 - 10;
        let mid = ring.fetch_range(start, end).unwrap();
        assert!(mid.gap.is_none());
        assert_eq!(&mid.data[..], &expected[start as usize..end as usize]);
    }

    #[test]
    fn fifo_eviction_enforces_cap_and_reports_gap_descriptor() {
        // Small cap of 4 KiB compressed with 1 KiB chunks
        let mut ring = ScrollbackRing::with_config(1024, 4096, 3);

        // Generate high-entropy incompressible pseudo-random chunks so each chunk is ~1 KiB compressed
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut all_data = Vec::new();
        let mut saw_eviction = false;

        for _ in 0..16 {
            let mut chunk = vec![0u8; 1024];
            for b in &mut chunk {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            let (_, gap) = ring.append(&chunk).unwrap();
            if let Some(g) = gap {
                saw_eviction = true;
                assert_eq!(g.skipped_bytes, g.seq_end - g.seq_start);
            }
            all_data.extend_from_slice(&chunk);
            assert!(ring.compressed_bytes() <= 4096);
        }

        assert!(saw_eviction);
        let earliest = ring.earliest_seq();
        assert!(earliest > 0);
        assert_eq!(
            ring.evicted_gap(),
            Some(GapDescriptor {
                seq_start: 0,
                seq_end: earliest,
                skipped_bytes: earliest,
            })
        );

        // Fetching from 0 returns exact GapDescriptor + intact retained tail
        let fetch = ring.fetch_range(0, all_data.len() as u64).unwrap();
        assert_eq!(
            fetch.gap,
            Some(GapDescriptor {
                seq_start: 0,
                seq_end: earliest,
                skipped_bytes: earliest,
            })
        );
        assert_eq!(fetch.actual_start, earliest);
        assert_eq!(fetch.actual_end, all_data.len() as u64);
        assert_eq!(&fetch.data[..], &all_data[earliest as usize..]);
    }

    #[test]
    fn cross_chunk_search_finds_exact_seq_offsets() {
        let mut ring = ScrollbackRing::with_config(64, 64 * 1024, 3);
        let mut raw = vec![b'.'; 60];
        // Place "NEEDLE" right across the 64-byte boundary (offset 60..66)
        raw.extend_from_slice(b"NEEDLE");
        raw.extend_from_slice(&[b'x'; 70]);
        // Place a second "NEEDLE" inside the active tail buffer
        let second_offset = raw.len() as u64;
        raw.extend_from_slice(b"NEEDLE!!");

        ring.append(&raw).unwrap();
        let hits = ring.search(b"NEEDLE", 10).unwrap();
        assert_eq!(hits, vec![60, second_offset]);

        // Max matches cap respected
        let one_hit = ring.search(b"NEEDLE", 1).unwrap();
        assert_eq!(one_hit, vec![60]);
    }

    #[test]
    fn invalid_range_and_flush_edge_cases() {
        let mut ring = ScrollbackRing::default();
        assert_eq!(
            ring.fetch_range(10, 5),
            Err(ProtocolError::InvalidRange { start: 10, end: 5 })
        );

        ring.append(b"short tail").unwrap();
        assert_eq!(ring.chunk_count(), 0);
        ring.flush().unwrap();
        assert_eq!(ring.chunk_count(), 1);
        let fetched = ring.fetch_range(0, 100).unwrap();
        assert_eq!(&fetched.data[..], b"short tail");

        // Fetch completely past next_seq returns empty with no gap
        let past = ring.fetch_range(500, 600).unwrap();
        assert!(past.data.is_empty());
        assert!(past.gap.is_none());
    }
}
