//! Bounded, time-bucketed 0-RTT anti-replay strike register.
//!
//! Enforces two invariants on `CARRIER_ATTACH` 0-RTT frames:
//! 1. No duplicate `(session_id, carrier_epoch, binding_mac)` within the active time window.
//! 2. Strictly monotonic `carrier_epoch` per `session_id` (`epoch > last_seen_epoch`).

use std::collections::{BTreeMap, HashMap, HashSet};

use thiserror::Error;

/// Default bucket duration in seconds (60 s).
pub const DEFAULT_BUCKET_DURATION_SECS: u64 = 60;
/// Default number of retained time buckets (10 × 60 s = 10 min window).
pub const DEFAULT_NUM_BUCKETS: usize = 10;
/// Default maximum number of active strike entries across all buckets.
pub const DEFAULT_MAX_ENTRIES: usize = 100_000;
/// Default maximum number of tracked sessions for epoch monotonicity.
pub const DEFAULT_MAX_SESSIONS: usize = 100_000;

/// Errors returned when a 0-RTT `CARRIER_ATTACH` request fails anti-replay validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReplayError {
    #[error("replayed 0-RTT token detected for carrier epoch {carrier_epoch}")]
    DuplicateToken {
        session_id: [u8; 16],
        carrier_epoch: u64,
    },
    #[error("non-monotonic carrier epoch: received {received}, last seen {last_seen}")]
    NonMonotonicEpoch {
        session_id: [u8; 16],
        received: u64,
        last_seen: u64,
    },
    #[error("strike register capacity reached ({max_entries} active entries)")]
    RegisterFull { max_entries: usize },
    #[error("tracked session capacity reached ({max_sessions} active sessions)")]
    SessionTableFull { max_sessions: usize },
}

#[derive(Debug, Clone, Copy)]
struct SessionEpochRecord {
    last_epoch: u64,
    last_seen_unix: u64,
}

/// Bounded time-bucketed anti-replay strike register for 0-RTT carrier resumption.
#[derive(Debug)]
pub struct ZeroRttStrikeRegister {
    bucket_duration_secs: u64,
    num_buckets: usize,
    max_entries: usize,
    max_sessions: usize,
    buckets: BTreeMap<u64, HashSet<[u8; 32]>>,
    total_entries: usize,
    session_epochs: HashMap<[u8; 16], SessionEpochRecord>,
}

impl ZeroRttStrikeRegister {
    /// Create a bounded strike register with custom bucket width, bucket count, and entry cap.
    pub fn new(bucket_duration_secs: u64, num_buckets: usize, max_entries: usize) -> Self {
        Self {
            bucket_duration_secs: bucket_duration_secs.max(1),
            num_buckets: num_buckets.max(1),
            max_entries: max_entries.max(1),
            max_sessions: max_entries.max(1024),
            buckets: BTreeMap::new(),
            total_entries: 0,
            session_epochs: HashMap::new(),
        }
    }

    /// Create a strike register with NSH production defaults (10-minute window, 100k cap).
    pub fn with_defaults() -> Self {
        Self {
            bucket_duration_secs: DEFAULT_BUCKET_DURATION_SECS,
            num_buckets: DEFAULT_NUM_BUCKETS,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            buckets: BTreeMap::new(),
            total_entries: 0,
            session_epochs: HashMap::new(),
        }
    }

    /// Override the maximum number of tracked sessions.
    pub fn with_max_sessions(mut self, max_sessions: usize) -> Self {
        self.max_sessions = max_sessions.max(1);
        self
    }

    fn strike_digest(
        session_id: &[u8; 16],
        carrier_epoch: u64,
        binding_mac: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"nsh-0rtt-strike-v1");
        hasher.update(session_id);
        hasher.update(&carrier_epoch.to_be_bytes());
        hasher.update(binding_mac);
        *hasher.finalize().as_bytes()
    }

    fn bucket_id(&self, now_unix: u64) -> u64 {
        now_unix / self.bucket_duration_secs
    }

    /// Evict expired time buckets strictly older than the active window at `now_unix`.
    pub fn prune(&mut self, now_unix: u64) {
        let current_bucket = self.bucket_id(now_unix);
        let min_bucket = current_bucket.saturating_sub((self.num_buckets - 1) as u64);

        let expired_keys: Vec<u64> = self
            .buckets
            .keys()
            .copied()
            .take_while(|&b| b < min_bucket)
            .collect();

        for b in expired_keys {
            if let Some(removed) = self.buckets.remove(&b) {
                self.total_entries = self.total_entries.saturating_sub(removed.len());
            }
        }
    }

    /// Validate and atomically record `(session_id, carrier_epoch, binding_mac)` at `now_unix`.
    ///
    /// Rejects:
    /// - Any exact duplicate within the active time window.
    /// - Any non-monotonic `carrier_epoch` (`carrier_epoch <= last_seen`) for `session_id`.
    /// - Any insertion that would exceed the bounded memory limit (fail-closed).
    pub fn check_and_record(
        &mut self,
        session_id: [u8; 16],
        carrier_epoch: u64,
        binding_mac: [u8; 32],
        now_unix: u64,
    ) -> Result<(), ReplayError> {
        self.prune(now_unix);

        let digest = Self::strike_digest(&session_id, carrier_epoch, &binding_mac);

        // 1. Check duplicate token across all active buckets first.
        if self.buckets.values().any(|set| set.contains(&digest)) {
            return Err(ReplayError::DuplicateToken {
                session_id,
                carrier_epoch,
            });
        }

        // 2. Enforce strictly monotonic carrier_epoch per session.
        if let Some(rec) = self.session_epochs.get(&session_id)
            && carrier_epoch <= rec.last_epoch
        {
            return Err(ReplayError::NonMonotonicEpoch {
                session_id,
                received: carrier_epoch,
                last_seen: rec.last_epoch,
            });
        }

        // 3. Enforce bounded capacity (fail-closed anti-replay).
        if self.total_entries >= self.max_entries {
            return Err(ReplayError::RegisterFull {
                max_entries: self.max_entries,
            });
        }

        if !self.session_epochs.contains_key(&session_id)
            && self.session_epochs.len() >= self.max_sessions
        {
            // Evict expired idle sessions before failing closed.
            let window_secs = self
                .bucket_duration_secs
                .saturating_mul(self.num_buckets as u64);
            let cutoff = now_unix.saturating_sub(window_secs);
            self.session_epochs.retain(|_, rec| rec.last_seen_unix >= cutoff);

            if self.session_epochs.len() >= self.max_sessions {
                return Err(ReplayError::SessionTableFull {
                    max_sessions: self.max_sessions,
                });
            }
        }

        // 4. Commit both strike entry and monotonic epoch watermark.
        let bucket = self.bucket_id(now_unix);
        self.buckets.entry(bucket).or_default().insert(digest);
        self.total_entries += 1;
        self.session_epochs.insert(
            session_id,
            SessionEpochRecord {
                last_epoch: carrier_epoch,
                last_seen_unix: now_unix,
            },
        );

        Ok(())
    }

    /// Return the highest accepted `carrier_epoch` for `session_id`, if any.
    pub fn highest_epoch(&self, session_id: &[u8; 16]) -> Option<u64> {
        self.session_epochs.get(session_id).map(|r| r.last_epoch)
    }

    /// Number of active strike entries currently stored across all buckets.
    pub fn active_entries(&self) -> usize {
        self.total_entries
    }

    /// Number of active time buckets currently retained.
    pub fn active_buckets(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_monotonic_epochs_and_rejects_replays() {
        let mut reg = ZeroRttStrikeRegister::new(60, 5, 1024);
        let sid = [0x10; 16];
        let mac1 = [0xA1; 32];
        let mac2 = [0xA2; 32];

        reg.check_and_record(sid, 1, mac1, 1000).unwrap();
        assert_eq!(reg.highest_epoch(&sid), Some(1));

        // Exact replay must be rejected.
        let err = reg.check_and_record(sid, 1, mac1, 1001).unwrap_err();
        assert_eq!(
            err,
            ReplayError::DuplicateToken {
                session_id: sid,
                carrier_epoch: 1
            }
        );

        // Same epoch with a different MAC is still non-monotonic and rejected.
        let err = reg.check_and_record(sid, 1, mac2, 1002).unwrap_err();
        assert_eq!(
            err,
            ReplayError::NonMonotonicEpoch {
                session_id: sid,
                received: 1,
                last_seen: 1
            }
        );

        // Strictly higher epoch succeeds.
        reg.check_and_record(sid, 2, mac2, 1005).unwrap();
        assert_eq!(reg.highest_epoch(&sid), Some(2));

        // Regressing to an older epoch is rejected.
        let err = reg.check_and_record(sid, 0, [0xA3; 32], 1010).unwrap_err();
        assert_eq!(
            err,
            ReplayError::NonMonotonicEpoch {
                session_id: sid,
                received: 0,
                last_seen: 2
            }
        );
    }

    #[test]
    fn time_buckets_prune_and_capacity_is_bounded() {
        let mut reg = ZeroRttStrikeRegister::new(10, 3, 2);
        let s1 = [1u8; 16];
        let s2 = [2u8; 16];
        let s3 = [3u8; 16];

        reg.check_and_record(s1, 1, [0x01; 32], 100).unwrap();
        reg.check_and_record(s2, 1, [0x02; 32], 105).unwrap();
        assert_eq!(reg.active_entries(), 2);

        // Bounded register rejects 3rd entry fail-closed while window is full.
        let err = reg.check_and_record(s3, 1, [0x03; 32], 109).unwrap_err();
        assert_eq!(err, ReplayError::RegisterFull { max_entries: 2 });

        // Advancing past 3×10s = 30s prunes the old bucket, allowing fresh entries.
        reg.check_and_record(s3, 1, [0x03; 32], 140).unwrap();
        assert_eq!(reg.active_entries(), 1);
        assert_eq!(reg.active_buckets(), 1);

        // Even after strike bucket pruning, monotonic epoch watermark still blocks old epoch for s1!
        let err = reg.check_and_record(s1, 1, [0x99; 32], 141).unwrap_err();
        assert_eq!(
            err,
            ReplayError::NonMonotonicEpoch {
                session_id: s1,
                received: 1,
                last_seen: 1
            }
        );
    }
}
