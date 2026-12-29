//! Tamper-evident, hash-chained, Ed25519-signed structured audit log (`AuditChain`).
//!
//! Each entry computes `H_i = blake3(H_{i-1} || cbor(envelope_i))` and signs the
//! resulting entry digest with the host's Ed25519 audit key. Any modification,
//! reordering, middle deletion, or prefix/tail truncation is cryptographically detected.

use aws_lc_rs::constant_time;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Genesis chain hash (`H_{-1}`) preceding entry `seq == 0`.
pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

const AUDIT_SIG_DOMAIN: &[u8] = b"nsh-audit-v1\0";

/// Structured security and session lifecycle audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEvent {
    SessionStart {
        session_id: String,
        user: String,
        remote_addr: String,
        auth_tier: String,
        pq_suite: u16,
        kx_group: String,
    },
    AuthResult {
        session_id: String,
        user: String,
        auth_tier: String,
        success: bool,
        detail: String,
    },
    PqSuiteNegotiated {
        session_id: String,
        suite_id: u16,
        kx_group: String,
        cipher_suite: String,
    },
    PqRekey {
        session_id: String,
        rekey_epoch: u64,
        algorithm: String,
    },
    CarrierMigration {
        session_id: String,
        from_carrier: String,
        to_carrier: String,
        carrier_epoch: u64,
    },
    ExecCommand {
        session_id: String,
        argv: Vec<String>,
        cwd: String,
        exit_code: Option<i32>,
    },
    PortForward {
        session_id: String,
        direction: String,
        bind_addr: String,
        target_addr: String,
        protocol: String,
    },
    FileTransfer {
        session_id: String,
        direction: String,
        path: String,
        bytes: u64,
        sha256_hex: String,
    },
    DelegationUsed {
        session_id: String,
        token_id_hex: String,
        delegator_fp: String,
        delegate_host_fp: String,
        target_host_fp: String,
        scope_summary: String,
    },
    SessionEnd {
        session_id: String,
        reason: String,
        duration_secs: u64,
    },
}

/// A single hash-chained, Ed25519-signed audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub prev_hash: [u8; 32],
    pub event: AuditEvent,
    pub entry_hash: [u8; 32],
    pub signature: Vec<u8>,
}

/// Canonical CBOR envelope hashed into `H_i = blake3(H_{i-1} || cbor(envelope_i))`.
#[derive(Serialize)]
struct EventEnvelope<'a> {
    seq: u64,
    timestamp_unix: u64,
    event: &'a AuditEvent,
}

/// Errors produced when generating or appending to an [`AuditChain`].
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("failed to generate Ed25519 audit key")]
    KeyGenFailed,
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Tamper detection errors returned by [`verify_chain`] and [`verify_chain_with_head`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditTamperError {
    #[error("invalid genesis entry (expected seq=0 and zero prev_hash, got seq={seq})")]
    InvalidGenesis { seq: u64 },
    #[error("sequence gap or reordering at entry: expected seq={expected}, found seq={found}")]
    SequenceMismatch { expected: u64, found: u64 },
    #[error("broken hash chain link at seq={seq}")]
    BrokenHashLink { seq: u64 },
    #[error("entry hash mismatch (content modified) at seq={seq}")]
    HashMismatch { seq: u64 },
    #[error("invalid Ed25519 audit signature at seq={seq}")]
    InvalidSignature { seq: u64 },
    #[error("audit chain truncated: expected {expected_len} entries, found {actual_len}")]
    TruncatedChain {
        expected_len: usize,
        actual_len: usize,
    },
    #[error("audit chain head hash mismatch: expected {expected}, found {actual}")]
    HeadHashMismatch { expected: String, actual: String },
    #[error("CBOR serialization error during verification: {0}")]
    Serialization(String),
}

fn compute_entry_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    timestamp_unix: u64,
    event: &AuditEvent,
) -> Result<[u8; 32], String> {
    let mut cbor = Vec::new();
    ciborium::into_writer(
        &EventEnvelope {
            seq,
            timestamp_unix,
            event,
        },
        &mut cbor,
    )
    .map_err(|e| e.to_string())?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash);
    hasher.update(&cbor);
    Ok(*hasher.finalize().as_bytes())
}

fn signature_input(seq: u64, entry_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_SIG_DOMAIN.len() + 8 + 32);
    msg.extend_from_slice(AUDIT_SIG_DOMAIN);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(entry_hash);
    msg
}

/// Append-only, hash-chained, Ed25519-signed audit log writer.
pub struct AuditChain {
    audit_key: Ed25519KeyPair,
    head_hash: [u8; 32],
    entries: Vec<AuditEntry>,
}

impl AuditChain {
    /// Create a new audit chain signed by the supplied host Ed25519 audit key.
    pub fn new(audit_key: Ed25519KeyPair) -> Self {
        Self {
            audit_key,
            head_hash: GENESIS_HASH,
            entries: Vec::new(),
        }
    }

    /// Generate a fresh Ed25519 audit signing key and initialize an empty chain.
    pub fn generate() -> Result<Self, AuditError> {
        let key = Ed25519KeyPair::generate().map_err(|_| AuditError::KeyGenFailed)?;
        Ok(Self::new(key))
    }

    /// Return the 32-byte Ed25519 public key used to verify this chain.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.audit_key.public_key().as_ref());
        out
    }

    /// Append a new [`AuditEvent`] to the hash chain and sign it.
    pub fn append(
        &mut self,
        event: AuditEvent,
        timestamp_unix: u64,
    ) -> Result<&AuditEntry, AuditError> {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head_hash;
        let entry_hash = compute_entry_hash(&prev_hash, seq, timestamp_unix, &event)
            .map_err(AuditError::Serialization)?;
        let sig_msg = signature_input(seq, &entry_hash);
        let signature = self.audit_key.sign(&sig_msg).as_ref().to_vec();

        self.head_hash = entry_hash;
        self.entries.push(AuditEntry {
            seq,
            timestamp_unix,
            prev_hash,
            event,
            entry_hash,
            signature,
        });
        Ok(self.entries.last().expect("entry just pushed"))
    }

    /// Slice of all recorded audit entries in chain order.
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Current head hash (`H_n`, or [`GENESIS_HASH`] when empty).
    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    /// Number of entries in the chain.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no audit entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serialize the entire entry list as CBOR for compact tamper-evident archival.
    pub fn to_cbor(&self) -> Result<Vec<u8>, AuditError> {
        let mut out = Vec::new();
        ciborium::into_writer(&self.entries, &mut out)
            .map_err(|e| AuditError::Serialization(e.to_string()))?;
        Ok(out)
    }

    /// Deserialize audit entries from CBOR bytes.
    pub fn entries_from_cbor(bytes: &[u8]) -> Result<Vec<AuditEntry>, AuditError> {
        ciborium::from_reader(bytes).map_err(|e| AuditError::Serialization(e.to_string()))
    }

    /// Export audit entries as newline-delimited JSON (JSONL) for SIEM / OTLP ingestion.
    pub fn to_jsonl(&self) -> Result<String, AuditError> {
        let mut out = String::new();
        for entry in &self.entries {
            let line =
                serde_json::to_string(entry).map_err(|e| AuditError::Serialization(e.to_string()))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}

/// Verify an audit entry chain's hash links, sequence monotonicity, genesis anchor,
/// and Ed25519 signatures.
///
/// Detects any modified event/timestamp, reordered entries, deleted interior entries,
/// or prefix truncation.
pub fn verify_chain(
    entries: &[AuditEntry],
    audit_pubkey: &[u8; 32],
) -> Result<(), AuditTamperError> {
    let verifier = UnparsedPublicKey::new(&ED25519, audit_pubkey);
    let mut expected_prev = GENESIS_HASH;

    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = idx as u64;
        if idx == 0 && (entry.seq != 0 || entry.prev_hash != GENESIS_HASH) {
            return Err(AuditTamperError::InvalidGenesis { seq: entry.seq });
        }
        if entry.seq != expected_seq {
            return Err(AuditTamperError::SequenceMismatch {
                expected: expected_seq,
                found: entry.seq,
            });
        }
        if constant_time::verify_slices_are_equal(&entry.prev_hash, &expected_prev).is_err() {
            return Err(AuditTamperError::BrokenHashLink { seq: entry.seq });
        }

        let recomputed = compute_entry_hash(
            &entry.prev_hash,
            entry.seq,
            entry.timestamp_unix,
            &entry.event,
        )
        .map_err(AuditTamperError::Serialization)?;
        if constant_time::verify_slices_are_equal(&entry.entry_hash, &recomputed).is_err() {
            return Err(AuditTamperError::HashMismatch { seq: entry.seq });
        }

        let sig_msg = signature_input(entry.seq, &entry.entry_hash);
        verifier
            .verify(&sig_msg, &entry.signature)
            .map_err(|_| AuditTamperError::InvalidSignature { seq: entry.seq })?;

        expected_prev = entry.entry_hash;
    }

    Ok(())
}

/// Verify an audit chain AND check against a trusted external SIEM/broker checkpoint
/// `(expected_len, expected_head_hash)` so tail truncation is also detected.
pub fn verify_chain_with_head(
    entries: &[AuditEntry],
    audit_pubkey: &[u8; 32],
    expected_len: usize,
    expected_head_hash: &[u8; 32],
) -> Result<(), AuditTamperError> {
    verify_chain(entries, audit_pubkey)?;

    if entries.len() != expected_len {
        return Err(AuditTamperError::TruncatedChain {
            expected_len,
            actual_len: entries.len(),
        });
    }

    let actual_head = entries.last().map_or(GENESIS_HASH, |e| e.entry_hash);
    if constant_time::verify_slices_are_equal(&actual_head, expected_head_hash).is_err() {
        return Err(AuditTamperError::HeadHashMismatch {
            expected: hex::encode(expected_head_hash),
            actual: hex::encode(actual_head),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::SUITE_DEFAULT_PQ;

    fn sample_chain() -> AuditChain {
        let mut chain = AuditChain::generate().unwrap();
        chain
            .append(
                AuditEvent::SessionStart {
                    session_id: "sess-001".to_owned(),
                    user: "alice".to_owned(),
                    remote_addr: "203.0.113.10:54321".to_owned(),
                    auth_tier: "oidc_pq".to_owned(),
                    pq_suite: SUITE_DEFAULT_PQ,
                    kx_group: "X25519MLKEM768".to_owned(),
                },
                1_700_000_000,
            )
            .unwrap();
        chain
            .append(
                AuditEvent::CarrierMigration {
                    session_id: "sess-001".to_owned(),
                    from_carrier: "quic/udp-443".to_owned(),
                    to_carrier: "h2-capsule/tcp-443".to_owned(),
                    carrier_epoch: 2,
                },
                1_700_000_010,
            )
            .unwrap();
        chain
            .append(
                AuditEvent::ExecCommand {
                    session_id: "sess-001".to_owned(),
                    argv: vec!["git".to_owned(), "status".to_owned()],
                    cwd: "/srv/nsh".to_owned(),
                    exit_code: Some(0),
                },
                1_700_000_020,
            )
            .unwrap();
        chain
            .append(
                AuditEvent::FileTransfer {
                    session_id: "sess-001".to_owned(),
                    direction: "upload".to_owned(),
                    path: "/srv/nsh/release.tar.zst".to_owned(),
                    bytes: 4096,
                    sha256_hex: "deadbeef".to_owned(),
                },
                1_700_000_030,
            )
            .unwrap();
        chain
            .append(
                AuditEvent::SessionEnd {
                    session_id: "sess-001".to_owned(),
                    reason: "clean_exit".to_owned(),
                    duration_secs: 40,
                },
                1_700_000_040,
            )
            .unwrap();
        chain
    }

    #[test]
    fn valid_chain_verifies_and_roundtrips_cbor_and_jsonl() {
        let chain = sample_chain();
        let pk = chain.public_key_bytes();
        let head = chain.head_hash();

        verify_chain(chain.entries(), &pk).unwrap();
        verify_chain_with_head(chain.entries(), &pk, chain.len(), &head).unwrap();

        let cbor = chain.to_cbor().unwrap();
        let decoded = AuditChain::entries_from_cbor(&cbor).unwrap();
        verify_chain(&decoded, &pk).unwrap();

        let jsonl = chain.to_jsonl().unwrap();
        assert_eq!(jsonl.lines().count(), 5);
    }

    #[test]
    fn detects_modification_reordering_deletion_truncation_and_wrong_key() {
        let chain = sample_chain();
        let pk = chain.public_key_bytes();
        let head = chain.head_hash();

        // 1. Modified event payload.
        let mut modified = chain.entries().to_vec();
        modified[2].event = AuditEvent::ExecCommand {
            session_id: "sess-001".to_owned(),
            argv: vec!["rm".to_owned(), "-rf".to_owned(), "/".to_owned()],
            cwd: "/srv/nsh".to_owned(),
            exit_code: Some(0),
        };
        assert_eq!(
            verify_chain(&modified, &pk),
            Err(AuditTamperError::HashMismatch { seq: 2 })
        );

        // 2. Reordered entries.
        let mut reordered = chain.entries().to_vec();
        reordered.swap(1, 2);
        assert_eq!(
            verify_chain(&reordered, &pk),
            Err(AuditTamperError::SequenceMismatch {
                expected: 1,
                found: 2
            })
        );

        // 3. Deleted middle entry.
        let mut deleted_mid = chain.entries().to_vec();
        deleted_mid.remove(2);
        assert_eq!(
            verify_chain(&deleted_mid, &pk),
            Err(AuditTamperError::SequenceMismatch {
                expected: 2,
                found: 3
            })
        );

        // 4. Prefix truncation (removing genesis entry).
        let prefix_truncated = &chain.entries()[1..];
        assert_eq!(
            verify_chain(prefix_truncated, &pk),
            Err(AuditTamperError::InvalidGenesis { seq: 1 })
        );

        // 5. Tail truncation detected against head anchor.
        let tail_truncated = &chain.entries()[..chain.len() - 1];
        assert_eq!(
            verify_chain_with_head(tail_truncated, &pk, chain.len(), &head),
            Err(AuditTamperError::TruncatedChain {
                expected_len: 5,
                actual_len: 4
            })
        );

        // 6. Wrong verifying public key.
        let other = AuditChain::generate().unwrap();
        assert_eq!(
            verify_chain(chain.entries(), &other.public_key_bytes()),
            Err(AuditTamperError::InvalidSignature { seq: 0 })
        );
    }
}
