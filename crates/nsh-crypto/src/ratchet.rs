//! Dual-Tier Post-Quantum Post-Compromise Security (PQ-PCS) Ratchet.
//!
//! Combines:
//! - **Tier 1 (Fast Symmetric Ratchet):** BLAKE3 KDF chaining for forward secrecy
//!   across periodic key rotations.
//! - **Tier 2 (Hybrid Asymmetric PQ-PCS Ratchet):** Real `aws_lc_rs::kem::ML_KEM_768`
//!   plus `aws_lc_rs::agreement::X25519` combined through an IND-CCA2 transcript-bound
//!   BLAKE3 KDF combiner (`domain_sep || ss_pq || ss_cl || ct_pq || pk_pq || pk_cl_init || pk_cl_resp`)
//!   with explicit `zeroize` erasure of all secret material.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, UnparsedPublicKey};
use aws_lc_rs::kem::{AlgorithmId, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PQ_PCS_COMBINER_DOMAIN: &[u8] = b"nsh-pq-pcs-combiner-v1";
const SYMMETRIC_STEP_DOMAIN: &[u8] = b"nsh-sym-ratchet-v1";

/// Expected NIST FIPS 203 ML-KEM-768 encapsulation (public) key length in bytes.
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
/// Expected NIST FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Errors produced by the PQ-PCS ratchet state machine.
#[derive(Debug, Error)]
pub enum RatchetError {
    #[error("epoch mismatch: expected {expected}, received {received}")]
    EpochMismatch { expected: u64, received: u64 },
    #[error("invalid ML-KEM-768 key or ciphertext length: expected {expected}, got {actual}")]
    InvalidMlKemLength { expected: usize, actual: usize },
    #[error("ML-KEM-768 operation failed")]
    MlKemFailed,
    #[error("X25519 key agreement failed")]
    X25519Failed,
    #[error("AEAD operation failed")]
    AeadFailed,
}

/// Wire-serializable asymmetric rekey offer sent by the initiator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyOffer {
    pub epoch: u64,
    pub mlkem768_encap_key: Vec<u8>,
    pub x25519_public_key: [u8; 32],
}

/// Wire-serializable asymmetric rekey answer returned by the responder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyAnswer {
    pub epoch: u64,
    pub mlkem768_ciphertext: Vec<u8>,
    pub x25519_public_key: [u8; 32],
}

/// Initiator's secret ephemeral state held while awaiting a peer's [`RekeyAnswer`].
///
/// Consumed by [`PqRatchetState::finish_rekey`] so ephemeral secrets can never be reused.
pub struct PendingRekey {
    epoch: u64,
    mlkem_dk: DecapsulationKey<AlgorithmId>,
    mlkem_pk: Vec<u8>,
    x25519_sk: agreement::PrivateKey,
    x25519_pk: [u8; 32],
}

impl fmt::Debug for PendingRekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRekey")
            .field("epoch", &self.epoch)
            .field("mlkem_pk_len", &self.mlkem_pk.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl Drop for PendingRekey {
    fn drop(&mut self) {
        self.mlkem_pk.zeroize();
        self.x25519_pk.zeroize();
    }
}

/// Fresh epoch key material produced by a completed hybrid PQ-PCS asymmetric ratchet.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NewEpochKey {
    #[zeroize(skip)]
    epoch: u64,
    epoch_key: [u8; 32],
    chain_key: [u8; 32],
}

impl fmt::Debug for NewEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewEpochKey")
            .field("epoch", &self.epoch)
            .field("epoch_key", &"[REDACTED]")
            .field("chain_key", &"[REDACTED]")
            .finish()
    }
}

impl NewEpochKey {
    /// Epoch number associated with this key.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// 256-bit AEAD epoch key bytes.
    pub fn epoch_key_bytes(&self) -> &[u8; 32] {
        &self.epoch_key
    }

    /// 256-bit derived sub-chain key bytes.
    pub fn chain_key_bytes(&self) -> &[u8; 32] {
        &self.chain_key
    }

    /// Encrypt `plaintext` with `AES-256-GCM` under this epoch key.
    pub fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, &self.epoch_key).map_err(|_| RatchetError::AeadFailed)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| RatchetError::AeadFailed)?;
        Ok(buf)
    }

    /// Decrypt and authenticate `ciphertext` with `AES-256-GCM` under this epoch key.
    pub fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        let unbound =
            UnboundKey::new(&AES_256_GCM, &self.epoch_key).map_err(|_| RatchetError::AeadFailed)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = ciphertext.to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), &mut buf)
            .map_err(|_| RatchetError::AeadFailed)?;
        Ok(plain.to_vec())
    }
}

/// Dual-tier PQ-PCS ratchet state for a single NSH session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqRatchetState {
    #[zeroize(skip)]
    session_id: [u8; 16],
    #[zeroize(skip)]
    epoch: u64,
    #[zeroize(skip)]
    symmetric_generation: u64,
    root_key: [u8; 32],
}

impl fmt::Debug for PqRatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqRatchetState")
            .field("session_id", &hex::encode(self.session_id))
            .field("epoch", &self.epoch)
            .field("symmetric_generation", &self.symmetric_generation)
            .field("root_key", &"[REDACTED]")
            .finish()
    }
}

impl PqRatchetState {
    /// Initialize a PQ-PCS ratchet state from a 128-bit session ID and 256-bit initial root secret.
    pub fn new(session_id: [u8; 16], initial_root_key: [u8; 32]) -> Self {
        Self {
            session_id,
            epoch: 0,
            symmetric_generation: 0,
            root_key: initial_root_key,
        }
    }

    /// Current asymmetric PQ-PCS epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Current Tier-1 symmetric ratchet generation within the active epoch.
    pub fn symmetric_generation(&self) -> u64 {
        self.symmetric_generation
    }

    /// Execute a Tier-1 fast symmetric forward-secrecy ratchet step, immediately
    /// overwriting the previous root key with the new chained root key.
    pub fn symmetric_step(&mut self) -> Zeroizing<[u8; 32]> {
        self.symmetric_generation = self.symmetric_generation.saturating_add(1);
        let mut hasher = blake3::Hasher::new_keyed(&self.root_key);
        hasher.update(SYMMETRIC_STEP_DOMAIN);
        hasher.update(&self.session_id);
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&self.symmetric_generation.to_be_bytes());

        let mut xof = Zeroizing::new([0u8; 64]);
        hasher.finalize_xof().fill(&mut xof[..]);

        self.root_key.copy_from_slice(&xof[..32]);
        let mut step_key = Zeroizing::new([0u8; 32]);
        step_key.copy_from_slice(&xof[32..64]);
        step_key
    }

    /// Initiate a Tier-2 hybrid `ML-KEM-768 + X25519` asymmetric ratchet for `epoch + 1`.
    pub fn initiate_rekey(&self) -> Result<(RekeyOffer, PendingRekey), RatchetError> {
        let next_epoch = self.epoch.checked_add(1).ok_or(RatchetError::EpochMismatch {
            expected: u64::MAX,
            received: u64::MAX,
        })?;

        let mlkem_dk =
            DecapsulationKey::generate(&ML_KEM_768).map_err(|_| RatchetError::MlKemFailed)?;
        let mlkem_ek = mlkem_dk
            .encapsulation_key()
            .map_err(|_| RatchetError::MlKemFailed)?;
        let mlkem_pk = mlkem_ek
            .key_bytes()
            .map_err(|_| RatchetError::MlKemFailed)?
            .as_ref()
            .to_vec();

        let x25519_sk = agreement::PrivateKey::generate(&agreement::X25519)
            .map_err(|_| RatchetError::X25519Failed)?;
        let x25519_pk_bytes = x25519_sk
            .compute_public_key()
            .map_err(|_| RatchetError::X25519Failed)?;
        let x25519_pk: [u8; 32] = x25519_pk_bytes
            .as_ref()
            .try_into()
            .map_err(|_| RatchetError::X25519Failed)?;

        let offer = RekeyOffer {
            epoch: next_epoch,
            mlkem768_encap_key: mlkem_pk.clone(),
            x25519_public_key: x25519_pk,
        };
        let pending = PendingRekey {
            epoch: next_epoch,
            mlkem_dk,
            mlkem_pk,
            x25519_sk,
            x25519_pk,
        };

        Ok((offer, pending))
    }

    /// Respond to a peer's [`RekeyOffer`], encapsulating fresh ML-KEM-768 and X25519 entropy
    /// and advancing this peer's ratchet state.
    pub fn respond_rekey(
        &mut self,
        offer: &RekeyOffer,
    ) -> Result<(RekeyAnswer, NewEpochKey), RatchetError> {
        let expected_epoch = self.epoch.saturating_add(1);
        if offer.epoch != expected_epoch {
            return Err(RatchetError::EpochMismatch {
                expected: expected_epoch,
                received: offer.epoch,
            });
        }
        if offer.mlkem768_encap_key.len() != MLKEM768_PUBLIC_KEY_LEN {
            return Err(RatchetError::InvalidMlKemLength {
                expected: MLKEM768_PUBLIC_KEY_LEN,
                actual: offer.mlkem768_encap_key.len(),
            });
        }

        let ek = EncapsulationKey::new(&ML_KEM_768, &offer.mlkem768_encap_key)
            .map_err(|_| RatchetError::MlKemFailed)?;
        let (ct, ss_pq_raw) = ek.encapsulate().map_err(|_| RatchetError::MlKemFailed)?;
        let mut ss_pq = Zeroizing::new([0u8; 32]);
        if ss_pq_raw.as_ref().len() != 32 {
            return Err(RatchetError::MlKemFailed);
        }
        ss_pq.copy_from_slice(ss_pq_raw.as_ref());

        let x25519_sk = agreement::PrivateKey::generate(&agreement::X25519)
            .map_err(|_| RatchetError::X25519Failed)?;
        let resp_x25519_pk: [u8; 32] = x25519_sk
            .compute_public_key()
            .map_err(|_| RatchetError::X25519Failed)?
            .as_ref()
            .try_into()
            .map_err(|_| RatchetError::X25519Failed)?;

        let peer_x25519 = UnparsedPublicKey::new(&agreement::X25519, &offer.x25519_public_key);
        let ss_cl: Zeroizing<[u8; 32]> =
            agreement::agree(&x25519_sk, peer_x25519, RatchetError::X25519Failed, |ss| {
                let mut out = Zeroizing::new([0u8; 32]);
                if ss.len() != 32 {
                    return Err(RatchetError::X25519Failed);
                }
                out.copy_from_slice(ss);
                Ok(out)
            })?;

        let ct_bytes = ct.as_ref().to_vec();
        let new_key = self.combine_and_advance(
            offer.epoch,
            &ss_pq,
            &ss_cl,
            &ct_bytes,
            &offer.mlkem768_encap_key,
            &offer.x25519_public_key,
            &resp_x25519_pk,
        );

        let answer = RekeyAnswer {
            epoch: offer.epoch,
            mlkem768_ciphertext: ct_bytes,
            x25519_public_key: resp_x25519_pk,
        };
        Ok((answer, new_key))
    }

    /// Complete a pending asymmetric rekey using the responder's [`RekeyAnswer`].
    pub fn finish_rekey(
        &mut self,
        pending: PendingRekey,
        answer: &RekeyAnswer,
    ) -> Result<NewEpochKey, RatchetError> {
        let expected_epoch = self.epoch.saturating_add(1);
        if pending.epoch != expected_epoch {
            return Err(RatchetError::EpochMismatch {
                expected: expected_epoch,
                received: pending.epoch,
            });
        }
        if answer.epoch != pending.epoch {
            return Err(RatchetError::EpochMismatch {
                expected: pending.epoch,
                received: answer.epoch,
            });
        }
        if answer.mlkem768_ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
            return Err(RatchetError::InvalidMlKemLength {
                expected: MLKEM768_CIPHERTEXT_LEN,
                actual: answer.mlkem768_ciphertext.len(),
            });
        }

        let ss_pq_raw = pending
            .mlkem_dk
            .decapsulate(Ciphertext::from(answer.mlkem768_ciphertext.as_slice()))
            .map_err(|_| RatchetError::MlKemFailed)?;
        let mut ss_pq = Zeroizing::new([0u8; 32]);
        if ss_pq_raw.as_ref().len() != 32 {
            return Err(RatchetError::MlKemFailed);
        }
        ss_pq.copy_from_slice(ss_pq_raw.as_ref());

        let peer_x25519 = UnparsedPublicKey::new(&agreement::X25519, &answer.x25519_public_key);
        let ss_cl: Zeroizing<[u8; 32]> = agreement::agree(
            &pending.x25519_sk,
            peer_x25519,
            RatchetError::X25519Failed,
            |ss| {
                let mut out = Zeroizing::new([0u8; 32]);
                if ss.len() != 32 {
                    return Err(RatchetError::X25519Failed);
                }
                out.copy_from_slice(ss);
                Ok(out)
            },
        )?;

        let new_key = self.combine_and_advance(
            pending.epoch,
            &ss_pq,
            &ss_cl,
            &answer.mlkem768_ciphertext,
            &pending.mlkem_pk,
            &pending.x25519_pk,
            &answer.x25519_public_key,
        );

        Ok(new_key)
    }

    /// IND-CCA2-preserving transcript-bound hybrid combiner:
    /// `KDF(root_key; domain_sep || session_id || epoch || ss_pq || ss_cl || ct_pq || pk_pq || pk_cl_init || pk_cl_resp)`.
    #[allow(clippy::too_many_arguments)]
    fn combine_and_advance(
        &mut self,
        new_epoch: u64,
        ss_pq: &[u8; 32],
        ss_cl: &[u8; 32],
        ct_pq: &[u8],
        pk_pq: &[u8],
        pk_cl_init: &[u8; 32],
        pk_cl_resp: &[u8; 32],
    ) -> NewEpochKey {
        let mut hasher = blake3::Hasher::new_keyed(&self.root_key);
        hasher.update(PQ_PCS_COMBINER_DOMAIN);
        hasher.update(&self.session_id);
        hasher.update(&new_epoch.to_be_bytes());
        hasher.update(ss_pq);
        hasher.update(ss_cl);
        hasher.update(&(ct_pq.len() as u32).to_be_bytes());
        hasher.update(ct_pq);
        hasher.update(&(pk_pq.len() as u32).to_be_bytes());
        hasher.update(pk_pq);
        hasher.update(pk_cl_init);
        hasher.update(pk_cl_resp);

        let mut xof = Zeroizing::new([0u8; 96]);
        hasher.finalize_xof().fill(&mut xof[..]);

        self.root_key.copy_from_slice(&xof[0..32]);
        self.epoch = new_epoch;
        self.symmetric_generation = 0;

        let mut epoch_key = [0u8; 32];
        let mut chain_key = [0u8; 32];
        epoch_key.copy_from_slice(&xof[32..64]);
        chain_key.copy_from_slice(&xof[64..96]);

        NewEpochKey {
            epoch: new_epoch,
            epoch_key,
            chain_key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_x25519_ratchet_agreement_and_aead() {
        let session_id = [0xAA; 16];
        let root_key = [0x11; 32];
        let mut alice = PqRatchetState::new(session_id, root_key);
        let mut bob = PqRatchetState::new(session_id, root_key);

        let (offer, pending) = alice.initiate_rekey().expect("alice initiate");
        assert_eq!(offer.epoch, 1);
        assert_eq!(offer.mlkem768_encap_key.len(), MLKEM768_PUBLIC_KEY_LEN);

        let (answer, bob_key1) = bob.respond_rekey(&offer).expect("bob respond");
        assert_eq!(answer.epoch, 1);
        assert_eq!(answer.mlkem768_ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);

        let alice_key1 = alice.finish_rekey(pending, &answer).expect("alice finish");
        assert_eq!(alice_key1.epoch(), 1);
        assert_eq!(bob_key1.epoch(), 1);
        assert_eq!(alice_key1.epoch_key_bytes(), bob_key1.epoch_key_bytes());
        assert_eq!(alice_key1.chain_key_bytes(), bob_key1.chain_key_bytes());

        // Real AES-256-GCM encryption/decryption with ratcheted epoch key.
        let nonce = [0x77; 12];
        let ct = alice_key1
            .seal(&nonce, b"nsh-frame-aad", b"hello post-quantum world")
            .expect("seal");
        let pt = bob_key1
            .open(&nonce, b"nsh-frame-aad", &ct)
            .expect("open");
        assert_eq!(pt, b"hello post-quantum world");

        // Second ratchet step in the reverse direction (Bob initiates, Alice responds).
        let (offer2, pending2) = bob.initiate_rekey().expect("bob initiate");
        let (answer2, alice_key2) = alice.respond_rekey(&offer2).expect("alice respond");
        let bob_key2 = bob.finish_rekey(pending2, &answer2).expect("bob finish");
        assert_eq!(alice_key2.epoch(), 2);
        assert_eq!(alice_key2.epoch_key_bytes(), bob_key2.epoch_key_bytes());
        assert_ne!(alice_key1.epoch_key_bytes(), alice_key2.epoch_key_bytes());
    }

    #[test]
    fn pcs_healing_after_state_compromise() {
        let session_id = [0xBB; 16];
        let root_key = [0x22; 32];
        let mut alice = PqRatchetState::new(session_id, root_key);
        let mut bob = PqRatchetState::new(session_id, root_key);

        // Attacker snapshots full RAM state at epoch 0.
        let mut attacker = alice.clone();

        // Tier-1 symmetric step alone does NOT heal PCS (attacker can track it).
        let alice_sym = alice.symmetric_step();
        let bob_sym = bob.symmetric_step();
        let attacker_sym = attacker.symmetric_step();
        assert_eq!(&*alice_sym, &*bob_sym);
        assert_eq!(&*alice_sym, &*attacker_sym);

        // Tier-2 hybrid PQ-PCS asymmetric ratchet heals the session!
        let (offer, pending) = alice.initiate_rekey().unwrap();
        let (answer, bob_healed) = bob.respond_rekey(&offer).unwrap();
        let alice_healed = alice.finish_rekey(pending, &answer).unwrap();
        assert_eq!(alice_healed.epoch_key_bytes(), bob_healed.epoch_key_bytes());

        // Even if the attacker sees `offer` and `answer` on the wire and tries to
        // independently respond to `offer`, they cannot derive the same key.
        let (_fake_ans, attacker_guess) = attacker.respond_rekey(&offer).unwrap();
        assert_ne!(
            alice_healed.epoch_key_bytes(),
            attacker_guess.epoch_key_bytes()
        );
    }

    #[test]
    fn tampered_mlkem_ciphertext_causes_key_divergence() {
        let session_id = [0xCC; 16];
        let root_key = [0x33; 32];
        let mut alice = PqRatchetState::new(session_id, root_key);
        let mut bob = PqRatchetState::new(session_id, root_key);

        let (offer, pending) = alice.initiate_rekey().unwrap();
        let (mut answer, bob_key) = bob.respond_rekey(&offer).unwrap();

        // Flip a bit in the ML-KEM-768 ciphertext (implicit rejection + transcript binding).
        answer.mlkem768_ciphertext[0] ^= 0xFF;
        let alice_key = alice.finish_rekey(pending, &answer).unwrap();
        assert_ne!(alice_key.epoch_key_bytes(), bob_key.epoch_key_bytes());
    }

    #[test]
    fn rejects_non_monotonic_offer_epoch() {
        let mut bob = PqRatchetState::new([1u8; 16], [2u8; 32]);
        let alice = PqRatchetState::new([1u8; 16], [2u8; 32]);
        let (mut offer, _pending) = alice.initiate_rekey().unwrap();
        offer.epoch = 5;
        let err = bob.respond_rekey(&offer).unwrap_err();
        assert!(matches!(
            err,
            RatchetError::EpochMismatch {
                expected: 1,
                received: 5
            }
        ));
    }
}
