//! Attenuated Capability Delegation Tokens (replacing unsafe `ssh -A` agent forwarding).
//!
//! Tokens are CBOR-encoded, Ed25519-signed, short-lived (60 s default TTL), and strictly
//! bound to `(delegator_fp, delegate_host_fp, target_host_fp, scopes)` so a compromised
//! intermediate host cannot exfiltrate or replay the capability against an unintended host
//! or escalate outside the attenuated scope.

use aws_lc_rs::constant_time;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tls::pubkey_fingerprint;

/// Default delegation token lifetime (60 seconds).
pub const DEFAULT_DELEGATION_TTL_SECS: u64 = 60;
/// Maximum permitted delegation token lifetime (5 minutes).
pub const MAX_DELEGATION_TTL_SECS: u64 = 300;

const DELEGATION_SIG_DOMAIN: &[u8] = b"nsh-delegation-v1\0";

/// Fine-grained attenuated capability scopes carried inside a [`DelegationToken`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityScope {
    /// Allow only the listed executable commands / argv prefixes.
    ExecAllowlist(Vec<String>),
    /// Allow read-only filesystem access under the given canonical path prefix.
    FileRead(String),
    /// Allow write filesystem access under the given canonical path prefix.
    FileWrite(String),
    /// Allow TCP forwarding strictly to the exact `host:port` destination.
    TcpForward(String),
    /// Allow access to a specific Git repository, optionally read-only.
    GitRepo { repo: String, read_only: bool },
}

/// CBOR-encoded, Ed25519-signed short-lived capability delegation token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationToken {
    pub token_id: [u8; 16],
    pub delegator_fp: String,
    pub delegate_host_fp: String,
    pub target_host_fp: String,
    pub scopes: Vec<CapabilityScope>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature: Vec<u8>,
}

/// Canonical unsigned view of a [`DelegationToken`] used for CBOR signing/verification.
#[derive(Serialize)]
struct UnsignedDelegation<'a> {
    token_id: &'a [u8; 16],
    delegator_fp: &'a str,
    delegate_host_fp: &'a str,
    target_host_fp: &'a str,
    scopes: &'a [CapabilityScope],
    issued_at_unix: u64,
    expires_at_unix: u64,
}

/// Errors produced when minting, encoding, or verifying a [`DelegationToken`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DelegationError {
    #[error("delegation token must grant at least one capability scope")]
    EmptyScopes,
    #[error("invalid delegation TTL: {ttl_secs}s (must be in 1..={max_ttl_secs}s)")]
    InvalidTtl { ttl_secs: u64, max_ttl_secs: u64 },
    #[error("invalid token timestamps: issued_at={issued_at}, expires_at={expires_at}")]
    InvalidTimestamps { issued_at: u64, expires_at: u64 },
    #[error("delegation token signature verification failed")]
    InvalidSignature,
    #[error("delegator fingerprint mismatch: expected {expected}, token claims {actual}")]
    DelegatorFingerprintMismatch { expected: String, actual: String },
    #[error("delegation token expired at {expires_at} (now={now})")]
    Expired { expires_at: u64, now: u64 },
    #[error("delegation token not yet valid until {issued_at} (now={now})")]
    NotYetValid { issued_at: u64, now: u64 },
    #[error("delegate host binding mismatch: expected {expected}, token bound to {actual}")]
    DelegateHostMismatch { expected: String, actual: String },
    #[error("target host binding mismatch: expected {expected}, token bound to {actual}")]
    TargetHostMismatch { expected: String, actual: String },
    #[error("requested capability scope is not permitted by delegation token")]
    ScopeDenied,
    #[error("CBOR serialization error: {0}")]
    Serialization(String),
    #[error("cryptographic RNG failure")]
    RngFailed,
}

impl DelegationToken {
    /// Mint and Ed25519-sign a short-lived capability delegation token.
    pub fn mint(
        delegator_key: &Ed25519KeyPair,
        delegate_host_fp: impl Into<String>,
        target_host_fp: impl Into<String>,
        scopes: Vec<CapabilityScope>,
        issued_at_unix: u64,
        ttl_secs: u64,
    ) -> Result<Self, DelegationError> {
        if scopes.is_empty() {
            return Err(DelegationError::EmptyScopes);
        }
        if ttl_secs == 0 || ttl_secs > MAX_DELEGATION_TTL_SECS {
            return Err(DelegationError::InvalidTtl {
                ttl_secs,
                max_ttl_secs: MAX_DELEGATION_TTL_SECS,
            });
        }
        let expires_at_unix = issued_at_unix
            .checked_add(ttl_secs)
            .ok_or(DelegationError::InvalidTimestamps {
                issued_at: issued_at_unix,
                expires_at: u64::MAX,
            })?;

        let mut token_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut token_id)
            .map_err(|_| DelegationError::RngFailed)?;

        let delegator_fp = pubkey_fingerprint(delegator_key.public_key().as_ref());
        let delegate_host_fp = delegate_host_fp.into();
        let target_host_fp = target_host_fp.into();

        let signing_input = signing_payload(&UnsignedDelegation {
            token_id: &token_id,
            delegator_fp: &delegator_fp,
            delegate_host_fp: &delegate_host_fp,
            target_host_fp: &target_host_fp,
            scopes: &scopes,
            issued_at_unix,
            expires_at_unix,
        })?;
        let signature = delegator_key.sign(&signing_input).as_ref().to_vec();

        Ok(Self {
            token_id,
            delegator_fp,
            delegate_host_fp,
            target_host_fp,
            scopes,
            issued_at_unix,
            expires_at_unix,
            signature,
        })
    }

    /// Encode this delegation token to canonical CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, DelegationError> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| DelegationError::Serialization(e.to_string()))?;
        Ok(buf)
    }

    /// Decode a delegation token from CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, DelegationError> {
        ciborium::from_reader(bytes).map_err(|e| DelegationError::Serialization(e.to_string()))
    }

    /// Encode this delegation token as URL-safe Base64 (no padding) over CBOR for CLI/header transport.
    pub fn to_base64(&self) -> Result<String, DelegationError> {
        let cbor = self.to_cbor()?;
        Ok(URL_SAFE_NO_PAD.encode(cbor))
    }

    /// Decode a delegation token from URL-safe Base64 (no padding) over CBOR.
    pub fn from_base64(encoded: &str) -> Result<Self, DelegationError> {
        let cbor = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|e| DelegationError::Serialization(e.to_string()))?;
        Self::from_cbor(&cbor)
    }
}

fn signing_payload(unsigned: &UnsignedDelegation<'_>) -> Result<Vec<u8>, DelegationError> {
    let mut payload = Vec::from(DELEGATION_SIG_DOMAIN);
    ciborium::into_writer(unsigned, &mut payload)
        .map_err(|e| DelegationError::Serialization(e.to_string()))?;
    Ok(payload)
}

/// Strictly verify a [`DelegationToken`]:
/// 1. Ed25519 signature over canonical CBOR claims under `delegator_pubkey`.
/// 2. Delegator fingerprint consistency with `delegator_pubkey`.
/// 3. Non-empty scopes and valid TTL / expiry window (`issued_at <= now < expires_at`).
/// 4. Exact host binding (`delegate_host_fp` AND `target_host_fp`), preventing
///    exfiltration to an unauthorized Host X.
/// 5. Scope attenuation check ensuring `requested_scope` is strictly covered by `token.scopes`.
pub fn verify_delegation(
    token: &DelegationToken,
    delegator_pubkey: &[u8; 32],
    expected_delegate_fp: &str,
    expected_target_fp: &str,
    requested_scope: &CapabilityScope,
    now_unix: u64,
) -> Result<(), DelegationError> {
    if token.scopes.is_empty() {
        return Err(DelegationError::EmptyScopes);
    }

    // 1. Verify Ed25519 signature first before trusting any claims.
    let payload = signing_payload(&UnsignedDelegation {
        token_id: &token.token_id,
        delegator_fp: &token.delegator_fp,
        delegate_host_fp: &token.delegate_host_fp,
        target_host_fp: &token.target_host_fp,
        scopes: &token.scopes,
        issued_at_unix: token.issued_at_unix,
        expires_at_unix: token.expires_at_unix,
    })?;
    let verifier = UnparsedPublicKey::new(&ED25519, delegator_pubkey);
    verifier
        .verify(&payload, &token.signature)
        .map_err(|_| DelegationError::InvalidSignature)?;

    // 2. Verify delegator fingerprint matches the verifying public key.
    let expected_delegator_fp = pubkey_fingerprint(delegator_pubkey);
    if constant_time::verify_slices_are_equal(
        expected_delegator_fp.as_bytes(),
        token.delegator_fp.as_bytes(),
    )
    .is_err()
    {
        return Err(DelegationError::DelegatorFingerprintMismatch {
            expected: expected_delegator_fp,
            actual: token.delegator_fp.clone(),
        });
    }

    // 3. Verify timestamps and expiry.
    if token.expires_at_unix <= token.issued_at_unix {
        return Err(DelegationError::InvalidTimestamps {
            issued_at: token.issued_at_unix,
            expires_at: token.expires_at_unix,
        });
    }
    if token.expires_at_unix - token.issued_at_unix > MAX_DELEGATION_TTL_SECS {
        return Err(DelegationError::InvalidTtl {
            ttl_secs: token.expires_at_unix - token.issued_at_unix,
            max_ttl_secs: MAX_DELEGATION_TTL_SECS,
        });
    }
    if now_unix < token.issued_at_unix {
        return Err(DelegationError::NotYetValid {
            issued_at: token.issued_at_unix,
            now: now_unix,
        });
    }
    if now_unix >= token.expires_at_unix {
        return Err(DelegationError::Expired {
            expires_at: token.expires_at_unix,
            now: now_unix,
        });
    }

    // 4. Verify host bindings (blocks exfiltration from Host B to Host X).
    if constant_time::verify_slices_are_equal(
        expected_delegate_fp.as_bytes(),
        token.delegate_host_fp.as_bytes(),
    )
    .is_err()
    {
        return Err(DelegationError::DelegateHostMismatch {
            expected: expected_delegate_fp.to_owned(),
            actual: token.delegate_host_fp.clone(),
        });
    }
    if constant_time::verify_slices_are_equal(
        expected_target_fp.as_bytes(),
        token.target_host_fp.as_bytes(),
    )
    .is_err()
    {
        return Err(DelegationError::TargetHostMismatch {
            expected: expected_target_fp.to_owned(),
            actual: token.target_host_fp.clone(),
        });
    }

    // 5. Verify scope attenuation.
    if !token
        .scopes
        .iter()
        .any(|granted| scope_permits(granted, requested_scope))
    {
        return Err(DelegationError::ScopeDenied);
    }

    Ok(())
}

/// Returns `true` iff `requested` is strictly permitted by (equal to or narrower than) `granted`.
fn scope_permits(granted: &CapabilityScope, requested: &CapabilityScope) -> bool {
    match (granted, requested) {
        (CapabilityScope::ExecAllowlist(allowed), CapabilityScope::ExecAllowlist(req)) => {
            !req.is_empty() && req.iter().all(|cmd| allowed.iter().any(|a| a == cmd))
        }
        (CapabilityScope::FileRead(prefix), CapabilityScope::FileRead(path)) => {
            path_within_prefix(prefix, path)
        }
        (CapabilityScope::FileWrite(prefix), CapabilityScope::FileWrite(path)) => {
            path_within_prefix(prefix, path)
        }
        (CapabilityScope::TcpForward(allowed_dest), CapabilityScope::TcpForward(req_dest)) => {
            allowed_dest == req_dest
        }
        (
            CapabilityScope::GitRepo {
                repo: g_repo,
                read_only: g_ro,
            },
            CapabilityScope::GitRepo {
                repo: r_repo,
                read_only: r_ro,
            },
        ) => g_repo == r_repo && (!*g_ro || *r_ro),
        _ => false,
    }
}

/// Safe lexical path prefix check that forbids `..` traversal components and partial segment matches.
fn path_within_prefix(prefix: &str, requested: &str) -> bool {
    if prefix.is_empty() || requested.is_empty() || requested.contains('\0') {
        return false;
    }
    // Reject any path traversal segments.
    if requested.split('/').any(|seg| seg == "..") || prefix.split('/').any(|seg| seg == "..") {
        return false;
    }
    let norm_prefix = prefix.trim_end_matches('/');
    let norm_req = requested.trim_end_matches('/');
    if norm_prefix.is_empty() {
        return requested.starts_with('/');
    }
    norm_req == norm_prefix
        || (norm_req.starts_with(norm_prefix)
            && norm_req.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> (Ed25519KeyPair, [u8; 32]) {
        let kp = Ed25519KeyPair::generate().expect("generate ed25519");
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    #[test]
    fn mint_cbor_roundtrip_and_verify_attenuated_scopes() {
        let (kp, pk) = test_keypair();
        let host_b = "nsh-fp:host_b_delegate";
        let host_c = "nsh-fp:host_c_target";

        let token = DelegationToken::mint(
            &kp,
            host_b,
            host_c,
            vec![
                CapabilityScope::GitRepo {
                    repo: "org/nsh".to_owned(),
                    read_only: true,
                },
                CapabilityScope::FileRead("/srv/releases".to_owned()),
                CapabilityScope::ExecAllowlist(vec!["git".to_owned(), "tar".to_owned()]),
                CapabilityScope::TcpForward("127.0.0.1:5432".to_owned()),
            ],
            1_700_000_000,
            DEFAULT_DELEGATION_TTL_SECS,
        )
        .unwrap();

        let encoded = token.to_cbor().unwrap();
        let decoded = DelegationToken::from_cbor(&encoded).unwrap();
        assert_eq!(token, decoded);

        let b64 = token.to_base64().unwrap();
        let from_b64 = DelegationToken::from_base64(&b64).unwrap();
        assert_eq!(token, from_b64);

        // Allowed requests succeed.
        verify_delegation(
            &decoded,
            &pk,
            host_b,
            host_c,
            &CapabilityScope::GitRepo {
                repo: "org/nsh".to_owned(),
                read_only: true,
            },
            1_700_000_030,
        )
        .unwrap();

        verify_delegation(
            &decoded,
            &pk,
            host_b,
            host_c,
            &CapabilityScope::FileRead("/srv/releases/v1/nsh.tar.zst".to_owned()),
            1_700_000_030,
        )
        .unwrap();

        verify_delegation(
            &decoded,
            &pk,
            host_b,
            host_c,
            &CapabilityScope::ExecAllowlist(vec!["git".to_owned()]),
            1_700_000_030,
        )
        .unwrap();

        // Scope escalation attempts fail.
        assert_eq!(
            verify_delegation(
                &decoded,
                &pk,
                host_b,
                host_c,
                &CapabilityScope::GitRepo {
                    repo: "org/nsh".to_owned(),
                    read_only: false, // write attempt on read-only grant!
                },
                1_700_000_030,
            ),
            Err(DelegationError::ScopeDenied)
        );
        assert_eq!(
            verify_delegation(
                &decoded,
                &pk,
                host_b,
                host_c,
                &CapabilityScope::FileRead("/srv/releases/../etc/shadow".to_owned()),
                1_700_000_030,
            ),
            Err(DelegationError::ScopeDenied)
        );
        assert_eq!(
            verify_delegation(
                &decoded,
                &pk,
                host_b,
                host_c,
                &CapabilityScope::FileRead("/srv/releases-secret/key".to_owned()),
                1_700_000_030,
            ),
            Err(DelegationError::ScopeDenied)
        );
        assert_eq!(
            verify_delegation(
                &decoded,
                &pk,
                host_b,
                host_c,
                &CapabilityScope::ExecAllowlist(vec!["git".to_owned(), "rm".to_owned()]),
                1_700_000_030,
            ),
            Err(DelegationError::ScopeDenied)
        );
        assert_eq!(
            verify_delegation(
                &decoded,
                &pk,
                host_b,
                host_c,
                &CapabilityScope::TcpForward("127.0.0.1:22".to_owned()),
                1_700_000_030,
            ),
            Err(DelegationError::ScopeDenied)
        );
    }

    #[test]
    fn rejects_tampering_exfiltration_and_expiry() {
        let (kp, pk) = test_keypair();
        let host_b = "nsh-fp:host_b";
        let host_c = "nsh-fp:host_c";
        let host_x = "nsh-fp:host_x_attacker";
        let scope = CapabilityScope::GitRepo {
            repo: "org/nsh".to_owned(),
            read_only: true,
        };

        let token = DelegationToken::mint(&kp, host_b, host_c, vec![scope.clone()], 1000, 60)
            .unwrap();

        // Exfiltration to Host X as delegate is rejected.
        assert_eq!(
            verify_delegation(&token, &pk, host_x, host_c, &scope, 1010),
            Err(DelegationError::DelegateHostMismatch {
                expected: host_x.to_owned(),
                actual: host_b.to_owned(),
            })
        );

        // Redirecting token to Host X as target is rejected.
        assert_eq!(
            verify_delegation(&token, &pk, host_b, host_x, &scope, 1010),
            Err(DelegationError::TargetHostMismatch {
                expected: host_x.to_owned(),
                actual: host_c.to_owned(),
            })
        );

        // Expiry at t=1060 is rejected.
        assert_eq!(
            verify_delegation(&token, &pk, host_b, host_c, &scope, 1060),
            Err(DelegationError::Expired {
                expires_at: 1060,
                now: 1060,
            })
        );

        // Before issued_at is rejected.
        assert_eq!(
            verify_delegation(&token, &pk, host_b, host_c, &scope, 999),
            Err(DelegationError::NotYetValid {
                issued_at: 1000,
                now: 999,
            })
        );

        // Tampering with any field invalidates signature.
        let mut tampered = token.clone();
        tampered.expires_at_unix = 9999;
        assert_eq!(
            verify_delegation(&tampered, &pk, host_b, host_c, &scope, 1010),
            Err(DelegationError::InvalidSignature)
        );

        // Wrong delegator pubkey invalidates signature.
        let (_other_kp, other_pk) = test_keypair();
        assert_eq!(
            verify_delegation(&token, &other_pk, host_b, host_c, &scope, 1010),
            Err(DelegationError::InvalidSignature)
        );
    }
}
