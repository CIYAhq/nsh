#![forbid(unsafe_code)]
//! NSH post-quantum cryptography, zero-trust identity, replay protection,
//! attenuated capability delegation, and tamper-evident audit logging.

pub mod audit;
pub mod delegation;
pub mod ratchet;
pub mod replay;
pub mod tls;

pub use audit::{
    AuditChain, AuditEntry, AuditError, AuditEvent, AuditTamperError, GENESIS_HASH, verify_chain,
    verify_chain_with_head,
};
pub use delegation::{
    CapabilityScope, DEFAULT_DELEGATION_TTL_SECS, DelegationError, DelegationToken,
    MAX_DELEGATION_TTL_SECS, verify_delegation,
};
pub use ratchet::{NewEpochKey, PendingRekey, PqRatchetState, RatchetError, RekeyAnswer, RekeyOffer};
pub use replay::{ReplayError, ZeroRttStrikeRegister};
pub use tls::{
    CARRIER_EXPORTER_LABEL, FINGERPRINT_PREFIX, HostIdentity, NSH_ALPN, SESSION_EXPORTER_LABEL,
    SUITE_DEFAULT_PQ, SUITE_HIGH_ASSURANCE_PQ, SUITE_NON_LATTICE_PQ, TlsError,
    build_client_tls_config, build_client_tls_config_with_compat, build_server_tls_config,
    build_server_tls_config_with_compat, cert_fingerprint, compute_carrier_binding_mac,
    export_carrier_secret, export_session_resume_secret, generate_session_id, pq_crypto_provider,
    pubkey_fingerprint, verify_carrier_binding_mac, verify_connection_pq, verify_pq_negotiated,
};
