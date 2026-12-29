//! Post-quantum TLS 1.3 configuration, host identity management, RFC 8446 §7.5
//! exporter secrets, and carrier-migration binding MACs.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::constant_time;
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use rand::RngCore;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self as rustls_aws_lc, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::{
    CertificateError, ClientConfig, ConnectionCommon, DigitallySignedStruct, OtherError,
    ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use thiserror::Error;
use zeroize::Zeroizing;

/// Monolithic default hybrid PQ suite (`X25519MLKEM768` + `Ed25519`/`ML-DSA-65` + 256-bit AEAD).
pub const SUITE_DEFAULT_PQ: u16 = 0x0101;
/// Monolithic high-assurance CNSA 2.0 hybrid PQ suite (`SecP384r1MLKEM1024` + 256-bit AEAD).
pub const SUITE_HIGH_ASSURANCE_PQ: u16 = 0x0102;
/// Monolithic non-lattice contingency suite ID (`X25519 + HQC-128`).
pub const SUITE_NON_LATTICE_PQ: u16 = 0x0103;

/// Default ALPN protocol identifier for NSH v1.
pub const NSH_ALPN: &[u8] = b"nsh/1";
/// RFC 8446 §7.5 TLS exporter label for durable session resumption secrets.
pub const SESSION_EXPORTER_LABEL: &[u8] = b"EXPORTER-nsh-session-v1";
/// RFC 8446 §7.5 TLS exporter label for binding a newly established carrier handshake.
pub const CARRIER_EXPORTER_LABEL: &[u8] = b"EXPORTER-nsh-carrier-v1";
/// Canonical prefix for BLAKE3 NSH fingerprints.
pub const FINGERPRINT_PREFIX: &str = "nsh-fp:";

const CARRIER_MAC_DOMAIN: &[u8] = b"nsh-carrier-bind-v1";

/// Errors produced by NSH TLS, host identity, and carrier binding helpers.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid host private key: {0}")]
    InvalidKey(String),
    #[error("invalid fingerprint format: {0}")]
    InvalidFingerprint(String),
    #[error("classical-only key exchange rejected (PQ hybrid required): {0}")]
    ClassicalDowngradeRejected(String),
    #[error("key exchange has not completed on TLS connection")]
    HandshakeIncomplete,
}

/// Compute a canonical BLAKE3 fingerprint (`nsh-fp:<hex>`) over a DER-encoded certificate.
pub fn cert_fingerprint(cert_der: &[u8]) -> String {
    let hash = blake3::hash(cert_der);
    format!("{FINGERPRINT_PREFIX}{}", hash.to_hex())
}

/// Compute a canonical BLAKE3 fingerprint (`nsh-fp:<hex>`) over raw public key bytes.
pub fn pubkey_fingerprint(pubkey: &[u8]) -> String {
    let hash = blake3::hash(pubkey);
    format!("{FINGERPRINT_PREFIX}{}", hash.to_hex())
}

/// Generate a cryptographically random 128-bit NSH L5.5 session identifier.
pub fn generate_session_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id
}

/// Persistent Ed25519 host identity and compact self-signed X.509 certificate.
#[derive(Clone)]
pub struct HostIdentity {
    cert_der: CertificateDer<'static>,
    key_pkcs8_der: Zeroizing<Vec<u8>>,
    public_key: [u8; 32],
    fingerprint: String,
    subject_alt_names: Vec<String>,
}

impl fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIdentity")
            .field("fingerprint", &self.fingerprint)
            .field("public_key_hex", &hex::encode(self.public_key))
            .field("subject_alt_names", &self.subject_alt_names)
            .field("cert_len", &self.cert_der.as_ref().len())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl HostIdentity {
    /// Generate a fresh Ed25519 host keypair and compact self-signed X.509 certificate.
    pub fn generate(subject_alt_names: &[&str]) -> Result<Self, TlsError> {
        let sans: Vec<String> = if subject_alt_names.is_empty() {
            vec!["localhost".to_owned(), "127.0.0.1".to_owned()]
        } else {
            subject_alt_names.iter().map(|s| (*s).to_owned()).collect()
        };

        let key_pair = KeyPair::generate_for(&PKCS_ED25519)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let mut params =
            CertificateParams::new(sans.clone()).map_err(|e| TlsError::CertGen(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, sans[0].as_str());
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| TlsError::CertGen(e.to_string()))?;

        let cert_der = cert.der().clone();
        let key_pkcs8_der = Zeroizing::new(key_pair.serialize_der());
        let raw_pk = key_pair.public_key_raw();
        let public_key: [u8; 32] = raw_pk.try_into().map_err(|_| {
            TlsError::InvalidKey(format!("expected 32-byte Ed25519 pubkey, got {}", raw_pk.len()))
        })?;
        let fingerprint = cert_fingerprint(cert_der.as_ref());

        // Validate that aws-lc-rs can parse the PKCS#8 key for signing operations.
        let _ = Ed25519KeyPair::from_pkcs8(&key_pkcs8_der)
            .map_err(|e| TlsError::InvalidKey(e.to_string()))?;

        Ok(Self {
            cert_der,
            key_pkcs8_der,
            public_key,
            fingerprint,
            subject_alt_names: sans,
        })
    }

    /// Generate a default host identity valid for `localhost` and `127.0.0.1`.
    pub fn generate_default() -> Result<Self, TlsError> {
        Self::generate(&["localhost", "127.0.0.1"])
    }

    /// Persist the host certificate, private key (0600 on Unix), and fingerprint into `dir`.
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), TlsError> {
        fs::create_dir_all(dir)?;

        let key_path = dir.join("host_key.pkcs8.der");
        let cert_path = dir.join("host_cert.der");
        let fp_path = dir.join("fingerprint.txt");

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut key_file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&key_path)?;
            key_file.write_all(&self.key_pkcs8_der)?;
            key_file.sync_all()?;
        }

        #[cfg(not(unix))]
        {
            fs::write(&key_path, &*self.key_pkcs8_der)?;
        }

        fs::write(&cert_path, self.cert_der.as_ref())?;
        fs::write(&fp_path, format!("{}\n", self.fingerprint))?;
        Ok(())
    }

    /// Load an existing host identity from `dir`.
    pub fn load_from_dir(dir: &Path) -> Result<Self, TlsError> {
        let key_path = dir.join("host_key.pkcs8.der");
        let cert_path = dir.join("host_cert.der");

        let key_pkcs8_der = Zeroizing::new(fs::read(&key_path)?);
        let cert_bytes = fs::read(&cert_path)?;

        let ed_key = Ed25519KeyPair::from_pkcs8(&key_pkcs8_der)
            .map_err(|e| TlsError::InvalidKey(e.to_string()))?;
        let pk_slice = ed_key.public_key().as_ref();
        let public_key: [u8; 32] = pk_slice.try_into().map_err(|_| {
            TlsError::InvalidKey(format!("expected 32-byte Ed25519 pubkey, got {}", pk_slice.len()))
        })?;

        let cert_der = CertificateDer::from(cert_bytes);
        let fingerprint = cert_fingerprint(cert_der.as_ref());

        Ok(Self {
            cert_der,
            key_pkcs8_der,
            public_key,
            fingerprint,
            subject_alt_names: Vec::new(),
        })
    }

    /// Load an existing host identity from `dir`, or generate and save one if absent.
    pub fn load_or_generate(dir: &Path, subject_alt_names: &[&str]) -> Result<Self, TlsError> {
        let key_path = dir.join("host_key.pkcs8.der");
        let cert_path = dir.join("host_cert.der");
        if key_path.exists() && cert_path.exists() {
            Self::load_from_dir(dir)
        } else {
            let id = Self::generate(subject_alt_names)?;
            id.save_to_dir(dir)?;
            Ok(id)
        }
    }

    /// BLAKE3 fingerprint (`nsh-fp:<hex>`) of this host's X.509 certificate.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// BLAKE3 fingerprint (`nsh-fp:<hex>`) of the raw Ed25519 public key.
    pub fn public_key_fingerprint(&self) -> String {
        pubkey_fingerprint(&self.public_key)
    }

    /// DER-encoded self-signed host certificate.
    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// Owned PKCS#8 DER private key suitable for rustls server configuration.
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8_der.to_vec()))
    }

    /// Instantiate an `aws-lc-rs` Ed25519 signing keypair from this host identity.
    pub fn ed25519_key_pair(&self) -> Result<Ed25519KeyPair, TlsError> {
        Ed25519KeyPair::from_pkcs8(&self.key_pkcs8_der)
            .map_err(|e| TlsError::InvalidKey(e.to_string()))
    }
}

/// Build an NSH `CryptoProvider` backed by `aws-lc-rs`.
///
/// - Restricts cipher suites to TLS 1.3 256-bit AEAD suites (`TLS13_AES_256_GCM_SHA384`,
///   `TLS13_CHACHA20_POLY1305_SHA256`) for 128-bit post-quantum Grover margin.
/// - When `allow_classical_compat == false` (the default), enables **ONLY** hybrid
///   post-quantum key exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`,
///   `SECP384R1MLKEM1024`), making classical-only downgrade cryptographically impossible.
/// - When `allow_classical_compat == true`, appends classical ECDHE groups after the PQ
///   hybrid groups for explicit legacy compatibility testing.
pub fn pq_crypto_provider(allow_classical_compat: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls_aws_lc::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = if allow_classical_compat {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1MLKEM1024,
            kx_group::X25519,
            kx_group::SECP384R1,
            kx_group::SECP256R1,
        ]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::SECP384R1MLKEM1024,
        ]
    };
    Arc::new(provider)
}

/// Build a strict PQ-only TLS 1.3 server configuration (`SUITE_DEFAULT_PQ`).
pub fn build_server_tls_config(
    identity: &HostIdentity,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, TlsError> {
    build_server_tls_config_with_compat(identity, alpn_protocols, false)
}

/// Build a TLS 1.3 server configuration with an explicit classical-compat opt-in flag.
pub fn build_server_tls_config_with_compat(
    identity: &HostIdentity,
    alpn_protocols: Vec<Vec<u8>>,
    allow_classical_compat: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = pq_crypto_provider(allow_classical_compat);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der().clone()], identity.private_key_der())?;

    config.alpn_protocols = alpn_protocols;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Build a strict PQ-only TLS 1.3 client configuration with optional host fingerprint pinning.
pub fn build_client_tls_config(
    pinned_fingerprint: Option<&str>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, TlsError> {
    build_client_tls_config_with_compat(pinned_fingerprint, alpn_protocols, false)
}

/// Build a TLS 1.3 client configuration with optional host fingerprint pinning and
/// an explicit classical-compat opt-in flag.
pub fn build_client_tls_config_with_compat(
    pinned_fingerprint: Option<&str>,
    alpn_protocols: Vec<Vec<u8>>,
    allow_classical_compat: bool,
) -> Result<Arc<ClientConfig>, TlsError> {
    if let Some(fp) = pinned_fingerprint
        && !fp.starts_with(FINGERPRINT_PREFIX)
    {
        return Err(TlsError::InvalidFingerprint(fp.to_owned()));
    }

    let provider = pq_crypto_provider(allow_classical_compat);
    let verifier = Arc::new(NshHostCertVerifier {
        pinned_fingerprint: pinned_fingerprint.map(str::to_owned),
        supported_algs: provider.signature_verification_algorithms,
    });

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.alpn_protocols = alpn_protocols;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct NshHostCertVerifier {
    pinned_fingerprint: Option<String>,
    supported_algs: WebPkiSupportedAlgorithms,
}

#[derive(Debug, Error)]
#[error("server certificate fingerprint mismatch: expected {expected}, got {actual}")]
struct FingerprintMismatchError {
    expected: String,
    actual: String,
}

#[derive(Debug, Error)]
#[error("TLS 1.2 is strictly forbidden by NSH policy")]
struct Tls12ForbiddenError;

impl ServerCertVerifier for NshHostCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }

        if let Some(expected) = &self.pinned_fingerprint {
            let actual = cert_fingerprint(end_entity.as_ref());
            if constant_time::verify_slices_are_equal(expected.as_bytes(), actual.as_bytes())
                .is_err()
            {
                return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(FingerprintMismatchError {
                        expected: expected.clone(),
                        actual,
                    })),
                )));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::Other(OtherError(Arc::new(
            Tls12ForbiddenError,
        ))))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Verify that a negotiated TLS key-exchange group name is an approved NSH hybrid PQ group.
///
/// Returns the corresponding monolithic NSH suite ID (`SUITE_DEFAULT_PQ` or
/// `SUITE_HIGH_ASSURANCE_PQ`), or rejects classical-only groups.
pub fn verify_pq_negotiated(kx_group_name: &str) -> Result<u16, TlsError> {
    match kx_group_name.to_ascii_lowercase().as_str() {
        "x25519mlkem768" | "secp256r1mlkem768" => Ok(SUITE_DEFAULT_PQ),
        "secp384r1mlkem1024" => Ok(SUITE_HIGH_ASSURANCE_PQ),
        _ => Err(TlsError::ClassicalDowngradeRejected(
            kx_group_name.to_owned(),
        )),
    }
}

/// Verify that a completed `rustls` connection negotiated a hybrid post-quantum key exchange.
pub fn verify_connection_pq<Data>(conn: &ConnectionCommon<Data>) -> Result<u16, TlsError> {
    let group = conn
        .negotiated_key_exchange_group()
        .ok_or(TlsError::HandshakeIncomplete)?;
    let name = format!("{:?}", group.name());
    verify_pq_negotiated(&name)
}

/// Derive the 32-byte durable session resumption secret via RFC 8446 §7.5
/// `TLS-Exporter("EXPORTER-nsh-session-v1", session_id, 32)`.
pub fn export_session_resume_secret<Data>(
    conn: &ConnectionCommon<Data>,
    session_id: &[u8],
) -> Result<Zeroizing<[u8; 32]>, TlsError> {
    let mut out = Zeroizing::new([0u8; 32]);
    conn.export_keying_material(&mut out[..], SESSION_EXPORTER_LABEL, Some(session_id))?;
    Ok(out)
}

/// Derive a 32-byte carrier-specific binding secret via RFC 8446 §7.5
/// `TLS-Exporter("EXPORTER-nsh-carrier-v1", session_id, 32)`.
pub fn export_carrier_secret<Data>(
    conn: &ConnectionCommon<Data>,
    session_id: &[u8],
) -> Result<Zeroizing<[u8; 32]>, TlsError> {
    let mut out = Zeroizing::new([0u8; 32]);
    conn.export_keying_material(&mut out[..], CARRIER_EXPORTER_LABEL, Some(session_id))?;
    Ok(out)
}

fn build_carrier_binding_input(
    session_id: &[u8],
    carrier_epoch: u64,
    new_carrier_exporter: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        CARRIER_MAC_DOMAIN.len() + 4 + session_id.len() + 8 + new_carrier_exporter.len(),
    );
    buf.extend_from_slice(CARRIER_MAC_DOMAIN);
    buf.extend_from_slice(&(session_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(session_id);
    buf.extend_from_slice(&carrier_epoch.to_be_bytes());
    buf.extend_from_slice(new_carrier_exporter);
    buf
}

/// Compute `HMAC-SHA256(session_resume_secret, domain || len || session_id || epoch || new_carrier_exporter)`
/// to cryptographically bind a hot-swapped transport carrier to an existing L5.5 session.
pub fn compute_carrier_binding_mac(
    session_resume_secret: &[u8; 32],
    session_id: &[u8],
    carrier_epoch: u64,
    new_carrier_exporter: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, session_resume_secret);
    let msg = build_carrier_binding_input(session_id, carrier_epoch, new_carrier_exporter);
    let tag = hmac::sign(&key, &msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time verification of a carrier binding MAC using `aws-lc-rs` HMAC-SHA256.
pub fn verify_carrier_binding_mac(
    session_resume_secret: &[u8; 32],
    session_id: &[u8],
    carrier_epoch: u64,
    new_carrier_exporter: &[u8; 32],
    mac: &[u8; 32],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, session_resume_secret);
    let msg = build_carrier_binding_input(session_id, carrier_epoch, new_carrier_exporter);
    hmac::verify(&key, &msg, mac).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConnection, ServerConnection};

    fn drive_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), rustls::Error> {
        let mut c_to_s = Vec::new();
        let mut s_to_c = Vec::new();
        for _ in 0..32 {
            while client.wants_write() {
                client.write_tls(&mut c_to_s).expect("write client tls");
            }
            if !c_to_s.is_empty() {
                let mut slice = &c_to_s[..];
                server.read_tls(&mut slice).expect("read server tls");
                c_to_s.clear();
                server.process_new_packets()?;
            }
            while server.wants_write() {
                server.write_tls(&mut s_to_c).expect("write server tls");
            }
            if !s_to_c.is_empty() {
                let mut slice = &s_to_c[..];
                client.read_tls(&mut slice).expect("read client tls");
                s_to_c.clear();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("TLS handshake did not converge");
    }

    #[test]
    fn real_tls13_x25519mlkem768_handshake_and_exporter() {
        let identity = HostIdentity::generate(&["localhost"]).expect("generate host identity");
        assert!(identity.fingerprint().starts_with(FINGERPRINT_PREFIX));

        let server_cfg = build_server_tls_config(&identity, vec![NSH_ALPN.to_vec()])
            .expect("build server cfg");
        let client_cfg =
            build_client_tls_config(Some(identity.fingerprint()), vec![NSH_ALPN.to_vec()])
                .expect("build client cfg");

        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        drive_handshake(&mut client, &mut server).expect("PQ TLS 1.3 handshake must succeed");

        assert_eq!(client.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(server.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(client.alpn_protocol(), Some(NSH_ALPN));
        assert_eq!(server.alpn_protocol(), Some(NSH_ALPN));

        let client_kx = client
            .negotiated_key_exchange_group()
            .expect("client kx group");
        let server_kx = server
            .negotiated_key_exchange_group()
            .expect("server kx group");
        assert_eq!(format!("{:?}", client_kx.name()), "X25519MLKEM768");
        assert_eq!(format!("{:?}", server_kx.name()), "X25519MLKEM768");
        assert_eq!(
            verify_pq_negotiated(&format!("{:?}", client_kx.name())).unwrap(),
            SUITE_DEFAULT_PQ
        );
        assert_eq!(verify_connection_pq(&server).unwrap(), SUITE_DEFAULT_PQ);

        // Exporter secrets must match on client and server.
        let session_id = [0x42u8; 16];
        let c_resume = export_session_resume_secret(&client, &session_id).unwrap();
        let s_resume = export_session_resume_secret(&server, &session_id).unwrap();
        assert_eq!(&*c_resume, &*s_resume);

        let c_carrier = export_carrier_secret(&client, &session_id).unwrap();
        let s_carrier = export_carrier_secret(&server, &session_id).unwrap();
        assert_eq!(&*c_carrier, &*s_carrier);
        assert_ne!(&*c_resume, &*c_carrier);

        // Carrier binding MAC verification.
        let mac = compute_carrier_binding_mac(&c_resume, &session_id, 2, &c_carrier);
        assert!(verify_carrier_binding_mac(
            &s_resume,
            &session_id,
            2,
            &s_carrier,
            &mac
        ));
        assert!(!verify_carrier_binding_mac(
            &s_resume,
            &session_id,
            3, // wrong epoch
            &s_carrier,
            &mac
        ));
        let mut tampered_mac = mac;
        tampered_mac[0] ^= 0x01;
        assert!(!verify_carrier_binding_mac(
            &s_resume,
            &session_id,
            2,
            &s_carrier,
            &tampered_mac
        ));
    }

    #[test]
    fn classical_only_client_is_rejected_by_default_pq_server() {
        let identity = HostIdentity::generate(&["localhost"]).expect("generate host identity");
        let server_cfg = build_server_tls_config(&identity, vec![NSH_ALPN.to_vec()])
            .expect("build PQ-only server cfg");

        // Construct an explicitly classical-only client (X25519 / P-256 / P-384 only).
        let mut classical_provider = rustls_aws_lc::default_provider();
        classical_provider.kx_groups = vec![
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        let provider = Arc::new(classical_provider);
        let verifier = Arc::new(NshHostCertVerifier {
            pinned_fingerprint: Some(identity.fingerprint().to_owned()),
            supported_algs: provider.signature_verification_algorithms,
        });
        let classical_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        );

        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(classical_client_cfg, server_name).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        let result = drive_handshake(&mut client, &mut server);
        assert!(
            result.is_err(),
            "PQ-only server MUST reject a classical-only TLS client"
        );
        assert!(verify_pq_negotiated("X25519").is_err());
        assert!(verify_pq_negotiated("secp256r1").is_err());
    }

    #[test]
    fn wrong_pinned_fingerprint_is_rejected() {
        let identity = HostIdentity::generate(&["localhost"]).unwrap();
        let other = HostIdentity::generate(&["localhost"]).unwrap();
        assert_ne!(identity.fingerprint(), other.fingerprint());

        let server_cfg = build_server_tls_config(&identity, vec![NSH_ALPN.to_vec()]).unwrap();
        let client_cfg =
            build_client_tls_config(Some(other.fingerprint()), vec![NSH_ALPN.to_vec()]).unwrap();

        let mut client =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();

        let err = drive_handshake(&mut client, &mut server).unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "expected InvalidCertificate, got {err:?}"
        );
    }

    #[test]
    fn host_identity_save_and_reload_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "nsh-crypto-id-test-{}-{}",
            std::process::id(),
            hex::encode(generate_session_id())
        ));
        let original = HostIdentity::load_or_generate(&dir, &["test.nsh.local"]).unwrap();
        let reloaded = HostIdentity::load_or_generate(&dir, &["test.nsh.local"]).unwrap();

        assert_eq!(original.fingerprint(), reloaded.fingerprint());
        assert_eq!(original.public_key_bytes(), reloaded.public_key_bytes());
        assert_eq!(original.cert_der().as_ref(), reloaded.cert_der().as_ref());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_pq_negotiated_accepts_hybrid_and_rejects_classical() {
        assert_eq!(
            verify_pq_negotiated("X25519MLKEM768").unwrap(),
            SUITE_DEFAULT_PQ
        );
        assert_eq!(
            verify_pq_negotiated("secp256r1MLKEM768").unwrap(),
            SUITE_DEFAULT_PQ
        );
        assert_eq!(
            verify_pq_negotiated("secp384r1MLKEM1024").unwrap(),
            SUITE_HIGH_ASSURANCE_PQ
        );
        assert!(verify_pq_negotiated("X25519").is_err());
        assert!(verify_pq_negotiated("secp384r1").is_err());
        assert!(verify_pq_negotiated("").is_err());
    }
}
