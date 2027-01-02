//! Post-Quantum TLS 1.3 (`X25519MLKEM768` + `aws-lc-rs`) transport for MLLPS & HTTPS.
//!
//! - **Compile-time TLS 1.3 only**: TLS 1.2 is not even enabled in our `rustls` dependency.
//! - **Hybrid Post-Quantum Key Exchange**: Uses NIST FIPS 203 `X25519MLKEM768` via `aws-lc-rs`.
//! - **Fail-Closed Post-Handshake Attestation**: Every client and server connection is checked
//!   against the formally verified [`validate_handshake`] gate before a single byte of HL7/FHIR
//!   payload is transmitted or processed.
//! - **mTLS & SHA-256 Certificate Pinning**: Built-in mutual TLS and optional pinned leaf certs.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion as RustlsVersion,
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use sha2::{Digest, Sha256};

use crate::tls_policy::{
    CipherSuiteKind, HandshakeObservation, KxGroupKind, ProtocolVersion, SecurityProfile,
    TlsSessionAttestation, validate_handshake,
};
use crate::{MllpStreamDecoder, frame_into};

/// Build a hardened `rustls::crypto::CryptoProvider` filtered strictly to `profile`.
///
/// - `Cnsa2Strict`: `X25519MLKEM768` ONLY + `TLS13_AES_256_GCM_SHA384` ONLY.
/// - `PostQuantumStrict`: `X25519MLKEM768` ONLY + 256-bit TLS 1.3 suites ONLY.
/// - `PostQuantumHybrid`: `X25519MLKEM768` preferred first, fallback `X25519`/`SECP384R1`
///   + 256-bit TLS 1.3 suites ONLY.
pub fn build_crypto_provider(profile: SecurityProfile) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match profile {
        SecurityProfile::Cnsa2Strict | SecurityProfile::PostQuantumStrict => {
            vec![aws_lc_rs::kx_group::X25519MLKEM768]
        }
        SecurityProfile::PostQuantumHybrid => vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP384R1,
        ],
    };
    provider.cipher_suites = match profile {
        SecurityProfile::Cnsa2Strict => {
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384]
        }
        SecurityProfile::PostQuantumStrict | SecurityProfile::PostQuantumHybrid => vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
    };
    Arc::new(provider)
}

/// Parse one or more X.509 certificates from a PEM byte slice.
pub fn load_certs_pem(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = io::BufReader::new(pem);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PEM bundle contained no certificates",
        ));
    }
    Ok(certs)
}

/// Parse a single private key (PKCS#8, PKCS#1, or SEC1) from a PEM byte slice.
pub fn load_private_key_pem(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    let mut reader = io::BufReader::new(pem);
    rustls_pemfile::private_key(&mut reader)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "PEM input contained no private key",
        )
    })
}

/// Compute lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_sha256_bytes(cert: &CertificateDer<'_>) -> [u8; 32] {
    let digest = Sha256::digest(cert.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Format a 32-byte digest as lowercase hex.
pub fn hex_sha256(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Parse a 64-character hex SHA-256 fingerprint into 32 bytes.
pub fn parse_sha256_hex(s: &str) -> io::Result<[u8; 32]> {
    let clean: String = s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if clean.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SHA-256 pin must be 64 hex characters",
        ));
    }
    let bytes = clean.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid hex digit in SHA-256 pin: {b:#x}"),
        )),
    }
}

fn map_protocol_version(v: Option<RustlsVersion>) -> ProtocolVersion {
    match v {
        Some(RustlsVersion::TLSv1_3) => ProtocolVersion::Tls13,
        Some(RustlsVersion::TLSv1_2) => ProtocolVersion::Tls12,
        _ => ProtocolVersion::Legacy,
    }
}

fn map_kx_group(g: Option<NamedGroup>) -> KxGroupKind {
    match g {
        Some(NamedGroup::X25519MLKEM768) => KxGroupKind::X25519MlKem768,
        Some(NamedGroup::MLKEM768) => KxGroupKind::MlKem768,
        Some(NamedGroup::MLKEM1024) => KxGroupKind::MlKem1024,
        Some(NamedGroup::X25519) => KxGroupKind::X25519,
        Some(NamedGroup::secp384r1) => KxGroupKind::Secp384r1,
        Some(NamedGroup::secp256r1) => KxGroupKind::Secp256r1,
        _ => KxGroupKind::Other,
    }
}

fn map_cipher_suite(c: Option<CipherSuite>) -> CipherSuiteKind {
    match c {
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384) => CipherSuiteKind::Tls13Aes256GcmSha384,
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => {
            CipherSuiteKind::Tls13ChaCha20Poly1305Sha256
        }
        Some(CipherSuite::TLS13_AES_128_GCM_SHA256) => CipherSuiteKind::Tls13Aes128GcmSha256,
        _ => CipherSuiteKind::Other,
    }
}

/// Hardened Post-Quantum TLS 1.3 client configuration (for MLLPS, HTTPS, and PostgreSQL).
#[derive(Clone)]
pub struct PqTlsClientConfig {
    profile: SecurityProfile,
    rustls_config: Arc<ClientConfig>,
    pinned_cert_sha256: Vec<[u8; 32]>,
    has_client_auth: bool,
}

impl PqTlsClientConfig {
    /// Start building a client config with the given [`SecurityProfile`] and PEM trust store.
    pub fn builder(profile: SecurityProfile, root_ca_pem: &[u8]) -> PqTlsClientBuilder {
        PqTlsClientBuilder {
            profile,
            root_ca_pem: root_ca_pem.to_vec(),
            client_cert_pem: None,
            client_key_pem: None,
            pinned_cert_sha256: Vec::new(),
            alpn_protocols: Vec::new(),
        }
    }

    pub fn profile(&self) -> SecurityProfile {
        self.profile
    }

    pub fn rustls_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.rustls_config)
    }

    pub fn has_client_auth(&self) -> bool {
        self.has_client_auth
    }

    /// Verify negotiated TLS parameters against the formally verified policy gate.
    pub fn attest_client_connection(
        &self,
        conn: &ClientConnection,
    ) -> io::Result<TlsSessionAttestation> {
        let version = map_protocol_version(conn.protocol_version());
        let kx_group = map_kx_group(conn.negotiated_key_exchange_group().map(|k| k.name()));
        let cipher_suite = map_cipher_suite(conn.negotiated_cipher_suite().map(|c| c.suite()));
        let peer_certs = conn.peer_certificates().unwrap_or(&[]);
        let leaf_digest = peer_certs.first().map(cert_sha256_bytes);
        let peer_pin_matched = match leaf_digest {
            Some(d) => self.pinned_cert_sha256.iter().any(|p| p == &d),
            None => false,
        };
        let obs = HandshakeObservation {
            version,
            kx_group,
            cipher_suite,
            peer_cert_verified: !peer_certs.is_empty(),
            has_configured_pins: !self.pinned_cert_sha256.is_empty(),
            peer_pin_matched,
        };
        validate_handshake(self.profile, true, obs)
            .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;
        Ok(TlsSessionAttestation::from_observation(
            self.profile,
            obs,
            peer_certs.len(),
            leaf_digest.as_ref().map(hex_sha256),
        ))
    }
}

/// Builder for [`PqTlsClientConfig`].
pub struct PqTlsClientBuilder {
    profile: SecurityProfile,
    root_ca_pem: Vec<u8>,
    client_cert_pem: Option<Vec<u8>>,
    client_key_pem: Option<Vec<u8>>,
    pinned_cert_sha256: Vec<[u8; 32]>,
    alpn_protocols: Vec<Vec<u8>>,
}

impl PqTlsClientBuilder {
    /// Configure mutual TLS (mTLS) client certificate chain and private key (PEM).
    pub fn with_client_identity_pem(mut self, cert_pem: &[u8], key_pem: &[u8]) -> Self {
        self.client_cert_pem = Some(cert_pem.to_vec());
        self.client_key_pem = Some(key_pem.to_vec());
        self
    }

    /// Pin an expected server leaf certificate SHA-256 fingerprint (32 bytes).
    pub fn pin_cert_sha256(mut self, digest: [u8; 32]) -> Self {
        self.pinned_cert_sha256.push(digest);
        self
    }

    /// Pin an expected server leaf certificate SHA-256 fingerprint (64-char hex string).
    pub fn pin_cert_sha256_hex(mut self, hex_str: &str) -> io::Result<Self> {
        self.pinned_cert_sha256.push(parse_sha256_hex(hex_str)?);
        Ok(self)
    }

    /// Set ALPN protocol list (e.g. `b"mllp-hl7"`, `b"http/1.1"`).
    pub fn with_alpn(mut self, protos: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protos;
        self
    }

    /// Finalize the hardened TLS 1.3 `ClientConfig`.
    pub fn build(self) -> io::Result<PqTlsClientConfig> {
        let provider = build_crypto_provider(self.profile);
        let ca_certs = load_certs_pem(&self.root_ca_pem)?;
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store.add(cert).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("invalid root CA cert: {e}"))
            })?;
        }

        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS 1.3 init: {e}")))?
            .with_root_certificates(root_store);

        let (mut cfg, has_client_auth) = match (self.client_cert_pem, self.client_key_pem) {
            (Some(cert_pem), Some(key_pem)) => {
                let certs = load_certs_pem(&cert_pem)?;
                let key = load_private_key_pem(&key_pem)?;
                let c = builder.with_client_auth_cert(certs, key).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid mTLS client cert/key: {e}"),
                    )
                })?;
                (c, true)
            }
            (None, None) => (builder.with_no_client_auth(), false),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "both client cert and private key PEM must be provided together",
                ));
            }
        };

        cfg.alpn_protocols = self.alpn_protocols;

        Ok(PqTlsClientConfig {
            profile: self.profile,
            rustls_config: Arc::new(cfg),
            pinned_cert_sha256: self.pinned_cert_sha256,
            has_client_auth,
        })
    }
}

/// Hardened Post-Quantum TLS 1.3 server configuration (for MLLPS & HTTPS listeners).
#[derive(Clone)]
pub struct PqTlsServerConfig {
    profile: SecurityProfile,
    rustls_config: Arc<ServerConfig>,
    require_client_auth: bool,
    pinned_client_sha256: Vec<[u8; 32]>,
}

impl PqTlsServerConfig {
    /// Start building a server config with `profile` and server PEM certificate chain + key.
    pub fn builder(
        profile: SecurityProfile,
        server_cert_pem: &[u8],
        server_key_pem: &[u8],
    ) -> PqTlsServerBuilder {
        PqTlsServerBuilder {
            profile,
            server_cert_pem: server_cert_pem.to_vec(),
            server_key_pem: server_key_pem.to_vec(),
            client_ca_pem: None,
            require_client_auth: profile.mandates_mtls(),
            pinned_client_sha256: Vec::new(),
            alpn_protocols: Vec::new(),
        }
    }

    pub fn profile(&self) -> SecurityProfile {
        self.profile
    }

    pub fn rustls_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.rustls_config)
    }

    pub fn require_client_auth(&self) -> bool {
        self.require_client_auth
    }

    /// Verify negotiated server-side TLS parameters against the formally verified policy gate.
    pub fn attest_server_connection(
        &self,
        conn: &ServerConnection,
    ) -> io::Result<TlsSessionAttestation> {
        let version = map_protocol_version(conn.protocol_version());
        let kx_group = map_kx_group(conn.negotiated_key_exchange_group().map(|k| k.name()));
        let cipher_suite = map_cipher_suite(conn.negotiated_cipher_suite().map(|c| c.suite()));
        let peer_certs = conn.peer_certificates().unwrap_or(&[]);
        let leaf_digest = peer_certs.first().map(cert_sha256_bytes);
        let peer_pin_matched = match leaf_digest {
            Some(d) => self.pinned_client_sha256.iter().any(|p| p == &d),
            None => false,
        };
        let obs = HandshakeObservation {
            version,
            kx_group,
            cipher_suite,
            peer_cert_verified: !peer_certs.is_empty(),
            has_configured_pins: !self.pinned_client_sha256.is_empty(),
            peer_pin_matched,
        };
        validate_handshake(self.profile, self.require_client_auth, obs)
            .map_err(|v| io::Error::new(io::ErrorKind::PermissionDenied, v.to_string()))?;
        Ok(TlsSessionAttestation::from_observation(
            self.profile,
            obs,
            peer_certs.len(),
            leaf_digest.as_ref().map(hex_sha256),
        ))
    }
}

/// Builder for [`PqTlsServerConfig`].
pub struct PqTlsServerBuilder {
    profile: SecurityProfile,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_ca_pem: Option<Vec<u8>>,
    require_client_auth: bool,
    pinned_client_sha256: Vec<[u8; 32]>,
    alpn_protocols: Vec<Vec<u8>>,
}

impl PqTlsServerBuilder {
    /// Provide the PEM CA bundle used to verify mutual TLS (mTLS) client certificates.
    pub fn with_client_ca_pem(mut self, ca_pem: &[u8]) -> Self {
        self.client_ca_pem = Some(ca_pem.to_vec());
        self
    }

    /// Require or relax mTLS (ignored on `PostQuantumStrict` & `Cnsa2Strict` which mandate mTLS).
    pub fn require_client_auth(mut self, require: bool) -> Self {
        self.require_client_auth = require || self.profile.mandates_mtls();
        self
    }

    /// Pin an expected mTLS client leaf certificate SHA-256 fingerprint.
    pub fn pin_client_cert_sha256(mut self, digest: [u8; 32]) -> Self {
        self.pinned_client_sha256.push(digest);
        self
    }

    /// Set ALPN protocol list.
    pub fn with_alpn(mut self, protos: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protos;
        self
    }

    /// Finalize the hardened TLS 1.3 `ServerConfig`.
    pub fn build(self) -> io::Result<PqTlsServerConfig> {
        let must_mtls = self.require_client_auth || self.profile.mandates_mtls();
        let provider = build_crypto_provider(self.profile);
        let certs = load_certs_pem(&self.server_cert_pem)?;
        let key = load_private_key_pem(&self.server_key_pem)?;

        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS 1.3 init: {e}")))?;

        let mut cfg = if let Some(ca_pem) = self.client_ca_pem {
            let ca_certs = load_certs_pem(&ca_pem)?;
            let mut roots = RootCertStore::empty();
            for c in ca_certs {
                roots.add(c).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid client CA cert: {e}"),
                    )
                })?;
            }
            let vbuilder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            let verifier = if must_mtls {
                vbuilder.build()
            } else {
                vbuilder.allow_unauthenticated().build()
            }
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("mTLS client verifier init failed: {e}"),
                )
            })?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid server cert/key: {e}"),
                    )
                })?
        } else if must_mtls {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "security profile `{}` requires mTLS: call with_client_ca_pem(...)",
                    self.profile.as_str()
                ),
            ));
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid server cert/key: {e}"),
                    )
                })?
        };

        cfg.alpn_protocols = self.alpn_protocols;

        Ok(PqTlsServerConfig {
            profile: self.profile,
            rustls_config: Arc::new(cfg),
            require_client_auth: must_mtls,
            pinned_client_sha256: self.pinned_client_sha256,
        })
    }
}

/// Synchronous MLLPS client over PQ-TLS 1.3 (`X25519MLKEM768` + optional/mandatory mTLS).
pub struct MllpTlsClient {
    stream: StreamOwned<ClientConnection, TcpStream>,
    decoder: MllpStreamDecoder,
    write_buf: Vec<u8>,
    attestation: TlsSessionAttestation,
}

impl MllpTlsClient {
    /// Connect over TCP, perform a TLS 1.3 handshake, and enforce the formally verified PQ policy.
    pub fn connect<A: ToSocketAddrs>(
        addr: A,
        server_name: &str,
        tls_cfg: &PqTlsClientConfig,
    ) -> io::Result<Self> {
        let mut tcp = TcpStream::connect(addr)?;
        tcp.set_nodelay(true)?;
        let sni = ServerName::try_from(server_name.to_owned()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name (SNI): `{server_name}`"),
            )
        })?;
        let mut conn = ClientConnection::new(tls_cfg.rustls_config(), sni)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS init: {e}")))?;

        // Complete the full TLS 1.3 handshake BEFORE verifying or transmitting any PHI.
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }

        let attestation = match tls_cfg.attest_client_connection(&conn) {
            Ok(att) => att,
            Err(err) => {
                conn.send_close_notify();
                let _ = conn.complete_io(&mut tcp);
                return Err(err);
            }
        };

        Ok(Self {
            stream: StreamOwned::new(conn, tcp),
            decoder: MllpStreamDecoder::new(),
            write_buf: Vec::with_capacity(4096),
            attestation,
        })
    }

    /// Cryptographic attestation of the active TLS 1.3 session (version, PQ KX, cipher, peer cert).
    pub fn attestation(&self) -> &TlsSessionAttestation {
        &self.attestation
    }

    /// Send an HL7 message over the PQ-TLS 1.3 MLLP tunnel and wait for the MLLP-framed ACK.
    pub fn send_and_recv(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.write_buf.clear();
        frame_into(payload, &mut self.write_buf);
        self.stream.write_all(&self.write_buf)?;
        self.stream.flush()?;

        let mut tmp = [0u8; 4096];
        loop {
            if let Some(frame) = self.decoder.next_frame() {
                return Ok(frame);
            }
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed MLLPS connection before ACK",
                ));
            }
            self.decoder.push(&tmp[..n])?;
        }
    }
}

/// Handle a single synchronous MLLPS (MLLP over PQ-TLS 1.3 + mTLS) connection.
///
/// Completes the TLS 1.3 handshake, enforces [`validate_handshake`] fail-closed, and passes each
/// decoded HL7 frame along with the verified [`TlsSessionAttestation`] to `handler`.
pub fn serve_sync_tls_connection<F>(
    mut tcp: TcpStream,
    tls_cfg: &PqTlsServerConfig,
    mut handler: F,
) -> io::Result<TlsSessionAttestation>
where
    F: FnMut(&[u8], &TlsSessionAttestation) -> Option<Vec<u8>>,
{
    tcp.set_nodelay(true)?;
    let mut conn = ServerConnection::new(tls_cfg.rustls_config())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS server init: {e}")))?;

    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }

    let attestation = match tls_cfg.attest_server_connection(&conn) {
        Ok(att) => att,
        Err(err) => {
            conn.send_close_notify();
            let _ = conn.complete_io(&mut tcp);
            return Err(err);
        }
    };

    let mut stream = StreamOwned::new(conn, tcp);
    let mut decoder = MllpStreamDecoder::new();
    let mut read_buf = [0u8; 16 * 1024];
    let mut out_buf = Vec::with_capacity(4096);

    loop {
        let n = match stream.read(&mut read_buf) {
            Ok(0) => return Ok(attestation),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(attestation),
            Err(e) => return Err(e),
        };
        decoder.push(&read_buf[..n])?;
        out_buf.clear();
        decoder.drain_frames(|payload| {
            if let Some(resp) = handler(payload, &attestation) {
                frame_into(&resp, &mut out_buf);
            }
        });
        if !out_buf.is_empty() {
            stream.write_all(&out_buf)?;
            stream.flush()?;
        }
    }
}

#[cfg(feature = "tls-async")]
pub mod async_tls {
    //! Async MLLPS (MLLP over PQ-TLS 1.3 + mTLS) client & server powered by Tokio + `tokio-rustls`.

    use std::io;
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
    use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream as ClientTlsStream};

    use crate::tls::{PqTlsClientConfig, PqTlsServerConfig};
    use crate::tls_policy::TlsSessionAttestation;
    use crate::{MllpStreamDecoder, frame_into};

    /// Async MLLPS client over PQ-TLS 1.3.
    pub struct AsyncMllpTlsClient {
        stream: ClientTlsStream<TcpStream>,
        decoder: MllpStreamDecoder,
        write_buf: Vec<u8>,
        attestation: TlsSessionAttestation,
    }

    impl AsyncMllpTlsClient {
        pub async fn connect<A: ToSocketAddrs>(
            addr: A,
            server_name: &str,
            tls_cfg: &PqTlsClientConfig,
        ) -> io::Result<Self> {
            let tcp = TcpStream::connect(addr).await?;
            tcp.set_nodelay(true)?;
            let sni = ServerName::try_from(server_name.to_owned()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TLS server name (SNI): `{server_name}`"),
                )
            })?;
            let connector = TlsConnector::from(tls_cfg.rustls_config());
            let mut tls_stream = connector.connect(sni, tcp).await?;

            let attestation = match tls_cfg.attest_client_connection(tls_stream.get_ref().1) {
                Ok(att) => att,
                Err(err) => {
                    let _ = tls_stream.shutdown().await;
                    return Err(err);
                }
            };

            Ok(Self {
                stream: tls_stream,
                decoder: MllpStreamDecoder::new(),
                write_buf: Vec::with_capacity(4096),
                attestation,
            })
        }

        pub fn attestation(&self) -> &TlsSessionAttestation {
            &self.attestation
        }

        pub async fn send_and_recv(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
            self.write_buf.clear();
            frame_into(payload, &mut self.write_buf);
            self.stream.write_all(&self.write_buf).await?;
            self.stream.flush().await?;

            let mut tmp = [0u8; 4096];
            loop {
                if let Some(frame) = self.decoder.next_frame() {
                    return Ok(frame);
                }
                let n = self.stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed async MLLPS connection before ACK",
                    ));
                }
                self.decoder.push(&tmp[..n])?;
            }
        }
    }

    /// Run an async multi-connection MLLPS (PQ-TLS 1.3 + mTLS) server until cancelled.
    pub async fn serve_async_tls<A, F>(
        addr: A,
        tls_cfg: Arc<PqTlsServerConfig>,
        handler: F,
    ) -> io::Result<()>
    where
        A: ToSocketAddrs,
        F: Fn(&[u8], &TlsSessionAttestation) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(addr).await?;
        let acceptor = TlsAcceptor::from(tls_cfg.rustls_config());
        let handler = Arc::new(handler);
        loop {
            let (tcp, _) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let acc = acceptor.clone();
            let cfg = Arc::clone(&tls_cfg);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut stream = match acc.accept(tcp).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let attestation = match cfg.attest_server_connection(stream.get_ref().1) {
                    Ok(att) => att,
                    Err(_) => {
                        let _ = stream.shutdown().await;
                        return;
                    }
                };
                let mut decoder = MllpStreamDecoder::new();
                let mut read_buf = [0u8; 16 * 1024];
                let mut out_buf = Vec::with_capacity(4096);
                loop {
                    match stream.read(&mut read_buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if decoder.push(&read_buf[..n]).is_err() {
                                break;
                            }
                            out_buf.clear();
                            decoder.drain_frames(|payload| {
                                if let Some(resp) = h(payload, &attestation) {
                                    frame_into(&resp, &mut out_buf);
                                }
                            });
                            if !out_buf.is_empty() && stream.write_all(&out_buf).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    }
}
