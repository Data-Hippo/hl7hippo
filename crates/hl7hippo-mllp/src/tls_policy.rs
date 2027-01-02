//! Formally verified Post-Quantum TLS 1.3 & CNSA 2.0 Security Policy Engine.
//!
//! Zero external dependencies so AWS Kani and Lean 4 verify the exact production
//! handshake-admission state machine without external C bindings.

use std::fmt;

/// Strict healthcare transport security profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityProfile {
    /// **NSA CNSA 2.0 Strict Mode**:
    /// - TLS 1.3 ONLY (zero TLS 1.2 or legacy downgrade)
    /// - Post-Quantum hybrid key exchange ONLY (`X25519MLKEM768` / `MLKEM*`)
    /// - `TLS13_AES_256_GCM_SHA384` ONLY (256-bit symmetric key, 128-bit Grover resistance)
    /// - Mutual TLS (mTLS) client certificate verification MANDATORY
    Cnsa2Strict,
    /// **Post-Quantum Strict Mode (Default for stringent healthcare orgs)**:
    /// - TLS 1.3 ONLY
    /// - Post-Quantum hybrid key exchange ONLY (`X25519MLKEM768` / `MLKEM*`)
    /// - 256-bit AEAD suites ONLY (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`)
    /// - Mutual TLS (mTLS) client certificate verification MANDATORY
    PostQuantumStrict,
    /// **Post-Quantum Hybrid Transition Mode**:
    /// - TLS 1.3 ONLY
    /// - Prefers `X25519MLKEM768`, permits classical `X25519` / `secp384r1` fallback for legacy
    ///   hospital interface engines (Cloverleaf, Rhapsody, Mirth/NextGen Connect)
    /// - 256-bit AEAD suites ONLY
    /// - mTLS configurable (`require_client_auth`)
    PostQuantumHybrid,
}

impl SecurityProfile {
    /// Human-readable canonical name for audit logs and Python/CLI bindings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cnsa2Strict => "cnsa2_strict",
            Self::PostQuantumStrict => "pq_strict",
            Self::PostQuantumHybrid => "pq_hybrid",
        }
    }

    /// Parse a profile from its canonical string name.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "cnsa2_strict" | "cnsa2" => Some(Self::Cnsa2Strict),
            "pq_strict" | "post_quantum_strict" => Some(Self::PostQuantumStrict),
            "pq_hybrid" | "post_quantum_hybrid" => Some(Self::PostQuantumHybrid),
            _ => None,
        }
    }

    /// Whether this profile mandates mutual TLS regardless of caller overrides.
    pub const fn mandates_mtls(self) -> bool {
        matches!(self, Self::Cnsa2Strict | Self::PostQuantumStrict)
    }

    /// Whether this profile strictly requires a post-quantum key exchange group.
    pub const fn mandates_pq_kx(self) -> bool {
        matches!(self, Self::Cnsa2Strict | Self::PostQuantumStrict)
    }
}

/// Negotiated TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolVersion {
    Tls13,
    Tls12,
    Legacy,
}

impl ProtocolVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls13 => "TLSv1.3",
            Self::Tls12 => "TLSv1.2",
            Self::Legacy => "TLS-Legacy",
        }
    }
}

/// Negotiated TLS key exchange group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KxGroupKind {
    X25519MlKem768,
    MlKem768,
    MlKem1024,
    X25519,
    Secp384r1,
    Secp256r1,
    Other,
}

impl KxGroupKind {
    /// True iff this key exchange group provides NIST FIPS 203 ML-KEM post-quantum security.
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::MlKem768 | Self::MlKem1024)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::X25519 => "X25519",
            Self::Secp384r1 => "secp384r1",
            Self::Secp256r1 => "secp256r1",
            Self::Other => "Other",
        }
    }
}

/// Negotiated TLS 1.3 AEAD cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherSuiteKind {
    Tls13Aes256GcmSha384,
    Tls13ChaCha20Poly1305Sha256,
    Tls13Aes128GcmSha256,
    Other,
}

impl CipherSuiteKind {
    /// Symmetric quantum security bits (accounting for Grover's quadratic speedup).
    pub const fn quantum_security_bits(self) -> u16 {
        match self {
            Self::Tls13Aes256GcmSha384 | Self::Tls13ChaCha20Poly1305Sha256 => 128,
            Self::Tls13Aes128GcmSha256 => 64,
            Self::Other => 0,
        }
    }

    /// True iff this cipher suite is approved under NSA CNSA 2.0.
    pub const fn is_cnsa2_approved(self) -> bool {
        matches!(self, Self::Tls13Aes256GcmSha384)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls13Aes256GcmSha384 => "TLS13_AES_256_GCM_SHA384",
            Self::Tls13ChaCha20Poly1305Sha256 => "TLS13_CHACHA20_POLY1305_SHA256",
            Self::Tls13Aes128GcmSha256 => "TLS13_AES_128_GCM_SHA256",
            Self::Other => "Other",
        }
    }
}

/// Observed parameters of a completed TLS handshake, passed to the formally verified gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeObservation {
    pub version: ProtocolVersion,
    pub kx_group: KxGroupKind,
    pub cipher_suite: CipherSuiteKind,
    pub peer_cert_verified: bool,
    pub has_configured_pins: bool,
    pub peer_pin_matched: bool,
}

/// Machine-checkable violation codes returned by [`validate_handshake`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Peer negotiated TLS 1.2 or older; all hl7hippo profiles mandate TLS 1.3.
    ProtocolDowngrade,
    /// Strict PQ or CNSA 2.0 profile rejected a classical-only key exchange.
    NonPostQuantumKeyExchange,
    /// Negotiated cipher suite has fewer than 128 quantum security bits (e.g. AES-128).
    WeakCipherSuite,
    /// CNSA 2.0 strict profile requires `TLS13_AES_256_GCM_SHA384`.
    NotCnsa2Cipher,
    /// Peer did not present a verified certificate while mTLS / server auth is required.
    MissingPeerCertificate,
    /// Certificate SHA-256 pin(s) were configured and peer leaf certificate did not match.
    CertificatePinMismatch,
}

impl fmt::Display for PolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtocolDowngrade => write!(f, "TLS protocol downgrade rejected (TLS 1.3 required)"),
            Self::NonPostQuantumKeyExchange => {
                write!(f, "classical-only key exchange rejected (ML-KEM PQ hybrid required)")
            }
            Self::WeakCipherSuite => {
                write!(f, "cipher suite rejected (256-bit AEAD / 128-bit PQ security required)")
            }
            Self::NotCnsa2Cipher => {
                write!(f, "CNSA 2.0 requires TLS13_AES_256_GCM_SHA384")
            }
            Self::MissingPeerCertificate => {
                write!(f, "verified peer certificate required (mTLS / strict PKI)")
            }
            Self::CertificatePinMismatch => {
                write!(f, "peer certificate SHA-256 fingerprint did not match configured pin")
            }
        }
    }
}

impl std::error::Error for PolicyViolation {}

/// Formally verified fail-closed handshake admission gate.
///
/// Mirrors `Hl7Hippo.PqTlsPolicy.validateHandshake` in Lean 4 and is exhaustively
/// model-checked across all state combinations by AWS Kani.
pub const fn validate_handshake(
    profile: SecurityProfile,
    require_peer_cert: bool,
    obs: HandshakeObservation,
) -> Result<(), PolicyViolation> {
    // 1. All profiles strictly mandate TLS 1.3 (zero downgrade surface).
    if !matches!(obs.version, ProtocolVersion::Tls13) {
        return Err(PolicyViolation::ProtocolDowngrade);
    }

    // 2. Strict PQ & CNSA 2.0 profiles reject any non-ML-KEM key exchange.
    if profile.mandates_pq_kx() && !obs.kx_group.is_post_quantum() {
        return Err(PolicyViolation::NonPostQuantumKeyExchange);
    }

    // 3. Enforce symmetric quantum security floor (>= 128 bits post-Grover -> 256-bit AEAD).
    if obs.cipher_suite.quantum_security_bits() < 128 {
        return Err(PolicyViolation::WeakCipherSuite);
    }

    // 4. CNSA 2.0 restricts cipher suites exclusively to AES-256-GCM-SHA384.
    if matches!(profile, SecurityProfile::Cnsa2Strict) && !obs.cipher_suite.is_cnsa2_approved() {
        return Err(PolicyViolation::NotCnsa2Cipher);
    }

    // 5. Enforce peer certificate verification (always mandatory for strict profiles or client-side).
    let must_have_cert = require_peer_cert || profile.mandates_mtls();
    if must_have_cert && !obs.peer_cert_verified {
        return Err(PolicyViolation::MissingPeerCertificate);
    }

    // 6. Enforce SHA-256 certificate pinning whenever pins are configured.
    if obs.has_configured_pins && (!obs.peer_cert_verified || !obs.peer_pin_matched) {
        return Err(PolicyViolation::CertificatePinMismatch);
    }

    Ok(())
}

/// Cryptographic attestation snapshot captured immediately after a verified TLS 1.3 handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSessionAttestation {
    pub profile: SecurityProfile,
    pub protocol_version: ProtocolVersion,
    pub kx_group: KxGroupKind,
    pub cipher_suite: CipherSuiteKind,
    pub is_post_quantum: bool,
    pub is_cnsa2_compliant: bool,
    pub peer_cert_count: usize,
    pub peer_cert_sha256_hex: Option<String>,
}

impl TlsSessionAttestation {
    /// Construct an attestation from an already-validated handshake observation.
    pub fn from_observation(
        profile: SecurityProfile,
        obs: HandshakeObservation,
        peer_cert_count: usize,
        peer_cert_sha256_hex: Option<String>,
    ) -> Self {
        let is_post_quantum = obs.kx_group.is_post_quantum()
            && matches!(obs.version, ProtocolVersion::Tls13)
            && obs.cipher_suite.quantum_security_bits() >= 128;
        let is_cnsa2_compliant = is_post_quantum
            && obs.cipher_suite.is_cnsa2_approved()
            && obs.peer_cert_verified;
        Self {
            profile,
            protocol_version: obs.version,
            kx_group: obs.kx_group,
            cipher_suite: obs.cipher_suite,
            is_post_quantum,
            is_cnsa2_compliant,
            peer_cert_count,
            peer_cert_sha256_hex,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_enforces_strict_pq_and_cnsa2_invariants() {
        let good_cnsa2 = HandshakeObservation {
            version: ProtocolVersion::Tls13,
            kx_group: KxGroupKind::X25519MlKem768,
            cipher_suite: CipherSuiteKind::Tls13Aes256GcmSha384,
            peer_cert_verified: true,
            has_configured_pins: false,
            peer_pin_matched: false,
        };
        assert_eq!(validate_handshake(SecurityProfile::Cnsa2Strict, true, good_cnsa2), Ok(()));
        assert_eq!(validate_handshake(SecurityProfile::PostQuantumStrict, true, good_cnsa2), Ok(()));

        // TLS 1.2 rejected across all profiles
        let mut tls12 = good_cnsa2;
        tls12.version = ProtocolVersion::Tls12;
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumHybrid, false, tls12),
            Err(PolicyViolation::ProtocolDowngrade)
        );

        // Classical X25519 rejected by PostQuantumStrict & Cnsa2Strict, allowed by PostQuantumHybrid
        let mut classical = good_cnsa2;
        classical.kx_group = KxGroupKind::X25519;
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumStrict, true, classical),
            Err(PolicyViolation::NonPostQuantumKeyExchange)
        );
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumHybrid, false, classical),
            Ok(())
        );

        // ChaCha20 allowed in PostQuantumStrict, rejected in Cnsa2Strict
        let mut chacha = good_cnsa2;
        chacha.cipher_suite = CipherSuiteKind::Tls13ChaCha20Poly1305Sha256;
        assert_eq!(validate_handshake(SecurityProfile::PostQuantumStrict, true, chacha), Ok(()));
        assert_eq!(
            validate_handshake(SecurityProfile::Cnsa2Strict, true, chacha),
            Err(PolicyViolation::NotCnsa2Cipher)
        );

        // AES-128 rejected everywhere (64-bit Grover floor)
        let mut aes128 = good_cnsa2;
        aes128.cipher_suite = CipherSuiteKind::Tls13Aes128GcmSha256;
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumHybrid, false, aes128),
            Err(PolicyViolation::WeakCipherSuite)
        );

        // Missing mTLS cert rejected even if caller passed require_peer_cert = false on strict profile
        let mut no_cert = good_cnsa2;
        no_cert.peer_cert_verified = false;
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumStrict, false, no_cert),
            Err(PolicyViolation::MissingPeerCertificate)
        );

        // Pin mismatch rejected everywhere
        let mut bad_pin = good_cnsa2;
        bad_pin.has_configured_pins = true;
        bad_pin.peer_pin_matched = false;
        assert_eq!(
            validate_handshake(SecurityProfile::PostQuantumHybrid, false, bad_pin),
            Err(PolicyViolation::CertificatePinMismatch)
        );
    }
}
