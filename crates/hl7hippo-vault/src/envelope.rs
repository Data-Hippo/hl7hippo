//! Layer-7 Full Post-Quantum End-to-End Signed & Encrypted HL7/FHIR Envelopes (`PqEnvelope`)
//! and Formally Verified Anti-Replay Window (`ReplayWindow`).
//!
//! Provides **NIST Level 5 (ML-KEM-1024 + X25519)** confidentiality, **AES-256-GCM-SIV**
//! misuse-resistant AEAD, and **FIPS 204 ML-DSA-65 + Ed25519** Encrypt-then-Sign sender
//! authentication across TLS termination boundaries, hospital interface engines, Kafka/SQS queues,
//! and archival stores.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use ed25519_dalek::{Signature as EdSignature, Verifier};
use fips203::ml_kem_1024;
use fips203::traits::{Encaps, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Verifier as PqVerifier};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::{
    PqKemKeypair, PqKemPublicKey, PqSigningKeypair, PqVerifyingKey, encode_domain_parts,
    encode_domain_parts_into, fill_random, hex_decode, hex_encode,
};
use crate::error::VaultError;

const DOMAIN_ENVELOPE_AAD: &[u8] = b"hl7hippo-pq-env-aad-v1";
const DOMAIN_ENVELOPE_KDF: &[u8] = b"hl7hippo-pq-env-kdf-v1";
const DOMAIN_ENVELOPE_SIG: &[u8] = b"hl7hippo-pq-env-sig-v1";

/// RFC 6479-style 64-bit sliding anti-replay window.
///
/// Formally proved in Lean 4 (`Hl7Hippo.PqTlsPolicy`) and AWS Kani:
/// - Sequence number `0` is always rejected.
/// - Any previously accepted sequence number is provably rejected on replay.
/// - `highest_seq` is monotonically non-decreasing.
/// - Sequences older than `highest_seq.saturating_sub(63)` are rejected as stale.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

/// Zero-allocation rejection reasons returned by [`ReplayWindow::check_and_record_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    ZeroSequence,
    StaleSequence,
    DuplicateSequence,
}

impl ReplayWindow {
    pub const WINDOW_SIZE: u64 = 64;

    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
        }
    }

    pub const fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    /// Zero-allocation core anti-replay state transition (formally proved in Lean 4 & Kani).
    pub const fn check_and_record_code(&mut self, seq_no: u64) -> Result<(), ReplayError> {
        if seq_no == 0 {
            return Err(ReplayError::ZeroSequence);
        }

        if self.highest_seq == 0 {
            self.highest_seq = seq_no;
            self.bitmap = 1;
            return Ok(());
        }

        if seq_no > self.highest_seq {
            let shift = seq_no - self.highest_seq;
            if shift >= Self::WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq_no;
            return Ok(());
        }

        let diff = self.highest_seq - seq_no;
        if diff >= Self::WINDOW_SIZE {
            return Err(ReplayError::StaleSequence);
        }

        let bit = 1u64 << diff;
        if (self.bitmap & bit) != 0 {
            return Err(ReplayError::DuplicateSequence);
        }
        self.bitmap |= bit;
        Ok(())
    }

    /// Check whether `seq_no` is fresh and, if so, record it atomically.
    pub fn check_and_record(&mut self, seq_no: u64) -> Result<(), VaultError> {
        self.check_and_record_code(seq_no).map_err(|err| match err {
            ReplayError::ZeroSequence => {
                VaultError::Unauthorized("PQ envelope sequence number must be >= 1".into())
            }
            ReplayError::StaleSequence => VaultError::Unauthorized(format!(
                "PQ envelope sequence {seq_no} is outside 64-message anti-replay window (highest={})",
                self.highest_seq
            )),
            ReplayError::DuplicateSequence => {
                VaultError::Unauthorized(format!("PQ envelope replay detected for sequence {seq_no}"))
            }
        })
    }
}

/// Write injective directional AEAD associated data into a caller-supplied buffer.
///
/// Binds `(tenant_id, sender_id, recipient_id, content_type, seq_no)` so cross-tenant
/// substitution, sender/recipient reflection (`A->B` replayed as `B->A`), and sequence
/// swapping are cryptographically impossible.
pub fn encode_envelope_aad_into(
    tenant_id: &[u8],
    sender_id: &[u8],
    recipient_id: &[u8],
    content_type: &[u8],
    seq_no: u64,
    out: &mut [u8],
) -> Option<usize> {
    let seq_bytes = seq_no.to_le_bytes();
    encode_domain_parts_into(
        DOMAIN_ENVELOPE_AAD,
        &[tenant_id, sender_id, recipient_id, content_type, &seq_bytes],
        out,
    )
}

/// Build injective directional AEAD associated data for a [`PqEnvelope`].
pub fn encode_envelope_aad(
    tenant_id: &str,
    sender_id: &str,
    recipient_id: &str,
    content_type: &str,
    seq_no: u64,
) -> Vec<u8> {
    let seq_bytes = seq_no.to_le_bytes();
    encode_domain_parts(
        DOMAIN_ENVELOPE_AAD,
        &[
            tenant_id.as_bytes(),
            sender_id.as_bytes(),
            recipient_id.as_bytes(),
            content_type.as_bytes(),
            &seq_bytes,
        ],
    )
}

/// End-to-end Post-Quantum Signed & Encrypted HL7/FHIR Message Envelope.
///
/// Cipher suite:
/// - Key Encapsulation: **FIPS 203 ML-KEM-1024 + X25519** (NIST Level 5 hybrid)
/// - Key Derivation: **HKDF-SHA3-256** bound to `(tenant, sender, recipient, seq_no)`
/// - Payload AEAD: **AES-256-GCM-SIV** (nonce-misuse resistant, 128-bit PQ security)
/// - Sender Signature (Encrypt-then-Sign): **FIPS 204 ML-DSA-65 + Ed25519**
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqEnvelope {
    pub version: u16,
    pub algorithm: String,
    pub tenant_id: String,
    pub sender_id: String,
    pub recipient_id: String,
    pub content_type: String,
    pub seq_no: u64,
    pub timestamp_epoch_ms: u64,
    pub recipient_kek_id: String,
    pub sender_sig_key_id: String,
    pub ml_kem_1024_ct_hex: String,
    pub x25519_ephemeral_pk_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub ml_dsa_65_sig_hex: String,
    pub ed25519_sig_hex: String,
}

impl PqEnvelope {
    /// Canonical Encrypt-then-Sign transcript covered by BOTH ML-DSA-65 and Ed25519 signatures.
    pub fn canonical_transcript_bytes(&self) -> Vec<u8> {
        let ver = self.version.to_le_bytes();
        let seq = self.seq_no.to_le_bytes();
        let ts = self.timestamp_epoch_ms.to_le_bytes();
        encode_domain_parts(
            DOMAIN_ENVELOPE_SIG,
            &[
                &ver,
                self.algorithm.as_bytes(),
                self.tenant_id.as_bytes(),
                self.sender_id.as_bytes(),
                self.recipient_id.as_bytes(),
                self.content_type.as_bytes(),
                &seq,
                &ts,
                self.recipient_kek_id.as_bytes(),
                self.sender_sig_key_id.as_bytes(),
                self.ml_kem_1024_ct_hex.as_bytes(),
                self.x25519_ephemeral_pk_hex.as_bytes(),
                self.nonce_hex.as_bytes(),
                self.ciphertext_hex.as_bytes(),
            ],
        )
    }

    /// Serialize this envelope to compact JSON (`application/vnd.hl7hippo.pq-envelope+json`).
    pub fn to_json(&self) -> Result<String, VaultError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Deserialize an envelope from JSON.
    pub fn from_json(json: &str) -> Result<Self, VaultError> {
        Ok(serde_json::from_str(json)?)
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_envelope_aead_key(
    mlkem_ss: &[u8],
    x25519_ss: &[u8; 32],
    x25519_ephem_pk: &[u8; 32],
    x25519_recip_pk: &[u8; 32],
    tenant_id: &str,
    sender_id: &str,
    recipient_id: &str,
    seq_no: u64,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        mlkem_ss.len() + x25519_ss.len() + x25519_ephem_pk.len() + x25519_recip_pk.len(),
    ));
    ikm.extend_from_slice(mlkem_ss);
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(x25519_ephem_pk);
    ikm.extend_from_slice(x25519_recip_pk);

    let seq_bytes = seq_no.to_le_bytes();
    let info = encode_domain_parts(
        DOMAIN_ENVELOPE_KDF,
        &[
            tenant_id.as_bytes(),
            sender_id.as_bytes(),
            recipient_id.as_bytes(),
            &seq_bytes,
        ],
    );
    let hk = Hkdf::<Sha3_256>::new(None, &ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .map_err(|e| VaultError::Crypto(format!("HKDF-SHA3-256 envelope expand failed: {e}")))?;
    Ok(okm)
}

/// Seal a healthcare payload (HL7 v2, FHIR JSON, etc.) inside an end-to-end Post-Quantum
/// Encrypt-then-Sign [`PqEnvelope`].
#[allow(clippy::too_many_arguments)]
pub fn seal_pq_envelope(
    tenant_id: &str,
    sender_id: &str,
    recipient_id: &str,
    content_type: &str,
    seq_no: u64,
    timestamp_epoch_ms: u64,
    recipient_pk: &PqKemPublicKey,
    sender_signing: &PqSigningKeypair,
    plaintext: &[u8],
) -> Result<PqEnvelope, VaultError> {
    if tenant_id.is_empty() || sender_id.is_empty() || recipient_id.is_empty() {
        return Err(VaultError::InvalidConfig(
            "tenant_id, sender_id, and recipient_id must be non-empty".into(),
        ));
    }
    if seq_no == 0 {
        return Err(VaultError::InvalidConfig(
            "seq_no must be >= 1 for replay protection".into(),
        ));
    }

    // 1. Hybrid FIPS 203 ML-KEM-1024 + X25519 encapsulation
    let ek_bytes = hex_decode(&recipient_pk.ml_kem_1024_ek_hex)?;
    let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 encaps key length".into()))?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 encaps key: {e}")))?;
    let (mlkem_ss, mlkem_ct) = ek
        .try_encaps()
        .map_err(|e| VaultError::Crypto(format!("ML-KEM-1024 encaps failed: {e}")))?;
    let mlkem_ss_bytes = Zeroizing::new(mlkem_ss.into_bytes());

    let recip_x_bytes = hex_decode(&recipient_pk.x25519_pk_hex)?;
    let recip_x_arr: [u8; 32] = recip_x_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid X25519 public key length".into()))?;
    let mut ephem_secret_bytes = Zeroizing::new([0u8; 32]);
    fill_random(&mut *ephem_secret_bytes)?;
    let ephem_secret = X25519StaticSecret::from(*ephem_secret_bytes);
    let ephem_pk = X25519PublicKey::from(&ephem_secret).to_bytes();
    let x_ss = Zeroizing::new(
        ephem_secret
            .diffie_hellman(&X25519PublicKey::from(recip_x_arr))
            .to_bytes(),
    );

    // 2. Context-bound HKDF-SHA3-256 -> AES-256-GCM-SIV encryption
    let aead_key = derive_envelope_aead_key(
        &*mlkem_ss_bytes,
        &x_ss,
        &ephem_pk,
        &recip_x_arr,
        tenant_id,
        sender_id,
        recipient_id,
        seq_no,
    )?;
    let mut nonce = [0u8; 12];
    fill_random(&mut nonce)?;
    let aad = encode_envelope_aad(tenant_id, sender_id, recipient_id, content_type, seq_no);
    let cipher = Aes256GcmSiv::new_from_slice(&*aead_key)
        .map_err(|e| VaultError::Crypto(format!("envelope cipher init failed: {e}")))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("envelope AEAD encrypt failed: {e}")))?;

    // 3. Encrypt-then-Sign with hybrid FIPS 204 ML-DSA-65 + Ed25519
    let mut env = PqEnvelope {
        version: 1,
        algorithm: "ML-KEM-1024+X25519/AES-256-GCM-SIV/ML-DSA-65+Ed25519".to_string(),
        tenant_id: tenant_id.to_string(),
        sender_id: sender_id.to_string(),
        recipient_id: recipient_id.to_string(),
        content_type: content_type.to_string(),
        seq_no,
        timestamp_epoch_ms,
        recipient_kek_id: recipient_pk.key_id.clone(),
        sender_sig_key_id: sender_signing.key_id().to_string(),
        ml_kem_1024_ct_hex: hex_encode(&mlkem_ct.into_bytes()),
        x25519_ephemeral_pk_hex: hex_encode(&ephem_pk),
        nonce_hex: hex_encode(&nonce),
        ciphertext_hex: hex_encode(&ciphertext),
        ml_dsa_65_sig_hex: String::new(),
        ed25519_sig_hex: String::new(),
    };

    let transcript = env.canonical_transcript_bytes();
    let (pq_sig, ed_sig) = sender_signing.sign_detached(&transcript, DOMAIN_ENVELOPE_SIG)?;
    env.ml_dsa_65_sig_hex = hex_encode(&pq_sig);
    env.ed25519_sig_hex = hex_encode(&ed_sig);
    Ok(env)
}

/// Verify and open an end-to-end Post-Quantum [`PqEnvelope`].
///
/// Enforces fail-closed ordering:
/// 1. Checks exact `(expected_tenant, expected_sender, expected_recipient)` context binding.
/// 2. Verifies BOTH **FIPS 204 ML-DSA-65** and **Ed25519** signatures BEFORE touching KEM/AEAD.
/// 3. Checks and updates the optional [`ReplayWindow`] (preventing replay attacks).
/// 4. Decapsulates **FIPS 203 ML-KEM-1024 + X25519** and decrypts **AES-256-GCM-SIV** with AAD.
pub fn open_pq_envelope(
    envelope: &PqEnvelope,
    expected_tenant_id: &str,
    expected_sender_id: &str,
    expected_recipient_id: &str,
    recipient_kek: &PqKemKeypair,
    sender_vk: &PqVerifyingKey,
    replay_window: Option<&mut ReplayWindow>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if envelope.version != 1 {
        return Err(VaultError::Unauthorized(format!(
            "unsupported PQ envelope version {}",
            envelope.version
        )));
    }
    if envelope.tenant_id != expected_tenant_id
        || envelope.sender_id != expected_sender_id
        || envelope.recipient_id != expected_recipient_id
    {
        return Err(VaultError::Unauthorized(
            "PQ envelope tenant/sender/recipient context mismatch".into(),
        ));
    }

    // 1. Verify BOTH ML-DSA-65 and Ed25519 signatures BEFORE decapsulation or decryption!
    let transcript = envelope.canonical_transcript_bytes();
    let pq_pk_bytes = hex_decode(&sender_vk.ml_dsa_65_pk_hex)?;
    let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = pq_pk_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid ML-DSA-65 public key length".into()))?;
    let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
        .map_err(|e| VaultError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;
    let pq_sig_bytes = hex_decode(&envelope.ml_dsa_65_sig_hex)?;
    let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = pq_sig_bytes
        .try_into()
        .map_err(|_| VaultError::Unauthorized("invalid ML-DSA-65 signature length".into()))?;
    if !pq_pk.verify(&transcript, &pq_sig_arr, DOMAIN_ENVELOPE_SIG) {
        return Err(VaultError::Unauthorized(
            "ML-DSA-65 post-quantum envelope signature verification failed".into(),
        ));
    }

    let ed_pk_bytes = hex_decode(&sender_vk.ed25519_pk_hex)?;
    let ed_pk_arr: [u8; 32] = ed_pk_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid Ed25519 public key length".into()))?;
    let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|e| VaultError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
    let ed_sig_bytes = hex_decode(&envelope.ed25519_sig_hex)?;
    let ed_sig_arr: [u8; 64] = ed_sig_bytes
        .try_into()
        .map_err(|_| VaultError::Unauthorized("invalid Ed25519 signature length".into()))?;
    ed_pk
        .verify(&transcript, &EdSignature::from_bytes(&ed_sig_arr))
        .map_err(|_| {
            VaultError::Unauthorized("Ed25519 envelope signature verification failed".into())
        })?;

    // 2. Hybrid ML-KEM-1024 + X25519 decapsulation + AES-256-GCM-SIV decryption
    let mlkem_ct_bytes = hex_decode(&envelope.ml_kem_1024_ct_hex)?;
    let mlkem_ct_arr: [u8; ml_kem_1024::CT_LEN] = mlkem_ct_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 ciphertext length".into()))?;
    let ephem_pk_bytes = hex_decode(&envelope.x25519_ephemeral_pk_hex)?;
    let ephem_pk_arr: [u8; 32] = ephem_pk_bytes
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid X25519 ephemeral public key length".into()))?;

    let (mlkem_ss, x_ss, recip_x_pk) =
        recipient_kek.decapsulate_hybrid(&mlkem_ct_arr, &ephem_pk_arr)?;

    let aead_key = derive_envelope_aead_key(
        &*mlkem_ss,
        &x_ss,
        &ephem_pk_arr,
        &recip_x_pk,
        &envelope.tenant_id,
        &envelope.sender_id,
        &envelope.recipient_id,
        envelope.seq_no,
    )?;

    let nonce_vec = hex_decode(&envelope.nonce_hex)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| VaultError::Crypto("invalid envelope nonce length".into()))?;
    let ct = hex_decode(&envelope.ciphertext_hex)?;
    let aad = encode_envelope_aad(
        &envelope.tenant_id,
        &envelope.sender_id,
        &envelope.recipient_id,
        &envelope.content_type,
        envelope.seq_no,
    );

    let cipher = Aes256GcmSiv::new_from_slice(&*aead_key)
        .map_err(|e| VaultError::Crypto(format!("envelope cipher init failed: {e}")))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|_| {
            VaultError::Unauthorized("PQ envelope AES-256-GCM-SIV authentication failed".into())
        })?;

    // 3. Record sequence number in anti-replay window only after full cryptographic verification
    if let Some(window) = replay_window {
        window.check_and_record(envelope.seq_no)?;
    }

    Ok(Zeroizing::new(plaintext))
}
