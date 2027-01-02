//! Post-Quantum & Symmetric Cryptography for `hl7hippo-vault`.
//!
//! - **Tokens**: 128-bit CSPRNG Base62 random identifiers (`pat_...`, `fld_...`),
//!   information-theoretically independent of PHI (HIPAA 45 CFR § 164.514(c)).
//! - **Blind Index (vault-internal)**: HMAC-SHA3-256 (256-bit key, 128-bit PQ security)
//!   over an injective length-prefixed domain encoding (`tenant_id || scope || value`).
//! - **Record Encryption**: AES-256-GCM-SIV (nonce-misuse-resistant, 128-bit PQ security)
//!   with mandatory domain-separated AAD binding `(tenant_id, token_id, version)`.
//! - **Key Wrapping (BYOC KMS / HNDL defense)**: Hybrid NIST FIPS 203 **ML-KEM-1024**
//!   + classical **X25519**, combined via HKDF-SHA3-256.
//! - **Audit & Re-ID Receipts**: Hybrid NIST FIPS 204 **ML-DSA-65** + **Ed25519** signatures.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as PqSigner, Verifier as PqVerifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;

type HmacSha3_256 = Hmac<Sha3_256>;

const DOMAIN_BLIND_INDEX: &[u8] = b"hl7hippo-vault-idx-v1";
const DOMAIN_RECORD_AAD: &[u8] = b"hl7hippo-vault-aad-v1";
const DOMAIN_KEK_WRAP: &[u8] = b"hl7hippo-pq-kek-wrap-v1";
const DOMAIN_AUDIT_SIG: &[u8] = b"hl7hippo-pq-audit-sig-v1";

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Fill a byte buffer from the OS cryptographic RNG (`getrandom`).
pub fn fill_random(dest: &mut [u8]) -> Result<(), VaultError> {
    getrandom::getrandom(dest).map_err(|e| VaultError::Crypto(format!("CSPRNG failure: {e}")))
}

/// Encode bytes to lowercase hexadecimal string.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase hexadecimal string to bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, VaultError> {
    if (s.len() & 1) != 0 {
        return Err(VaultError::Crypto("invalid odd-length hex string".into()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8, VaultError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VaultError::Crypto(format!("invalid hex byte: {b:#x}"))),
    }
}

/// Write injective length-prefixed domain parts into a caller-supplied buffer (zero heap allocs).
/// Returns `Some(written_len)` on success, or `None` if `out` is too small.
pub fn encode_domain_parts_into(domain: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    if domain.len() > out.len() {
        return None;
    }
    let mut i = 0;
    while i < domain.len() {
        out[pos] = domain[i];
        pos += 1;
        i += 1;
    }
    let mut pi = 0;
    while pi < parts.len() {
        let p = parts[pi];
        if pos + 4 + p.len() > out.len() {
            return None;
        }
        let lb = (p.len() as u32).to_le_bytes();
        out[pos] = lb[0];
        out[pos + 1] = lb[1];
        out[pos + 2] = lb[2];
        out[pos + 3] = lb[3];
        pos += 4;
        let mut j = 0;
        while j < p.len() {
            out[pos] = p[j];
            pos += 1;
            j += 1;
        }
        pi += 1;
    }
    Some(pos)
}

/// Injective length-prefixed encoding of domain-separated byte slices.
///
/// Format: `domain || u32_le(part0.len()) || part0 || u32_le(part1.len()) || part1 ...`
/// Guarantees that distinct tuples `(tenant_id, scope, value)` can never produce identical
/// encodings regardless of separator characters inside any component.
pub fn encode_domain_parts(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let total_len = domain.len() + parts.iter().map(|p| 4 + p.len()).sum::<usize>();
    let mut out = vec![0u8; total_len];
    let written = encode_domain_parts_into(domain, parts, &mut out).expect("exact capacity");
    debug_assert_eq!(written, total_len);
    out
}

/// Compute a 256-bit post-quantum-resistant blind index using HMAC-SHA3-256.
///
/// Domain-separated by `(tenant_id, scope, canonical_value)` so identical PHI across
/// different tenants or scopes produces completely independent blind indices.
pub fn compute_blind_index(
    index_key: &[u8; 32],
    tenant_id: &str,
    scope: &str,
    canonical_value: &[u8],
) -> [u8; 32] {
    let encoded = encode_domain_parts(
        DOMAIN_BLIND_INDEX,
        &[tenant_id.as_bytes(), scope.as_bytes(), canonical_value],
    );
    let mut mac =
        <HmacSha3_256 as Mac>::new_from_slice(index_key).expect("HMAC accepts any key length");
    mac.update(&encoded);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Build the mandatory AEAD Associated Data binding a ciphertext to its tenant, token, and version.
pub fn encode_record_aad(tenant_id: &str, token_id: &str, version: u32) -> Vec<u8> {
    let ver_bytes = version.to_le_bytes();
    encode_domain_parts(
        DOMAIN_RECORD_AAD,
        &[tenant_id.as_bytes(), token_id.as_bytes(), &ver_bytes],
    )
}

/// Generate a CSPRNG random token (`<prefix><22 Base62 chars>`, ~131 bits of entropy).
///
/// Completely independent of PHI, satisfying HIPAA 45 CFR § 164.514(c).
pub fn generate_random_token(prefix: &str) -> Result<String, VaultError> {
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    let mut val = u128::from_be_bytes(raw);
    raw.zeroize();

    let mut chars = [b'0'; 22];
    for ch in chars.iter_mut().rev() {
        let rem = (val % 62) as usize;
        val /= 62;
        *ch = BASE62_ALPHABET[rem];
    }
    let mut out = String::with_capacity(prefix.len() + 22);
    out.push_str(prefix);
    out.push_str(std::str::from_utf8(&chars).expect("base62 is ASCII"));
    Ok(out)
}

/// Encrypt a vault payload with AES-256-GCM-SIV and mandatory tenant/token/version AAD.
/// Returns `(nonce_12_bytes, ciphertext)`.
pub fn encrypt_vault_payload(
    dek: &[u8; 32],
    tenant_id: &str,
    token_id: &str,
    version: u32,
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), VaultError> {
    let cipher = Aes256GcmSiv::new_from_slice(dek)
        .map_err(|e| VaultError::Crypto(format!("invalid DEK length: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    fill_random(&mut nonce_bytes)?;
    let aad = encode_record_aad(tenant_id, token_id, version);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("AES-256-GCM-SIV encrypt failed: {e}")))?;
    Ok((nonce_bytes, ciphertext))
}

/// Decrypt a vault payload with AES-256-GCM-SIV, enforcing tenant/token/version AAD parity.
pub fn decrypt_vault_payload(
    dek: &[u8; 32],
    tenant_id: &str,
    token_id: &str,
    version: u32,
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = Aes256GcmSiv::new_from_slice(dek)
        .map_err(|e| VaultError::Crypto(format!("invalid DEK length: {e}")))?;
    let aad = encode_record_aad(tenant_id, token_id, version);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            VaultError::Unauthorized(
                "AES-256-GCM-SIV authentication failed (wrong key, tenant mismatch, or tampered ciphertext)"
                    .into(),
            )
        })?;
    Ok(Zeroizing::new(plaintext))
}

/// Hybrid Post-Quantum Key Encapsulation Public Key: **FIPS 203 ML-KEM-1024 + X25519**.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqKemPublicKey {
    pub algorithm: String,
    pub key_id: String,
    pub ml_kem_1024_ek_hex: String,
    pub x25519_pk_hex: String,
}

/// Hybrid Post-Quantum Key Encapsulation Keypair: **FIPS 203 ML-KEM-1024 + X25519**.
#[derive(Clone)]
pub struct PqKemKeypair {
    key_id: String,
    ml_kem_ek: Vec<u8>,
    ml_kem_dk: Zeroizing<Vec<u8>>,
    x25519_secret: Zeroizing<[u8; 32]>,
    x25519_public: [u8; 32],
}

/// A per-tenant 256-bit Data Encryption Key wrapped under hybrid **ML-KEM-1024 + X25519**.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrappedDek {
    pub algorithm: String,
    pub kek_key_id: String,
    pub tenant_id: String,
    pub ml_kem_1024_ct_hex: String,
    pub x25519_ephemeral_pk_hex: String,
    pub wrap_nonce_hex: String,
    pub wrapped_key_hex: String,
}

impl PqKemKeypair {
    /// Generate a fresh hybrid **FIPS 203 ML-KEM-1024 + X25519** keypair.
    pub fn generate() -> Result<Self, VaultError> {
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| VaultError::Crypto(format!("ML-KEM-1024 keygen failed: {e}")))?;
        let mut x_bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut *x_bytes)?;
        let x_secret = X25519StaticSecret::from(*x_bytes);
        let x_public = X25519PublicKey::from(&x_secret);
        let key_id = generate_random_token("kek_")?;

        Ok(Self {
            key_id,
            ml_kem_ek: ek.into_bytes().to_vec(),
            ml_kem_dk: Zeroizing::new(dk.into_bytes().to_vec()),
            x25519_secret: x_bytes,
            x25519_public: x_public.to_bytes(),
        })
    }

    /// Return the stable key identifier (`kek_...`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Export the public encapsulation key (safe to distribute to ingestion workers).
    pub fn public_key(&self) -> PqKemPublicKey {
        PqKemPublicKey {
            algorithm: "ML-KEM-1024+X25519-HKDF-SHA3-256-AES256GCMSIV".to_string(),
            key_id: self.key_id.clone(),
            ml_kem_1024_ek_hex: hex_encode(&self.ml_kem_ek),
            x25519_pk_hex: hex_encode(&self.x25519_public),
        }
    }

    /// Perform raw hybrid **FIPS 203 ML-KEM-1024 + X25519** decapsulation, returning
    /// `(mlkem_shared_secret, x25519_shared_secret, recipient_x25519_public_key)`.
    #[allow(clippy::type_complexity)]
    pub fn decapsulate_hybrid(
        &self,
        mlkem_ct_bytes: &[u8; ml_kem_1024::CT_LEN],
        x25519_ephem_pk: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>, [u8; 32]), VaultError> {
        let dk_arr: [u8; ml_kem_1024::DK_LEN] = self
            .ml_kem_dk
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 decapsulation key length".into()))?;
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 decaps key: {e}")))?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(*mlkem_ct_bytes)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 ciphertext: {e}")))?;
        let mlkem_ss = Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|e| VaultError::Crypto(format!("ML-KEM-1024 decaps failed: {e}")))?
                .into_bytes(),
        );
        let x_secret = X25519StaticSecret::from(*self.x25519_secret);
        let x_ss = Zeroizing::new(
            x_secret
                .diffie_hellman(&X25519PublicKey::from(*x25519_ephem_pk))
                .to_bytes(),
        );
        Ok((mlkem_ss, x_ss, self.x25519_public))
    }

    /// Wrap a 256-bit DEK (or blind-index key) for a specific tenant using hybrid ML-KEM-1024 + X25519.
    pub fn wrap_key(&self, tenant_id: &str, key_material: &[u8; 32]) -> Result<WrappedDek, VaultError> {
        self.public_key().wrap_key(tenant_id, key_material)
    }

    /// Unwrap a hybrid **ML-KEM-1024 + X25519** wrapped key, verifying tenant binding.
    pub fn unwrap_key(
        &self,
        tenant_id: &str,
        wrapped: &WrappedDek,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if wrapped.tenant_id != tenant_id {
            return Err(VaultError::Unauthorized(format!(
                "wrapped key belongs to tenant `{}`, not `{tenant_id}`",
                wrapped.tenant_id
            )));
        }

        let dk_arr: [u8; ml_kem_1024::DK_LEN] = self
            .ml_kem_dk
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 decapsulation key length".into()))?;
        let dk = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 decaps key: {e}")))?;

        let ct_bytes = hex_decode(&wrapped.ml_kem_1024_ct_hex)?;
        let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 ciphertext length".into()))?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 ciphertext: {e}")))?;

        let mlkem_ss = Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|e| VaultError::Crypto(format!("ML-KEM-1024 decaps failed: {e}")))?
                .into_bytes(),
        );

        let ephem_pk_bytes = hex_decode(&wrapped.x25519_ephemeral_pk_hex)?;
        let ephem_pk_arr: [u8; 32] = ephem_pk_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid X25519 ephemeral public key length".into()))?;
        let x_secret = X25519StaticSecret::from(*self.x25519_secret);
        let x_ss = Zeroizing::new(
            x_secret
                .diffie_hellman(&X25519PublicKey::from(ephem_pk_arr))
                .to_bytes(),
        );

        let wrap_key = derive_hybrid_wrap_key(
            &*mlkem_ss,
            &x_ss,
            &ephem_pk_arr,
            &self.x25519_public,
            tenant_id,
        )?;

        let nonce_vec = hex_decode(&wrapped.wrap_nonce_hex)?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid wrap nonce length".into()))?;
        let ct_key = hex_decode(&wrapped.wrapped_key_hex)?;

        let cipher = Aes256GcmSiv::new_from_slice(&*wrap_key)
            .map_err(|e| VaultError::Crypto(format!("wrap cipher init failed: {e}")))?;
        let aad = encode_domain_parts(DOMAIN_KEK_WRAP, &[tenant_id.as_bytes(), self.key_id.as_bytes()]);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_arr),
                    Payload {
                        msg: &ct_key,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::Unauthorized("hybrid PQ DEK unwrap authentication failed".into()))?,
        );
        let mut key_out = Zeroizing::new([0u8; 32]);
        if pt.len() != 32 {
            return Err(VaultError::Crypto("unwrapped key has invalid length".into()));
        }
        key_out.copy_from_slice(&pt);
        Ok(key_out)
    }
}

impl PqKemPublicKey {
    /// Wrap a 256-bit key using hybrid **FIPS 203 ML-KEM-1024 + X25519** encapsulation.
    pub fn wrap_key(&self, tenant_id: &str, key_material: &[u8; 32]) -> Result<WrappedDek, VaultError> {
        let ek_bytes = hex_decode(&self.ml_kem_1024_ek_hex)?;
        let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-KEM-1024 encaps key length".into()))?;
        let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-KEM-1024 encaps key: {e}")))?;

        let (mlkem_ss, mlkem_ct) = ek
            .try_encaps()
            .map_err(|e| VaultError::Crypto(format!("ML-KEM-1024 encaps failed: {e}")))?;
        let mlkem_ss_bytes = Zeroizing::new(mlkem_ss.into_bytes());

        let recip_pk_bytes = hex_decode(&self.x25519_pk_hex)?;
        let recip_pk_arr: [u8; 32] = recip_pk_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid X25519 recipient public key length".into()))?;
        let mut ephem_secret_bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut *ephem_secret_bytes)?;
        let ephem_secret = X25519StaticSecret::from(*ephem_secret_bytes);
        let ephem_pk = X25519PublicKey::from(&ephem_secret).to_bytes();
        let x_ss = Zeroizing::new(
            ephem_secret
                .diffie_hellman(&X25519PublicKey::from(recip_pk_arr))
                .to_bytes(),
        );

        let wrap_key = derive_hybrid_wrap_key(
            &*mlkem_ss_bytes,
            &x_ss,
            &ephem_pk,
            &recip_pk_arr,
            tenant_id,
        )?;

        let mut nonce_arr = [0u8; 12];
        fill_random(&mut nonce_arr)?;
        let cipher = Aes256GcmSiv::new_from_slice(&*wrap_key)
            .map_err(|e| VaultError::Crypto(format!("wrap cipher init failed: {e}")))?;
        let aad = encode_domain_parts(DOMAIN_KEK_WRAP, &[tenant_id.as_bytes(), self.key_id.as_bytes()]);
        let wrapped_key = cipher
            .encrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: key_material,
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("hybrid PQ DEK wrap failed: {e}")))?;

        Ok(WrappedDek {
            algorithm: self.algorithm.clone(),
            kek_key_id: self.key_id.clone(),
            tenant_id: tenant_id.to_string(),
            ml_kem_1024_ct_hex: hex_encode(&mlkem_ct.into_bytes()),
            x25519_ephemeral_pk_hex: hex_encode(&ephem_pk),
            wrap_nonce_hex: hex_encode(&nonce_arr),
            wrapped_key_hex: hex_encode(&wrapped_key),
        })
    }
}

fn derive_hybrid_wrap_key(
    mlkem_ss: &[u8],
    x25519_ss: &[u8; 32],
    x25519_ephem_pk: &[u8; 32],
    x25519_recip_pk: &[u8; 32],
    tenant_id: &str,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        mlkem_ss.len() + x25519_ss.len() + x25519_ephem_pk.len() + x25519_recip_pk.len(),
    ));
    ikm.extend_from_slice(mlkem_ss);
    ikm.extend_from_slice(x25519_ss);
    ikm.extend_from_slice(x25519_ephem_pk);
    ikm.extend_from_slice(x25519_recip_pk);

    let info = encode_domain_parts(DOMAIN_KEK_WRAP, &[tenant_id.as_bytes()]);
    let hk = Hkdf::<Sha3_256>::new(None, &ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *okm)
        .map_err(|e| VaultError::Crypto(format!("HKDF-SHA3-256 expand failed: {e}")))?;
    Ok(okm)
}

/// Hybrid Post-Quantum Signing Public Key: **FIPS 204 ML-DSA-65 + Ed25519**.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PqVerifyingKey {
    pub algorithm: String,
    pub key_id: String,
    pub ml_dsa_65_pk_hex: String,
    pub ed25519_pk_hex: String,
}

/// Hybrid Post-Quantum Signing Keypair: **FIPS 204 ML-DSA-65 + Ed25519**.
#[derive(Clone)]
pub struct PqSigningKeypair {
    key_id: String,
    ml_dsa_pk: Vec<u8>,
    ml_dsa_sk: Zeroizing<Vec<u8>>,
    ed25519_sk: Zeroizing<[u8; 32]>,
    ed25519_pk: [u8; 32],
}

/// Tamper-evident, post-quantum signed audit receipt for governed re-identification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReIdAuditReceipt {
    pub receipt_id: String,
    pub timestamp_epoch_ms: u64,
    pub tenant_id: String,
    pub actor: String,
    pub purpose: String,
    pub tokens_accessed: Vec<String>,
    pub record_count: usize,
    pub signer_key_id: String,
    pub signature_algorithm: String,
    pub ml_dsa_65_sig_hex: String,
    pub ed25519_sig_hex: String,
}

impl ReIdAuditReceipt {
    /// Canonical byte representation covered by both ML-DSA-65 and Ed25519 signatures.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let ts = self.timestamp_epoch_ms.to_le_bytes();
        let rc = (self.record_count as u64).to_le_bytes();
        let joined_tokens = self.tokens_accessed.join(",");
        encode_domain_parts(
            DOMAIN_AUDIT_SIG,
            &[
                self.receipt_id.as_bytes(),
                &ts,
                self.tenant_id.as_bytes(),
                self.actor.as_bytes(),
                self.purpose.as_bytes(),
                joined_tokens.as_bytes(),
                &rc,
                self.signer_key_id.as_bytes(),
            ],
        )
    }
}

impl PqSigningKeypair {
    /// Generate a fresh hybrid **FIPS 204 ML-DSA-65 + Ed25519** signing keypair.
    pub fn generate() -> Result<Self, VaultError> {
        let (pk, sk) = ml_dsa_65::try_keygen()
            .map_err(|e| VaultError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        fill_random(&mut *ed_seed)?;
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let key_id = generate_random_token("sig_")?;

        Ok(Self {
            key_id,
            ml_dsa_pk: pk.into_bytes().to_vec(),
            ml_dsa_sk: Zeroizing::new(sk.into_bytes().to_vec()),
            ed25519_sk: ed_seed,
            ed25519_pk: ed_pk,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifying_key(&self) -> PqVerifyingKey {
        PqVerifyingKey {
            algorithm: "ML-DSA-65+Ed25519".to_string(),
            key_id: self.key_id.clone(),
            ml_dsa_65_pk_hex: hex_encode(&self.ml_dsa_pk),
            ed25519_pk_hex: hex_encode(&self.ed25519_pk),
        }
    }

    /// Sign an arbitrary domain-separated transcript with BOTH FIPS 204 ML-DSA-65 and Ed25519.
    pub fn sign_detached(
        &self,
        msg: &[u8],
        domain_context: &[u8],
    ) -> Result<(Vec<u8>, [u8; 64]), VaultError> {
        let sk_arr: [u8; ml_dsa_65::SK_LEN] = self
            .ml_dsa_sk
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-DSA-65 secret key length".into()))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-DSA-65 private key: {e}")))?;
        let pq_sig = pq_sk
            .try_sign(msg, domain_context)
            .map_err(|e| VaultError::Crypto(format!("ML-DSA-65 sign failed: {e}")))?;
        let ed_sk = SigningKey::from_bytes(&self.ed25519_sk);
        let ed_sig = ed_sk.sign(msg);
        Ok((pq_sig.to_vec(), ed_sig.to_bytes()))
    }

    /// Sign a re-identification audit receipt with BOTH ML-DSA-65 and Ed25519.
    pub fn sign_receipt(
        &self,
        timestamp_epoch_ms: u64,
        tenant_id: &str,
        actor: &str,
        purpose: &str,
        tokens_accessed: Vec<String>,
        record_count: usize,
    ) -> Result<ReIdAuditReceipt, VaultError> {
        let receipt_id = generate_random_token("rcpt_")?;
        let mut receipt = ReIdAuditReceipt {
            receipt_id,
            timestamp_epoch_ms,
            tenant_id: tenant_id.to_string(),
            actor: actor.to_string(),
            purpose: purpose.to_string(),
            tokens_accessed,
            record_count,
            signer_key_id: self.key_id.clone(),
            signature_algorithm: "ML-DSA-65+Ed25519".to_string(),
            ml_dsa_65_sig_hex: String::new(),
            ed25519_sig_hex: String::new(),
        };
        let msg = receipt.canonical_signing_bytes();

        let sk_arr: [u8; ml_dsa_65::SK_LEN] = self
            .ml_dsa_sk
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-DSA-65 secret key length".into()))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-DSA-65 private key: {e}")))?;
        let pq_sig = pq_sk
            .try_sign(&msg, DOMAIN_AUDIT_SIG)
            .map_err(|e| VaultError::Crypto(format!("ML-DSA-65 sign failed: {e}")))?;

        let ed_sk = SigningKey::from_bytes(&self.ed25519_sk);
        let ed_sig = ed_sk.sign(&msg);

        receipt.ml_dsa_65_sig_hex = hex_encode(&pq_sig);
        receipt.ed25519_sig_hex = hex_encode(&ed_sig.to_bytes());
        Ok(receipt)
    }
}

impl PqVerifyingKey {
    /// Verify BOTH the FIPS 204 ML-DSA-65 signature and the Ed25519 signature on a receipt.
    pub fn verify_receipt(&self, receipt: &ReIdAuditReceipt) -> Result<bool, VaultError> {
        let msg = receipt.canonical_signing_bytes();

        let pk_bytes = hex_decode(&self.ml_dsa_65_pk_hex)?;
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid ML-DSA-65 public key length".into()))?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;

        let sig_bytes = hex_decode(&receipt.ml_dsa_65_sig_hex)?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match sig_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return Ok(false),
        };
        let pq_ok = pq_pk.verify(&msg, &sig_arr, DOMAIN_AUDIT_SIG);

        let ed_pk_bytes = hex_decode(&self.ed25519_pk_hex)?;
        let ed_pk_arr: [u8; 32] = ed_pk_bytes
            .try_into()
            .map_err(|_| VaultError::Crypto("invalid Ed25519 public key length".into()))?;
        let ed_pk = VerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|e| VaultError::Crypto(format!("invalid Ed25519 public key: {e}")))?;
        let ed_sig_bytes = hex_decode(&receipt.ed25519_sig_hex)?;
        let ed_sig_arr: [u8; 64] = match ed_sig_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return Ok(false),
        };
        let ed_ok = ed_pk
            .verify(&msg, &EdSignature::from_bytes(&ed_sig_arr))
            .is_ok();

        Ok(pq_ok && ed_ok)
    }
}
