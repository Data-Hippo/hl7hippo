//! Encrypted Vault Storage Abstraction (`TokenVaultStore`) and Thread-Safe `InMemoryVault`.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    PqKemKeypair, PqSigningKeypair, PqVerifyingKey, ReIdAuditReceipt, WrappedDek,
    compute_blind_index, decrypt_vault_payload, encrypt_vault_payload, fill_random,
    generate_random_token, hex_decode, hex_encode,
};
use crate::error::VaultError;

/// Per-tenant cryptographic key bundle stored wrapped under hybrid ML-KEM-1024 + X25519.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantKeyBundle {
    pub tenant_id: String,
    pub wrapped_dek: WrappedDek,
    pub wrapped_index_key: WrappedDek,
    pub created_epoch_ms: u64,
}

/// Encrypted record stored in the restricted PII Vault (`vault.tokens` / restricted Iceberg / Delta).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRecord {
    pub tenant_id: String,
    pub token_id: String,
    pub scope: String,
    pub blind_index_hex: String,
    pub version: u32,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub kek_key_id: String,
    pub created_epoch_ms: u64,
    pub last_seen_epoch_ms: u64,
}

/// Result of an atomic vault `get_or_create` operation.
#[derive(Debug, Clone)]
pub struct UpsertOutcome {
    pub record: VaultRecord,
    pub created: bool,
}

/// Pluggable storage backend for the restricted PII vault.
///
/// Implementations MUST enforce:
/// 1. **Atomic get-or-create** keyed by `(tenant_id, scope, blind_index)`.
/// 2. **Write-before-publish** durability before returning tokens to callers.
/// 3. **Strict tenant isolation** on every read and write.
pub trait TokenVaultStore: Send + Sync {
    /// Atomically look up or create a random vault token for `(tenant_id, scope, canonical_identity)`.
    ///
    /// If the `(tenant_id, scope, blind_index)` already exists, returns the existing stable token
    /// (updating encrypted attributes with an incremented version if payload bytes changed).
    fn get_or_create(
        &self,
        tenant_id: &str,
        scope: &str,
        token_prefix: &str,
        canonical_identity: &[u8],
        plaintext_payload: &[u8],
    ) -> Result<UpsertOutcome, VaultError>;

    /// Authorized decryption of a single vault token for `tenant_id`.
    fn decrypt_token(
        &self,
        tenant_id: &str,
        token_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError>;

    /// Record a governed re-identification audit receipt (post-quantum signed if signing key is configured).
    fn sign_and_record_audit(
        &self,
        tenant_id: &str,
        actor: &str,
        purpose: &str,
        tokens_accessed: Vec<String>,
        record_count: usize,
    ) -> Result<ReIdAuditReceipt, VaultError>;

    /// Export all encrypted vault records for a tenant (for analytical vault replica / Iceberg / Delta / JSONL).
    fn export_encrypted_records(&self, tenant_id: &str) -> Result<Vec<VaultRecord>, VaultError>;

    /// Return the verifying key used to verify re-identification audit receipts.
    fn audit_verifying_key(&self) -> PqVerifyingKey;
}

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Default)]
struct InMemoryState {
    tenant_keys: HashMap<String, TenantKeyBundle>,
    /// `(tenant_id, scope, blind_index_hex) -> token_id`
    by_index: HashMap<(String, String, String), String>,
    /// `(tenant_id, token_id) -> VaultRecord`
    by_token: HashMap<(String, String), VaultRecord>,
    audit_log: Vec<ReIdAuditReceipt>,
}

/// Thread-safe in-memory post-quantum vault (hybrid ML-KEM-1024 + X25519 key wrapping,
/// AES-256-GCM-SIV record encryption, HMAC-SHA3-256 blind indexing, ML-DSA-65 + Ed25519 audit log).
pub struct InMemoryVault {
    kek: PqKemKeypair,
    signing: PqSigningKeypair,
    state: RwLock<InMemoryState>,
}

pub(crate) type TenantKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

impl InMemoryVault {
    /// Create a new post-quantum in-memory vault with freshly generated ML-KEM-1024 and ML-DSA-65 keys.
    pub fn generate() -> Result<Self, VaultError> {
        Ok(Self {
            kek: PqKemKeypair::generate()?,
            signing: PqSigningKeypair::generate()?,
            state: RwLock::new(InMemoryState::default()),
        })
    }

    /// Create a vault with caller-supplied hybrid post-quantum KEK and signing keypairs.
    pub fn new(kek: PqKemKeypair, signing: PqSigningKeypair) -> Self {
        Self {
            kek,
            signing,
            state: RwLock::new(InMemoryState::default()),
        }
    }

    /// Access the vault's hybrid ML-KEM-1024 + X25519 KEK keypair.
    pub fn kek(&self) -> &PqKemKeypair {
        &self.kek
    }

    /// Access the vault's hybrid ML-DSA-65 + Ed25519 signing keypair.
    pub fn signing_key(&self) -> &PqSigningKeypair {
        &self.signing
    }

    /// Return all recorded signed re-identification audit receipts.
    pub fn audit_log(&self) -> Result<Vec<ReIdAuditReceipt>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        Ok(guard.audit_log.clone())
    }

    /// Return the wrapped key bundle for a tenant (contains zero plaintext keys).
    pub fn tenant_key_bundle(&self, tenant_id: &str) -> Result<Option<TenantKeyBundle>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        Ok(guard.tenant_keys.get(tenant_id).cloned())
    }

    /// Ensure a tenant has PQ-wrapped DEK & blind-index key, returning unwrapped keys in `Zeroizing` guards.
    fn get_or_init_tenant_keys(
        &self,
        state: &mut InMemoryState,
        tenant_id: &str,
    ) -> Result<TenantKeys, VaultError> {
        if let Some(bundle) = state.tenant_keys.get(tenant_id) {
            let dek = self.kek.unwrap_key(tenant_id, &bundle.wrapped_dek)?;
            let idx_key = self.kek.unwrap_key(tenant_id, &bundle.wrapped_index_key)?;
            return Ok((dek, idx_key));
        }

        let mut dek = Zeroizing::new([0u8; 32]);
        let mut idx_key = Zeroizing::new([0u8; 32]);
        fill_random(&mut *dek)?;
        fill_random(&mut *idx_key)?;

        let wrapped_dek = self.kek.wrap_key(tenant_id, &dek)?;
        let wrapped_index_key = self.kek.wrap_key(tenant_id, &idx_key)?;
        state.tenant_keys.insert(
            tenant_id.to_string(),
            TenantKeyBundle {
                tenant_id: tenant_id.to_string(),
                wrapped_dek,
                wrapped_index_key,
                created_epoch_ms: now_epoch_ms(),
            },
        );
        Ok((dek, idx_key))
    }
}

impl TokenVaultStore for InMemoryVault {
    fn get_or_create(
        &self,
        tenant_id: &str,
        scope: &str,
        token_prefix: &str,
        canonical_identity: &[u8],
        plaintext_payload: &[u8],
    ) -> Result<UpsertOutcome, VaultError> {
        if tenant_id.is_empty() {
            return Err(VaultError::InvalidConfig(
                "tenant_id must be non-empty".into(),
            ));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        let (dek, idx_key) = self.get_or_init_tenant_keys(&mut guard, tenant_id)?;
        let blind_idx = compute_blind_index(&idx_key, tenant_id, scope, canonical_identity);
        let blind_idx_hex = hex_encode(&blind_idx);
        let idx_tuple = (
            tenant_id.to_string(),
            scope.to_string(),
            blind_idx_hex.clone(),
        );
        let now = now_epoch_ms();

        if let Some(existing_token) = guard.by_index.get(&idx_tuple).cloned() {
            let tok_key = (tenant_id.to_string(), existing_token.clone());
            if let Some(rec) = guard.by_token.get_mut(&tok_key) {
                rec.last_seen_epoch_ms = now;
                return Ok(UpsertOutcome {
                    record: rec.clone(),
                    created: false,
                });
            }
        }

        let token_id = generate_random_token(token_prefix)?;
        let version = 1u32;
        let (nonce, ct) =
            encrypt_vault_payload(&dek, tenant_id, &token_id, version, plaintext_payload)?;
        let record = VaultRecord {
            tenant_id: tenant_id.to_string(),
            token_id: token_id.clone(),
            scope: scope.to_string(),
            blind_index_hex: blind_idx_hex,
            version,
            nonce_hex: hex_encode(&nonce),
            ciphertext_hex: hex_encode(&ct),
            kek_key_id: self.kek.key_id().to_string(),
            created_epoch_ms: now,
            last_seen_epoch_ms: now,
        };
        guard.by_index.insert(idx_tuple, token_id.clone());
        guard
            .by_token
            .insert((tenant_id.to_string(), token_id), record.clone());
        Ok(UpsertOutcome {
            record,
            created: true,
        })
    }

    fn decrypt_token(
        &self,
        tenant_id: &str,
        token_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        let bundle = guard.tenant_keys.get(tenant_id).ok_or_else(|| {
            VaultError::TokenNotFound {
                tenant_id: tenant_id.to_string(),
                token_id: token_id.to_string(),
            }
        })?;
        let rec = guard
            .by_token
            .get(&(tenant_id.to_string(), token_id.to_string()))
            .ok_or_else(|| VaultError::TokenNotFound {
                tenant_id: tenant_id.to_string(),
                token_id: token_id.to_string(),
            })?;
        let dek = self.kek.unwrap_key(tenant_id, &bundle.wrapped_dek)?;
        let nonce_vec = hex_decode(&rec.nonce_hex)?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| VaultError::Crypto("corrupt stored nonce length".into()))?;
        let ct = hex_decode(&rec.ciphertext_hex)?;
        decrypt_vault_payload(&dek, tenant_id, token_id, rec.version, &nonce, &ct)
    }

    fn sign_and_record_audit(
        &self,
        tenant_id: &str,
        actor: &str,
        purpose: &str,
        tokens_accessed: Vec<String>,
        record_count: usize,
    ) -> Result<ReIdAuditReceipt, VaultError> {
        let receipt = self.signing.sign_receipt(
            now_epoch_ms(),
            tenant_id,
            actor,
            purpose,
            tokens_accessed,
            record_count,
        )?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        guard.audit_log.push(receipt.clone());
        Ok(receipt)
    }

    fn export_encrypted_records(&self, tenant_id: &str) -> Result<Vec<VaultRecord>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Storage("vault RwLock poisoned".into()))?;
        let mut out: Vec<VaultRecord> = guard
            .by_token
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.token_id.cmp(&b.token_id));
        Ok(out)
    }

    fn audit_verifying_key(&self) -> PqVerifyingKey {
        self.signing.verifying_key()
    }
}
