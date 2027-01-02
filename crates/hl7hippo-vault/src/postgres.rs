//! PostgreSQL Restricted Vault Backend & Governed SQL DDL Generator.
//!
//! Provides:
//! - Production PostgreSQL schema DDL (`vault.tenant_keys`, `vault.tokens`, `vault.audit_log`)
//!   with **Row-Level Security (`ENABLE ROW LEVEL SECURITY`)** per `app.tenant_id` and
//!   `UNIQUE (tenant_id, scope, blind_index)` constraints for idempotent streaming replay.
//! - Governed re-identification view DDL (`CREATE OR REPLACE VIEW ... JOIN ... USING (...)`).
//! - Real `PostgresVault` implementation (`#[cfg(feature = "postgres")]`) using pure-Rust
//!   `postgres::Client` (zero `libpq` C dependency) with atomic `INSERT ... ON CONFLICT`.

use crate::error::VaultError;

/// Validate a SQL identifier (`schema`, `table`, or `column`) to prevent SQL injection.
pub fn validate_sql_ident(ident: &str) -> Result<&str, VaultError> {
    if ident.is_empty() || ident.len() > 63 {
        return Err(VaultError::InvalidConfig(format!(
            "invalid SQL identifier length: `{ident}`"
        )));
    }
    let bytes = ident.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(VaultError::InvalidConfig(format!(
            "SQL identifier must start with ASCII letter or `_`: `{ident}`"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(VaultError::InvalidConfig(format!(
            "SQL identifier contains invalid characters: `{ident}`"
        )));
    }
    Ok(ident)
}

/// Generate production PostgreSQL DDL for the restricted post-quantum PII Vault schema,
/// including `tenant_keys`, `tokens`, `audit_log`, indexes, and Row-Level Security policies.
pub fn postgres_vault_ddl(schema_name: &str) -> Result<String, VaultError> {
    let s = validate_sql_ident(schema_name)?;
    Ok(format!(
        r#"CREATE SCHEMA IF NOT EXISTS "{s}";

CREATE TABLE IF NOT EXISTS "{s}"."tenant_keys" (
    tenant_id TEXT PRIMARY KEY,
    wrapped_dek_json JSONB NOT NULL,
    wrapped_index_key_json JSONB NOT NULL,
    created_epoch_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS "{s}"."tokens" (
    tenant_id TEXT NOT NULL,
    token_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    blind_index_hex TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    nonce_hex TEXT NOT NULL,
    ciphertext_hex TEXT NOT NULL,
    kek_key_id TEXT NOT NULL,
    created_epoch_ms BIGINT NOT NULL,
    last_seen_epoch_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, token_id),
    UNIQUE (tenant_id, scope, blind_index_hex)
);

CREATE INDEX IF NOT EXISTS "idx_{s}_tokens_tenant_scope"
    ON "{s}"."tokens" (tenant_id, scope);

CREATE TABLE IF NOT EXISTS "{s}"."audit_log" (
    receipt_id TEXT PRIMARY KEY,
    timestamp_epoch_ms BIGINT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    purpose TEXT NOT NULL,
    tokens_accessed JSONB NOT NULL,
    record_count BIGINT NOT NULL,
    signer_key_id TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    ml_dsa_65_sig_hex TEXT NOT NULL,
    ed25519_sig_hex TEXT NOT NULL
);

ALTER TABLE "{s}"."tokens" ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
        WHERE schemaname = '{s}' AND tablename = 'tokens' AND policyname = 'tenant_isolation_policy'
    ) THEN
        CREATE POLICY tenant_isolation_policy ON "{s}"."tokens"
            USING (tenant_id = current_setting('app.tenant_id', true));
    END IF;
END $$;
"#
    ))
}

/// Generate a governed PostgreSQL view joining a tokenized analytical table with the restricted vault.
pub fn postgres_governed_view_ddl(
    view_schema: &str,
    view_name: &str,
    analytical_schema: &str,
    analytical_table: &str,
    vault_schema: &str,
    token_column: &str,
) -> Result<String, VaultError> {
    let vs = validate_sql_ident(view_schema)?;
    let vn = validate_sql_ident(view_name)?;
    let asch = validate_sql_ident(analytical_schema)?;
    let atbl = validate_sql_ident(analytical_table)?;
    let vlt = validate_sql_ident(vault_schema)?;
    let tcol = validate_sql_ident(token_column)?;
    Ok(format!(
        r#"CREATE SCHEMA IF NOT EXISTS "{vs}";
CREATE OR REPLACE VIEW "{vs}"."{vn}" AS
SELECT
    a.*,
    v.ciphertext_hex AS vault_ciphertext_hex,
    v.nonce_hex AS vault_nonce_hex,
    v.version AS vault_version,
    v.kek_key_id AS vault_kek_key_id
FROM "{asch}"."{atbl}" a
JOIN "{vlt}"."tokens" v
  ON v.tenant_id = a.tenant_id
 AND v.token_id = a."{tcol}";
"#
    ))
}

#[cfg(feature = "postgres")]
mod pg_impl {
    use std::sync::Mutex;

    use postgres::{Client, NoTls};
    use zeroize::Zeroizing;

    use crate::crypto::{
        PqKemKeypair, PqSigningKeypair, PqVerifyingKey, ReIdAuditReceipt, WrappedDek,
        compute_blind_index, decrypt_vault_payload, encrypt_vault_payload, fill_random,
        generate_random_token, hex_decode, hex_encode,
    };
    use crate::error::VaultError;
    use crate::postgres::{postgres_vault_ddl, validate_sql_ident};
    use crate::store::{TenantKeys, TokenVaultStore, UpsertOutcome, VaultRecord, now_epoch_ms};

    /// Production PostgreSQL-backed Post-Quantum PII Vault (`TokenVaultStore`).
    ///
    /// Uses atomic `INSERT ... ON CONFLICT (tenant_id, scope, blind_index_hex) DO UPDATE ... RETURNING`
    /// so at-least-once streaming replays (Spark/Flink/Kafka) never duplicate vault tokens.
    pub struct PostgresVault {
        schema: String,
        kek: PqKemKeypair,
        signing: PqSigningKeypair,
        client: Mutex<Client>,
    }

    impl PostgresVault {
        /// Connect to PostgreSQL (`postgresql://user:pass@host:5432/db`) without TLS
        /// (for local loopback development only; use [`Self::connect_tls`] for production PHI).
        pub fn connect(
            conn_url: &str,
            schema_name: &str,
            kek: PqKemKeypair,
            signing: PqSigningKeypair,
            init_schema: bool,
        ) -> Result<Self, VaultError> {
            let schema = validate_sql_ident(schema_name)?.to_string();
            let mut client = Client::connect(conn_url, NoTls)
                .map_err(|e| VaultError::Storage(format!("PostgreSQL connect failed: {e}")))?;
            if init_schema {
                let ddl = postgres_vault_ddl(&schema)?;
                client
                    .batch_execute(&ddl)
                    .map_err(|e| VaultError::Storage(format!("PostgreSQL DDL init failed: {e}")))?;
            }
            Ok(Self {
                schema,
                kek,
                signing,
                client: Mutex::new(client),
            })
        }

        /// Connect to PostgreSQL over hardened **Post-Quantum TLS 1.3** (`X25519MLKEM768` + mTLS +
        /// fail-closed policy attestation + SCRAM-SHA-256-PLUS channel binding).
        ///
        /// Enforces `sslmode=require` on the PostgreSQL configuration regardless of URL flags so
        /// connections can never silently downgrade to plaintext.
        #[cfg(feature = "postgres-tls")]
        pub fn connect_tls(
            conn_url: &str,
            schema_name: &str,
            kek: PqKemKeypair,
            signing: PqSigningKeypair,
            init_schema: bool,
            tls_cfg: hl7hippo_mllp::PqTlsClientConfig,
        ) -> Result<Self, VaultError> {
            let schema = validate_sql_ident(schema_name)?.to_string();
            let mut pg_cfg: postgres::Config = conn_url
                .parse()
                .map_err(|e| VaultError::InvalidConfig(format!("invalid PostgreSQL URL: {e}")))?;
            pg_cfg.ssl_mode(postgres::config::SslMode::Require);
            let tls = crate::pg_tls::PqPostgresTls::new(tls_cfg);
            let mut client = pg_cfg
                .connect(tls)
                .map_err(|e| VaultError::Storage(format!("PostgreSQL PQ-TLS connect failed: {e}")))?;
            if init_schema {
                let ddl = postgres_vault_ddl(&schema)?;
                client
                    .batch_execute(&ddl)
                    .map_err(|e| VaultError::Storage(format!("PostgreSQL DDL init failed: {e}")))?;
            }
            Ok(Self {
                schema,
                kek,
                signing,
                client: Mutex::new(client),
            })
        }

        fn get_or_init_tenant_keys(
            &self,
            client: &mut Client,
            tenant_id: &str,
        ) -> Result<TenantKeys, VaultError> {
            let select_sql = format!(
                r#"SELECT wrapped_dek_json::text, wrapped_index_key_json::text FROM "{}"."tenant_keys" WHERE tenant_id = $1"#,
                self.schema
            );
            if let Some(row) = client
                .query_opt(&select_sql, &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL key lookup failed: {e}")))?
            {
                let dek_json: String = row.get(0);
                let idx_json: String = row.get(1);
                let wrapped_dek: WrappedDek = serde_json::from_str(&dek_json)?;
                let wrapped_idx: WrappedDek = serde_json::from_str(&idx_json)?;
                return Ok((
                    self.kek.unwrap_key(tenant_id, &wrapped_dek)?,
                    self.kek.unwrap_key(tenant_id, &wrapped_idx)?,
                ));
            }

            let mut dek = Zeroizing::new([0u8; 32]);
            let mut idx_key = Zeroizing::new([0u8; 32]);
            fill_random(&mut *dek)?;
            fill_random(&mut *idx_key)?;
            let wrapped_dek = self.kek.wrap_key(tenant_id, &dek)?;
            let wrapped_idx = self.kek.wrap_key(tenant_id, &idx_key)?;
            let dek_json = serde_json::to_string(&wrapped_dek)?;
            let idx_json = serde_json::to_string(&wrapped_idx)?;
            let now = now_epoch_ms() as i64;

            let insert_sql = format!(
                r#"INSERT INTO "{}"."tenant_keys" (tenant_id, wrapped_dek_json, wrapped_index_key_json, created_epoch_ms)
                   VALUES ($1, $2::jsonb, $3::jsonb, $4)
                   ON CONFLICT (tenant_id) DO NOTHING"#,
                self.schema
            );
            client
                .execute(&insert_sql, &[&tenant_id, &dek_json, &idx_json, &now])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL key insert failed: {e}")))?;

            // Re-read to stay safe under concurrent first-write races.
            let row = client
                .query_one(&select_sql, &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL key re-read failed: {e}")))?;
            let final_dek: WrappedDek = serde_json::from_str(row.get::<_, String>(0).as_str())?;
            let final_idx: WrappedDek = serde_json::from_str(row.get::<_, String>(1).as_str())?;
            Ok((
                self.kek.unwrap_key(tenant_id, &final_dek)?,
                self.kek.unwrap_key(tenant_id, &final_idx)?,
            ))
        }
    }

    impl TokenVaultStore for PostgresVault {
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
            let mut client = self
                .client
                .lock()
                .map_err(|_| VaultError::Storage("PostgreSQL client lock poisoned".into()))?;
            // Set tenant RLS session variable for this operation.
            client
                .execute("SELECT set_config('app.tenant_id', $1, false)", &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL RLS set_config failed: {e}")))?;

            let (dek, idx_key) = self.get_or_init_tenant_keys(&mut client, tenant_id)?;
            let blind_idx = compute_blind_index(&idx_key, tenant_id, scope, canonical_identity);
            let blind_idx_hex = hex_encode(&blind_idx);

            let candidate_token = generate_random_token(token_prefix)?;
            let version = 1i32;
            let (nonce, ct) = encrypt_vault_payload(
                &dek,
                tenant_id,
                &candidate_token,
                version as u32,
                plaintext_payload,
            )?;
            let nonce_hex = hex_encode(&nonce);
            let ct_hex = hex_encode(&ct);
            let kek_id = self.kek.key_id().to_string();
            let now = now_epoch_ms() as i64;

            let upsert_sql = format!(
                r#"INSERT INTO "{}"."tokens" (
                       tenant_id, token_id, scope, blind_index_hex, version,
                       nonce_hex, ciphertext_hex, kek_key_id, created_epoch_ms, last_seen_epoch_ms
                   ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                   ON CONFLICT (tenant_id, scope, blind_index_hex)
                   DO UPDATE SET last_seen_epoch_ms = EXCLUDED.last_seen_epoch_ms
                   RETURNING token_id, version, nonce_hex, ciphertext_hex, kek_key_id,
                             created_epoch_ms, last_seen_epoch_ms, (xmax = 0) AS created"#,
                self.schema
            );

            let row = client
                .query_one(
                    &upsert_sql,
                    &[
                        &tenant_id,
                        &candidate_token,
                        &scope,
                        &blind_idx_hex,
                        &version,
                        &nonce_hex,
                        &ct_hex,
                        &kek_id,
                        &now,
                        &now,
                    ],
                )
                .map_err(|e| VaultError::Storage(format!("PostgreSQL token upsert failed: {e}")))?;

            let record = VaultRecord {
                tenant_id: tenant_id.to_string(),
                token_id: row.get(0),
                scope: scope.to_string(),
                blind_index_hex: blind_idx_hex,
                version: row.get::<_, i32>(1) as u32,
                nonce_hex: row.get(2),
                ciphertext_hex: row.get(3),
                kek_key_id: row.get(4),
                created_epoch_ms: row.get::<_, i64>(5) as u64,
                last_seen_epoch_ms: row.get::<_, i64>(6) as u64,
            };
            let created: bool = row.get(7);
            Ok(UpsertOutcome { record, created })
        }

        fn decrypt_token(
            &self,
            tenant_id: &str,
            token_id: &str,
        ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let mut client = self
                .client
                .lock()
                .map_err(|_| VaultError::Storage("PostgreSQL client lock poisoned".into()))?;
            client
                .execute("SELECT set_config('app.tenant_id', $1, false)", &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL RLS set_config failed: {e}")))?;

            let (dek, _) = self.get_or_init_tenant_keys(&mut client, tenant_id)?;
            let sql = format!(
                r#"SELECT version, nonce_hex, ciphertext_hex FROM "{}"."tokens" WHERE tenant_id = $1 AND token_id = $2"#,
                self.schema
            );
            let row = client
                .query_opt(&sql, &[&tenant_id, &token_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL decrypt lookup failed: {e}")))?
                .ok_or_else(|| VaultError::TokenNotFound {
                    tenant_id: tenant_id.to_string(),
                    token_id: token_id.to_string(),
                })?;

            let version = row.get::<_, i32>(0) as u32;
            let nonce_hex: String = row.get(1);
            let ct_hex: String = row.get(2);
            let nonce_vec = hex_decode(&nonce_hex)?;
            let nonce: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| VaultError::Crypto("corrupt stored nonce length".into()))?;
            let ct = hex_decode(&ct_hex)?;
            decrypt_vault_payload(&dek, tenant_id, token_id, version, &nonce, &ct)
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
            let mut client = self
                .client
                .lock()
                .map_err(|_| VaultError::Storage("PostgreSQL client lock poisoned".into()))?;
            let tokens_json = serde_json::to_string(&receipt.tokens_accessed)?;
            let ts = receipt.timestamp_epoch_ms as i64;
            let rc = receipt.record_count as i64;
            let sql = format!(
                r#"INSERT INTO "{}"."audit_log" (
                       receipt_id, timestamp_epoch_ms, tenant_id, actor, purpose,
                       tokens_accessed, record_count, signer_key_id, signature_algorithm,
                       ml_dsa_65_sig_hex, ed25519_sig_hex
                   ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11)"#,
                self.schema
            );
            client
                .execute(
                    &sql,
                    &[
                        &receipt.receipt_id,
                        &ts,
                        &receipt.tenant_id,
                        &receipt.actor,
                        &receipt.purpose,
                        &tokens_json,
                        &rc,
                        &receipt.signer_key_id,
                        &receipt.signature_algorithm,
                        &receipt.ml_dsa_65_sig_hex,
                        &receipt.ed25519_sig_hex,
                    ],
                )
                .map_err(|e| VaultError::Storage(format!("PostgreSQL audit insert failed: {e}")))?;
            Ok(receipt)
        }

        fn export_encrypted_records(&self, tenant_id: &str) -> Result<Vec<VaultRecord>, VaultError> {
            let mut client = self
                .client
                .lock()
                .map_err(|_| VaultError::Storage("PostgreSQL client lock poisoned".into()))?;
            client
                .execute("SELECT set_config('app.tenant_id', $1, false)", &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL RLS set_config failed: {e}")))?;
            let sql = format!(
                r#"SELECT token_id, scope, blind_index_hex, version, nonce_hex, ciphertext_hex,
                          kek_key_id, created_epoch_ms, last_seen_epoch_ms
                   FROM "{}"."tokens"
                   WHERE tenant_id = $1
                   ORDER BY token_id"#,
                self.schema
            );
            let rows = client
                .query(&sql, &[&tenant_id])
                .map_err(|e| VaultError::Storage(format!("PostgreSQL export query failed: {e}")))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(VaultRecord {
                    tenant_id: tenant_id.to_string(),
                    token_id: row.get(0),
                    scope: row.get(1),
                    blind_index_hex: row.get(2),
                    version: row.get::<_, i32>(3) as u32,
                    nonce_hex: row.get(4),
                    ciphertext_hex: row.get(5),
                    kek_key_id: row.get(6),
                    created_epoch_ms: row.get::<_, i64>(7) as u64,
                    last_seen_epoch_ms: row.get::<_, i64>(8) as u64,
                });
            }
            Ok(out)
        }

        fn audit_verifying_key(&self) -> PqVerifyingKey {
            self.signing.verifying_key()
        }
    }
}

#[cfg(feature = "postgres")]
pub use pg_impl::PostgresVault;
