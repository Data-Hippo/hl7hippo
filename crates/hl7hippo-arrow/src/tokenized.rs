//! Split-Sink Tokenized Arrow Extraction (`analytical_batch` + encrypted `vault_batch`).
//!
//! Tokenizes incoming HL7 v2 messages through `hl7hippo-vault` (write-before-publish)
//! and builds TWO Arrow `RecordBatch`es in one pass:
//! 1. `analytical_batch`: `tenant_id` + opaque random tokens + non-PHI clinical columns
//!    (ready for Bronze/Silver Iceberg, Delta Lake, PostgreSQL, Parquet, JSON/NDJSON).
//! 2. `vault_batch`: encrypted `VaultRecord` rows (ready for restricted vault replica).

use std::sync::Arc;

use arrow_array::{ArrayRef, RecordBatch, StringArray, UInt32Array, UInt64Array};
use arrow_schema::{DataType, Field, Schema};
use hl7hippo_core::{ParseMode, Parser};
use hl7hippo_vault::{
    TokenVaultStore, TokenizationSchema, TokenizeAudit, VaultRecord, tokenize_hl7,
};

use crate::{ArrowExtractError, ColumnSpec};

/// Dual output from a tokenized split-sink extraction run.
#[derive(Debug, Clone)]
pub struct TokenizedSplitBatch {
    /// Zero-PHI analytical batch (`tenant_id`, entity tokens, field tokens, clinical columns).
    pub analytical_batch: RecordBatch,
    /// Encrypted vault delta batch (ciphertext + nonce + blind index + PQ KEK key ID).
    pub vault_batch: RecordBatch,
    /// Aggregate tokenization audit counters.
    pub audit: TokenizeAudit,
}

/// Convert encrypted `VaultRecord`s into a structured Arrow `RecordBatch`
/// (writable directly to Iceberg, Delta Lake, Parquet, JSON/NDJSON, or PostgreSQL).
pub fn vault_records_to_record_batch(records: &[VaultRecord]) -> Result<RecordBatch, ArrowExtractError> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("tenant_id", DataType::Utf8, false),
        Field::new("token_id", DataType::Utf8, false),
        Field::new("scope", DataType::Utf8, false),
        Field::new("blind_index_hex", DataType::Utf8, false),
        Field::new("version", DataType::UInt32, false),
        Field::new("nonce_hex", DataType::Utf8, false),
        Field::new("ciphertext_hex", DataType::Utf8, false),
        Field::new("kek_key_id", DataType::Utf8, false),
        Field::new("created_epoch_ms", DataType::UInt64, false),
        Field::new("last_seen_epoch_ms", DataType::UInt64, false),
    ]));

    let tenant_ids: Vec<&str> = records.iter().map(|r| r.tenant_id.as_str()).collect();
    let token_ids: Vec<&str> = records.iter().map(|r| r.token_id.as_str()).collect();
    let scopes: Vec<&str> = records.iter().map(|r| r.scope.as_str()).collect();
    let blind_idxs: Vec<&str> = records.iter().map(|r| r.blind_index_hex.as_str()).collect();
    let versions: Vec<u32> = records.iter().map(|r| r.version).collect();
    let nonces: Vec<&str> = records.iter().map(|r| r.nonce_hex.as_str()).collect();
    let ciphertexts: Vec<&str> = records.iter().map(|r| r.ciphertext_hex.as_str()).collect();
    let kek_ids: Vec<&str> = records.iter().map(|r| r.kek_key_id.as_str()).collect();
    let created: Vec<u64> = records.iter().map(|r| r.created_epoch_ms).collect();
    let last_seen: Vec<u64> = records.iter().map(|r| r.last_seen_epoch_ms).collect();

    let cols: Vec<ArrayRef> = vec![
        Arc::new(StringArray::from(tenant_ids)),
        Arc::new(StringArray::from(token_ids)),
        Arc::new(StringArray::from(scopes)),
        Arc::new(StringArray::from(blind_idxs)),
        Arc::new(UInt32Array::from(versions)),
        Arc::new(StringArray::from(nonces)),
        Arc::new(StringArray::from(ciphertexts)),
        Arc::new(StringArray::from(kek_ids)),
        Arc::new(UInt64Array::from(created)),
        Arc::new(UInt64Array::from(last_seen)),
    ];

    Ok(RecordBatch::try_new(schema, cols)?)
}

/// Tokenize a batch of HL7 v2 messages through `vault` (write-before-publish) and project
/// both the zero-PHI analytical `RecordBatch` and the encrypted `vault_batch`.
pub fn extract_tokenized_to_record_batch(
    messages: &[&[u8]],
    tenant_id: &str,
    schema: &TokenizationSchema,
    vault: &dyn TokenVaultStore,
    clinical_specs: &[ColumnSpec],
    mode: ParseMode,
) -> Result<TokenizedSplitBatch, ArrowExtractError> {
    let mut fields: Vec<Field> = Vec::with_capacity(1 + schema.entities.len() + schema.fields.len() + clinical_specs.len());
    fields.push(Field::new("tenant_id", DataType::Utf8, false));
    for ent in &schema.entities {
        fields.push(Field::new(&ent.token_column, DataType::Utf8, true));
    }
    for frule in &schema.fields {
        fields.push(Field::new(&frule.name, DataType::Utf8, true));
    }
    for spec in clinical_specs {
        fields.push(Field::new(&spec.name, DataType::Utf8, true));
    }
    let arrow_schema = Arc::new(Schema::new(fields));

    let nrows = messages.len();
    let mut tenant_col: Vec<String> = Vec::with_capacity(nrows);
    let mut entity_cols: Vec<Vec<Option<String>>> = schema
        .entities
        .iter()
        .map(|_| Vec::with_capacity(nrows))
        .collect();
    let mut field_cols: Vec<Vec<Option<String>>> = schema
        .fields
        .iter()
        .map(|_| Vec::with_capacity(nrows))
        .collect();
    let mut clinical_cols: Vec<Vec<Option<String>>> = clinical_specs
        .iter()
        .map(|_| Vec::with_capacity(nrows))
        .collect();

    let mut all_vault_records: Vec<VaultRecord> = Vec::new();
    let mut total_audit = TokenizeAudit::default();
    let mut parser = Parser::with_mode(mode);

    for &raw in messages {
        let tok = tokenize_hl7(raw, tenant_id, schema, vault, mode)
            .map_err(|e| ArrowExtractError::Vault(e.to_string()))?;
        total_audit.merge(tok.audit);
        all_vault_records.extend(tok.vault_records);

        tenant_col.push(tenant_id.to_string());
        for (ei, ent) in schema.entities.iter().enumerate() {
            entity_cols[ei].push(tok.entity_tokens.get(&ent.token_column).cloned());
        }
        for (fi, frule) in schema.fields.iter().enumerate() {
            field_cols[fi].push(tok.field_tokens.get(&frule.name).cloned());
        }

        // Extract analytical columns strictly from the TOKENIZED message (defense in depth!)
        let parsed = parser.parse(&tok.tokenized_hl7)?;
        for (ci, spec) in clinical_specs.iter().enumerate() {
            clinical_cols[ci].push(parsed.query_path(&spec.path).map(|c| c.into_owned()));
        }
    }

    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(arrow_schema.fields().len());
    arrays.push(Arc::new(StringArray::from(tenant_col)) as ArrayRef);
    for col in entity_cols {
        arrays.push(Arc::new(StringArray::from(col)) as ArrayRef);
    }
    for col in field_cols {
        arrays.push(Arc::new(StringArray::from(col)) as ArrayRef);
    }
    for col in clinical_cols {
        arrays.push(Arc::new(StringArray::from(col)) as ArrayRef);
    }

    let analytical_batch = RecordBatch::try_new(arrow_schema, arrays)?;
    let vault_batch = vault_records_to_record_batch(&all_vault_records)?;
    Ok(TokenizedSplitBatch {
        analytical_batch,
        vault_batch,
        audit: total_audit,
    })
}
