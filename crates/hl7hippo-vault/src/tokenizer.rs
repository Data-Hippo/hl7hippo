//! Single-Pass HL7 v2 Vault Tokenizer & Governed Detokenizer (Write-Before-Publish).

use std::collections::{BTreeMap, HashMap};

use hl7hippo_core::safe_harbor::{
    PhiAction, Zip3Result, classify_hipaa_field, generalize_hl7_date, generalize_hl7_zip3,
};
use hl7hippo_core::{FieldPath, ParseMode, Parser};
use serde::{Deserialize, Serialize};

use crate::crypto::{ReIdAuditReceipt, encode_domain_parts};
use crate::error::VaultError;
use crate::schema::TokenizationSchema;
use crate::store::{TokenVaultStore, VaultRecord};

/// Structured entity payload encrypted inside the restricted vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntityVaultPayload {
    pub entity_type: String,
    pub attributes: BTreeMap<String, String>,
    /// Original field bytes keyed by `"SEG.F"` for lossless HL7 detokenization.
    pub original_fields: BTreeMap<String, String>,
}

/// Structured field payload encrypted inside the restricted vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FieldVaultPayload {
    pub field_name: String,
    pub path: String,
    pub value: String,
}

/// Audit counters for a tokenization run.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenizeAudit {
    pub messages_processed: usize,
    pub entities_tokenized: usize,
    pub fields_tokenized: usize,
    pub tokens_created: usize,
    pub tokens_reused: usize,
    pub dates_generalized: usize,
    pub zips_generalized: usize,
    pub fields_redacted: usize,
}

impl TokenizeAudit {
    pub fn merge(&mut self, other: Self) {
        self.messages_processed += other.messages_processed;
        self.entities_tokenized += other.entities_tokenized;
        self.fields_tokenized += other.fields_tokenized;
        self.tokens_created += other.tokens_created;
        self.tokens_reused += other.tokens_reused;
        self.dates_generalized += other.dates_generalized;
        self.zips_generalized += other.zips_generalized;
        self.fields_redacted += other.fields_redacted;
    }
}

/// Result of tokenizing a single HL7 v2 message (write-before-publish).
#[derive(Debug, Clone)]
pub struct TokenizedHl7Result {
    /// Downstream HL7 v2 message with PHI replaced by opaque random tokens & Safe Harbor generalizations.
    pub tokenized_hl7: Vec<u8>,
    /// Entity tokens emitted for this message (e.g., `"patient_token" -> "pat_..."`).
    pub entity_tokens: BTreeMap<String, String>,
    /// Field-level tokens emitted for this message (e.g., `"visit_token" -> "vst_..."`).
    pub field_tokens: BTreeMap<String, String>,
    /// Encrypted vault records committed BEFORE this result was returned.
    pub vault_records: Vec<VaultRecord>,
    /// Audit counters for this message.
    pub audit: TokenizeAudit,
}

/// Authorization context required for governed re-identification (`detokenize_hl7`).
#[derive(Debug, Clone)]
pub struct ReIdContext {
    pub tenant_id: String,
    pub actor: String,
    pub purpose: String,
}

/// Result of governed re-identification (`detokenize_hl7`).
#[derive(Debug, Clone)]
pub struct DetokenizedHl7Result {
    pub restored_hl7: Vec<u8>,
    pub receipt: ReIdAuditReceipt,
}

/// Parse `"SEG.F"` or `"SEG.F.C"` into `(seg_id_3bytes, field_1based)`.
fn path_to_seg_field(path_str: &str) -> Result<([u8; 3], usize), VaultError> {
    let fp = FieldPath::parse(path_str)?;
    Ok((fp.seg_name, fp.field))
}

#[inline]
fn seg_id_str(id: &[u8; 3]) -> &str {
    std::str::from_utf8(id).unwrap_or("???")
}

/// Single-pass HL7 v2 tokenizer with write-before-publish vault guarantees.
pub fn tokenize_hl7(
    raw: &[u8],
    tenant_id: &str,
    schema: &TokenizationSchema,
    vault: &dyn TokenVaultStore,
    mode: ParseMode,
) -> Result<TokenizedHl7Result, VaultError> {
    schema.validate()?;
    let mut parser = Parser::with_mode(mode);
    let msg = parser.parse(raw)?;
    let delims = msg.delimiters();

    let mut entity_tokens = BTreeMap::new();
    let mut field_tokens = BTreeMap::new();
    let mut vault_records = Vec::new();
    let mut audit = TokenizeAudit {
        messages_processed: 1,
        ..Default::default()
    };

    // Map `(seg_id, field_1based) -> replacement_string` for single-pass HL7 wire rewrite.
    let mut field_overrides: HashMap<([u8; 3], usize), String> = HashMap::new();

    // 1. Entity-level tokenization (atomic write-before-publish into vault)
    for ent in &schema.entities {
        let mut id_parts: Vec<Vec<u8>> = Vec::with_capacity(ent.identity_paths.len());
        let mut has_identity = false;
        for ip in &ent.identity_paths {
            let fp = FieldPath::parse(ip)?;
            let val = msg
                .query_path(&fp)
                .map(|c| c.trim().to_string())
                .unwrap_or_default();
            if !val.is_empty() {
                has_identity = true;
            }
            id_parts.push(val.into_bytes());
        }
        if !has_identity {
            continue;
        }

        let id_slices: Vec<&[u8]> = id_parts.iter().map(Vec::as_slice).collect();
        let canonical_id = encode_domain_parts(b"entity-id", &id_slices);

        let mut attributes = BTreeMap::new();
        let mut original_fields = BTreeMap::new();
        for (attr_name, attr_path) in &ent.attribute_paths {
            let fp = FieldPath::parse(attr_path)?;
            if let Some(val) = msg.query_path(&fp) {
                if !val.is_empty() {
                    attributes.insert(attr_name.clone(), val.into_owned());
                }
            }
            // Capture the full segment.field raw text for lossless detokenize
            let (seg_id, field_num) = path_to_seg_field(attr_path)?;
            let seg_name = seg_id_str(&seg_id);
            if let Some(seg) = msg.segment(seg_name) {
                if let Some(f) = seg.field(field_num) {
                    if !f.is_empty() {
                        let key = format!("{seg_name}.{field_num}");
                        original_fields
                            .entry(key)
                            .or_insert_with(|| String::from_utf8_lossy(f.raw_bytes()).into_owned());
                    }
                }
            }
        }
        for rp in &ent.redact_paths {
            let (seg_id, field_num) = path_to_seg_field(rp)?;
            let seg_name = seg_id_str(&seg_id);
            if let Some(seg) = msg.segment(seg_name) {
                if let Some(f) = seg.field(field_num) {
                    if !f.is_empty() {
                        let key = format!("{seg_name}.{field_num}");
                        original_fields
                            .entry(key)
                            .or_insert_with(|| String::from_utf8_lossy(f.raw_bytes()).into_owned());
                    }
                }
            }
        }

        let payload = EntityVaultPayload {
            entity_type: ent.entity_type.clone(),
            attributes,
            original_fields,
        };
        let payload_bytes = serde_json::to_vec(&payload)?;

        // DURABLE VAULT COMMIT BEFORE PUBLISHING TOKEN DOWNSTREAM
        let outcome = vault.get_or_create(
            tenant_id,
            &format!("entity:{}", ent.entity_type),
            &ent.token_prefix,
            &canonical_id,
            &payload_bytes,
        )?;
        let token = outcome.record.token_id.clone();
        vault_records.push(outcome.record);
        entity_tokens.insert(ent.token_column.clone(), token.clone());
        audit.entities_tokenized += 1;
        if outcome.created {
            audit.tokens_created += 1;
        } else {
            audit.tokens_reused += 1;
        }

        // Write primary token into wire path, suppress secondary entity PHI fields
        let (p_seg, p_field) = path_to_seg_field(&ent.primary_token_path)?;
        field_overrides.insert((p_seg, p_field), token);
        for rp in &ent.redact_paths {
            let (r_seg, r_field) = path_to_seg_field(rp)?;
            field_overrides
                .entry((r_seg, r_field))
                .or_insert_with(|| schema.secondary_redaction.clone());
        }
    }

    // 2. Field-level tokenization (atomic write-before-publish into vault)
    for frule in &schema.fields {
        let fp = FieldPath::parse(&frule.path)?;
        let Some(val) = msg.query_path(&fp) else {
            continue;
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (seg_id, field_num) = path_to_seg_field(&frule.path)?;
        let raw_field_val = msg
            .segment(seg_id_str(&seg_id))
            .and_then(|s| s.field(field_num))
            .map(|f| String::from_utf8_lossy(f.raw_bytes()).into_owned())
            .unwrap_or_else(|| trimmed.to_string());

        let payload = FieldVaultPayload {
            field_name: frule.name.clone(),
            path: frule.path.clone(),
            value: raw_field_val,
        };
        let payload_bytes = serde_json::to_vec(&payload)?;
        let outcome = vault.get_or_create(
            tenant_id,
            &format!("field:{}", frule.name),
            &frule.token_prefix,
            trimmed.as_bytes(),
            &payload_bytes,
        )?;
        let token = outcome.record.token_id.clone();
        vault_records.push(outcome.record);
        field_tokens.insert(frule.name.clone(), token.clone());
        audit.fields_tokenized += 1;
        if outcome.created {
            audit.tokens_created += 1;
        } else {
            audit.tokens_reused += 1;
        }
        field_overrides.insert((seg_id, field_num), token);
    }

    // 3. Single-pass wire rewrite preserving HL7 framing & untouched clinical fields
    let mut out = Vec::with_capacity(raw.len() + 128);
    let seg_count = msg.segment_count();
    for si in 0..seg_count {
        let seg = msg.segment_at(si).expect("segment in bounds");
        let seg_id_bytes = seg.id().as_bytes();
        let is_header = seg_id_bytes == b"MSH" || seg_id_bytes == b"BHS" || seg_id_bytes == b"FHS";
        let seg_id_arr: Option<[u8; 3]> = seg_id_bytes.try_into().ok();

        if si > 0 {
            out.push(b'\r');
        }
        out.extend_from_slice(seg_id_bytes);

        let fcount = seg.field_count();
        for fi in 1..=fcount {
            if is_header && fi == 1 {
                out.push(delims.field);
                continue;
            }
            if is_header && fi == 2 {
                if let Some(f) = seg.field(fi) {
                    out.extend_from_slice(f.raw_bytes());
                }
                continue;
            }
            out.push(delims.field);
            let Some(field) = seg.field(fi) else {
                continue;
            };
            let raw_f = field.raw_bytes();
            if raw_f.is_empty() {
                continue;
            }

            if let Some(id3) = seg_id_arr {
                if let Some(ov) = field_overrides.get(&(id3, fi)) {
                    out.extend_from_slice(ov.as_bytes());
                    continue;
                }
            }

            if schema.apply_safe_harbor_generalization {
                let (_, action) = classify_hipaa_field(seg_id_bytes, fi);
                match action {
                    PhiAction::Keep => out.extend_from_slice(raw_f),
                    PhiAction::YearOnly { is_birth_date } => {
                        match generalize_hl7_date(raw_f, schema.reference_year, is_birth_date, true) {
                            Some(yyyy) => {
                                out.extend_from_slice(&yyyy);
                                audit.dates_generalized += 1;
                            }
                            None => {
                                out.extend_from_slice(schema.secondary_redaction.as_bytes());
                                audit.fields_redacted += 1;
                            }
                        }
                    }
                    PhiAction::Zip3 => match generalize_hl7_zip3(raw_f, delims.component, delims.repetition) {
                        Zip3Result::Safe(z) => {
                            for _ in 0..4 {
                                out.push(delims.component);
                            }
                            out.extend_from_slice(&z);
                            audit.zips_generalized += 1;
                        }
                        Zip3Result::RestrictedZeroed => {
                            for _ in 0..4 {
                                out.push(delims.component);
                            }
                            out.extend_from_slice(b"000");
                            audit.zips_generalized += 1;
                        }
                        Zip3Result::Missing => {
                            out.extend_from_slice(schema.secondary_redaction.as_bytes());
                            audit.fields_redacted += 1;
                        }
                    },
                    PhiAction::Redact | PhiAction::Pseudonymize => {
                        out.extend_from_slice(schema.secondary_redaction.as_bytes());
                        audit.fields_redacted += 1;
                    }
                }
            } else {
                out.extend_from_slice(raw_f);
            }
        }
    }
    if raw.ends_with(b"\r") || raw.ends_with(b"\n") {
        out.push(b'\r');
    }

    Ok(TokenizedHl7Result {
        tokenized_hl7: out,
        entity_tokens,
        field_tokens,
        vault_records,
        audit,
    })
}

/// Governed re-identification: restore original PHI fields from an authorized tenant's vault
/// and emit a **post-quantum signed `ReIdAuditReceipt`** (`ML-DSA-65 + Ed25519`).
pub fn detokenize_hl7(
    tokenized_hl7: &[u8],
    ctx: &ReIdContext,
    schema: &TokenizationSchema,
    vault: &dyn TokenVaultStore,
    mode: ParseMode,
) -> Result<DetokenizedHl7Result, VaultError> {
    schema.validate()?;
    let mut parser = Parser::with_mode(mode);
    let msg = parser.parse(tokenized_hl7)?;
    let delims = msg.delimiters();

    let mut restore_fields: HashMap<([u8; 3], usize), String> = HashMap::new();
    let mut tokens_accessed: Vec<String> = Vec::new();

    // 1. Recover entity tokens
    for ent in &schema.entities {
        let (p_seg, p_field) = path_to_seg_field(&ent.primary_token_path)?;
        let Some(token_val) = msg
            .segment(seg_id_str(&p_seg))
            .and_then(|s| s.field(p_field))
            .map(|f| String::from_utf8_lossy(f.raw_bytes()).into_owned())
        else {
            continue;
        };
        if !token_val.starts_with(&ent.token_prefix) {
            continue;
        }
        let pt = vault.decrypt_token(&ctx.tenant_id, &token_val)?;
        let payload: EntityVaultPayload = serde_json::from_slice(&pt)?;
        tokens_accessed.push(token_val);
        for (seg_field_key, orig_val) in payload.original_fields {
            if let Ok((s3, fnum)) = path_to_seg_field(&seg_field_key) {
                restore_fields.insert((s3, fnum), orig_val);
            }
        }
    }

    // 2. Recover field-level tokens
    for frule in &schema.fields {
        let (seg_id, fnum) = path_to_seg_field(&frule.path)?;
        let Some(token_val) = msg
            .segment(seg_id_str(&seg_id))
            .and_then(|s| s.field(fnum))
            .map(|f| String::from_utf8_lossy(f.raw_bytes()).into_owned())
        else {
            continue;
        };
        if !token_val.starts_with(&frule.token_prefix) {
            continue;
        }
        let pt = vault.decrypt_token(&ctx.tenant_id, &token_val)?;
        let payload: FieldVaultPayload = serde_json::from_slice(&pt)?;
        tokens_accessed.push(token_val);
        restore_fields.insert((seg_id, fnum), payload.value);
    }

    // 3. Rebuild HL7 wire bytes with restored PHI
    let mut out = Vec::with_capacity(tokenized_hl7.len() + 256);
    for si in 0..msg.segment_count() {
        let seg = msg.segment_at(si).expect("segment in bounds");
        let seg_id_bytes = seg.id().as_bytes();
        let is_header = seg_id_bytes == b"MSH" || seg_id_bytes == b"BHS" || seg_id_bytes == b"FHS";
        let seg_id_arr: Option<[u8; 3]> = seg_id_bytes.try_into().ok();

        if si > 0 {
            out.push(b'\r');
        }
        out.extend_from_slice(seg_id_bytes);

        for fi in 1..=seg.field_count() {
            if is_header && fi == 1 {
                out.push(delims.field);
                continue;
            }
            if is_header && fi == 2 {
                if let Some(f) = seg.field(fi) {
                    out.extend_from_slice(f.raw_bytes());
                }
                continue;
            }
            out.push(delims.field);
            if let Some(id3) = seg_id_arr {
                if let Some(orig) = restore_fields.get(&(id3, fi)) {
                    out.extend_from_slice(orig.as_bytes());
                    continue;
                }
            }
            if let Some(f) = seg.field(fi) {
                out.extend_from_slice(f.raw_bytes());
            }
        }
    }
    if tokenized_hl7.ends_with(b"\r") || tokenized_hl7.ends_with(b"\n") {
        out.push(b'\r');
    }

    // 4. Sign & record tamper-evident post-quantum audit receipt
    let receipt = vault.sign_and_record_audit(
        &ctx.tenant_id,
        &ctx.actor,
        &ctx.purpose,
        tokens_accessed,
        1,
    )?;

    Ok(DetokenizedHl7Result {
        restored_hl7: out,
        receipt,
    })
}
