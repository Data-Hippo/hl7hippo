//! Declarative Privacy-Aware Schema Contracts for Entity-Level and Field-Level Tokenization.

use hl7hippo_core::FieldPath;
use serde::{Deserialize, Serialize};

use crate::error::VaultError;

/// Granularity of tokenization applied to sensitive HL7 attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenGranularity {
    /// Group related attributes (e.g., name, MRN, DOB, address, phone) under one stable entity token.
    Entity,
    /// Replace an individual HL7 field/path with its own random vault token.
    Field,
}

/// Entity-level tokenization rule (e.g., `patient_token -> {name, mrn, dob, address, phone}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityRule {
    /// Logical entity scope (e.g., `"patient"`).
    pub entity_type: String,
    /// Output analytical column name (e.g., `"patient_token"`).
    pub token_column: String,
    /// Token prefix (e.g., `"pat_"`).
    pub token_prefix: String,
    /// HL7 paths forming the entity's canonical lookup identity (e.g., `["PID.3.1", "PID.3.4"]`).
    pub identity_paths: Vec<String>,
    /// Named sensitive attributes captured into the encrypted vault record: `(attr_name, hl7_path)`.
    pub attribute_paths: Vec<(String, String)>,
    /// HL7 path where the entity token is written in tokenized HL7 wire output (e.g., `"PID.3.1"`).
    pub primary_token_path: String,
    /// Additional sensitive HL7 paths suppressed/replaced with the entity token or redacted in wire output.
    pub redact_paths: Vec<String>,
}

/// Field-level tokenization rule for an individual sensitive HL7 field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldTokenRule {
    /// Analytical column / attribute name (e.g., `"visit_token"`, `"account_token"`).
    pub name: String,
    /// HL7 field path (e.g., `"PV1.19"`, `"PID.18"`, `"NTE[0].3"`).
    pub path: String,
    /// Token prefix (e.g., `"fld_"` or `"vst_"`).
    pub token_prefix: String,
}

/// Compiled privacy-aware tokenization schema supporting both entity-level and field-level rules,
/// plus optional Safe Harbor generalization on remaining analytical fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenizationSchema {
    /// Schema name for provenance and audit logs.
    pub name: String,
    /// Entity-level tokenization rules (e.g., patient identity vault).
    pub entities: Vec<EntityRule>,
    /// Field-level tokenization rules for arbitrary sensitive attributes or custom Z-segments.
    pub fields: Vec<FieldTokenRule>,
    /// Also generalize remaining analytical dates (`YYYY`, age > 89 suppression) and addresses (`zip3`)
    /// per HIPAA Safe Harbor 45 CFR § 164.514(b)(2) on downstream tokenized HL7 output.
    pub apply_safe_harbor_generalization: bool,
    /// Reference year used for HIPAA age > 89 suppression when `apply_safe_harbor_generalization` is true.
    pub reference_year: u16,
    /// Replacement string for non-tokenized secondary sensitive fields (default `"[TOKENIZED]"`).
    pub secondary_redaction: String,
}

impl TokenizationSchema {
    /// Healthcare radiology/clinical default:
    /// - **Entity-level `patient_token` (`pat_...`)**: keyed on `(PID.3.1, PID.3.4)` capturing
    ///   `patient_name` (`PID.5`), `mrn` (`PID.3.1`), `dob` (`PID.7`), `address` (`PID.11`),
    ///   `phone` (`PID.13`), and `ssn` (`PID.19`).
    /// - **Field-level tokens**: `account_token` (`PID.18`), `visit_token` (`PV1.19`),
    ///   `ordering_provider_token` (`OBR.16`), and `note_token` (`NTE.3`).
    /// - Applies Safe Harbor date/ZIP3 generalization on remaining analytical fields.
    pub fn hl7_clinical_default() -> Self {
        Self {
            name: "hl7-clinical-vault-v1".to_string(),
            entities: vec![EntityRule {
                entity_type: "patient".to_string(),
                token_column: "patient_token".to_string(),
                token_prefix: "pat_".to_string(),
                identity_paths: vec!["PID.3.1".to_string(), "PID.3.4".to_string()],
                attribute_paths: vec![
                    ("mrn".to_string(), "PID.3.1".to_string()),
                    ("assigning_authority".to_string(), "PID.3.4".to_string()),
                    ("patient_name".to_string(), "PID.5".to_string()),
                    ("dob".to_string(), "PID.7".to_string()),
                    ("address".to_string(), "PID.11".to_string()),
                    ("phone".to_string(), "PID.13".to_string()),
                    ("ssn".to_string(), "PID.19".to_string()),
                ],
                primary_token_path: "PID.3.1".to_string(),
                redact_paths: vec![
                    "PID.5".to_string(),
                    "PID.6".to_string(),
                    "PID.13".to_string(),
                    "PID.14".to_string(),
                    "PID.19".to_string(),
                ],
            }],
            fields: vec![
                FieldTokenRule {
                    name: "account_token".to_string(),
                    path: "PID.18".to_string(),
                    token_prefix: "acc_".to_string(),
                },
                FieldTokenRule {
                    name: "visit_token".to_string(),
                    path: "PV1.19".to_string(),
                    token_prefix: "vst_".to_string(),
                },
                FieldTokenRule {
                    name: "ordering_provider_token".to_string(),
                    path: "OBR.16".to_string(),
                    token_prefix: "prv_".to_string(),
                },
                FieldTokenRule {
                    name: "note_token".to_string(),
                    path: "NTE.3".to_string(),
                    token_prefix: "nte_".to_string(),
                },
            ],
            apply_safe_harbor_generalization: true,
            reference_year: 2027,
            secondary_redaction: "[TOKENIZED]".to_string(),
        }
    }

    /// Pure field-level tokenization schema (each sensitive field gets its own random vault token).
    pub fn field_level_default() -> Self {
        Self {
            name: "hl7-field-vault-v1".to_string(),
            entities: Vec::new(),
            fields: vec![
                FieldTokenRule {
                    name: "mrn_token".to_string(),
                    path: "PID.3.1".to_string(),
                    token_prefix: "mrn_".to_string(),
                },
                FieldTokenRule {
                    name: "patient_name_token".to_string(),
                    path: "PID.5".to_string(),
                    token_prefix: "nam_".to_string(),
                },
                FieldTokenRule {
                    name: "dob_token".to_string(),
                    path: "PID.7".to_string(),
                    token_prefix: "dob_".to_string(),
                },
                FieldTokenRule {
                    name: "address_token".to_string(),
                    path: "PID.11".to_string(),
                    token_prefix: "adr_".to_string(),
                },
                FieldTokenRule {
                    name: "phone_token".to_string(),
                    path: "PID.13".to_string(),
                    token_prefix: "phn_".to_string(),
                },
                FieldTokenRule {
                    name: "account_token".to_string(),
                    path: "PID.18".to_string(),
                    token_prefix: "acc_".to_string(),
                },
                FieldTokenRule {
                    name: "ssn_token".to_string(),
                    path: "PID.19".to_string(),
                    token_prefix: "ssn_".to_string(),
                },
                FieldTokenRule {
                    name: "visit_token".to_string(),
                    path: "PV1.19".to_string(),
                    token_prefix: "vst_".to_string(),
                },
            ],
            apply_safe_harbor_generalization: true,
            reference_year: 2027,
            secondary_redaction: "[TOKENIZED]".to_string(),
        }
    }

    /// Add a custom field-level tokenization rule (e.g., for Z-segments or custom attributes).
    pub fn with_field_rule(
        mut self,
        name: impl Into<String>,
        path: impl Into<String>,
        token_prefix: impl Into<String>,
    ) -> Self {
        self.fields.push(FieldTokenRule {
            name: name.into(),
            path: path.into(),
            token_prefix: token_prefix.into(),
        });
        self
    }

    /// Validate all HL7 paths in this schema before ingestion starts.
    pub fn validate(&self) -> Result<(), VaultError> {
        for ent in &self.entities {
            if ent.entity_type.is_empty() || ent.token_prefix.is_empty() {
                return Err(VaultError::InvalidConfig(
                    "entity_type and token_prefix must be non-empty".into(),
                ));
            }
            if ent.identity_paths.is_empty() {
                return Err(VaultError::InvalidConfig(format!(
                    "entity `{}` must declare at least one identity_path",
                    ent.entity_type
                )));
            }
            FieldPath::parse(&ent.primary_token_path)?;
            for p in &ent.identity_paths {
                FieldPath::parse(p)?;
            }
            for (_, p) in &ent.attribute_paths {
                FieldPath::parse(p)?;
            }
            for p in &ent.redact_paths {
                FieldPath::parse(p)?;
            }
        }
        for f in &self.fields {
            if f.name.is_empty() || f.token_prefix.is_empty() {
                return Err(VaultError::InvalidConfig(
                    "field rule name and token_prefix must be non-empty".into(),
                ));
            }
            FieldPath::parse(&f.path)?;
        }
        Ok(())
    }
}
