//! # hl7hippo
//!
//! SIMD-accelerated, zero-allocation HL7 v2.x & bidirectional FHIR R4/R5 engine
//! with streaming MLLP routing and zero-copy Apache Arrow / Parquet support.

#![forbid(unsafe_code)]

pub use hl7hippo_core as core;
pub use hl7hippo_core::safe_harbor;
pub use hl7hippo_core::{
    AckCode, Component, Delimiters, Field, FieldPath, Header, HipaaCategory, Message,
    MessageBuilder, OwnedMessage, ParseError, ParseMode, Parser, PhiAction, Repetition,
    SafeHarborAudit, SafeHarborConfig, Segment, SubComponent, Tape, Zip3Result,
    batch_redact_safe_harbor, classify_hipaa_field, escape_hl7, extract_columns, generate_ack,
    generalize_hl7_date, generalize_hl7_zip3, is_restricted_hipaa_zip3, parse, parse_header,
    pseudonymize_bytes, redact_safe_harbor, redact_safe_harbor_into, simd_backend_name,
    split_messages, unescape_hl7,
};

#[cfg(feature = "mllp")]
pub use hl7hippo_mllp as mllp;

#[cfg(feature = "fhir")]
pub use hl7hippo_fhir as fhir;

#[cfg(feature = "arrow")]
pub use hl7hippo_arrow as arrow;

#[cfg(feature = "vault")]
pub use hl7hippo_vault as vault;
