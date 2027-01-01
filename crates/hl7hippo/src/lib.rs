//! # hl7hippo
//!
//! SIMD-accelerated, zero-allocation HL7 v2.x & bidirectional FHIR R4/R5 engine
//! with streaming MLLP routing and zero-copy Apache Arrow / Parquet support.

pub use hl7hippo_core as core;
pub use hl7hippo_core::{
    AckCode, Component, Delimiters, Field, FieldPath, Header, Message, MessageBuilder,
    OwnedMessage, ParseError, ParseMode, Parser, Repetition, Segment, SubComponent, Tape,
    escape_hl7, extract_columns, generate_ack, parse, parse_header, simd_backend_name,
    split_messages, unescape_hl7,
};

#[cfg(feature = "mllp")]
pub use hl7hippo_mllp as mllp;

#[cfg(feature = "fhir")]
pub use hl7hippo_fhir as fhir;

#[cfg(feature = "arrow")]
pub use hl7hippo_arrow as arrow;
