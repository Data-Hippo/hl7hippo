//! Typed error types for `hl7hippo-vault`.

use std::fmt;

/// Errors returned by vault cryptography, storage, or tokenization operations.
#[derive(Debug)]
pub enum VaultError {
    /// HL7 parsing error.
    Parse(hl7hippo_core::ParseError),
    /// Cryptographic failure (RNG, KEM, AEAD authentication failure, signature failure).
    Crypto(String),
    /// Serialization or JSON encoding error.
    Serialization(String),
    /// Storage backend error (in-memory lock or database I/O).
    Storage(String),
    /// Token not found for the requested tenant.
    TokenNotFound { tenant_id: String, token_id: String },
    /// Tenant isolation or authorization failure.
    Unauthorized(String),
    /// Invalid configuration or schema rule.
    InvalidConfig(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "HL7 parse error: {e}"),
            Self::Crypto(msg) => write!(f, "vault cryptographic error: {msg}"),
            Self::Serialization(msg) => write!(f, "vault serialization error: {msg}"),
            Self::Storage(msg) => write!(f, "vault storage error: {msg}"),
            Self::TokenNotFound {
                tenant_id,
                token_id,
            } => write!(f, "token `{token_id}` not found for tenant `{tenant_id}`"),
            Self::Unauthorized(msg) => write!(f, "vault authorization error: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "vault configuration error: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<hl7hippo_core::ParseError> for VaultError {
    fn from(e: hl7hippo_core::ParseError) -> Self {
        Self::Parse(e)
    }
}

impl From<serde_json::Error> for VaultError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}
