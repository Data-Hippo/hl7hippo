//! `hl7hippo-vault`: Post-Quantum Vault-Based PII Tokenization for HL7 v2 & Healthcare Lakehouses.
//!
//! Built with `#![forbid(unsafe_code)]`, real NIST post-quantum primitives
//! (**FIPS 203 ML-KEM-1024 + X25519** hybrid key wrapping, **FIPS 204 ML-DSA-65 + Ed25519**
//! signed audit receipts, **AES-256-GCM-SIV** AEAD, **HMAC-SHA3-256** tenant-isolated blind indexing),
//! and pluggable in-memory & PostgreSQL vault backends.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod envelope;
pub mod error;
#[cfg(feature = "postgres-tls")]
pub mod pg_tls;
pub mod postgres;
pub mod schema;
pub mod store;
pub mod tokenizer;

pub use crypto::{
    PqKemKeypair, PqKemPublicKey, PqSigningKeypair, PqVerifyingKey, ReIdAuditReceipt, WrappedDek,
    compute_blind_index, decrypt_vault_payload, encode_domain_parts, encode_record_aad,
    encrypt_vault_payload, generate_random_token,
};
pub use envelope::{
    PqEnvelope, ReplayError, ReplayWindow, encode_envelope_aad, encode_envelope_aad_into,
    open_pq_envelope, seal_pq_envelope,
};
pub use error::VaultError;
#[cfg(feature = "postgres-tls")]
pub use pg_tls::{PqPostgresTls, PqPostgresTlsConnect, PqPostgresTlsStream};
pub use postgres::{postgres_governed_view_ddl, postgres_vault_ddl, validate_sql_ident};
#[cfg(feature = "postgres")]
pub use postgres::PostgresVault;
pub use schema::{EntityRule, FieldTokenRule, TokenGranularity, TokenizationSchema};
pub use store::{InMemoryVault, TenantKeyBundle, TokenVaultStore, UpsertOutcome, VaultRecord};
pub use tokenizer::{
    DetokenizedHl7Result, EntityVaultPayload, FieldVaultPayload, ReIdContext, TokenizeAudit,
    TokenizedHl7Result, detokenize_hl7, tokenize_hl7,
};

#[cfg(test)]
mod tests {
    use super::*;
    use hl7hippo_core::ParseMode;

    const SAMPLE_ORU: &[u8] = concat!(
        "MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260415103000||ORU^R01|MSG001|P|2.5.1\r",
        "PID|1||847291^^^HOSP^MR||SMITH^JOHN^A||19850412|M|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||407-555-1234|||||ACCT9988|123-45-6789\r",
        "PV1|1|O|RAD^01||||1234^JONES^ALICE||||||||||||V774411\r",
        "OBR|1|ORD100|ACC100|70450^CT HEAD^CPT||||||||||||9988^DOC^WHO\r",
        "OBX|1|NM|RVU||1.5|RVU|||N|||F\r",
        "NTE|1|L|Patient John Smith requested follow-up call\r",
    )
    .as_bytes();

    #[test]
    fn pq_hybrid_mlkem1024_x25519_wrap_unwrap_and_tenant_binding() {
        let kek = PqKemKeypair::generate().unwrap();
        let dek = [0x42u8; 32];
        let wrapped = kek.wrap_key("tenant_hospital_a", &dek).unwrap();
        assert!(wrapped.algorithm.contains("ML-KEM-1024"));
        assert!(wrapped.algorithm.contains("X25519"));

        let unwrapped = kek.unwrap_key("tenant_hospital_a", &wrapped).unwrap();
        assert_eq!(*unwrapped, dek);

        // Wrong tenant MUST fail closed
        assert!(kek.unwrap_key("tenant_hospital_b", &wrapped).is_err());

        // Wrong KEK MUST fail closed
        let other_kek = PqKemKeypair::generate().unwrap();
        assert!(other_kek.unwrap_key("tenant_hospital_a", &wrapped).is_err());
    }

    #[test]
    fn pq_hybrid_mldsa65_ed25519_receipt_verification_and_tamper_detection() {
        let signing = PqSigningKeypair::generate().unwrap();
        let vk = signing.verifying_key();
        let receipt = signing
            .sign_receipt(
                1767225600000,
                "tenant_a",
                "dr.jane@hospital.org",
                "clinical_quality_audit",
                vec!["pat_123".to_string()],
                1,
            )
            .unwrap();
        assert!(vk.verify_receipt(&receipt).unwrap());

        // Tampering any field invalidates the PQ + Ed25519 signature
        let mut tampered = receipt.clone();
        tampered.actor = "attacker@evil.org".to_string();
        assert!(!vk.verify_receipt(&tampered).unwrap());
    }

    #[test]
    fn domain_separated_blind_index_is_tenant_isolated_and_collision_free() {
        let key = [0x11u8; 32];
        // Boundary ambiguity test: ("a", "bc") vs ("ab", "c")
        let idx1 = compute_blind_index(&key, "a", "bc", b"847291");
        let idx2 = compute_blind_index(&key, "ab", "c", b"847291");
        assert_ne!(idx1, idx2);

        // Cross-tenant isolation
        let t1 = compute_blind_index(&key, "hospital_a", "entity:patient", b"847291");
        let t2 = compute_blind_index(&key, "hospital_b", "entity:patient", b"847291");
        assert_ne!(t1, t2);
    }

    #[test]
    fn tokenize_detokenize_roundtrip_and_idempotent_replay() {
        let vault = InMemoryVault::generate().unwrap();
        let schema = TokenizationSchema::hl7_clinical_default();

        // First ingestion
        let r1 = tokenize_hl7(SAMPLE_ORU, "tenant_alpha", &schema, &vault, ParseMode::Lenient)
            .unwrap();
        let tok_str = String::from_utf8_lossy(&r1.tokenized_hl7);

        // Zero raw PHI leaked in tokenized downstream stream!
        assert!(!tok_str.contains("SMITH"));
        assert!(!tok_str.contains("JOHN"));
        assert!(!tok_str.contains("847291"));
        assert!(!tok_str.contains("123-45-6789"));
        assert!(!tok_str.contains("123 MAIN ST"));
        assert!(!tok_str.contains("407-555-1234"));
        assert!(!tok_str.contains("ACCT9988"));
        assert!(!tok_str.contains("V774411"));

        // Clinical data & Safe Harbor generalizations preserved!
        assert!(tok_str.contains("70450^CT HEAD^CPT"));
        assert!(tok_str.contains("OBX|1|NM|RVU||1.5|RVU"));
        assert!(tok_str.contains("|1985|")); // DOB generalized to year-only
        assert!(tok_str.contains("^^^^021")); // Address generalized to safe zip3

        let pat_token = r1.entity_tokens.get("patient_token").unwrap();
        assert!(pat_token.starts_with("pat_"));
        assert!(tok_str.contains(pat_token));

        // Replay / second study for SAME patient -> exact same stable patient_token, 0 new tokens!
        let r2 = tokenize_hl7(SAMPLE_ORU, "tenant_alpha", &schema, &vault, ParseMode::Lenient)
            .unwrap();
        assert_eq!(r1.entity_tokens, r2.entity_tokens);
        assert_eq!(r1.field_tokens, r2.field_tokens);
        assert_eq!(r2.audit.tokens_created, 0);
        assert!(r2.audit.tokens_reused >= 4);

        // Different tenant with identical patient -> completely distinct token!
        let r_beta = tokenize_hl7(SAMPLE_ORU, "tenant_beta", &schema, &vault, ParseMode::Lenient)
            .unwrap();
        assert_ne!(
            r1.entity_tokens.get("patient_token"),
            r_beta.entity_tokens.get("patient_token")
        );

        // Cross-tenant detokenize MUST fail closed
        let bad_ctx = ReIdContext {
            tenant_id: "tenant_beta".to_string(),
            actor: "intruder".to_string(),
            purpose: "unauthorized".to_string(),
        };
        assert!(detokenize_hl7(&r1.tokenized_hl7, &bad_ctx, &schema, &vault, ParseMode::Lenient).is_err());

        // Authorized detokenize restores PHI + emits verifiable ML-DSA-65 + Ed25519 receipt!
        let ok_ctx = ReIdContext {
            tenant_id: "tenant_alpha".to_string(),
            actor: "dr.smith@alpha.health".to_string(),
            purpose: "patient_callback".to_string(),
        };
        let restored =
            detokenize_hl7(&r1.tokenized_hl7, &ok_ctx, &schema, &vault, ParseMode::Lenient)
                .unwrap();
        let restored_str = String::from_utf8_lossy(&restored.restored_hl7);
        assert!(restored_str.contains("SMITH^JOHN^A"));
        assert!(restored_str.contains("847291^^^HOSP^MR"));
        assert!(restored_str.contains("19850412"));
        assert!(restored_str.contains("123 MAIN ST^APT 4B^BOSTON^MA^02115^USA"));
        assert!(restored_str.contains("123-45-6789"));
        assert!(restored_str.contains("ACCT9988"));
        assert!(restored_str.contains("V774411"));
        assert!(
            vault
                .audit_verifying_key()
                .verify_receipt(&restored.receipt)
                .unwrap()
        );
    }

    #[test]
    fn postgres_ddl_and_governed_view_sql_generation() {
        let ddl = postgres_vault_ddl("vault").unwrap();
        assert!(ddl.contains("ENABLE ROW LEVEL SECURITY"));
        assert!(ddl.contains("UNIQUE (tenant_id, scope, blind_index_hex)"));
        assert!(ddl.contains("ml_dsa_65_sig_hex"));

        let view = postgres_governed_view_ddl(
            "restricted",
            "identifiable_studies",
            "silver",
            "studies",
            "vault",
            "patient_token",
        )
        .unwrap();
        assert!(view.contains(r#"CREATE OR REPLACE VIEW "restricted"."identifiable_studies""#));
        assert!(view.contains(r#"v.token_id = a."patient_token""#));

        // SQL injection attempt rejected
        assert!(postgres_vault_ddl("vault; DROP TABLE users;--").is_err());
    }

    #[test]
    fn pq_envelope_encrypt_then_sign_replay_and_reflection_protection() {
        let sender_sig = PqSigningKeypair::generate().unwrap();
        let recipient_kek = PqKemKeypair::generate().unwrap();
        let wrong_kek = PqKemKeypair::generate().unwrap();
        let wrong_sig = PqSigningKeypair::generate().unwrap();

        let env = seal_pq_envelope(
            "tenant_hospital_a",
            "ris-gateway-1",
            "vault-ingestor-1",
            "application/hl7-v2",
            1,
            1767225600000,
            &recipient_kek.public_key(),
            &sender_sig,
            SAMPLE_ORU,
        )
        .unwrap();

        assert!(env.algorithm.contains("ML-KEM-1024"));
        assert!(env.algorithm.contains("ML-DSA-65"));
        let json = env.to_json().unwrap();
        assert!(!json.contains("SMITH"));
        assert!(!json.contains("847291"));

        let parsed_env = PqEnvelope::from_json(&json).unwrap();
        let mut window = ReplayWindow::new();

        // 1. Authorized open succeeds and records seq=1
        let pt = open_pq_envelope(
            &parsed_env,
            "tenant_hospital_a",
            "ris-gateway-1",
            "vault-ingestor-1",
            &recipient_kek,
            &sender_sig.verifying_key(),
            Some(&mut window),
        )
        .unwrap();
        assert_eq!(pt.as_slice(), SAMPLE_ORU);
        assert_eq!(window.highest_seq(), 1);

        // 2. Immediate replay of seq=1 MUST fail closed
        assert!(
            open_pq_envelope(
                &parsed_env,
                "tenant_hospital_a",
                "ris-gateway-1",
                "vault-ingestor-1",
                &recipient_kek,
                &sender_sig.verifying_key(),
                Some(&mut window),
            )
            .is_err()
        );

        // 3. Reflection attack (swapping sender & recipient) MUST fail closed
        assert!(
            open_pq_envelope(
                &parsed_env,
                "tenant_hospital_a",
                "vault-ingestor-1",
                "ris-gateway-1",
                &recipient_kek,
                &sender_sig.verifying_key(),
                None,
            )
            .is_err()
        );

        // 4. Wrong recipient KEK or wrong sender verifying key MUST fail closed
        assert!(
            open_pq_envelope(
                &parsed_env,
                "tenant_hospital_a",
                "ris-gateway-1",
                "vault-ingestor-1",
                &wrong_kek,
                &sender_sig.verifying_key(),
                None,
            )
            .is_err()
        );
        assert!(
            open_pq_envelope(
                &parsed_env,
                "tenant_hospital_a",
                "ris-gateway-1",
                "vault-ingestor-1",
                &recipient_kek,
                &wrong_sig.verifying_key(),
                None,
            )
            .is_err()
        );

        // 5. Tampering ciphertext breaks ML-DSA-65 + Ed25519 signature BEFORE decryption
        let mut tampered = parsed_env.clone();
        tampered.ciphertext_hex.replace_range(0..2, "ff");
        assert!(
            open_pq_envelope(
                &tampered,
                "tenant_hospital_a",
                "ris-gateway-1",
                "vault-ingestor-1",
                &recipient_kek,
                &sender_sig.verifying_key(),
                None,
            )
            .is_err()
        );

        // 6. Out-of-order fresh sequences inside the 64-message sliding window work once, then reject
        assert!(window.check_and_record(5).is_ok());
        assert!(window.check_and_record(3).is_ok());
        assert!(window.check_and_record(3).is_err());
        assert!(window.check_and_record(0).is_err());
        assert!(window.check_and_record(100).is_ok());
        assert!(window.check_and_record(2).is_err()); // stale outside 64-message window
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::crypto::encode_domain_parts_into;
    use super::envelope::{ReplayWindow, encode_envelope_aad_into};

    fn slices_equal(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Proves that length-prefixed domain encoding is strictly injective across
    /// arbitrary 2-part splits (no boundary/prefix collision between tenants and scopes).
    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_vault_domain_encoding_injective() {
        let a1: [u8; 2] = kani::any();
        let b1: [u8; 2] = kani::any();
        let a2: [u8; 2] = kani::any();
        let b2: [u8; 2] = kani::any();
        let l_a1: usize = kani::any();
        let l_b1: usize = kani::any();
        let l_a2: usize = kani::any();
        let l_b2: usize = kani::any();
        kani::assume(l_a1 <= 2 && l_b1 <= 2 && l_a2 <= 2 && l_b2 <= 2);

        let mut buf1 = [0u8; 14];
        let mut buf2 = [0u8; 14];
        let n1 = encode_domain_parts_into(b"D", &[&a1[..l_a1], &b1[..l_b1]], &mut buf1).unwrap();
        let n2 = encode_domain_parts_into(b"D", &[&a2[..l_a2], &b2[..l_b2]], &mut buf2).unwrap();
        if slices_equal(&buf1[..n1], &buf2[..n2]) {
            assert!(slices_equal(&a1[..l_a1], &a2[..l_a2]));
            assert!(slices_equal(&b1[..l_b1], &b2[..l_b2]));
        }
    }

    /// Proves that AEAD associated data strictly isolates distinct tenants or versions.
    #[kani::proof]
    #[kani::unwind(24)]
    fn proof_vault_aad_tenant_version_isolation() {
        let t1: [u8; 2] = kani::any();
        let t2: [u8; 2] = kani::any();
        let l1: usize = kani::any();
        let l2: usize = kani::any();
        let v1: u32 = kani::any();
        let v2: u32 = kani::any();
        kani::assume(l1 <= 2 && l2 <= 2);

        let vb1 = v1.to_le_bytes();
        let vb2 = v2.to_le_bytes();
        let mut buf1 = [0u8; 20];
        let mut buf2 = [0u8; 20];
        let n1 = encode_domain_parts_into(b"A", &[&t1[..l1], b"p", &vb1], &mut buf1).unwrap();
        let n2 = encode_domain_parts_into(b"A", &[&t2[..l2], b"p", &vb2], &mut buf2).unwrap();
        if !slices_equal(&t1[..l1], &t2[..l2]) || v1 != v2 {
            assert!(!slices_equal(&buf1[..n1], &buf2[..n2]));
        }
    }

    /// Proves that PQ envelope AEAD associated data strictly isolates distinct
    /// `(tenant, sender, recipient, seq_no)` tuples, eliminating reflection attacks
    /// (`A -> B` vs `B -> A`) and cross-tenant/cross-sequence substitution.
    #[kani::proof]
    #[kani::unwind(64)]
    fn proof_pq_envelope_aad_direction_isolation() {
        let a: [u8; 2] = kani::any();
        let b: [u8; 2] = kani::any();
        let la: usize = kani::any();
        let lb: usize = kani::any();
        let seq1: u64 = kani::any();
        let seq2: u64 = kani::any();
        kani::assume(la <= 2 && lb <= 2);

        let mut buf_ab = [0u8; 64];
        let mut buf_ba = [0u8; 64];
        let n1 = encode_envelope_aad_into(b"t", &a[..la], &b[..lb], b"h", seq1, &mut buf_ab).unwrap();
        let n2 = encode_envelope_aad_into(b"t", &b[..lb], &a[..la], b"h", seq2, &mut buf_ba).unwrap();
        if !slices_equal(&a[..la], &b[..lb]) || seq1 != seq2 {
            assert!(!slices_equal(&buf_ab[..n1], &buf_ba[..n2]));
        }
    }

    /// Proves that `ReplayWindow` always rejects sequence 0, always rejects immediate or
    /// delayed replay of any accepted sequence, and maintains monotonic `highest_seq`.
    #[kani::proof]
    fn proof_replay_window_no_duplicate_or_zero() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_record_code(0).is_err());

        let s1: u64 = kani::any();
        let s2: u64 = kani::any();
        kani::assume(s1 >= 1 && s2 >= 1);

        assert!(w.check_and_record_code(s1).is_ok());
        assert!(w.highest_seq() == s1);
        // Immediate replay of s1 must fail
        assert!(w.check_and_record_code(s1).is_err());

        let prev_high = w.highest_seq();
        if w.check_and_record_code(s2).is_ok() {
            assert!(s2 != s1);
            assert!(w.highest_seq() >= prev_high);
            // Replay of s2 must fail
            assert!(w.check_and_record_code(s2).is_err());
            // Original s1 must STILL fail (either in window bitmap or stale below window)
            assert!(w.check_and_record_code(s1).is_err());
        }
    }
}
