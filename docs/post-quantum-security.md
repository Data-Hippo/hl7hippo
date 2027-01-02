# Post-Quantum Security, TLS 1.3 & Vault Tokenization

`hl7hippo` provides defense-in-depth post-quantum cryptography across **transport**, **message envelopes**, and **vault-backed PII storage** — built with `#![forbid(unsafe_code)]`, strictly **opt-in** Cargo features (zero default bloat), and machine-checked **Lean 4 + AWS Kani** formal proofs.

---

## 1. Security Profiles (`hl7hippo-mllp`)

TLS 1.2 and legacy protocols are **compiled out** of `rustls` (powered by `aws-lc-rs`), making TLS protocol downgrade structurally impossible. Every connection runs the formally verified `validate_handshake(...)` gate before transmitting or processing a single byte of PHI.

| Profile | TLS Version | Key Exchange | Cipher Suites | Mutual TLS (mTLS) | Target Use Case |
|---|---|---|---|---|---|
| **`Cnsa2Strict`** | TLS 1.3 only | `X25519MLKEM768` only | `TLS13_AES_256_GCM_SHA384` only | Mandatory | NSA CNSA 2.0 / defense / national health exchanges |
| **`PostQuantumStrict`** *(default)* | TLS 1.3 only | `X25519MLKEM768` only | `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` | Mandatory | Regulated hospital networks & zero-trust interconnects |
| **`PostQuantumHybrid`** | TLS 1.3 only | `X25519MLKEM768` preferred; fallback `X25519` / `secp384r1` | 256-bit AEAD suites only | Configurable | Interoperating with legacy hospital interface engines (Cloverleaf, Rhapsody, Mirth/NextGen) |

### Transports Protected by `PqTlsClientConfig` / `PqTlsServerConfig`
- **MLLPS (MLLP over PQ-TLS 1.3)**: Sync (`MllpTlsClient`, `serve_sync_tls_connection`) and Tokio async (`async_tls::AsyncMllpTlsClient`, `async_tls::serve_async_tls`) with SHA-256 certificate pinning and `TlsSessionAttestation`.
- **HTTPS (HL7 v2, FHIR R4/R5, PQ Envelopes)**: Bounded, zero-panic HTTP/1.1 (`HttpsClient`, `serve_sync_https_connection`) with CRLF injection guards, 16 KiB header limits, and configurable body caps.
- **PostgreSQL (`PqPostgresTls`)**: Pure-Rust PQ-TLS 1.3 connector for `PostgresVault::connect_tls(...)` and `write_postgres_tls(...)` enforcing `sslmode=require`, post-handshake PQ attestation, and RFC 5929 `tls-server-end-point` (`SCRAM-SHA-256-PLUS`) channel binding.

---

## 2. Layer-7 End-to-End Post-Quantum Envelopes (`hl7hippo-vault`)

When HL7 or FHIR messages traverse TLS termination boundaries, hospital interface engines, Kafka/SQS queues, or archival storage, `PqEnvelope` provides end-to-end **Encrypt-then-Sign** protection:

- **Key Encapsulation**: Hybrid **NIST FIPS 203 ML-KEM-1024 + X25519** (NIST Level 5 hybrid) → **HKDF-SHA3-256** bound to `(tenant_id, sender_id, recipient_id, seq_no)`.
- **Payload AEAD**: **AES-256-GCM-SIV** (nonce-misuse resistant, 128-bit post-quantum security) with injective directional AAD `(tenant_id, sender_id, recipient_id, content_type, seq_no)`.
- **Sender Signature**: Hybrid **NIST FIPS 204 ML-DSA-65 + Ed25519** verified **before** decapsulation or decryption.
- **Anti-Replay Window**: `ReplayWindow` enforces a 64-message sliding window rejecting `seq == 0`, duplicates, and stale messages in O(1) time.

---

## 3. Post-Quantum Vault-Based PII Tokenization (`hl7hippo-vault`)

Separates PHI from analytical lakehouse tables before Bronze ingestion:

- **Opaque Random Tokens**: 128-bit CSPRNG Base62 tokens (`pat_...`, `fld_...`), information-theoretically independent of PHI (HIPAA 45 CFR § 164.514(c)).
- **Tenant-Isolated Blind Indexing**: **HMAC-SHA3-256** over injective length-prefixed `(tenant_id, scope, canonical_value)` for atomic, idempotent `INSERT ... ON CONFLICT` streaming replay.
- **Envelope Encryption**: Per-tenant 256-bit DEKs wrapped with **ML-KEM-1024 + X25519**; vault records encrypted with **AES-256-GCM-SIV** bound to `(tenant_id, token_id, version)` AAD.
- **Governed Re-Identification**: `detokenize` restores PHI only for the owning tenant and emits a **ML-DSA-65 + Ed25519** signed `ReIdAuditReceipt`.
- **PostgreSQL Row-Level Security & Split Sinks**: Built-in `ENABLE ROW LEVEL SECURITY` DDL, governed `JOIN` views, and dual split-sink extraction (`extract_tokenized`) to **Apache Iceberg v2**, **Delta Lake**, **Parquet**, **JSON/NDJSON**, and **PQ-TLS PostgreSQL**.

---

## 4. Zero-Bloat Opt-In Cargo Features

Default builds (`hl7hippo = "0.2"`) pull in **zero** TLS, Postgres, or post-quantum crypto dependencies:

| Crate / Feature | Pulls In | Enables |
|---|---|---|
| `hl7hippo` *(default)* | `mllp`, `fhir`, `arrow` | Exact `0.1.x` footprint (zero TLS/PQ/Postgres deps) |
| `hl7hippo` + `tls` | `rustls`, `aws-lc-rs`, `sha2` | Sync PQ-TLS 1.3 MLLPS & HTTPS |
| `hl7hippo` + `tls-async` | `+ tokio-rustls` | Async Tokio PQ-TLS 1.3 MLLPS |
| `hl7hippo` + `vault` | `fips203`, `fips204`, `aes-gcm-siv`, `sha3`, `x25519`/`ed25519` | PQ PII Vault & Layer-7 PQ Envelopes (in-memory + DDL) |
| `hl7hippo` + `vault-arrow` | `+ hl7hippo-arrow/vault` | Split-sink tokenized Arrow batches |
| `hl7hippo` + `lakehouse` | `serde_json`, `getrandom` | Apache Iceberg v2, Delta Lake, JSON & NDJSON sinks |
| `hl7hippo` + `postgres` | `postgres` (pure Rust, zero `libpq`) | PostgreSQL vault & `COPY` analytical sink |
| `hl7hippo` + `postgres-tls` | `+ tls-async` | PQ-TLS 1.3 PostgreSQL vault & `COPY` sink |
| `hl7hippo` + `full` | All of the above | Complete healthcare security & lakehouse stack |
| `hl7hippo` + `pure-safe` | 0 extra deps | Compiler-enforced `#![forbid(unsafe_code)]` across every crate |

Python wheels (`pip install hl7hippo`) ship batteries-included with all features precompiled.

---

## 5. Formal Verification Coverage

See [`formal/README.md`](../formal/README.md) for the complete 63-proof inventory:
- **Lean 4** (`formal/lean/Hl7Hippo/PqTlsPolicy.lean` & `VaultTokenization.lean`): 18 theorems (0 `sorry`) proving TLS 1.3 zero-downgrade, 256-bit AEAD floor, strict PQ/mTLS enforcement, CNSA 2.0 completeness, certificate pin soundness, directional envelope AAD anti-reflection, persistent anti-replay immunity, write-before-publish, replay idempotency, non-interference, lossless authorized round-trip, and cross-tenant denial.
- **AWS Kani**: 6 security harnesses (`proof_tls_policy_no_downgrade_and_pq_enforced`, `proof_mllp_decoder_bounded_no_overflow`, `proof_vault_domain_encoding_injective`, `proof_vault_aad_tenant_version_isolation`, `proof_pq_envelope_aad_direction_isolation`, `proof_replay_window_no_duplicate_or_zero`).
