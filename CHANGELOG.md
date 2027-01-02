# Changelog

All notable changes to `hl7hippo` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2027-01-02

### Added
- **`hl7hippo-vault` crate (`#![forbid(unsafe_code)]`)**: Post-quantum vault-based PII tokenization engine (HIPAA 45 CFR § 164.514(c) random tokens, hybrid **FIPS 203 ML-KEM-1024 + X25519** key wrapping, **AES-256-GCM-SIV** AEAD with strict tenant/token/version AAD, **HMAC-SHA3-256** domain-separated blind indexing, and **FIPS 204 ML-DSA-65 + Ed25519** signed re-identification audit receipts).
- **Entity-level & field-level schema contracts**: Supports patient-entity vaults (`patient_token -> {name, MRN, DOB, address, phone, SSN}`) and arbitrary field/Z-segment tokenization with write-before-publish durability, idempotent streaming replay, and governed lossless `detokenize()`.
- **PostgreSQL Vault & Analytical Sink (`postgres` & `postgres-tls` features, pure Rust, zero `libpq`)**: Production `PostgresVault` (`connect_tls`) with atomic `INSERT ... ON CONFLICT`, Row-Level Security DDL (`ENABLE ROW LEVEL SECURITY`), governed re-identification views, PQ-TLS 1.3 (`X25519MLKEM768` + mTLS + SCRAM-SHA-256-PLUS channel binding), and high-throughput `COPY ... FROM STDIN` analytical table writer (`write_postgres_tls`).
- **Post-Quantum TLS 1.3 (`X25519MLKEM768` + mTLS + CNSA 2.0) MLLPS & HTTPS Transport (`hl7hippo-mllp`)**: Compile-time TLS 1.3-only `rustls` + `aws-lc-rs` transport with `SecurityProfile` (`Cnsa2Strict`, `PostQuantumStrict`, `PostQuantumHybrid`), SHA-256 certificate pinning, fail-closed post-handshake attestation (`TlsSessionAttestation`), sync/async MLLPS (`MllpTlsClient`, `serve_sync_tls_connection`, `async_tls`), and bounded HTTPS HL7/FHIR transport (`HttpsClient`, `serve_sync_https_connection`).
- **Layer-7 End-to-End Post-Quantum Signed & Encrypted Envelopes (`PqEnvelope` & `ReplayWindow`)**: Hybrid **FIPS 203 ML-KEM-1024 + X25519** + **AES-256-GCM-SIV** + **FIPS 204 ML-DSA-65 + Ed25519** Encrypt-then-Sign HL7/FHIR envelopes with injective directional AAD and a 64-message sliding anti-replay window across TLS termination boundaries and queues.
- **Multi-format Lakehouse & JSON Destinations (`hl7hippo-arrow` & Python `ArrowBatch`)**: Added spec-compliant **Apache Iceberg v2** (`to_iceberg`), **Delta Lake** (`to_delta`), **JSON / NDJSON** (`to_json`, `to_ndjson`), and **PostgreSQL** (`to_postgres`, `to_postgres_tls`) sinks alongside Arrow and Parquet, plus dual split-sink extraction (`extract_tokenized` -> analytical batch + encrypted vault batch).
- **24 new formal verification proofs** (63 total): 18 new Lean 4 theorems (`VaultTokenization.lean` + `PqTlsPolicy.lean`, 36 total with 0 `sorry`) proving TLS 1.3 zero-downgrade, strict PQ/CNSA 2.0 compliance, certificate pinning, anti-reflection directional envelope AAD, anti-replay immunity, and vault isolation, plus 6 new AWS Kani model-checking harnesses across `hl7hippo-vault` and `hl7hippo-mllp` (22 total).

## [0.1.3] - 2027-01-01

### Fixed
- Switched macOS release runner in `.github/workflows/release.yaml` from retired `macos-14` to `macos-latest` so macOS ARM64 + Intel wheels and FFI dylibs build and publish to PyPI.

## [0.1.2] - 2027-01-01

### Changed
- Renamed `.github/workflows/release.yml` to `release.yaml` to match PyPI OIDC Trusted Publisher registration.
- Updated macOS and Linux ARM release runners (`macos-14` cross-target for `x86_64-apple-darwin`, `ubuntu-24.04-arm` for Linux aarch64) and enabled manual `workflow_dispatch` publishing.

## [0.1.1] - 2027-01-01

### Fixed
- Eliminated nested CBMC loop unrolling in `split_mllp`, `find_msh`, and `EscapeOut::push_str` so all 16 AWS Kani formal verification harnesses complete reliably well within CI shard time limits.
- Split escape Kani harnesses across dedicated parallel CI shards in `.github/workflows/formal.yml`.
- Synced crate, Python package, and C99 FFI version strings to `0.1.1` (`CARGO_PKG_VERSION`).

## [0.1.0] - 2027-01-01

### Added
- 2-stage 64-byte SIMD HL7 v2 parser (`aarch64-neon-64B`, AVX-512, AVX2, SSE2) and flat `u32` tape achieving 36.1 GiB/s 16-core ADT / 105.4 GiB/s large ORU with 0.0 heap allocations per message.
- Optional compiler-enforced `--features pure-safe` (`#![forbid(unsafe_code)]`) SWAR engine across all 5 Rust crates (10.5 GiB/s 16-core, 0.0 allocs/msg).
- 39 formal verification proofs: 18 Lean 4 theorems (0 `sorry`), 16 AWS Kani model-checking harnesses, and 5 CBMC C99 FFI checks.
- Provable HIPAA 45 CFR 164.514(b)(2) Safe Harbor PHI de-identification with longitudinal SipHash-2-4 pseudonymization.
- Bidirectional HL7 v2 <-> FHIR R4/R5 streaming serialization and zero-DOM FHIR validation.
- Streaming MLLP framing, 25 ns MSH header routing, C99 FFI cdylib, and zero-copy Apache Arrow PyCapsule exports for Polars, DuckDB, and Parquet.
- Light/dark benchmark visuals in `README.md`, `CODEOWNERS`, `SECURITY.md`, automated version/changelog guard CI, and release automation.
