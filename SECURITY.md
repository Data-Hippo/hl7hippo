# Security Policy

## Supported Versions

Security fixes are released for the latest minor version on `main`.

## Cryptographic & Memory-Safety Guarantees

- **Zero-Unsafe Option (`--features pure-safe`)**: Enforces `#![forbid(unsafe_code)]` across every Rust crate (`hl7hippo`, `hl7hippo-core`, `hl7hippo-mllp`, `hl7hippo-fhir`, `hl7hippo-arrow`, `hl7hippo-vault`).
- **Post-Quantum Transport (`tls` / `tls-async` / `postgres-tls`)**: Compile-time TLS 1.3 only (`rustls` + `aws-lc-rs`, TLS 1.2 compiled out), NIST FIPS 203 `X25519MLKEM768` hybrid key exchange, `Cnsa2Strict` / `PostQuantumStrict` / `PostQuantumHybrid` profiles, mTLS, SHA-256 certificate pinning, and fail-closed post-handshake attestation.
- **Layer-7 End-to-End Post-Quantum Envelopes & Vault (`vault`)**: Hybrid NIST FIPS 203 **ML-KEM-1024 + X25519**, **AES-256-GCM-SIV**, **HMAC-SHA3-256** tenant-isolated blind indexing, hybrid NIST FIPS 204 **ML-DSA-65 + Ed25519** signatures, and a 64-message sliding anti-replay window.
- **Continuous Formal Verification**: 63 machine-checked proofs (36 Lean 4 theorems with 0 `sorry`, 22 AWS Kani model-checking harnesses, 5 CBMC C99 ABI checks) enforced on every commit. See [`docs/post-quantum-security.md`](docs/post-quantum-security.md) and [`formal/README.md`](formal/README.md).

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@datahippo.ai** instead of opening a public GitHub issue.

Include:
- Affected version and commit SHA
- Reproduction steps or proof of concept
- Expected impact

Paz Technologies LLC d/b/a Data Hippo acknowledges reports within 48 hours and coordinates disclosure once a patched release is available.
