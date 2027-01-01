# Changelog

All notable changes to `hl7hippo` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
