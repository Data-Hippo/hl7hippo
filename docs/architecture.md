# `hl7hippo` Architecture

`hl7hippo` is a high-performance clinical messaging and interoperability engine designed around a single guiding principle: **do the minimum structural work necessary, keep memory flat and cache-resident, and avoid allocating or materializing data until the caller actually reads it.**

This document explains how the workspace crates cooperate to deliver multi-GB/s HL7 v2 parsing, sub-50ns MLLP header routing, bidirectional FHIR R4/R5 conversion, and zero-copy Apache Arrow / Parquet pipelines from both Rust and Python.

---

## Crate Topology

```text
                       ┌──────────────────────┐
                       │     hl7hippo-py      │  PyO3 0.24 (abi3-py39) + Arrow PyCapsule
                       └──────────┬───────────┘
                                  │
                       ┌──────────▼───────────┐
                       │       hl7hippo       │  Umbrella Rust facade (opt-in features, minimal defaults)
                       └──────────┬───────────┘
     ┌────────────────────────────┼────────────────────────────┬────────────────────────┐
     ▼                            ▼                            ▼                        ▼
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────────┐   ┌──────────────────────┐
│  hl7hippo-mllp   │   │  hl7hippo-fhir   │   │    hl7hippo-arrow    │   │    hl7hippo-vault    │
│  MLLP framing,   │   │  Direct v2→FHIR  │   │  Rayon + Arrow +     │   │  ML-KEM-1024+X25519  │
│  HeaderRouter,   │   │  JSON/NDJSON,    │   │  Parquet + opt-in    │   │  ML-DSA-65+Ed25519   │
│  opt-in PQ-TLS   │   │  zero-DOM val,   │   │  Iceberg/Delta/JSON  │   │  AES-256-GCM-SIV,    │
│  MLLPS & HTTPS   │   │  FHIR→v2         │   │  & PQ-TLS Postgres   │   │  PQ Envelopes & RLS  │
└────────┬─────────┘   └────────┬─────────┘   └──────────┬───────────┘   └──────────┬───────────┘
         └──────────────────────┴────────────────────────┴──────────────────────────┘
                                                         ▼
                                              ┌────────────────────┐
                                              │   hl7hippo-core    │
                                              │  0-dep 64B SIMD,   │
                                              │  pure-safe SWAR,   │
                                              │  reusable u32 tape,│
                                              │  Safe Harbor, ACK  │
                                              └────────────────────┘
```

| Crate | Purpose | Default / Opt-In Dependencies |
|---|---|---|
| `hl7hippo-core` | 2-stage SIMD & `pure-safe` SWAR scanner, 128B nibble-LUT skipper, flat reusable `Tape`, zero-copy `Message`, compiled `FieldPath`, lazy unescaper, `parse_header`, HIPAA Safe Harbor, `generate_ack` | **0 default deps**; optional `rayon`, `memmap2` |
| `hl7hippo-mllp` | Zero-copy MLLP framing, `MllpStreamDecoder`, `HeaderRouter`, formally verified `tls_policy`, sync/async TCP, and opt-in PQ-TLS 1.3 (`X25519MLKEM768` + mTLS + CNSA 2.0) MLLPS & HTTPS | `hl7hippo-core`, optional `tokio`, optional `tls`/`tls-async` (`rustls`, `aws-lc-rs`, `tokio-rustls`, `sha2`) |
| `hl7hippo-fhir` | Direct tape-to-JSON FHIR R4 (4.0.1) & R5 (5.0.0) serializer, parallel Bulk FHIR NDJSON, typed `FhirResource`, zero-DOM validator, reverse FHIR → HL7 v2.5.1 | `hl7hippo-core`, `serde`, `serde_json`, `ryu`, `rayon` |
| `hl7hippo-arrow` | Multi-core Rayon extraction into contiguous Arrow `StringArray`s, Zstd Parquet, and opt-in Apache Iceberg v2, Delta Lake, JSON/NDJSON, tokenized split-sinks, and PQ-TLS PostgreSQL `COPY` | `hl7hippo-core`, `arrow-*`, `parquet`, `rayon`; opt-in `lakehouse`, `vault`, `postgres`, `postgres-tls` |
| `hl7hippo-vault` | Post-quantum PII tokenization vault (ML-KEM-1024 + X25519, AES-256-GCM-SIV, HMAC-SHA3-256, ML-DSA-65 + Ed25519), Layer-7 `PqEnvelope`, `ReplayWindow`, PostgreSQL RLS DDL, opt-in `PostgresVault` | `hl7hippo-core`, `fips203`, `fips204`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm-siv`, `sha3`, `hmac`, `hkdf`; opt-in `postgres`, `postgres-tls` |
| `hl7hippo` | Umbrella facade crate with minimal `0.1.x`-compatible defaults (`mllp`, `fhir`, `arrow`) and opt-in `tls`, `tls-async`, `vault`, `vault-arrow`, `lakehouse`, `postgres`, `postgres-tls`, `full`, `pure-safe` | Re-exports selected subcrates only |
| `hl7hippo-py` | Batteries-included Python extension (`abi3-py39`), GIL-released parallel batch APIs, Arrow PyCapsule, PQ-TLS & PQ Vault bindings | `pyo3`, `arrow` (FFI), workspace crates |

---

## 1. Two-Stage SIMD Structural Indexing (`hl7hippo-core`)

Traditional HL7 v2 parsers (DOM/AST parsers in Java, Python, Go, JS, and Rust) allocate heap trees of `Segment → Field → Repetition → Component → SubComponent` objects eagerly during parsing—even if a downstream service only reads `MSH.10` and `PID.3.1`.

`hl7hippo` uses a **simdjson-inspired 2-stage architecture**:

### Stage 1: 64-Byte SIMD Structural Scan & 128-Byte Nibble-LUT Skipper
1. **Envelope & Delimiter Detection**: In `ParseMode::Lenient` (default), leading UTF-8 BOMs, MLLP envelopes (`0x0B` / `0x1C 0x0D`), and surrounding whitespace are trimmed in O(1) by adjusting slice bounds—never copying input bytes. `Delimiters::detect` reads dynamic `MSH-1` (field separator) and `MSH-2` (4-byte encoding chars `^~\&`, or 5-byte HL7 v2.7+ with truncation char `#`), and `MSH-1`/`MSH-2` are pre-consumed before entering the SIMD loop so chunk 0 runs without special-case branching.
2. **64-Byte Vectorized Scanning (`simd::scan_64`)**: Input bytes are processed 64 bytes per iteration, producing three `u64` bitmasks simultaneously:
   - `sep`: positions matching the dynamic `MSH-1` field delimiter (typically `|`)
   - `term`: positions matching segment terminators (`\r` or `\n`)
   - `esc`: positions matching the dynamic escape character (`MSH-2[2]`, typically `\`)
3. **Architecture-Specific Backends** (reported via `simd_backend()` / `simd_backend_name()`):
   - **`aarch64-neon-64B`** (Apple Silicon / ARM64 servers): Loads 4 × 16-byte NEON vectors (`vld1q_u8`), compares via `vceqq_u8`, short-circuits zero masks via `vmaxvq_u32` (skipping `movemask` entirely when `any`, `sep`, `term`, or `esc` is zero), and compacts non-zero masks into `u64` bitmasks using pairwise adds (`vpaddq_u8`).
   - **`x86_64-avx2-64B`** (runtime-detected via `is_x86_feature_detected!("avx2")`): Loads 2 × 32-byte AVX2 vectors (`_mm256_loadu_si256`), short-circuits with `_mm256_testz_si256` (`vptest`), and extracts masks via `_mm256_movemask_epi8`.
   - **`x86_64-sse2-64B`**: Fallback on non-AVX2 x86_64 CPUs using 4 × 16-byte SSE2 loads.
   - **`scalar-64B`**: Portable fallback for other architectures.
4. **128-Byte Nibble-LUT Payload Skipper (`simd::skip_plain_chunks`)**: After encountering a plain 64-byte chunk (common inside large `OBX-5` narrative reports or 64 KB+ base64 PDF attachments), the scanner switches to an exact 4-bit nibble lookup table (`vqtbl1q_u8` on NEON, `_mm256_shuffle_epi8` on AVX2) unrolled to 128 bytes per horizontal reduction with **zero false positives**, streaming across bulk payloads at memory-bandwidth speeds.
5. **Branchless Bitmask Traversal**: Active structural masks are drained with 2x-unrolled `trailing_zeros()` / `mask &= mask - 1` loops directly into a raw-pointer `TapeWriter` arena that eliminates per-field `Vec::push` bounds checks while guaranteeing exact length synchronization on `Drop`.

### Stage 2: Flat Reusable `u32` Tape (Zero Steady-State Allocations)
Stage 1 writes only two flat, `#[repr(C)]` `Vec`s inside `Tape`:

- **`FieldSpan` (8 bytes)**:
  - `start: u32` — byte offset into the trimmed message slice
  - `len_and_flags: u32`:
    - bits `0..30`: byte length (supports messages up to 1 GiB)
    - bit `30` (`FLAG_VERBATIM`): prevents unescaping/splitting of verbatim header fields (`MSH-1`, `MSH-2`)
    - bit `31` (`FLAG_HAS_ESCAPE`): set during Stage 1 from `masks.esc` so Stage 2 knows in O(1) whether a field contains any escape character
- **`SegmentEntry` (20 bytes)**:
  - `id_u32: u32` — 3-byte segment ID packed into little-endian `u32` (e.g. `b"PID\0"`) for single-instruction integer comparison
  - `start: u32`, `end: u32` — byte span of the segment
  - `first_field: u32`, `field_count: u32` — slice into `Tape::fields`

Because `Parser` owns a reusable `Tape` (`segments.clear(); fields.clear()` without freeing capacity), parsing millions of messages in a loop or per Rayon worker thread performs **0.0 heap allocations per message** in steady state (verified by `crates/hl7hippo-core/tests/zero_alloc.rs` using a global counting allocator).

### Lazy Sub-Field Splitting, Encoding Fallback & Unescaping
- **On-Demand Component/Repetition Navigation**: Repetitions (`~`), components (`^`), and subcomponents (`&`) are never split during Stage 1. Queries via compiled `FieldPath` or `Segment::field` use `memchr` and a single-pass `first_split2` fast path for component-1 lookups.
- **Zero-Copy Escape Bypass**: Because `FLAG_HAS_ESCAPE` is already computed by SIMD in Stage 1, `Field::value()` skips escape scanning entirely for >99% of fields and returns `Cow::Borrowed(&str)` directly into the input buffer. Only fields containing `MSH-2[2]` enter the cold unescaper (`\F\`, `\S\`, `\T\`, `\R\`, `\E\`, `\L\`, `\.br\`, `\.spN\`, `\Xhh\` with a 32-byte stack buffer, `\H\`/`\N\`).
- **Legacy Clinical Encodings**: Valid UTF-8 fields borrow zero-copy via an inline ASCII fast path; invalid UTF-8 bytes in `ParseMode::Lenient` fall back lazily via `encoding_rs::WINDOWS_1252` (covering ISO-8859-1 / Windows-1252 legacy hospital feeds). `ParseMode::Strict` rejects invalid UTF-8, >5-char `MSH-2`, and malformed segment IDs up front.
- **Single-Pass Archive Splitting**: `split_messages` locates `MSH` boundaries in a single pass with SIMD `memchr::memmem`, handling MLLP streams, concatenated archives, UTF-8 BOMs, and multi-batch `FHS`/`BHS`/`BTS`/`FTS` envelopes without intermediate offset vectors.

---

## 2. Sub-50ns Header-Only MLLP Routing (`hl7hippo-mllp`)

Interface engines frequently route high-volume MLLP streams purely on `MSH` metadata (`MSH-3`, `MSH-4`, `MSH-9.1`, `MSH-9.2`, `MSH-10`, `MSH-12`) without touching `PID`, `OBX`, or multi-megabyte embedded documents.

- **`parse_header(raw)`** uses a dedicated SIMD structural-only 64-byte scanner (`scan_64_struct_only`) restricted to the `MSH` line, performs a single-pass `MSH-9` split into `Header<'a>` stack references, strips BOM/MLLP wrappers, and performs **0 heap allocations**.
- **`MllpStreamDecoder`** maintains a single reusable contiguous `Vec<u8>` buffer with an overflow-safe `max_frame_bytes` guard (default 64 MiB), handles arbitrary TCP fragmentation and coalesced frames, and exposes `drain_frames(|payload| ...)` to process all complete frames with zero-copy slices before compacting the buffer once.
- **`HeaderRouter`** evaluates `RouteRule` predicates directly against `Header<'_>` byte slices.
- Both synchronous TCP (`MllpClient`, `serve_sync_connection`) and Tokio async (`async_io::AsyncMllpClient`, `async_io::serve_async`) transports are provided with batched, zero-intermediate-`Vec` ACK framing.

---

## 3. Direct Streaming FHIR R4 & R5 Engine (`hl7hippo-fhir`)

Converting HL7 v2 to FHIR in typical pipelines requires constructing a v2 AST, mapping it into a FHIR object model, and serializing that object model to JSON—tripling allocations and memory traffic.

- **Direct Tape → JSON / Bulk NDJSON**: `write_fhir_bundle_json` and `write_fhir_ndjson` read directly from the `hl7hippo-core` `Message` tape and write UTF-8 FHIR JSON straight into a single reusable `Vec<u8>` buffer using stack `IdBuf` (guaranteed ≤64 chars per FHIR `id` spec), zero-alloc `FhirDateBuf` (`instant` vs `dateTime`), `ryu` (floats), `itoa` (integers), and NEON-accelerated `write_json_str`—with **no intermediate `serde_json::Value` DOM**. Every transaction Bundle entry emits a valid `request` (`{"method":"PUT","url":"<ResourceType>/<id>"}`).
- **R4 (4.0.1) & R5 (5.0.0) Schema Awareness**: Explicitly handles normative R4 vs R5 schema differences:
  - `Encounter.class` (`Coding` object in R4 vs array of `CodeableConcept` in R5)
  - `Encounter.period` (R4) vs `Encounter.actualPeriod` (R5)
  - `ServiceRequest.code` (`CodeableConcept` in R4 vs `CodeableReference` `{ "concept": ... }` in R5)
  - `DocumentReference.context` (R4 object vs R5 array)
  - `AllergyIntolerance` category, criticality, and reaction fields across R4 vs R5
- **Covered Clinical Message Families**:
  - `ADT` (`A01`, `A03`, `A04`, `A08`) → `Patient`, `Encounter`, `Practitioner`, `AllergyIntolerance`, `Condition`
  - `ORU` (`R01`) → `Patient`, `Encounter`, `DiagnosticReport` (with per-`OBR` `OBX` linking), `Observation` (`NM`, `ST`, `CWE`/`CE`, `TX`, `DT`/`DTM`/`TS`, `ED`)
  - `ORM` / `OMG` (`O01`, `O19`) → `Patient`, `Encounter`, `ServiceRequest`
  - `SIU` (`S12`, `S15`) → `Patient`, `Appointment`
  - `MDM` (`T02`) → `Patient`, `Encounter`, `DocumentReference`
- **Zero-DOM Streaming Validator (`validate_fhir_json`)**: Validates FHIR R4 and R5 JSON directly from the byte stream using custom `serde::de::DeserializeSeed` visitors (`ShapeVisitor` / `IgnoredAny`) without building a `serde_json::Value` DOM tree, checking `resourceType`, FHIR `id` format, `date`/`dateTime`/`instant` formats, required fields, value sets, and R4 vs R5 schema rules.
- **Parallel Bulk FHIR Export & Reverse Conversion**: `batch_v2_to_fhir_ndjson` partitions raw message slices across Rayon workers with thread-local reusable `Parser` arenas; `parse_fhir_json` and `fhir_json_to_hl7_v2` support full bidirectional round-trip interoperability.

---

## 4. Zero-Copy Apache Arrow, Polars, DuckDB & Parquet (`hl7hippo-arrow` & `hl7hippo-py`)

Analytics and ML workloads need tabular columns extracted from hundreds of thousands of HL7 messages without materializing Python objects.

1. **Memory-Mapped Archive Ingestion**: `MmapArchive` memory-maps multi-GB HL7 files directly via `memmap2` and locates message boundaries with single-pass SIMD `split_messages`.
2. **Thread-Local Arena + Contiguous Column Builders**: `extract_to_record_batch` splits messages across Rayon threads. Each thread reuses one SIMD `Parser` and appends projected `FieldPath` values into per-column contiguous byte buffers (`ChunkCol { data: Vec<u8>, lens: Vec<i32> }`) — **zero per-cell `String` heap allocations**.
3. **Parallel Column Assembly**: Chunk buffers are merged in parallel directly into Arrow `StringArray`s (one contiguous UTF-8 data buffer, one `i32` offset buffer, one validity bitmap per column).
4. **Zero-Copy Python Export via Arrow PyCapsule**: `ArrowBatch` implements `__arrow_c_schema__`, `__arrow_c_array__`, and `__arrow_c_stream__`. Calling `polars.DataFrame(batch)`, `pyarrow.record_batch(batch)`, `pyarrow.table(batch)`, or querying with DuckDB transfers buffer pointers across the FFI boundary with **zero byte copies** and **zero Python string object creation**.
5. **Direct Zstd Parquet & Multi-Format Sinks**: `file_to_parquet` / `archive_to_parquet` executes the full `mmap → SIMD parse → Arrow RecordBatch → Zstd Parquet` pipeline inside Rust with the Python GIL released. Opt-in `lakehouse` and `postgres`/`postgres-tls` features write directly to **Apache Iceberg v2**, **Delta Lake**, **JSON/NDJSON**, and **PQ-TLS PostgreSQL** (`COPY ... FROM STDIN`).

---

## 5. Post-Quantum TLS 1.3, Layer-7 PQ Envelopes & PII Vault (`hl7hippo-mllp` + `hl7hippo-vault`)

See [`docs/post-quantum-security.md`](post-quantum-security.md) for the full cryptographic architecture:
- Compile-time TLS 1.3-only transport (`rustls` + `aws-lc-rs`, NIST FIPS 203 `X25519MLKEM768`) with `Cnsa2Strict`, `PostQuantumStrict`, and `PostQuantumHybrid` profiles, mTLS, SHA-256 pinning, and fail-closed `TlsSessionAttestation` across MLLPS, HTTPS, and PostgreSQL.
- End-to-end Layer-7 Encrypt-then-Sign `PqEnvelope` (`ML-KEM-1024 + X25519` + `AES-256-GCM-SIV` + `ML-DSA-65 + Ed25519`) and 64-message sliding `ReplayWindow`.
- Post-quantum vault-based PII tokenization with tenant-isolated `HMAC-SHA3-256` blind indexes, PostgreSQL Row-Level Security DDL, governed re-identification views, and signed `ReIdAuditReceipt`s.
