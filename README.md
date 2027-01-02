<div align="center">

# `hl7hippo`

**The provably safe, formally verified HL7 v2 & bidirectional FHIR R4/R5 engine for Rust, Python, and C99, with SIMD zero-allocation parsing, compiler-enforced `0 unsafe` mode, streaming MLLP routing, and zero-copy Apache Arrow, Polars, DuckDB, and Parquet support.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20(MSRV%201.89)-orange.svg)](Cargo.toml)
[![Zero Dependencies](https://img.shields.io/badge/hl7hippo--core-0%20dependencies-success.svg)](crates/hl7hippo-core/Cargo.toml)
[![Python](https://img.shields.io/badge/Python-3.9%2B%20(abi3)-3776AB.svg)](pyproject.toml)
[![SIMD](https://img.shields.io/badge/SIMD-NEON%20%7C%20AVX--512%20%7C%20AVX2%20%7C%20SSE2-brightgreen.svg)](docs/architecture.md)
[![Formal Verification](https://img.shields.io/badge/Formal%20Verification-Kani%20%7C%20Lean%204%20%7C%20CBMC-teal.svg)](formal/README.md)
[![Arrow PyCapsule](https://img.shields.io/badge/Arrow-Zero--Copy%20PyCapsule-blueviolet.svg)](docs/architecture.md#4-zero-copy-apache-arrow-polars-duckdb--parquet-hl7hippo-arrow--hl7hippo-py)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/benchmarks-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/benchmarks-light.svg">
  <img alt="hl7hippo SIMD HL7 v2 throughput benchmarks (36.1 GiB/s 16-core, 0.0 allocs/msg, 25 ns routing)" src="docs/benchmarks-light.svg" width="100%">
</picture>

---

## Why `hl7hippo`?

Healthcare integration engines ingest untrusted clinical feeds all day, yet almost every existing HL7 v2 and FHIR parser relies on unverified heap-heavy ASTs (allocating **300 to 9,500+ heap objects per message**) and suffers from silent truncation, panic crashes, or memory-safety bugs.

`hl7hippo` is built to be **provably safer and more secure than any known HL7 v2 or FHIR library**, combining **39 machine-checked formal proofs** with **simdjson-style 2-stage SIMD indexing**:

- **Provably safe & formally verified (39 proofs, 0 `sorry`)**: **18 Lean 4 theorems**, **16 AWS Kani model-checking harnesses**, and **5 CBMC C99 FFI checks**, plus compiler-enforced **`--features pure-safe`** (`#![forbid(unsafe_code)]`, zero `unsafe` across all 5 Rust crates) and verified immunity against real-world crash/parsing bugs across 10 peer HL7 libraries in 5 languages.

- **4,780 MiB/s single-core / 36,094 MiB/s (35.2 GiB/s) 16-core** HL7 v2 parsing on small ADT messages — and **18,635 MiB/s single-core / 105,448 MiB/s (103.0 GiB/s) 16-core** on large radiology ORU reports with embedded 64 KiB base64 PDFs (Apple M4 Max, `aarch64-neon-64B`).
- **0.0 heap allocations per message** in steady state via a flat, cache-friendly reusable `u32` tape (`FieldSpan` 8B, `SegmentEntry` 20B) — vs **299–9,581 allocs/msg** in peer Rust parsers.
- **25 ns/msg (`40.8M msg/s`)** single-core `MSH`-only header routing via `parse_header` and `HeaderRouter` (zero allocations, zero body scan).
- **Bidirectional HL7 v2 ↔ FHIR R4 (4.0.1) & R5 (5.0.0)** streaming directly from the tape to JSON / Bulk NDJSON without an intermediate DOM — **1.49M msg/s** parallel Bulk FHIR export, plus a zero-DOM streaming FHIR validator (**76× faster** than `fhir.resources` in Python, **104×** in Rust).
- **Zero-dependency, formally verified HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification** (`redact_safe_harbor_into` / `batch_safe_harbor` / `hl7_message_redact_safe_harbor`): **2,062 MiB/s single-core (3.12M msg/s, 0.0 allocs/msg)** and **3,742 MiB/s 16-core (5.66M msg/s)** with exact 17-ZIP3 zeroing, age > 89 suppression, and zero-alloc SipHash-2-4 longitudinal pseudonymization ([`docs/safe-harbor.md`](docs/safe-harbor.md)).
- **Zero-copy Apache Arrow PyCapsule** (`__arrow_c_schema__`, `__arrow_c_array__`, `__arrow_c_stream__`): extract **100,000 mixed HL7 messages (66.1 MiB)** into an Arrow `RecordBatch` in **2.14 ms** (Rust), a multi-column **Polars `DataFrame` in 8.13 ms** (Python), or **Zstd Parquet on disk in 21.6 ms** (Rust) / **29.2 ms** (Python).

---

## Benchmarks at a Glance

All numbers below are exact, quiet-machine measurements from [`benchmarks/results/summary.json`](benchmarks/results/summary.json) on an **Apple M4 Max** (16 cores, `arm64`, 128 GiB RAM, macOS 27.0.1), comparing **both** `hl7hippo`'s default hardware SIMD engine (`aarch64-neon-64B`, targeted `unsafe` verified by Lean 4 + Kani) **and** our compiler-enforced **`--features pure-safe`** (`#![forbid(unsafe_code)]`, `pure-safe-swar-64B`, zero `unsafe` across all 5 Rust crates) against 10 peer HL7 libraries across Rust, Python, Go, Java, and Node.js. See [Full Benchmark Report](docs/benchmarks.md) for all verified rows, corpus specs, and reproduction commands.

### Full Parse Throughput (`small_adt`, `medium_oru`, `large_oru`) — SIMD vs Pure-Safe (`0 unsafe`) vs Peers

| Library | Language / Safety | `small_adt` (MiB/s) | `small_adt` (µs/msg) | `medium_oru` (MiB/s) | `medium_oru` (µs/msg) | `large_oru` (MiB/s) | `large_oru` (µs/msg) | Allocs/msg (small / med / large) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`hl7hippo` (16-core SIMD)** | **Rust (SIMD)** | **36,094.31** | **0.012** | **23,171.73** | **0.057** | **105,447.78** | **1.003** | — |
| **`hl7hippo` (16-core `pure-safe`)** | **Rust (`0 unsafe`)** | **10,517.34** | **0.042** | **5,204.09** | **0.256** | **13,901.57** | **7.606** | — |
| **`hl7hippo` (batch parallel)** | **Python/Rust (SIMD)** | **8,824.02** | **0.050** | **10,476.49** | **0.127** | **12,514.63** | **8.449** | — |
| **`hl7hippo` (1-core SIMD tape)** | **Rust (SIMD)** | **4,780.27** | **0.092** | **4,846.82** | **0.274** | **18,634.80** | **5.674** | **0.0 / 0.0 / 0.0** |
| **`hl7hippo` (1-core `pure-safe` SWAR)** | **Rust (`0 unsafe`)** | **1,785.94** | **0.247** | **1,429.92** | **0.930** | **4,396.57** | **24.049** | **0.0 / 0.0 / 0.0** |
| **`hl7hippo` (single-msg)** | **Python/Rust (SIMD)** | **1,542.51** | **0.286** | **2,032.34** | **0.655** | **11,627.00** | **9.094** | — |
| `hl7kit` | Rust (`0 unsafe`) | 59.15 | 7.447 | 58.34 | 22.800 | 332.75 | 317.756 | 502 / 1,491 / 9,581 |
| `hl7-parser` | Rust | 55.97 | 7.870 | 56.59 | 23.505 | 303.48 | 348.396 | 299 / 864 / 5,505 |
| `hl7v2-parser` | Rust | 51.77 | 8.508 | 53.49 | 24.870 | 268.06 | 394.435 | 350 / 1,023 / 6,550.5 |
| `esequiel378/hl7` | Go | 13.98 | 31.512 | 30.92 | 43.021 | 744.16 | 142.083 | — |
| `hl7conv2` | Python/Rust | 18.53 | 23.774 | 22.51 | 59.098 | 174.69 | 605.252 | — |
| `@redoxengine/redox-hl7-v2` | Node.js | 11.44 | 38.512 | 12.10 | 109.938 | 169.58 | 623.516 | — |
| `HAPI HL7v2` (JIT warmed) | Java | 9.04 | 48.713 | 11.50 | 115.663 | 48.59 | 2,176.043 | — |
| `hl7parser` | Python | 2.89 | 152.283 | 4.29 | 310.054 | 62.50 | 1,679.825 | — |
| `python-hl7` | Python | 3.09 | 142.504 | 3.24 | 410.844 | 35.75 | 2,957.544 | — |
| `hl7apy` | Python | 0.12 | 3,598.437 | 0.12 | 11,284.160 | 1.74 | 60,036.904 | — |

> **Single-core speedup highlights (full parse):**
> - **Default SIMD (`aarch64-neon-64B`)**: **80.8×–83.1×** faster than `hl7kit` / `hl7-parser` (Rust), **156.8×–341.9×** faster than `esequiel378/hl7` (Go, small/medium), **400.6×–417.9×** faster than `@redoxengine/redox-hl7-v2` (Node.js), **421.5×–528.8×** faster than `HAPI HL7v2` (Java), **83.2×–90.3×** faster than `hl7conv2` (Python/Rust), and **499.2×–627.3×** faster than `python-hl7` (Python, single-message API).
> - **Pure-Safe (`--features pure-safe`, `#![forbid(unsafe_code)]`, 64-bit SWAR)**: **24.5×–30.2×** faster than `hl7kit` (0 `unsafe` vs 0 `unsafe` on quiet baseline; **57×–66×** side-by-side in the same run) with **0.0 allocs/msg**, **46×–127×** faster than Go `esequiel378/hl7` (small/medium), **124×–197×** faster than Java `HAPI HL7v2`, and **441×–578×** faster than `python-hl7`.

### Clinical Field Extraction (`medium_oru_extract`, 6 paths) & MLLP Header Routing

All parsers extract `MSH.9.1`, `MSH.10`, `PID.3.1`, `PID.5.1`, `PV1.19`, and `OBX[0].5` across 5,000 ORU messages (cross-language checksum verified identical: `200,750` bytes).

| Workload | Library | Language / Safety | Throughput (MiB/s) | Messages/s | Latency (µs/msg) | Allocs/msg |
|---|---|---|---:|---:|---:|---:|
| `small_adt_header_route` | **`hl7hippo` (`parse_header`, SIMD)** | **Rust (SIMD)** | **17,952.20** | **40,753,948** | **0.025** (25 ns) | **0.0** |
| `small_adt_header_route` | **`hl7hippo` (`parse_header`, `pure-safe`)** | **Rust (`0 unsafe`)** | **6,570.98** | **14,917,024** | **0.067** (67 ns) | **0.0** |
| `medium_oru_header_route` | **`hl7hippo` (`parse_header`, SIMD)** | **Rust (SIMD)** | **52,030.43** | **39,113,225** | **0.026** (26 ns) | **0.0** |
| `medium_oru_header_route` | **`hl7hippo` (`parse_header`, `pure-safe`)** | **Rust (`0 unsafe`)** | **20,183.34** | **15,172,573** | **0.066** (66 ns) | **0.0** |
| `medium_oru_extract` | **`hl7hippo` (Arrow batch)** | **Python/Rust (SIMD)** | **8,998.83** | **6,764,755** | **0.148** | — |
| `medium_oru_extract` | **`hl7hippo` (1-core compiled path, SIMD)** | **Rust (SIMD)** | **4,338.01** | **3,261,047** | **0.307** | **0.0** |
| `medium_oru_extract` | **`hl7hippo` (1-core compiled path, `pure-safe`)** | **Rust (`0 unsafe`)** | **1,273.26** | **957,159** | **1.045** | **0.0** |
| `medium_oru_extract` | **`hl7hippo` (single-msg)** | **Python/Rust (SIMD)** | **1,039.65** | **781,545** | **1.280** | — |
| `medium_oru_extract` | `hl7kit` | Rust (`0 unsafe`) | 55.14 | 41,453 | 24.124 | — |
| `medium_oru_extract` | `hl7-parser` | Rust | 54.31 | 40,825 | 24.495 | — |
| `medium_oru_extract` | `esequiel378/hl7` | Go | 30.33 | 22,797 | 43.866 | — |
| `medium_oru_extract` | `@redoxengine/redox-hl7-v2` | Node.js | 11.48 | 8,631 | 115.864 | — |
| `medium_oru_extract` | `HAPI HL7v2` | Java | 8.55 | 6,428 | 155.577 | — |
| `medium_oru_extract` | `python-hl7` | Python | 3.09 | 2,321 | 430.905 | — |

### 100,000-Message Mixed ETL (`batch_100k.hl7`, 66.11 MiB), HIPAA Safe Harbor & FHIR R4

| Workload | Library | Language / Safety | Wall Time | Throughput (MiB/s) | Messages/s | Latency (µs/msg) |
|---|---|---|---:|---:|---:|---:|
| `batch_100k_arrow` (6 cols) | **`hl7hippo` (16-core Arrow, SIMD)** | **Rust (SIMD)** | **2.14 ms** | **30,963.52** | **46,839,307** | **0.021** |
| `batch_100k_arrow` (6 cols) | **`hl7hippo` (16-core Arrow, `pure-safe`)** | **Rust (`0 unsafe`)** | **7.15 ms** | **9,249.18** | **13,991,478** | **0.071** |
| `batch_100k_polars` (6 cols) | **`hl7hippo` → Polars (Arrow)** | **Python/Rust (SIMD)** | **8.13 ms** | **8,131.35** | **12,300,501** | **0.081** |
| `batch_100k_safe_harbor` | **`hl7hippo` (16-core HIPAA Safe Harbor)** | **Rust (`0 unsafe` de-ID)** | **17.67 ms** | **3,742.16** | **5,660,858** | **0.177** |
| `batch_100k_safe_harbor` | **`hl7hippo` (1-core HIPAA Safe Harbor)** | **Rust (`0 unsafe` de-ID)** | **32.06 ms** | **2,061.76** | **3,118,880** | **0.321** |
| `batch_100k_safe_harbor` | **`hl7hippo` (`batch_safe_harbor`)** | **Python/Rust** | **23.11 ms** | **2,860.96** | **4,327,841** | **0.231** |
| `batch_100k_parquet` (6 cols) | **`hl7hippo` (16-core Zstd Parquet, SIMD)** | **Rust (SIMD)** | **21.57 ms** | **3,064.71** | **4,636,060** | **0.216** |
| `batch_100k_parquet` (6 cols) | **`hl7hippo` (16-core Zstd Parquet, `pure-safe`)** | **Rust (`0 unsafe`)** | **36.28 ms** | **1,822.41** | **2,756,811** | **0.363** |
| `batch_100k_parquet` (6 cols) | **`hl7hippo` (`file_to_parquet`)** | **Python/Rust (SIMD)** | **29.17 ms** | **2,266.64** | **3,428,807** | **0.292** |
| `batch_100k_fhir_ndjson` | **`hl7hippo` (v2 → FHIR R4 NDJSON)** | **Python/Rust** | **70.12 ms** | **942.73** | **1,426,099** | **0.701** |
| `v2_to_fhir_r4` (5k ORU) | **`hl7hippo` (16-core Bulk NDJSON)** | **Rust (`0 unsafe` FHIR)** | **3.36 ms** | **1,977.02** | **1,486,197** | **0.673** |
| `v2_to_fhir_r4` (5k ORU) | **`hl7hippo` (1-core direct JSON)** | **Rust (`0 unsafe` FHIR)** | **30.06 ms** | **221.25** | **166,320** | **6.013** |
| `fhir_r4_parse` (5k Bundles) | **`hl7hippo` (typed FHIR parse)** | **Rust (`0 unsafe` FHIR)** | **38.08 ms** | **266.84** | **131,317** | **7.615** |
| `fhir_r4_parse` (5k Bundles) | `fhirbolt` (`r4`) | Rust | 166.91 ms | 60.87 | 29,956 | 33.383 |
| `fhir_r4_validate` (5k Bundles) | **`hl7hippo` (`validate_fhir`)** | **Rust (`0 unsafe` FHIR)** | **21.28 ms** | **477.36** | **234,920** | **4.257** |
| `fhir_r4_validate` (5k Bundles) | **`hl7hippo` (`validate_fhir`)** | **Python/Rust** | **29.24 ms** | **347.45** | **170,987** | **5.848** |
| `fhir_r4_validate` (n=500) | `fhir.resources` (Pydantic) | Python | 222.24 ms | 4.52 | 2,250 | 444.471 |

---

## Feature Comparison Matrix

| Library | Lang | SIMD 64B Scan | 0-Alloc Steady State | Sub-100ns Header Router | Streaming MLLP | HL7 v2 ↔ FHIR R4/R5 | FHIR Validation | Zero-Copy Arrow / Polars / Parquet | Legacy Win-1252 / Custom Delims |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **`hl7hippo`** | **Rust + Python** | **Yes (NEON/AVX2/SSE2)** | **Yes (0.0/msg)** | **Yes (25 ns)** | **Sync + Tokio** | **Bidirectional R4/R5 + NDJSON** | **Zero-DOM R4/R5** | **Yes (PyCapsule + Zstd)** | **Yes** |
| `hl7-parser` | Rust | No | No (299–5,505) | No | No | No | No | No | Custom delims |
| `hl7v2-parser` | Rust | No | No (350–6,550.5) | No | No | No | No | No | Custom delims |
| `hl7kit` | Rust | No | No (502–9,581) | No | No | No | No | No | Custom delims |
| `python-hl7` | Python | No | No | No | MLLP client | No | No | No | Custom delims |
| `hl7apy` | Python | No | No | No | No | No | No | No | Custom delims |
| `hl7parser` | Python | No | No | No | No | No | No | No | Custom delims |
| `hl7conv2` | Python/Rust | No | No | No | No | JSON only | No | No | Custom delims |
| `HAPI HL7v2` | Java | No | No | No | Yes | Separate (`hapi-fhir`) | Separate | No | Yes |
| `esequiel378/hl7` | Go | No | No | No | No | No | No | No | Custom delims |
| `@redoxengine/redox-hl7-v2` | Node.js | No | No | No | No | No | No | No | Custom delims |
| `fhirbolt` | Rust | No | No | No | No | FHIR only (no v2) | Typed model | No | N/A |
| `fhir.resources` | Python | No | No | No | No | FHIR only (no v2) | Pydantic R4B/R5 | No | N/A |

---

## Real-World Bugs We Save You From

We empirically audited **10 widely used HL7 v2 libraries across Python, Rust, Go, Node.js, and Java** against real hospital feeds and adversarial inputs (and fixed & formally proved **8 edge cases** that the same audit uncovered in `hl7hippo` itself). Full reproducers, exact `file:line` citations, and the 11-library compatibility matrix live in [`docs/bug-immunity.md`](docs/bug-immunity.md).

| Peer Library (Version Audited) | Top Verified Production Failure Mode | How `hl7hippo` Solves & Formally Proves Immunity |
|---|---|---|
| `HAPI HL7v2` (`2.3` / HEAD) | **Live XXE file exfiltration** & **Billion Laughs** XML expansion (`disallow-doctype-decl=false`); `DefaultEscaping` deletes literal `\` in paths; 5 uncaught runtime exceptions still on HEAD | Pure ER7 parser (zero XML attack surface); non-desyncing literal `\` decoder (Lean 4 `unescape_no_desync_after_literal_esc`) + total `Result`/`ValueError` API |
| `hl7apy` (`1.3.5`) | **100% silent drop of all segments after `MSH`** on `\r\n` CRLF and on Z-segments (`find_groups=True`); `IndexError` on v2.7 `<12` MSH fields; 5.75 s on 50k reps | Native `\r`/`\n`/`\r\n` + Z-segment preservation (Lean 4 `indexTape_sound` & `v27_truncation_msh2_preserves_field_count`); 50k reps in `0.6 ms` |
| `hl7parser` (`0.7.5`) | **`HL7Message.type` silently returns `MSH-10` Control ID** instead of `MSH-9`; negative half-hour timezone `-0330` corrupted to **`-0430`**; `<8`-byte `TypeError` | Exact verbatim `MSH-1`/`MSH-2` & `MSH-9`/`MSH-10` indexing (Kani `proof_tape_indexer_memory_safe_and_bounded`); zero-copy verbatim timestamps |
| `python-hl7` (`0.6.1`) | **416,666× memory-amplification DoS** on `\.br5000000\`; `AssertionError` on `MSH\|^^^^\|`; CRLF corrupts segment IDs to `\nPID`; concatenated MLLP silently merged | Bounded `\.spN\` cap & verbatim `\.brN\` (Kani `proof_unescape_utf8_safe_and_bounded_sp`); strict distinct ASCII delims (`proof_delimiters_ascii_and_strict_distinct`); `MllpDecoder` + `split_messages` |
| `hl7conv2` (`0.3.0`) | **Live Rust `PanicException`** on reversed brackets `"1][0"`; sparse-index OOM bomb; unescape-before-split turns `\S\` into fake components; `validate()` rejects `PV1`/`NK1`/`IN1` | Zero-panic verified Rust core (13 Kani harnesses); splits on structural delimiters before lazy unescape; validates standard alphanumeric segment IDs |
| `hl7-parser` (`0.3.0`) | **Literal `todo!()` panic** on large query index & **UTF-8 char-boundary panic** on multi-byte escape; v2.7 `#` shifts every MSH field by +1; `\r\r` & fieldless `NTE` drop all trailing segments | Checked path parsing (Kani `proof_field_path_parse_safe`); ASCII-only delimiter proof (Lean 4 `ascii_delim_never_splits_utf8`); v2.7 `#` proof (`v27_truncation_msh2_preserves_field_count`) |
| `hl7kit` (`0.2.0`) | **Silently trims trailing spaces** from `OBX-5`; merges concatenated MLLP frames into 1 corrupted message; drops v2.7 `#` & leaves `\L\` undecoded | Preserves trailing clinical spaces in `parse()` and `split_messages()`; cleanly separates multi-MLLP streams (`proof_split_messages_in_bounds`); decodes v2.7 `\L\` → `#` |
| `hl7v2-rs` (`1.5.0`) | **Rejects all HL7 v2.7 `#` messages**; double-escapes `\H\`/`\X0D0A\` on `normalize`; `query::get` drops components past `.1`; `ack()` emits `ACK^ADT`; JSON sparse-index OOM bomb | Full v2.7 `#` + lossless raw-byte round-trips; full composite field queries; RFC/HL7-compliant `ACK^A01`; zero sparse-index allocations |
| `esequiel378/hl7` (`v0.1.0`) | **5 verified runtime panics** (incl. `index out of range [-1]`); UTF-8 BOM & MLLP shift all MSH fields off-by-1; single-component structs dropped; repeating `OBX` overwritten; 10 MiB OBX cliff | Clean BOM/MLLP stripping; exact 3-byte segment matching (Kani `proof_segment_id_no_prefix_collision`); zero-copy repeating segments & 11 MiB+ OBX in `0.51 ms` |
| `@redoxengine/redox-hl7-v2` (`v1.0.1` / `v2.0.2`) | **11 uncaught `TypeError`s** incl. `Object.prototype` lookup (`constructor`/`__proto__`); `\E\F\` corrupted to `\E\|`; **all Z-segments & out-of-order `NK1` silently deleted** | Zero schema/prototype lookup traps; exact single-pass escape decoding (Lean 4 `unescape_escape_id` & `unescape_no_desync_after_literal_esc`); preserves every Z-segment and segment order |

---

## Architecture Overview

```text
Raw HL7 bytes / MmapArchive / MLLP TCP stream
        │
        ├──► parse_header() ──► SIMD scan_64_struct_only (MSH line only, 25 ns, 0 allocs) ──► HeaderRouter
        │
        ▼
Stage 1: 64B SIMD Structural Scanner (NEON vpaddq / AVX2 movemask / SSE2)
         + 128B Nibble-LUT Plain-Chunk Skipper (vqtbl1q_u8 / vpshufb, 0 false positives)
        │
        ▼
Stage 2: Reusable Flat u32 Tape (TapeWriter raw-pointer arena, 0.0 allocs/msg)
         • FieldSpan    (8B): start: u32 | len (30b) | FLAG_VERBATIM | FLAG_HAS_ESCAPE
         • SegmentEntry (20B): packed id_u32 | start | end | first_field | field_count
        │
        ├──► Lazy Zero-Copy Queries (FieldPath, Cow<&str>, lazy unescape + Win-1252 fallback)
        ├──► Direct Tape → FHIR R4/R5 JSON & Parallel Bulk NDJSON (no intermediate DOM)
        └──► Rayon Thread-Local Arenas → Contiguous Arrow StringArrays
                   ├──► Arrow PyCapsule (__arrow_c_schema__ / __arrow_c_array__ / __arrow_c_stream__)
                   │         └──► Zero-copy Polars / PyArrow / DuckDB
                   └──► Zstd Parquet (file_to_parquet / archive_to_parquet)
```

Read the full deep dive in [`docs/architecture.md`](docs/architecture.md).

---

## Installation

### Python (3.9+, `abi3`)

```bash
pip install hl7hippo

# Optional analytics integrations
pip install "hl7hippo[polars,arrow,duckdb]"
```

Building from source with `maturin`:

```bash
maturin develop --release
```

### Rust (Edition 2021, MSRV 1.89)

Add the umbrella crate (minimal `0.1.x`-compatible defaults: `mllp`, `fhir`, `arrow` — **zero** TLS, Postgres, or PQ crypto dependencies pulled in unless opted in):

```toml
[dependencies]
hl7hippo = "0.2"
```

Opt in strictly to the capabilities your deployment needs:

```toml
[dependencies]
# Pick only what you need (zero bloat for unused modules):
#   tls          -> sync PQ-TLS 1.3 (X25519MLKEM768) MLLPS & HTTPS
#   tls-async    -> async Tokio PQ-TLS 1.3 MLLPS
#   vault        -> PQ PII Vault (ML-KEM-1024 + ML-DSA-65) & Layer-7 PQ Envelopes
#   vault-arrow  -> split-sink tokenized Arrow batches
#   lakehouse    -> Apache Iceberg v2, Delta Lake, JSON & NDJSON sinks
#   postgres     -> pure-Rust PostgreSQL vault & COPY sink
#   postgres-tls -> PQ-TLS 1.3 PostgreSQL vault & COPY sink
#   full         -> all of the above
hl7hippo = { version = "0.2", features = ["tls-async", "vault"] }
```

For regulated environments requiring compiler-enforced **zero `unsafe`** (`#![forbid(unsafe_code)]` across `hl7hippo`, `hl7hippo-core`, `hl7hippo-mllp`, `hl7hippo-fhir`, `hl7hippo-arrow`, and `hl7hippo-vault`) using our formally verified **64-bit SWAR** engine (**1,786 MiB/s 1-core / 10,517 MiB/s 16-core** on `small_adt`, **4,397 MiB/s 1-core / 13,902 MiB/s 16-core** on `large_oru`, **66 ns** `parse_header`, **0.0 allocs/msg** — still **20×–66× faster** than every peer Rust parser):

```toml
[dependencies]
hl7hippo = { version = "0.2", features = ["pure-safe"] }
```

Or depend on individual subcrates (`hl7hippo-core` with **0 dependencies**, `hl7hippo-mllp`, `hl7hippo-fhir`, `hl7hippo-arrow`, `hl7hippo-vault`) with fine-grained feature flags.

---

## Python Quickstart

### 1. Single-Message Parsing, Path Queries, ACK & PHI Redaction

```python
import hl7hippo

raw = (
    "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r"
    "PID|1||MRN12345^^^METRO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR||19840719|F\r"
    "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654\r"
    "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r"
    "OBX|2|ST|NOTE^Clinical Note^L||Patient reports \\F\\mild\\F\\ pain \\.br\\Line 2\r"
)

msg = hl7hippo.parse(raw)  # lazy Rust-backed view (strict=True for strict HL7 validation)
print(msg.message_type, msg.trigger_event, msg.control_id)  # ADT A01 MSG00001
print(msg["PID.3(0).1"], msg["PID.3(1).1"])                 # MRN12345 SSN999
print(msg["PID.5.1"], msg["PID.5.2"])                       # DOE JANE
print(msg["OBX[0].5"])                                      # 168
print(msg["OBX[1].5"])                                      # Patient reports |mild| pain \nLine 2
print(msg.get("ZZZ.1"))                                     # None

# Generate an HL7 v2 ACK (AA, AE, AR, CA, CE, CR)
ack_bytes = msg.ack("AA", "Accepted")

# De-identify / redact specific fields OR apply full HIPAA 45 CFR § 164.514(b)(2) Safe Harbor
redacted_bytes = msg.redact([("PID", 5), ("PID", 7)], replacement="REDACTED")
safe_bytes, audit = hl7hippo.safe_harbor_with_audit(raw, reference_year=2026)
```

### 2. Streaming MLLP Framing & Sub-100ns Header Routing

```python
import hl7hippo

# MSH-only header inspection (never parses PID/OBX/attachments)
hdr = hl7hippo.parse_header(raw)
print(hdr.sending_app, hdr.message_type, hdr.trigger_event, hdr.control_id)

# Declarative MSH header router
router = hl7hippo.HeaderRouter(default_destination="dead-letter")
router.add_rule("adt-ingest", message_type="ADT", sending_app="HIS_APP")
router.add_rule("lab-results", message_type="ORU", trigger_event="R01")
print(router.route(raw))  # "adt-ingest"

# Streaming MLLP framing & TCP chunk decoding
wire = hl7hippo.mllp_frame(raw)
decoder = hl7hippo.MllpDecoder()
for i in range(0, len(wire), 16):
    for frame in decoder.feed(wire[i : i + 16]):
        print("Decoded frame:", hl7hippo.parse_header(frame).control_id)
```

### 3. Bidirectional HL7 v2 ↔ FHIR R4 / R5 & Zero-DOM Validation

```python
import hl7hippo

# HL7 v2 -> FHIR R4 (4.0.1) or R5 (5.0.0) transaction Bundle JSON
fhir_r4 = hl7hippo.to_fhir_json(raw, version="R4")
fhir_r5 = hl7hippo.to_fhir_json(raw, version="R5")

# Validate FHIR R4 or R5 JSON (zero-DOM Rust streaming validator)
report = hl7hippo.validate_fhir(fhir_r4, version="R4")
assert report["valid"], report["issues"]

# Reverse: FHIR R4/R5 JSON resource or Bundle -> HL7 v2.5.1 ER7 bytes
hl7_roundtrip = hl7hippo.fhir_to_hl7(fhir_r4)

# Parallel Bulk FHIR NDJSON export across a multi-message buffer (GIL released)
with open("benchmarks/data/batch_100k.hl7", "rb") as f:
    ndjson_bytes = hl7hippo.batch_to_fhir_ndjson(f.read(), version="R4")
```

### 4. 100k Batch Extraction → Zero-Copy Polars, DuckDB, PyArrow & Zstd Parquet

```python
import duckdb
import polars as pl
import pyarrow as pa
import hl7hippo

paths = ["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "PV1.19", "OBX[0].5"]
cols = ["msg_type", "control_id", "mrn", "last_name", "visit_id", "obx_val"]

with open("benchmarks/data/batch_100k.hl7", "rb") as f:
    raw_batch = f.read()

# Parallel SIMD extraction into a zero-copy ArrowBatch (GIL released)
batch = hl7hippo.extract_arrow(raw_batch, paths=paths, columns=cols)

# Zero-copy Polars DataFrame via __arrow_c_stream__
df = pl.DataFrame(batch)
print(df.head())

# Zero-copy PyArrow Table + DuckDB SQL
tbl = pa.table(batch)
summary = duckdb.sql(
    "SELECT msg_type, COUNT(*) AS n FROM tbl GROUP BY msg_type ORDER BY n DESC"
).fetchall()

# End-to-end Rust mmap -> SIMD -> Arrow -> Zstd Parquet (no Python buffer copy)
row_count = hl7hippo.file_to_parquet(
    "benchmarks/data/batch_100k.hl7",
    "clinical_extract.parquet",
    paths=paths,
    columns=cols,
)
```

---

## Rust Quickstart

### 1. Zero-Allocation Reusable Tape & Compiled `FieldPath`

```rust
use hl7hippo::{AckCode, FieldPath, Parser, generate_ack};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01|MSG00001|P|2.5.1\r",
        "PID|1||MRN12345^^^METRO^MR||DOE^JANE||19840719|F\r",
        "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r",
    )
    .as_bytes();

    // Reuse a single Parser across millions of messages -> 0.0 heap allocations/msg
    let mut parser = Parser::new();
    let mrn_path = FieldPath::parse("PID.3.1")?;
    let obx_path = FieldPath::parse("OBX[0].5")?;

    let msg = parser.parse(raw)?;
    println!("MRN: {:?}", msg.query_path(&mrn_path));
    println!("OBX-5: {:?}", msg.query_path(&obx_path));

    let ack = generate_ack(&msg, AckCode::AA, Some("Accepted"));
    assert!(!ack.is_empty());
    Ok(())
}
```

### 2. Sub-50ns Header Routing & Async Tokio MLLP Server

```rust
use hl7hippo::mllp::{HeaderRouter, RouteRule, async_io};
use hl7hippo::{AckCode, Parser, generate_ack};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut router = HeaderRouter::new().with_default("default-queue");
    router
        .add_rule(RouteRule::new("adt-queue").message_type("ADT"))
        .add_rule(RouteRule::new("rad-results").message_type("ORU").sending_app("PACS_RIS"));

    async_io::serve_async("127.0.0.1:2575", move |payload| {
        let _dest = router.route(payload).ok().flatten();
        let mut parser = Parser::new();
        let msg = parser.parse(payload).ok()?;
        Some(generate_ack(&msg, AckCode::AA, Some("OK")))
    })
    .await
}
```

### 3. Direct Tape → FHIR R4/R5, Validation & `MmapArchive` → Zstd Parquet

```rust
use hl7hippo::arrow::{ColumnSpec, archive_to_parquet};
use hl7hippo::fhir::{
    FhirVersion, fhir_json_to_hl7_v2, to_fhir_bundle_json, validate_fhir_json,
};
use hl7hippo::{ParseMode, Parser};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = b"MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260301101500||ORU^R01|ORU999|P|2.5.1\r\
                PID|1||MRN42^^^HOSP^MR||SMITH^ALICE||19900512|F\r\
                OBR|1|PL100|FL200|24323-8^CMP^LN|||20260301100000||||||||||||||||||F\r\
                OBX|1|NM|2345-7^Glucose^LN||95|mg/dL|70-99|N|||F\r";

    let mut parser = Parser::new();
    let msg = parser.parse(raw)?;

    // Direct streaming HL7 v2 -> FHIR R4 / R5 Bundle JSON
    let fhir_json = to_fhir_bundle_json(&msg, FhirVersion::R4);
    let report = validate_fhir_json(fhir_json.as_bytes(), FhirVersion::R4);
    assert!(report.valid);

    // Reverse FHIR -> HL7 v2.5.1 ER7
    let v2_bytes = fhir_json_to_hl7_v2(fhir_json.as_bytes())?;
    assert!(v2_bytes.starts_with(b"MSH|"));

    // End-to-end memory-mapped archive -> Rayon SIMD -> Arrow -> Zstd Parquet
    let specs = vec![
        ColumnSpec::named("msg_type", "MSH.9.1")?,
        ColumnSpec::named("control_id", "MSH.10")?,
        ColumnSpec::named("mrn", "PID.3.1")?,
        ColumnSpec::named("last_name", "PID.5.1")?,
    ];
    let rows = archive_to_parquet(
        "benchmarks/data/batch_100k.hl7",
        "out.parquet",
        &specs,
        ParseMode::Lenient,
    )?;
    println!("Wrote {rows} rows to Parquet");
    Ok(())
}
```

---

## Post-Quantum TLS 1.3, mTLS & End-to-End PQ Envelopes (`v0.2.0`)

Designed for the most stringent healthcare environments (CNSA 2.0, HIPAA, HITRUST, zero-trust hospital interconnects), `hl7hippo` provides provably enforced post-quantum security across **transport**, **message envelopes**, and **vault storage** with zero `unsafe` code:

- **Compile-Time TLS 1.3 Only (`hl7hippo-mllp`)**: Powered by `rustls` + `aws-lc-rs` with TLS 1.2 compiled out completely. Supports three formally verified `SecurityProfile` policies:
  - `Cnsa2Strict`: TLS 1.3 only, NIST FIPS 203 **`X25519MLKEM768`** PQ hybrid key exchange only, **`TLS13_AES_256_GCM_SHA384`** only, mandatory mTLS.
  - `PostQuantumStrict` (default): TLS 1.3 only, **`X25519MLKEM768`** only, 256-bit AEAD suites only, mandatory mTLS.
  - `PostQuantumHybrid`: TLS 1.3 only, prefers `X25519MLKEM768` with classical `X25519`/`secp384r1` fallback for legacy hospital gateways (Cloverleaf, Rhapsody, Mirth/NextGen).
- **Fail-Closed Post-Handshake Attestation & Pinning**: Every sync/async MLLPS (`MllpTlsClient`, `serve_sync_tls_connection`, `async_tls`), HTTPS HL7/FHIR (`HttpsClient`, `serve_sync_https_connection`), and PostgreSQL (`PostgresVault::connect_tls`, `write_postgres_tls`) connection runs the formally verified `validate_handshake` gate and optional SHA-256 certificate pinning before transmitting a single byte of PHI.
- **Layer-7 End-to-End Post-Quantum Envelopes (`PqEnvelope` + `ReplayWindow`)**: Encrypt-then-Sign HL7/FHIR payloads using hybrid **FIPS 203 ML-KEM-1024 + X25519** + **AES-256-GCM-SIV** (directional `(tenant, sender, recipient, seq)` AAD) + **FIPS 204 ML-DSA-65 + Ed25519** signatures and a 64-message sliding anti-replay window across TLS termination boundaries, interface engines, and queues.
- **Post-Quantum PII Vault & Multi-Format Sinks (`hl7hippo-vault` + `hl7hippo-arrow`)**: Vault-based tokenization (random HIPAA § 164.514(c) tokens, ML-KEM-1024 + X25519 KEK wrapping, HMAC-SHA3-256 blind indexing, ML-DSA-65 + Ed25519 audit receipts) with native **Apache Iceberg v2**, **Delta Lake**, **JSON/NDJSON**, **Parquet**, and **PQ-TLS PostgreSQL** destinations.

Read the full cryptographic architecture and opt-in feature reference in [`docs/post-quantum-security.md`](docs/post-quantum-security.md).

---

## Correctness & Standards Verification

Speed means nothing without clinical accuracy. `hl7hippo` is verified by **61+ Rust tests** (0 warnings), **103 Python integration, differential, Safe Harbor, PQ vault & bug-immunity tests**, and a **3-layer formal verification suite** (**63 machine-checked proofs**) enforced on every commit:

- **Formal Verification Trifecta ([`formal/README.md`](formal/README.md) + [`docs/bug-immunity.md`](docs/bug-immunity.md) + [`docs/safe-harbor.md`](docs/safe-harbor.md) + [`.github/workflows/formal.yml`](.github/workflows/formal.yml))**:
  - **AWS Kani** ([`kani_proofs.rs`](crates/hl7hippo-core/src/kani_proofs.rs), [`hl7hippo-mllp`](crates/hl7hippo-mllp/src/lib.rs), [`hl7hippo-vault`](crates/hl7hippo-vault/src/lib.rs)): **22 bounded model-checking proofs** directly on compiled Rust MIR verifying zero UB/panics and structural bounds across the SIMD tape, delimiters, escape/unescape, HIPAA Safe Harbor, PQ-TLS 1.3 no-downgrade/CNSA 2.0 policy (`proof_tls_policy_no_downgrade_and_pq_enforced`), MLLP bounded framing (`proof_mllp_decoder_bounded_no_overflow`), vault tenant/AAD isolation, anti-reflection envelope AAD (`proof_pq_envelope_aad_direction_isolation`), and anti-replay window immunity (`proof_replay_window_no_duplicate_or_zero`).
  - **Lean 4** ([`formal/lean/`](formal/lean/)): **36 flagship machine-checked theorems with 0 `sorry`** and zero Mathlib dependencies — covering SIMD NEON/LUT/tape soundness, escape round-trip, typed HL7, HIPAA Safe Harbor (`SafeHarbor.lean`), Post-Quantum Vault isolation & lossless round-trip (`VaultTokenization.lean`), and **11 PQ-TLS 1.3 / CNSA 2.0 / anti-reflection / anti-replay theorems** (`PqTlsPolicy.lean`).
  - **CBMC** ([`verify_ffi_contracts.c`](formal/cbmc/verify_ffi_contracts.c)): **5 bounded model-checking proofs** on [`hl7hippo.h`](crates/hl7hippo-ffi/include/hl7hippo.h) verifying exact `#[repr(C)]` struct sizes/offsets, null-pointer safety, buffer sizing contracts, zero 64-bit overflow up to the 1 GiB HL7 limit, and C99 ASCII printable/distinct delimiter contracts.
- **Peer Bug-Immunity Regression Suites (`crates/hl7hippo-core/tests/peer_bug_immunity.rs` & `tests/test_peer_bug_immunity.py`)**: Executable Rust and Python regression suites reproducing every crash, DoS, silent corruption, and hospital-feed edge case catalogued in [`docs/bug-immunity.md`](docs/bug-immunity.md).

- **Zero-Allocation Proof (`crates/hl7hippo-core/tests/zero_alloc.rs`)**: Uses a global counting allocator to assert strictly **0 heap allocations** in steady-state `Parser::parse`, `query_path`, and `parse_header`.
- **Adversarial Fuzz & SIMD Boundary Suite (`crates/hl7hippo-core/tests/adversarial_fuzz.rs` + `fuzz/`)**: Exercises >10,000 hostile, truncated, non-UTF-8, escape-heavy, and SIMD-boundary-aligned inputs on every `cargo test` run, plus a `cargo-fuzz` libFuzzer target covering `Parser`, `parse_header`, `split_messages`, `hl7hippo-fhir`, and `hl7hippo-ffi`.
- **100% Synthetic Data (Zero PHI)**: All test fixtures and benchmark corpora generated by `benchmarks/generate_corpus.py` are deterministic synthetic clinical messages containing zero real patient health information (PHI).
- **Fair Architectural Comparison**: Peer libraries such as `hl7-parser`, `hl7v2-parser`, `hl7kit`, `HAPI HL7v2`, `python-hl7`, and `hl7apy` eagerly materialize full DOM/AST object trees (and in `hl7apy`/`HAPI`, rich schema-typed trees), whereas `hl7hippo` emits a flat SIMD tape with lazy sub-element slicing and on-demand unescaping. Both raw parse and real-world 6-field clinical extraction workloads are reported side by side so trade-offs stay transparent.
- **Cross-Library Differential Parity (`tests/test_differential.py`)**: Verified identical field extraction against `python-hl7`, `hl7apy`, `hl7parser`, and `hl7conv2` across ADT, ORU, ORM, OMG, SIU, MDM, custom delimiters, escapes, repetitions, Z-segments, and trailing pipes.
- **Official `fhir.resources` (8.4.0) Pydantic Validation**: **11/11 FHIR R4B** Bundles and **11/11 FHIR R5 (5.0.0)** Bundles generated from all 5 clinical message families (`ADT`, `ORU`, `ORM`/`OMG`, `SIU`, `MDM`) pass strict `model_validate_json(...)` validation, with proper transaction requests (`{"method":"PUT","url":"<ResourceType>/<id>"}`) and cross-version R4↔R5 schema checks (`Encounter.class`/`period`/`actualPeriod`, `ServiceRequest.code` `CodeableConcept` vs `CodeableReference`, `DocumentReference.context` object vs array). All **5,000/5,000** benchmark FHIR R4 bundles validate cleanly under `validate_fhir`.

---

## Reproducing Benchmarks & Tests

```bash
# 1. Run full Rust test suite (all crates + zero-allocation verification)
cargo test --workspace

# 2. Build & install release Python wheel, then run all 98 Python + differential + Safe Harbor + bug-immunity tests
maturin develop --release
.venv/bin/pytest -v tests/

# 3. Run the complete 5-language benchmark suite (Rust, Python, Go, Java HAPI, Node.js)
.venv/bin/python benchmarks/run_all.py
# Consolidated output is written to benchmarks/results/summary.json
```

---

## Built by Data Hippo

`hl7hippo` is developed and maintained by [Data Hippo](https://datahippo.ai/), a radiology analytics, demand forecasting, and operational intelligence platform that runs inside the customer's own cloud:

- [Clinical & Cloud Integrations](https://datahippo.ai/docs/integrations/): HL7 v2, FHIR R4, DICOM, QGenda, and 835/837 pipelines into Snowflake, Databricks, and Power BI
- [Radiology Demand Forecasting](https://datahippo.ai/docs/radiology-forecasting/): imaging volume and staffing forecasts across modalities and sites
- [Radiology Revenue Recovery](https://datahippo.ai/docs/radiology-revenue-recovery/): study-level RIS/PACS reconciliation against 835/837 claims
- [Anonymized 90-Day Case Studies](https://datahippo.ai/docs/case-studies/) and [Pricing](https://datahippo.ai/pricing/)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
