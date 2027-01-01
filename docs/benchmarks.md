# `hl7hippo` Cross-Language Benchmark Report

This report records the complete, verified measurements from [`benchmarks/results/summary.json`](../benchmarks/results/summary.json) across **Rust, Python, Go, Java (HAPI HL7v2), and Node.js**.

---

## Environment & Hardware

| Property | Value |
|---|---|
| CPU | Apple M4 Max (16 cores, `arm64`) |
| Memory | 128 GiB RAM |
| OS | macOS 27.0.1 (`macOS-27.0.1-arm64-arm-64bit`) |
| Active SIMD Backend | `aarch64-neon-64B` (default) & `pure-safe-swar-64B` (`--features pure-safe`, `#![forbid(unsafe_code)]`) |
| Rust | `rustc 1.100.1` (`--release`, `lto = "fat"`, `codegen-units = 1`) |
| Python | `3.12.15` (`hl7hippo 0.1.0` release wheel, peak RSS `1,476.14 MiB`) |
| Go | `go1.27.5` (`github.com/esequiel378/hl7 v0.2.0`) |
| Java | `17.0.21.1` (HAPI HL7v2 `2.3`, `NoValidation`, JIT warmed, `-Xmx4g`) |
| Node.js | `v24.22.0` (`@redoxengine/redox-hl7-v2@1.0.1`, V8 JIT warmed) |

### Deterministic Corpus (`benchmarks/generate_corpus.py`, seed `42`)

| File | Messages | Disk Size | Description |
|---|---:|---:|---|
| `small_adt.hl7` | 10,000 | 4.42 MiB (`4,638,999 B`) | `ADT^A01`/`A08` (`MSH`, `EVN`, `PID`, `PV1`, `AL1`, `DG1`) |
| `medium_oru.hl7` | 5,000 | 6.66 MiB (`6,984,349 B`) | `ORU^R01` (`MSH`, `PID`, `PV1`, `ORC`, `OBR`, 13 `OBX` incl. escapes) |
| `large_oru.hl7` | 200 | 21.15 MiB (`22,174,219 B`) | Radiology `ORU^R01` (110 `TX` `OBX` + ~64 KiB base64 PDF in `OBX-5`) |
| `batch_100k.hl7` | 100,000 | 66.11 MiB (`69,316,999 B`) | Mixed clinical stream (40% `ADT`, 30% `ORU`, 10% `ORM`, 10% `SIU`, 10% `MDM`) |
| `fhir_r4_bundles.ndjson` | 5,000 | 10.16 MiB (`10,658,580 B`) | FHIR R4 transaction Bundles (`Patient` + `Encounter` + 5 `Observation`s) |

### Methodology Notes
- Every benchmark performs warmup iterations before timing and reports the best wall-clock iteration (`Instant::now` / `perf_counter` / `time.Now` / `System.nanoTime` / `performance.now`).
- Cross-language checksum parity was verified across all parsers (`medium_oru_extract` byte checksum = `200,750` across Rust, Go, Java, and Node.js; `fhir_r4` = `5,000/5,000` valid bundles).
- Exact heap allocations per message in Rust are measured via a `#[global_allocator]` counting wrapper over `std::alloc::System`.
- `fhirbolt` is benchmarked in an isolated crate (`benchmarks/rust-fhirbolt/`) because `fhirbolt-serde` enables `serde_json/arbitrary_precision` + `preserve_order`, which would otherwise alter `serde_json` feature unification for `hl7hippo`.
- For very slow pure-Python libraries (`hl7parser`, `hl7apy`, `fhir.resources`), representative prefix slices are timed and exact throughput/latency rates are reported alongside the sample size.

---

## 1. Full Parse — `small_adt_parse` (10,000 msgs, 4,619,000 payload bytes)

| Library | Language | Seconds | MiB/s | msgs/s | µs/msg | Allocs/msg | Note |
|---|---|---:|---:|---:|---:|---:|---|
| `hl7hippo (16-core SIMD)` | Rust | 0.000122 | 36,094.31 | 81,939,004.6 | 0.012 | — | Rayon + reusable tape |
| `hl7hippo (16-core pure-safe)` | Rust (`0 unsafe`) | 0.000419 | 10,517.34 | 23,875,807.6 | 0.042 | — | `#![forbid(unsafe_code)]` 64B SWAR |
| `hl7hippo (batch parallel)` | Python/Rust | 0.000499 | 8,824.02 | 20,031,730.6 | 0.050 | — | 16-core SIMD |
| `hl7hippo (1-core tape)` | Rust | 0.000922 | 4,780.27 | 10,851,871.9 | 0.092 | 0.0 | zero-alloc SIMD |
| `hl7hippo (1-core pure-safe)` | Rust (`0 unsafe`) | 0.002467 | 1,785.94 | 4,054,328.0 | 0.247 | 0.0 | `#![forbid(unsafe_code)]` 64B SWAR |
| `hl7hippo (single-msg)` | Python/Rust | 0.002856 | 1,542.51 | 3,501,707.0 | 0.286 | — | 1-core lazy |
| `hl7kit` | Rust | 0.074467 | 59.15 | 134,288.4 | 7.447 | 502.0 | 1-core |
| `hl7-parser` | Rust | 0.078699 | 55.97 | 127,066.0 | 7.870 | 299.0 | 1-core |
| `hl7v2-parser` | Rust | 0.085081 | 51.77 | 117,535.1 | 8.508 | 350.0 | 1-core |
| `hl7conv2` | Python/Rust | 0.237737 | 18.53 | 42,063.3 | 23.774 | — | — |
| `esequiel378/hl7` | Go | 0.315120 | 13.98 | 31,734.0 | 31.512 | — | checksum=60000 |
| `@redoxengine/redox-hl7-v2` | Node.js | 0.385116 | 11.44 | 25,966.2 | 38.512 | — | checksum=10000 |
| `HAPI HL7v2` | Java | 0.487128 | 9.04 | 20,528.5 | 48.713 | — | JIT warmed |
| `python-hl7` | Python | 1.425040 | 3.09 | 7,017.3 | 142.504 | — | — |
| `hl7parser` | Python | 0.304565 | 2.89 | 6,566.7 | 152.283 | — | sample=2000 |
| `hl7apy` | Python | 1.799218 | 0.12 | 277.9 | 3,598.437 | — | sample=500 |

---

## 2. Full Parse — `medium_oru_parse` (5,000 msgs, 6,974,350 payload bytes)

| Library | Language | Seconds | MiB/s | msgs/s | µs/msg | Allocs/msg | Note |
|---|---|---:|---:|---:|---:|---:|---|
| `hl7hippo (16-core SIMD)` | Rust | 0.000287 | 23,171.73 | 17,419,053.7 | 0.057 | — | Rayon + reusable tape |
| `hl7hippo (batch parallel)` | Python/Rust | 0.000635 | 10,476.49 | 7,875,567.1 | 0.127 | — | 16-core SIMD |
| `hl7hippo (16-core pure-safe)` | Rust (`0 unsafe`) | 0.001278 | 5,204.09 | 3,912,109.0 | 0.256 | — | `#![forbid(unsafe_code)]` 64B SWAR |
| `hl7hippo (1-core tape)` | Rust | 0.001372 | 4,846.82 | 3,643,539.4 | 0.274 | 0.0 | zero-alloc SIMD |
| `hl7hippo (single-msg)` | Python/Rust | 0.003273 | 2,032.34 | 1,527,786.8 | 0.655 | — | 1-core lazy |
| `hl7hippo (1-core pure-safe)` | Rust (`0 unsafe`) | 0.004652 | 1,429.92 | 1,074,922.1 | 0.930 | 0.0 | `#![forbid(unsafe_code)]` 64B SWAR |
| `hl7kit` | Rust | 0.114001 | 58.34 | 43,859.5 | 22.800 | 1,491.0 | 1-core |
| `hl7-parser` | Rust | 0.117526 | 56.59 | 42,543.8 | 23.505 | 864.0 | 1-core |
| `hl7v2-parser` | Rust | 0.124351 | 53.49 | 40,208.7 | 24.870 | 1,023.0 | 1-core |
| `esequiel378/hl7` | Go | 0.215104 | 30.92 | 23,244.5 | 43.021 | — | checksum=90000 |
| `hl7conv2` | Python/Rust | 0.295490 | 22.51 | 16,921.0 | 59.098 | — | — |
| `@redoxengine/redox-hl7-v2` | Node.js | 0.549690 | 12.10 | 9,096.0 | 109.938 | — | checksum=5000 |
| `HAPI HL7v2` | Java | 0.578316 | 11.50 | 8,645.8 | 115.663 | — | JIT warmed |
| `hl7parser` | Python | 0.620107 | 4.29 | 3,225.2 | 310.054 | — | sample=2000 |
| `python-hl7` | Python | 2.054221 | 3.24 | 2,434.0 | 410.844 | — | — |
| `hl7apy` | Python | 2.821040 | 0.12 | 88.6 | 11,284.160 | — | sample=250 |

---

## 3. Full Parse — `large_oru_parse` (200 msgs, 22,173,820 payload bytes)

| Library | Language | Seconds | MiB/s | msgs/s | µs/msg | Allocs/msg | Note |
|---|---|---:|---:|---:|---:|---:|---|
| `hl7hippo (16-core SIMD)` | Rust | 0.000201 | 105,447.78 | 997,302.3 | 1.003 | — | Rayon + reusable tape |
| `hl7hippo (1-core tape)` | Rust | 0.001135 | 18,634.80 | 176,243.9 | 5.674 | 0.0 | zero-alloc SIMD |
| `hl7hippo (16-core pure-safe)` | Rust (`0 unsafe`) | 0.001521 | 13,901.57 | 131,478.0 | 7.606 | — | `#![forbid(unsafe_code)]` 64B SWAR |
| `hl7hippo (batch parallel)` | Python/Rust | 0.001690 | 12,514.63 | 118,360.7 | 8.449 | — | 16-core SIMD |
| `hl7hippo (single-msg)` | Python/Rust | 0.001819 | 11,627.00 | 109,965.6 | 9.094 | — | 1-core lazy |
| `hl7hippo (1-core pure-safe)` | Rust (`0 unsafe`) | 0.004810 | 4,396.57 | 41,581.8 | 24.049 | 0.0 | `#![forbid(unsafe_code)]` 64B SWAR |
| `esequiel378/hl7` | Go | 0.028417 | 744.16 | 7,038.1 | 142.083 | — | checksum=23200 |
| `hl7kit` | Rust | 0.063551 | 332.75 | 3,147.1 | 317.756 | 9,581.0 | 1-core |
| `hl7-parser` | Rust | 0.069679 | 303.48 | 2,870.3 | 348.396 | 5,505.0 | 1-core |
| `hl7v2-parser` | Rust | 0.078887 | 268.06 | 2,535.3 | 394.435 | 6,550.5 | 1-core |
| `hl7conv2` | Python/Rust | 0.121050 | 174.69 | 1,652.2 | 605.252 | — | — |
| `@redoxengine/redox-hl7-v2` | Node.js | 0.124703 | 169.58 | 1,603.8 | 623.516 | — | checksum=200 |
| `hl7parser` | Python | 0.083991 | 62.50 | 595.3 | 1,679.825 | — | sample=50 |
| `HAPI HL7v2` | Java | 0.435209 | 48.59 | 459.5 | 2,176.043 | — | JIT warmed |
| `python-hl7` | Python | 0.591509 | 35.75 | 338.1 | 2,957.544 | — | — |
| `hl7apy` | Python | 1.200738 | 1.74 | 16.7 | 60,036.904 | — | sample=20 |

---

## 4. Field Extraction (`medium_oru_extract`) & Header Routing (`parse_header`)

| Workload | Library | Language | Seconds | MiB/s | msgs/s | µs/msg | Allocs/msg |
|---|---|---|---:|---:|---:|---:|---:|
| `small_adt_header_route` | `hl7hippo (parse_header, SIMD)` | Rust | 0.000245 | 17,952.20 | 40,753,948.0 | 0.025 | 0.0 |
| `small_adt_header_route` | `hl7hippo (parse_header, pure-safe)` | Rust (`0 unsafe`) | 0.000670 | 6,570.98 | 14,917,024.1 | 0.067 | 0.0 |
| `medium_oru_header_route` | `hl7hippo (parse_header, SIMD)` | Rust | 0.000128 | 52,030.43 | 39,113,225.0 | 0.026 | 0.0 |
| `medium_oru_header_route` | `hl7hippo (parse_header, pure-safe)` | Rust (`0 unsafe`) | 0.000330 | 20,183.34 | 15,172,572.8 | 0.066 | 0.0 |
| `medium_oru_extract` | `hl7hippo (Arrow batch)` | Python/Rust | 0.000739 | 8,998.83 | 6,764,755.0 | 0.148 | — |
| `medium_oru_extract` | `hl7hippo (1-core compiled path, SIMD)` | Rust | 0.001533 | 4,338.01 | 3,261,046.8 | 0.307 | 0.0 |
| `medium_oru_extract` | `hl7hippo (1-core compiled path, pure-safe)` | Rust (`0 unsafe`) | 0.005224 | 1,273.26 | 957,159.3 | 1.045 | 0.0 |
| `medium_oru_extract` | `hl7hippo (single-msg)` | Python/Rust | 0.006398 | 1,039.65 | 781,545.1 | 1.280 | — |
| `medium_oru_extract` | `hl7kit` | Rust | 0.120620 | 55.14 | 41,452.5 | 24.124 | — |
| `medium_oru_extract` | `hl7-parser` | Rust | 0.122473 | 54.31 | 40,825.3 | 24.495 | — |
| `medium_oru_extract` | `esequiel378/hl7` | Go | 0.219329 | 30.33 | 22,796.8 | 43.866 | — |
| `medium_oru_extract` | `@redoxengine/redox-hl7-v2` | Node.js | 0.579318 | 11.48 | 8,630.8 | 115.864 | — |
| `medium_oru_extract` | `HAPI HL7v2` | Java | 0.777887 | 8.55 | 6,427.7 | 155.577 | — |
| `medium_oru_extract` | `python-hl7` | Python | 2.154524 | 3.09 | 2,320.7 | 430.905 | — |

---

## 5. 100,000-Message Mixed ETL (`batch_100k.hl7`, 69,316,999 bytes)

| Workload | Library | Language | Seconds | MiB/s | msgs/s | µs/msg | Note |
|---|---|---|---:|---:|---:|---:|---|
| `batch_100k_arrow` | `hl7hippo (16-core Arrow, SIMD)` | Rust | 0.002135 | 30,963.52 | 46,839,307.0 | 0.021 | mmap → Arrow RecordBatch |
| `batch_100k_arrow` | `hl7hippo (16-core Arrow, pure-safe)` | Rust (`0 unsafe`) | 0.007147 | 9,249.18 | 13,991,477.5 | 0.071 | `#![forbid(unsafe_code)]` → Arrow |
| `batch_100k_polars` | `hl7hippo -> Polars (Arrow)` | Python/Rust | 0.008130 | 8,131.35 | 12,300,501.4 | 0.081 | 16-core zero-copy |
| `batch_100k_safe_harbor` | `hl7hippo (16-core HIPAA Safe Harbor)` | Rust (`0 unsafe`) | 0.017665 | 3,742.16 | 5,660,858.0 | 0.177 | 45 CFR § 164.514(b)(2) |
| `batch_100k_safe_harbor` | `hl7hippo (1-core HIPAA Safe Harbor)` | Rust (`0 unsafe`) | 0.032063 | 2,061.76 | 3,118,880.0 | 0.321 | 0.0 allocs/msg |
| `batch_100k_safe_harbor` | `hl7hippo (batch_safe_harbor)` | Python/Rust | 0.023106 | 2,860.96 | 4,327,841.0 | 0.231 | 16-core GIL released |
| `batch_100k_parquet` | `hl7hippo (16-core Parquet, SIMD)` | Rust | 0.021570 | 3,064.71 | 4,636,059.6 | 0.216 | mmap → Arrow → Zstd Parquet |
| `batch_100k_parquet` | `hl7hippo (16-core Parquet, pure-safe)` | Rust (`0 unsafe`) | 0.036274 | 1,822.41 | 2,756,811.3 | 0.363 | `#![forbid(unsafe_code)]` → Zstd Parquet |
| `batch_100k_parquet` | `hl7hippo (mmap -> Parquet)` | Python/Rust | 0.029165 | 2,266.64 | 3,428,806.6 | 0.292 | Zstd Parquet |
| `batch_100k_fhir_ndjson` | `hl7hippo (v2 -> FHIR R4 NDJSON)` | Python/Rust | 0.070121 | 942.73 | 1,426,098.7 | 0.701 | 16-core |

---

## 6. FHIR R4 Conversion, Typed Parsing & Validation

| Workload | Library | Language | Messages | Seconds | MiB/s | msgs/s | µs/msg | Note |
|---|---|---|---:|---:|---:|---:|---:|---|
| `v2_to_fhir_r4` | `hl7hippo (16-core Bulk NDJSON)` | Rust | 5,000 | 0.003364 | 1,977.02 | 1,486,197.2 | 0.673 | Rayon parallel |
| `v2_to_fhir_r4` | `hl7hippo (1-core direct JSON)` | Rust | 5,000 | 0.030062 | 221.25 | 166,320.2 | 6.013 | reusable buffer |
| `fhir_r4_parse` | `hl7hippo (typed FHIR parse)` | Rust | 5,000 | 0.038076 | 266.84 | 131,316.7 | 7.615 | 1-core |
| `fhir_r4_parse` | `fhirbolt (r4)` | Rust | 5,000 | 0.166914 | 60.87 | 29,955.5 | 33.383 | 1-core (isolated crate) |
| `fhir_r4_validate` | `hl7hippo (validate_fhir)` | Rust | 5,000 | 0.021284 | 477.36 | 234,919.6 | 4.257 | 1-core R4 rules |
| `fhir_r4_validate` | `hl7hippo (validate_fhir)` | Python/Rust | 5,000 | 0.029242 | 347.45 | 170,986.7 | 5.848 | — |
| `fhir_r4_validate` | `fhir.resources (Pydantic)` | Python | 500 | 0.222235 | 4.52 | 2,249.9 | 444.471 | sample=500 |

---

## Reproduction

```bash
# Regenerate corpus and execute Rust, Python, Go, Java (HAPI), and Node.js suites
.venv/bin/python benchmarks/run_all.py

# Benchmark compiler-enforced pure-safe (#![forbid(unsafe_code)], 64-bit SWAR) mode
(cd benchmarks/rust && cargo run --release --features hl7hippo/pure-safe)
```

Output files:
- `benchmarks/results/rust.json`
- `benchmarks/results/python.json`
- `benchmarks/results/go.json`
- `benchmarks/results/java.json`
- `benchmarks/results/node.json`
- `benchmarks/results/summary.json`
