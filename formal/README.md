# Formal Verification Suite for `hl7hippo`

`hl7hippo-core` (0 external dependencies) and `hl7hippo-ffi` (0 third-party dependencies) are verified across **three complementary formal verification layers**, all continuously enforced in [`.github/workflows/formal.yml`](../.github/workflows/formal.yml):

## 1. AWS Kani — Bounded Model Checking on Production Rust Code
Location: [`crates/hl7hippo-core/src/kani_proofs.rs`](../crates/hl7hippo-core/src/kani_proofs.rs)

Exhaustively verifies (via SAT/SMT symbolic execution over `kani::any()`) directly on the compiled Rust MIR:
- `proof_field_span_bitpacking_bijective`: Lossless 32-bit `len_and_flags` bit-packing across the entire `u32` domain.
- `proof_delimiters_detect_sound`: Zero panics / OOB reads and exact `MSH-1`/`MSH-2` postconditions.
- `proof_decode_bytes_cp1252_sound`: Pure-Rust Windows-1252 / UTF-8 decoder always produces valid UTF-8.
- `proof_byte_search_matches_spec`: Zero-dep SIMD/SWAR `find_byte`, `find_byte2`, `rfind_byte2` match `Iterator::position`/`rposition`.
- `proof_tape_indexer_memory_safe_and_bounded`: `index_into_tape` and `TapeWriter` raw-pointer arena writes have zero UB, zero panics, and all `SegmentEntry`/`FieldSpan` bounds hold universally.
- `proof_parse_header_bounded`, `proof_field_path_parse_safe`, `proof_escape_unescape_roundtrip`, `proof_split_messages_in_bounds`.

```bash
cargo kani -p hl7hippo-core
```

## 2. Lean 4 — Unbounded Mathematical & Bitvector Proofs (Zero `sorry`)
Location: [`formal/lean/`](lean/)

Machine-checked by the Lean 4 kernel (`v4.16.0`, zero Mathlib dependencies, zero `sorry`):
- [`Hl7Hippo/SimdBitmask.lean`](lean/Hl7Hippo/SimdBitmask.lean):
  - `neon_movemask_byte_exact` (`bv_decide`): Exactness of the 3-stage ARM64 NEON `vpaddq_u8` movemask reduction.
  - `nibble_lut_exact` (`bv_decide`): Zero false positives & zero false negatives of the 4-bit `vqtbl1q_u8`/`vpshufb` nibble LUT across all $2^{40}$ byte quintuples.
  - `field_span_packing_exact` (`bv_decide`): Bijectivity of 32-bit `FieldSpan` flag packing.
  - `escape_span_mask_exact` (`bv_decide`): Exactness of the 64-bit `((1 << bit) - 1) & (!0 << cursor)` escape range mask.
- [`Hl7Hippo/TapeSoundness.lean`](lean/Hl7Hippo/TapeSoundness.lean):
  - `indexTape_sound`: Unbounded inductive proof (for all $N \in \mathbb{N}$) of termination, totality, and strict slice/field bounds.
- [`Hl7Hippo/EscapeRoundTrip.lean`](lean/Hl7Hippo/EscapeRoundTrip.lean):
  - `unescape_escape_id`: Unbounded structural induction proof that `unescape d (escape d s) = s` for every finite byte list `s`.

```bash
cd formal/lean && lake build
```

## 3. CBMC — C99 FFI ABI & Buffer-Contract Verification
Location: [`formal/cbmc/verify_ffi_contracts.c`](cbmc/verify_ffi_contracts.c)

Verifies [`crates/hl7hippo-ffi/include/hl7hippo.h`](../crates/hl7hippo-ffi/include/hl7hippo.h) with `--bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --memory-leak-check`:
- Exact `#[repr(C)]` struct sizes & field offsets (`Hl7FlatTapeHeader` 24 B, `Hl7FlatSegment` 24 B, `Hl7FlatField` 12 B, `Hl7Span` 8 B).
- Null-pointer safety, buffer overflow prevention, and exact required-size return contracts (`copy_bytes_to_out`, `hl7_parse_to_flat_tape_u32`).
- Zero 64-bit integer overflow in flat-tape byte/word sizing up to the 1 GiB HL7 limit.
- Disjointness of all `HL7_FIELD_*` bitflags.

```bash
cbmc --bounds-check --pointer-check --signed-overflow-check \
     --unsigned-overflow-check --memory-leak-check \
     -Icrates/hl7hippo-ffi/include formal/cbmc/verify_ffi_contracts.c
```
