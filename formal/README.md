# Formal Verification Suite for `hl7hippo`

`hl7hippo-core` (0 external dependencies), `hl7hippo-mllp`, `hl7hippo-vault`, and `hl7hippo-ffi` (0 third-party dependencies) are verified across **three complementary formal verification layers** — **22 AWS Kani harnesses**, **36 flagship Lean 4 theorems (0 `sorry`)**, and **5 CBMC C99 FFI verification checks** (**63 total proofs**) — all continuously enforced in [`.github/workflows/formal.yml`](../.github/workflows/formal.yml).

For the full mapping between these formal proofs and empirical security, crash, and silent-corruption bugs found across 10 peer HL7 v2 libraries (plus 8 edge cases caught and fixed in `hl7hippo` itself), see [`docs/bug-immunity.md`](../docs/bug-immunity.md). For HIPAA 45 CFR § 164.514(b)(2) Safe Harbor de-identification see [`docs/safe-harbor.md`](../docs/safe-harbor.md), and for Post-Quantum TLS 1.3 / CNSA 2.0 / PQ Vault security see [`docs/post-quantum-security.md`](../docs/post-quantum-security.md).

---

## 1. AWS Kani — Bounded Model Checking on Production Rust Code (22 Proofs)
Locations: [`crates/hl7hippo-core/src/kani_proofs.rs`](../crates/hl7hippo-core/src/kani_proofs.rs), [`crates/hl7hippo-mllp/src/lib.rs`](../crates/hl7hippo-mllp/src/lib.rs), [`crates/hl7hippo-vault/src/lib.rs`](../crates/hl7hippo-vault/src/lib.rs)

Exhaustively verifies (via SAT/SMT symbolic execution over `kani::any()`) directly on the compiled Rust MIR:
1. `proof_field_span_bitpacking_bijective`: Lossless 32-bit `len_and_flags` bit-packing across the entire `u32` domain.
2. `proof_delimiters_detect_sound`: Zero panics / OOB reads and exact `MSH-1`/`MSH-2` postconditions.
3. `proof_decode_bytes_cp1252_sound`: Pure-Rust Windows-1252 / UTF-8 decoder never panics and always produces valid UTF-8.
4. `proof_byte_search_matches_spec`: Zero-dep SIMD/SWAR `find_byte`, `find_byte2`, `rfind_byte2` match `Iterator::position`/`rposition`.
5. `proof_tape_indexer_memory_safe_and_bounded`: `index_into_tape` and `TapeWriter` raw-pointer arena writes have zero UB, zero panics, and all `SegmentEntry`/`FieldSpan` bounds hold universally.
6. `proof_parse_header_bounded`: `parse_header` never panics and every returned header field slice lies strictly within `input`.
7. `proof_field_path_parse_safe`: `FieldPath::parse` never panics (including on integer overflow) and rejects 0-based component/subcomponent indices.
8. `proof_escape_unescape_roundtrip`: `escape` followed by `unescape` is the exact identity on arbitrary ASCII strings.
9. `proof_split_messages_in_bounds`: `split_messages` never panics and every emitted message slice is non-empty and in-bounds.
10. `proof_delimiters_ascii_and_strict_distinct`: `Delimiters::detect` always yields printable non-whitespace ASCII (`0x21..=0x7E`), rejects non-ASCII/NUL/control bytes, and in `ParseMode::Strict` enforces pairwise distinct non-alphanumeric delimiters.
11. `proof_unescape_utf8_safe_and_bounded_sp`: `escape::unescape` never panics on UTF-8 char boundaries (even with arbitrary/non-ASCII `Delimiters`), never desynchronizes on odd literal backslashes before `\F\`, and strictly bounds output expansion against `\.spN\` memory-amplification DoS.
12. `proof_escape_preserves_non_ascii`: `escape::escape` never corrupts multi-byte UTF-8 characters even when a delimiter byte is `0`.
13. `proof_segment_id_no_prefix_collision`: 4-byte segment IDs such as `MSHX` never collide with 3-byte `MSH` in segment lookups or `MSH-1`/`MSH-2` verbatim field handling.
14. `proof_safe_harbor_zip3_restricted_exact`: `is_restricted_hipaa_zip3` matches the exact 17 federal restricted low-population 3-digit ZIP codes under 45 CFR § 164.514(b)(2)(i)(B) and `generalize_hl7_zip3` never emits a restricted ZIP3 as `Zip3Result::Safe`.
15. `proof_safe_harbor_date_year_only_and_age89`: `generalize_hl7_date` never leaks month/day/time/timezone bytes (non-interference on trailing bytes) and always suppresses birth dates where age > 89 (`reference_year - birth_year > 89`).
16. `proof_safe_harbor_classify_total_and_clinical_safe`: `classify_hipaa_field` is total (zero panics on any segment ID/field index), always preserves clinical non-PHI fields (`MSH-1/2/9/11/12`, `PID-8`, `OBX-2/3/6/7/8`, `DG1-3`), and always redacts direct PHI (`PID-5/19`, `NK1-2`, `GT1-12`).
17. `proof_tls_policy_no_downgrade_and_pq_enforced` (`hl7hippo-mllp`): Exhaustively verifies across all `(SecurityProfile, ProtocolVersion, KxGroupKind, CipherSuiteKind, mTLS, pin)` states that `validate_handshake` never admits protocol downgrades, weak (<256-bit) ciphers, classical-only KX in strict/CNSA 2.0 modes, missing mTLS certificates, or unpinned certificates.
18. `proof_mllp_decoder_bounded_no_overflow` (`hl7hippo-mllp`): Proves `MllpStreamDecoder::push` never exceeds `max_frame_bytes` or overflows `usize`.
19. `proof_vault_domain_encoding_injective` (`hl7hippo-vault`): Proves length-prefixed `(tenant, scope, value)` domain encoding has zero boundary or prefix collisions.
20. `proof_vault_aad_tenant_version_isolation` (`hl7hippo-vault`): Proves vault AEAD associated data strictly isolates distinct tenants and key versions.
21. `proof_pq_envelope_aad_direction_isolation` (`hl7hippo-vault`): Proves Layer-7 `PqEnvelope` directional AAD `(tenant, sender, recipient, content_type, seq_no)` prevents cross-tenant substitution and `A→B`/`B→A` reflection attacks.
22. `proof_replay_window_no_duplicate_or_zero` (`hl7hippo-vault`): Proves `ReplayWindow` always rejects `seq == 0`, rejects immediate and delayed replays, and preserves monotonic `highest_seq`.

```bash
cargo kani -p hl7hippo-core
cargo kani -p hl7hippo-mllp --no-default-features
cargo kani -p hl7hippo-vault --no-default-features
```

---

## 2. Lean 4 — Unbounded Mathematical, Typed-HL7, Safe Harbor & PQ Security Proofs (36 Flagship Theorems, Zero `sorry`)
Location: [`formal/lean/`](lean/)

Machine-checked by the Lean 4 kernel (`v4.16.0`, zero Mathlib dependencies, zero `sorry`):
- [`Hl7Hippo/SimdBitmask.lean`](lean/Hl7Hippo/SimdBitmask.lean) (6 `bv_decide` theorems):
  1. `neon_movemask_byte_exact`: Exactness of the 3-stage ARM64 NEON `vpaddq_u8` movemask reduction.
  2. `nibble_lut_exact`: Zero false positives & zero false negatives of the 4-bit `vqtbl1q_u8`/`vpshufb` nibble LUT across all $2^{40}$ byte quintuples.
  3. `field_span_packing_exact`: Bijectivity of 32-bit `FieldSpan` flag packing.
  4. `escape_span_mask_exact`: Exactness of the 64-bit `((1 << bit) - 1) & (!0 << cursor)` escape range mask.
  5. `ascii_delim_never_splits_utf8`: Every printable ASCII delimiter byte (`0x21#8 ≤ b ∧ b ≤ 0x7E#8`) has bit 7 cleared (`(b &&& 0x80#8) = 0#8`), proving strict disjointness from all UTF-8 multi-byte lead (`≥ 0xC0`) and continuation (`0x80..0xBF`) bytes.
  6. `swar_movemask_exact`: Exactness of the 2-instruction `((eq >> 7) * 0x0102040810204080) >> 56` 64-bit SWAR movemask used by `--features pure-safe` (`#![forbid(unsafe_code)]`) with zero carry-bleed.
- [`Hl7Hippo/TapeSoundness.lean`](lean/Hl7Hippo/TapeSoundness.lean) (2 theorems):
  6. `indexTape_sound`: Unbounded inductive proof (for all $N \in \mathbb{N}$) of termination, totality, and strict slice/field bounds.
  7. `v27_truncation_msh2_preserves_field_count`: HL7 v2.7+ 5-character `MSH-2` (`^~\&#`) preserves exact field indexing without shifting `MSH-3..MSH-12` by +1.
- [`Hl7Hippo/EscapeRoundTrip.lean`](lean/Hl7Hippo/EscapeRoundTrip.lean) (2 theorems):
  8. `unescape_escape_id`: Unbounded structural induction proof that `unescape d (escape d s) = s` for every finite byte list `s`.
  9. `unescape_no_desync_after_literal_esc`: Proves that an unrecognized literal escape character before a valid escape sequence (such as `\F\`) never desynchronizes parity (`unescape d (d.esc :: b :: d.esc :: 0x46 :: d.esc :: tail) = d.esc :: b :: d.field :: unescape d tail`).
- [`Hl7Hippo/TypedHl7.lean`](lean/Hl7Hippo/TypedHl7.lean) (`namespace Hl7Hippo.Typed`, 2 flagship theorems + delimiter validity proofs):
  10. `segmentKind_roundtrip_standard`: Every standard 3-byte HL7 v2 segment kind (`MSH`, `EVN`, `PID`, `PD1`, `NK1`, `PV1`, `PV2`, `ORC`, `OBR`, `OBX`, `NTE`, `AL1`, `DG1`, `IN1`, `IN2`, `GT1`, `MRG`, `TXA`, `SCH`) satisfies `SegmentKind.ofTag k.toTag = k`.
  11. `typedSegment_preserves_field_count`: Mapping any field-level transformation over a `TypedMessage` strictly preserves segment count, every segment's `SegmentKind`, and every segment's field count.
- [`Hl7Hippo/SafeHarbor.lean`](lean/Hl7Hippo/SafeHarbor.lean) (`namespace Hl7Hippo.SafeHarbor`, 6 flagship HIPAA 45 CFR § 164.514(b)(2) theorems):
  12. `safeHarbor_non_interference`: Any two clinically equivalent messages (`ClinicalEquiv refYear m1 m2`) with arbitrary, unconstrained direct PHI produce byte-for-byte identical `redactSafeHarbor` output (zero bits of direct PHI can leak).
  13. `safeHarbor_zero_direct_phi_leak`: Every field classified as `.redact` is unconditionally replaced with `marker` in the de-identified output.
  14. `safeHarbor_preserves_clinical_fields`: Every field classified as `.keep` (clinical labs, ICD-10 diagnoses, sex, structural headers) is byte-for-byte identical before and after `redactSafeHarbor`.
  15. `safeHarbor_idempotent`: `redactSafeHarbor marker refYear (redactSafeHarbor marker refYear msg) = redactSafeHarbor marker refYear msg`.
  16. `safeHarbor_date_length_le_4_and_age89`: Every generalized date has length `≤ 4` (month/day/time/tz never survive), and birth dates with `refYear > year + 89` are suppressed to `[]`.
  17. `safeHarbor_zip3_restricted_all_zeroed`: All 17 federal restricted low-population 3-digit ZIP prefixes (with arbitrary 5-digit or ZIP+4 suffixes) map to `"000"`, and every `safeHarborZip3` output has exact length `3`.
- [`Hl7Hippo/VaultTokenization.lean`](lean/Hl7Hippo/VaultTokenization.lean) (`namespace Hl7Hippo.VaultTokenization`, 7 flagship Post-Quantum PII Vault theorems):
  18. `domainEncode_injective`: Length-prefixed `(tenant, scope, value)` encoding is strictly injective.
  19. `tenant_isolation`: Distinct tenants (`t1 ≠ t2`) never collide in blind-index or AEAD associated-data inputs.
  20. `vault_write_before_publish`: Every token emitted into downstream analytics exists in the committed vault state under the caller's exact tenant.
  21. `vault_replay_idempotent`: Re-ingesting the same `(tenant, scope, identity)` reuses the exact same token with zero duplicate rows.
  22. `vault_non_interference_clinical`: Downstream tokenized records preserve clinical values verbatim and emit opaque tokens independent of raw PHI bytes (HIPAA 45 CFR § 164.514(c)).
  23. `vault_detokenize_roundtrip`: Authorized re-identification losslessly restores every original sensitive field.
  24. `vault_cross_tenant_detokenize_denied`: A token minted for `tenant1` can never be decrypted by `tenant2 ≠ tenant1`.
- [`Hl7Hippo/PqTlsPolicy.lean`](lean/Hl7Hippo/PqTlsPolicy.lean) (`namespace Hl7Hippo.PqTlsPolicy`, 11 flagship PQ-TLS 1.3, CNSA 2.0, anti-reflection & anti-replay theorems):
  25. `validateHandshake_requires_tls13`: Every security profile strictly rejects TLS 1.2 and legacy protocol downgrades.
  26. `validateHandshake_requires_256bit_aead`: Every accepted session enforces `≥ 128` quantum security bits (256-bit AEAD).
  27. `strict_pq_mandates_pq_kx_and_mtls`: `PostQuantumStrict` and `Cnsa2Strict` reject classical-only key exchange and unauthenticated peers.
  28. `cnsa2_strict_complete_compliance`: `Cnsa2Strict` admits ONLY TLS 1.3 + ML-KEM PQ KX + `TLS13_AES_256_GCM_SHA384` + verified mTLS peer cert.
  29. `pin_enforcement_sound`: Whenever SHA-256 certificate pins are configured, acceptance requires verified peer cert + exact pin match.
  30. `envelopeAad_injective`: Layer-7 `(tenant, sender, recipient, contentType, seqNo)` AAD is strictly injective.
  31. `envelopeAad_anti_reflection`: Swapping sender and recipient (`A→B` vs `B→A`, `A ≠ B`) always produces distinct AEAD AAD.
  32. `replay_zero_rejected`: Sequence number `0` is unconditionally rejected.
  33. `replay_highest_monotone`: `w.highest ≤ w'.highest` across all accepted sequences.
  34. `replay_no_duplicate_accept`: Any accepted sequence is immediately rejected on replay.
  35. `replay_prior_seen_rejected`: Every previously seen sequence remains rejected across subsequent window updates.

```bash
cd formal/lean && lake build
```

---

## 3. CBMC — C99 FFI ABI & Buffer-Contract Verification (5 Checks + ABI Assertions)
Location: [`formal/cbmc/verify_ffi_contracts.c`](cbmc/verify_ffi_contracts.c)

Verifies [`crates/hl7hippo-ffi/include/hl7hippo.h`](../crates/hl7hippo-ffi/include/hl7hippo.h) with `--bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --memory-leak-check`:
- Compile-time `_Static_assert` verification of exact `#[repr(C)]` struct sizes & field offsets (`Hl7FlatTapeHeader` 24 B, `Hl7FlatSegment` 24 B, `Hl7FlatField` 12 B, `Hl7Span` 8 B).
- `verify_copy_bytes_contract`: Null-pointer safety, buffer overflow prevention, and exact required-size return contract (`copy_bytes_to_out`).
- `verify_flat_tape_no_overflow_up_to_1gib`: Zero 64-bit integer overflow in flat-tape byte/word sizing up to the 1 GiB HL7 limit.
- `verify_flat_tape_writer_bounds`: Exact header/segment/field word bounds for `hl7_parse_to_flat_tape_u32`.
- `verify_field_flag_bitmask_disjoint`: Pairwise disjointness of all `HL7_FIELD_*` bitflags.
- `verify_delim_ascii_printable_and_distinct`: Verifies the C99 `Hl7FlatTapeHeader.delimiters` contract (`0x21..=0x7E` printable ASCII, `delim_len ∈ {5, 6}`, pairwise distinctness).

```bash
cbmc --bounds-check --pointer-check --signed-overflow-check \
     --unsigned-overflow-check --memory-leak-check \
     -Icrates/hl7hippo-ffi/include formal/cbmc/verify_ffi_contracts.c
```
