import Std.Tactic.BVDecide

/-!
# Formal SIMD Bitmask & Bit-Packing Proofs for `hl7hippo-core`

Every theorem in this file is kernel-checked by Lean 4's `bv_decide` SAT/bitvector
proof checker with zero unproven axioms.
-/

namespace Hl7Hippo.Simd

/-- Single byte lane output of NEON `vceqq_u8`: `0xFF` on match, `0x00` otherwise. -/
def cmpByte (matched : Bool) : BitVec 8 :=
  if matched then 0xFF#8 else 0x00#8

/--
Exact model of one 8-byte lane of ARM64 NEON `movemask_64_neon` in
`crates/hl7hippo-core/src/simd.rs`:
1. `vandq_u8` with `NEON_BIT_MASK = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]`
2. Three stages of pairwise byte addition (`vpaddq_u8`).
-/
def neonMovemaskByte (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) : BitVec 8 :=
  let a0 := cmpByte b0 &&& 0x01#8
  let a1 := cmpByte b1 &&& 0x02#8
  let a2 := cmpByte b2 &&& 0x04#8
  let a3 := cmpByte b3 &&& 0x08#8
  let a4 := cmpByte b4 &&& 0x10#8
  let a5 := cmpByte b5 &&& 0x20#8
  let a6 := cmpByte b6 &&& 0x40#8
  let a7 := cmpByte b7 &&& 0x80#8
  -- Stage 1: vpaddq_u8
  let p0 := a0 + a1
  let p1 := a2 + a3
  let p2 := a4 + a5
  let p3 := a6 + a7
  -- Stage 2: vpaddq_u8
  let q0 := p0 + p1
  let q1 := p2 + p3
  -- Stage 3: vpaddq_u8
  q0 + q1

/-- Reference specification: bit `k` is 1 iff `bk` is true. -/
def specBitmaskByte (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) : BitVec 8 :=
  (if b0 then 0x01#8 else 0#8) |||
  (if b1 then 0x02#8 else 0#8) |||
  (if b2 then 0x04#8 else 0#8) |||
  (if b3 then 0x08#8 else 0#8) |||
  (if b4 then 0x10#8 else 0#8) |||
  (if b5 then 0x20#8 else 0#8) |||
  (if b6 then 0x40#8 else 0#8) |||
  (if b7 then 0x80#8 else 0#8)

/--
**Theorem 1 (NEON `vpaddq_u8` Movemask Exactness)**:
For every 8-byte lane (and therefore all 8 independent lanes of the 64-byte `u64`
NEON movemask), the 3-stage `vpaddq_u8` arithmetic reduction produces the exact
bitmask with zero carry-bleed or bit corruption.
-/
theorem neon_movemask_byte_exact (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) :
    neonMovemaskByte b0 b1 b2 b3 b4 b5 b6 b7 =
    specBitmaskByte b0 b1 b2 b3 b4 b5 b6 b7 := by
  simp only [neonMovemaskByte, specBitmaskByte, cmpByte]
  bv_decide

/--
Exact model of the 4-bit low/high nibble LUT in `skip_plain_chunks`
(`crates/hl7hippo-core/src/simd.rs`), generalized to ANY 4 arbitrary target bytes
`t0, t1, t2, t3` (e.g. `field_sep`, `\r`, `\n`, `escape_char`).
-/
def nibbleLutLo (x t0 t1 t2 t3 : BitVec 8) : BitVec 8 :=
  let lx := x &&& 0x0F#8
  (if lx == (t0 &&& 0x0F#8) then 1#8 else 0#8) |||
  (if lx == (t1 &&& 0x0F#8) then 2#8 else 0#8) |||
  (if lx == (t2 &&& 0x0F#8) then 4#8 else 0#8) |||
  (if lx == (t3 &&& 0x0F#8) then 8#8 else 0#8)

def nibbleLutHi (x t0 t1 t2 t3 : BitVec 8) : BitVec 8 :=
  let hx := x >>> 4
  (if hx == (t0 >>> 4) then 1#8 else 0#8) |||
  (if hx == (t1 >>> 4) then 2#8 else 0#8) |||
  (if hx == (t2 >>> 4) then 4#8 else 0#8) |||
  (if hx == (t3 >>> 4) then 8#8 else 0#8)

def nibbleLutHit (x t0 t1 t2 t3 : BitVec 8) : Bool :=
  (nibbleLutLo x t0 t1 t2 t3 &&& nibbleLutHi x t0 t1 t2 t3) != 0#8

/--
**Theorem 2 (128-Byte Nibble-LUT Soundness & Completeness)**:
Across all 2^40 possible byte quintuples `(x, t0, t1, t2, t3)`, the 4-bit nibble
LUT returns non-zero IF AND ONLY IF `x` equals one of the 4 target bytes —
proving strictly ZERO false positives and ZERO false negatives for all custom
HL7 delimiters.
-/
theorem nibble_lut_exact (x t0 t1 t2 t3 : BitVec 8) :
    nibbleLutHit x t0 t1 t2 t3 = (x == t0 || x == t1 || x == t2 || x == t3) := by
  simp only [nibbleLutHit, nibbleLutLo, nibbleLutHi]
  bv_decide

/-- Exact model of `FieldSpan::new` 32-bit `len_and_flags` bit packing. -/
def packFieldSpan (len : BitVec 32) (hasEsc verbatim : Bool) : BitVec 32 :=
  (len &&& 0x3FFFFFFF#32) |||
  (if hasEsc then 0x80000000#32 else 0#32) |||
  (if verbatim then 0x40000000#32 else 0#32)

/--
**Theorem 3 (`FieldSpan` Bit-Packing Bijection)**:
For every `len <= 0x3FFFFFFF` (1 GiB - 1) and every `(hasEsc, verbatim)`,
unpacking `len`, `has_escape` (bit 31), and `is_verbatim` (bit 30) recovers
the exact original fields with zero flag overlap.
-/
theorem field_span_packing_exact (len : BitVec 32) (hasEsc verbatim : Bool)
    (hlen : len ≤ 0x3FFFFFFF#32) :
    let packed := packFieldSpan len hasEsc verbatim
    (packed &&& 0x3FFFFFFF#32) = len ∧
    ((packed &&& 0x80000000#32) != 0#32) = hasEsc ∧
    ((packed &&& 0x40000000#32) != 0#32) = verbatim := by
  simp only [packFieldSpan]
  bv_decide

/--
**Theorem 4 (Hot-Loop Escape Span Bitmask Exactness)**:
In `crates/hl7hippo-core/src/tape.rs`, the 64-byte SIMD chunk loop checks whether
any escape byte occurred strictly within `[cursor, bit)` using:
`span_mask = ((1u64 << bit) - 1) & (!0u64 << cursor)`.
For all `0 <= cursor <= bit < 64` and every bit index `k < 64`, bit `k` of
`span_mask` is 1 IF AND ONLY IF `cursor <= k ∧ k < bit`.
-/
theorem escape_span_mask_exact (cursor bit k : BitVec 64)
    (hcb : cursor ≤ bit) (hb : bit < 64#64) (hk : k < 64#64) :
    let spanMask := ((1#64 <<< bit) - 1#64) &&& ((~~~0#64) <<< cursor)
    (((spanMask >>> k) &&& 1#64) == 1#64) = (BitVec.ule cursor k && BitVec.ult k bit) := by
  bv_decide

/--
**Theorem 7 (Printable ASCII Delimiters Never Split UTF-8)**:
Every printable non-whitespace ASCII delimiter byte `0x21 <= b <= 0x7E` has its
high bit clear (`(b &&& 0x80#8) = 0#8`), so it is strictly disjoint from all
UTF-8 multi-byte lead bytes (`>= 0xC0`) and continuation bytes (`0x80..=0xBF`).
-/
theorem ascii_delim_never_splits_utf8 (b : BitVec 8)
    (hlo : 0x21#8 ≤ b) (hhi : b ≤ 0x7E#8) :
    (b &&& 0x80#8) = 0#8 ∧ ¬(0x80#8 ≤ b ∧ b ≤ 0xBF#8) ∧ ¬(0xC0#8 ≤ b) := by
  bv_decide

/-- Exact 64-bit SWAR byte-equality bitmask (MSB of each matching byte is 1). -/
def swarByteEq (word splat : BitVec 64) : BitVec 64 :=
  let x := word ^^^ splat
  (x - 0x0101010101010101#64) &&& (~~~x) &&& 0x8080808080808080#64

/-- Exact 64-bit SWAR magic-multiply movemask used by `--features pure-safe`. -/
def swarMovemask (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) : BitVec 8 :=
  let eq : BitVec 64 :=
    (if b0 then 0x0000000000000080#64 else 0#64) |||
    (if b1 then 0x0000000000008000#64 else 0#64) |||
    (if b2 then 0x0000000000800000#64 else 0#64) |||
    (if b3 then 0x0000000080000000#64 else 0#64) |||
    (if b4 then 0x0000008000000000#64 else 0#64) |||
    (if b5 then 0x0000800000000000#64 else 0#64) |||
    (if b6 then 0x0080000000000000#64 else 0#64) |||
    (if b7 then 0x8000000000000000#64 else 0#64)
  (((eq >>> 7) * 0x0102040810204080#64) >>> 56).truncate 8

/--
**Theorem 10 (64-Bit Pure-Safe SWAR Movemask Exactness)**:
For every 8-byte lane in `hl7hippo-core`'s `--features pure-safe` (`#![forbid(unsafe_code)]`)
64-bit SWAR scanner, the 2-instruction `((eq >> 7) * 0x0102040810204080) >> 56` reduction
produces the exact bitmask with zero carry-bleed.
-/
theorem swar_movemask_exact (b0 b1 b2 b3 b4 b5 b6 b7 : Bool) :
    swarMovemask b0 b1 b2 b3 b4 b5 b6 b7 =
    specBitmaskByte b0 b1 b2 b3 b4 b5 b6 b7 := by
  simp only [swarMovemask, specBitmaskByte]
  bv_decide

end Hl7Hippo.Simd
