/-!
# Unbounded HL7 v2 Flat-Tape Indexer Soundness Proof

Proves termination, totality, and exact slice-bounds invariants over arbitrary
unbounded finite byte lists `input : List UInt8` (all `N ∈ ℕ`).
-/

namespace Hl7Hippo.Tape

structure FieldSpan where
  start : Nat
  stop : Nat
  deriving Repr, DecidableEq

structure SegmentEntry where
  start : Nat
  stop : Nat
  firstField : Nat
  fieldCount : Nat
  deriving Repr, DecidableEq

structure Tape where
  segments : List SegmentEntry
  fields : List FieldSpan
  deriving Repr

/-- Valid structural invariant for an HL7 tape over an input of length `n`. -/
def TapeValid (n : Nat) (t : Tape) : Prop :=
  (∀ f ∈ t.fields, f.start ≤ f.stop ∧ f.stop ≤ n) ∧
  (∀ s ∈ t.segments,
    s.start ≤ s.stop ∧
    s.stop ≤ n ∧
    s.fieldCount ≥ 1 ∧
    s.firstField + s.fieldCount ≤ t.fields.length)

/-- Helper: appending a valid field preserves validity for all existing segments. -/
theorem push_field_preserves_valid {n : Nat} {t : Tape} {f : FieldSpan}
    (ht : TapeValid n t) (hf : f.start ≤ f.stop ∧ f.stop ≤ n) :
    TapeValid n { segments := t.segments, fields := t.fields ++ [f] } := by
  rcases ht with ⟨hfields, hsegs⟩
  constructor
  · intro x hx
    rw [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | rfl
    · exact hfields x hx
    · exact hf
  · intro s hs
    rcases hsegs s hs with ⟨h1, h2, h3, h4⟩
    refine ⟨h1, h2, h3, ?_⟩
    rw [List.length_append, List.length_singleton]
    omega

/-- Helper: closing a segment whose fields occupy `[firstField, fields.length)` preserves `TapeValid`. -/
theorem push_segment_preserves_valid {n : Nat} {t : Tape} {s : SegmentEntry}
    (ht : TapeValid n t)
    (hs : s.start ≤ s.stop ∧ s.stop ≤ n ∧ s.fieldCount ≥ 1 ∧ s.firstField + s.fieldCount ≤ t.fields.length) :
    TapeValid n { segments := t.segments ++ [s], fields := t.fields } := by
  rcases ht with ⟨hfields, hsegs⟩
  constructor
  · exact hfields
  · intro x hx
    rw [List.mem_append, List.mem_singleton] at hx
    rcases hx with hx | rfl
    · exact hsegs x hx
    · exact hs

/-- Functional scanner state matching Stage-1 `index_into_tape` in `tape.rs`. -/
def scanLoop (fieldSep : UInt8) (n : Nat) :
    List UInt8 → Nat → Bool → Nat → Nat → Nat → Tape → Tape
  | [], pos, inSeg, segStart, segFirst, fieldStart, acc =>
      if inSeg then
        let f : FieldSpan := { start := fieldStart, stop := pos }
        let fields' := acc.fields ++ [f]
        let s : SegmentEntry := {
          start := segStart,
          stop := pos,
          firstField := segFirst,
          fieldCount := fields'.length - segFirst
        }
        { segments := acc.segments ++ [s], fields := fields' }
      else
        acc
  | b :: rest, pos, inSeg, segStart, segFirst, fieldStart, acc =>
      if b == 0x0D || b == 0x0A then
        if inSeg then
          let f : FieldSpan := { start := fieldStart, stop := pos }
          let fields' := acc.fields ++ [f]
          let s : SegmentEntry := {
            start := segStart,
            stop := pos,
            firstField := segFirst,
            fieldCount := fields'.length - segFirst
          }
          scanLoop fieldSep n rest (pos + 1) false (pos + 1) fields'.length (pos + 1)
            { segments := acc.segments ++ [s], fields := fields' }
        else
          scanLoop fieldSep n rest (pos + 1) false (pos + 1) acc.fields.length (pos + 1) acc
      else if !inSeg then
        if b == fieldSep then
          let f : FieldSpan := { start := pos, stop := pos }
          let fields' := acc.fields ++ [f]
          scanLoop fieldSep n rest (pos + 1) true pos acc.fields.length (pos + 1)
            { segments := acc.segments, fields := fields' }
        else
          scanLoop fieldSep n rest (pos + 1) true pos acc.fields.length pos acc
      else if b == fieldSep then
        let f : FieldSpan := { start := fieldStart, stop := pos }
        let fields' := acc.fields ++ [f]
        scanLoop fieldSep n rest (pos + 1) true segStart segFirst (pos + 1)
          { segments := acc.segments, fields := fields' }
      else
        scanLoop fieldSep n rest (pos + 1) true segStart segFirst fieldStart acc

/-- Inductive invariant proving `scanLoop` preserves `TapeValid` for EVERY finite byte list. -/
theorem scanLoop_valid (fieldSep : UInt8) (n : Nat) :
    ∀ (rem : List UInt8) (pos : Nat) (inSeg : Bool)
      (segStart segFirst fieldStart : Nat) (acc : Tape),
      pos + rem.length = n →
      TapeValid n acc →
      (inSeg = true → segStart ≤ pos ∧ fieldStart ≤ pos ∧ segFirst ≤ acc.fields.length) →
      TapeValid n (scanLoop fieldSep n rem pos inSeg segStart segFirst fieldStart acc)
  | [], pos, inSeg, segStart, segFirst, fieldStart, acc, hlen, hacc, hinv => by
      simp only [scanLoop]
      cases inSeg
      · exact hacc
      · rcases hinv rfl with ⟨hss, hfs, hsf⟩
        have hpos : pos ≤ n := by simp at hlen; omega
        have h1 : TapeValid n { segments := acc.segments, fields := acc.fields ++ [{ start := fieldStart, stop := pos }] } :=
          push_field_preserves_valid hacc ⟨hfs, hpos⟩
        apply push_segment_preserves_valid h1
        simp only [List.length_append, List.length_singleton]
        omega
  | b :: rest, pos, inSeg, segStart, segFirst, fieldStart, acc, hlen, hacc, hinv => by
      simp only [scanLoop]
      have hpos_le : pos ≤ n := by simp at hlen; omega
      have hpos1_le : pos + 1 ≤ n := by simp at hlen; omega
      have hlen' : pos + 1 + rest.length = n := by simp at hlen; omega
      split
      · -- Segment terminator (\r or \n)
        cases inSeg
        · exact scanLoop_valid fieldSep n rest (pos + 1) false (pos + 1) acc.fields.length (pos + 1) acc
            hlen' hacc (by intro h; contradiction)
        · rcases hinv rfl with ⟨hss, hfs, hsf⟩
          have h1 := push_field_preserves_valid hacc (f := { start := fieldStart, stop := pos }) ⟨hfs, hpos_le⟩
          have h2 : TapeValid n {
            segments := acc.segments ++ [{
              start := segStart,
              stop := pos,
              firstField := segFirst,
              fieldCount := (acc.fields ++ [{ start := fieldStart, stop := pos }]).length - segFirst
            }],
            fields := acc.fields ++ [{ start := fieldStart, stop := pos }]
          } := by
            apply push_segment_preserves_valid h1
            simp only [List.length_append, List.length_singleton]
            omega
          exact scanLoop_valid fieldSep n rest (pos + 1) false (pos + 1)
            (acc.fields ++ [{ start := fieldStart, stop := pos }]).length (pos + 1) _
            hlen' h2 (by intro h; contradiction)
      · -- Non-terminator byte
        cases inSeg
        · simp only [Bool.not_false, ↓reduceIte]
          split
          · have h1 := push_field_preserves_valid hacc (f := { start := pos, stop := pos }) ⟨Nat.le_refl _, hpos_le⟩
            apply scanLoop_valid fieldSep n rest (pos + 1) true pos acc.fields.length (pos + 1) _ hlen' h1
            intro _
            simp only [List.length_append, List.length_singleton]
            omega
          · apply scanLoop_valid fieldSep n rest (pos + 1) true pos acc.fields.length pos acc hlen' hacc
            intro _
            omega
        · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rcases hinv rfl with ⟨hss, hfs, hsf⟩
          split
          · have h1 := push_field_preserves_valid hacc (f := { start := fieldStart, stop := pos }) ⟨hfs, hpos_le⟩
            apply scanLoop_valid fieldSep n rest (pos + 1) true segStart segFirst (pos + 1) _ hlen' h1
            intro _
            simp only [List.length_append, List.length_singleton]
            omega
          · apply scanLoop_valid fieldSep n rest (pos + 1) true segStart segFirst fieldStart acc hlen' hacc
            intro _
            omega

/-- Top-level total tape indexer over arbitrary `input : List UInt8`. -/
def indexTape (fieldSep : UInt8) (input : List UInt8) : Tape :=
  scanLoop fieldSep input.length input 0 false 0 0 0 { segments := [], fields := [] }

/--
**Theorem 5 (Unbounded Tape Soundness)**:
For EVERY finite byte list `input : List UInt8` of arbitrary length `N ∈ ℕ` and
EVERY dynamic field separator `fieldSep`, `indexTape` terminates and produces a
tape whose segments and field spans are strictly within `[0, input.length]` with
valid field index ranges.
-/
theorem indexTape_sound (fieldSep : UInt8) (input : List UInt8) :
    TapeValid input.length (indexTape fieldSep input) := by
  apply scanLoop_valid fieldSep input.length input 0 false 0 0 0 { segments := [], fields := [] }
  · simp
  · constructor <;> simp
  · intro h; contradiction

end Hl7Hippo.Tape
