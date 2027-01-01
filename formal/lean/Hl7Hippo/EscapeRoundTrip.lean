/-!
# Unbounded HL7 v2 Escape / Unescape Round-Trip Proof

Proves by structural induction over arbitrary finite byte lists `s : List UInt8`
that `unescape d (escape d s) = s` for every valid HL7 delimiter configuration `d`.
-/

namespace Hl7Hippo.Escape

structure Delimiters where
  field : UInt8
  comp : UInt8
  rep : UInt8
  esc : UInt8
  sub : UInt8
  deriving Repr, DecidableEq

/-- Standard well-formedness: all 5 HL7 encoding characters are pairwise distinct. -/
def Delimiters.Distinct (d : Delimiters) : Prop :=
  d.field ≠ d.comp ∧ d.field ≠ d.rep ∧ d.field ≠ d.esc ∧ d.field ≠ d.sub ∧
  d.comp ≠ d.rep ∧ d.comp ≠ d.esc ∧ d.comp ≠ d.sub ∧
  d.rep ≠ d.esc ∧ d.rep ≠ d.sub ∧
  d.esc ≠ d.sub

/-- HL7 v2 core delimiter escaping (`\F\`, `\S\`, `\R\`, `\E\`, `\T\`). -/
def escape (d : Delimiters) : List UInt8 → List UInt8
  | [] => []
  | b :: rest =>
      if b = d.field then [d.esc, 0x46, d.esc] ++ escape d rest
      else if b = d.comp then [d.esc, 0x53, d.esc] ++ escape d rest
      else if b = d.rep then [d.esc, 0x52, d.esc] ++ escape d rest
      else if b = d.esc then [d.esc, 0x45, d.esc] ++ escape d rest
      else if b = d.sub then [d.esc, 0x54, d.esc] ++ escape d rest
      else b :: escape d rest

/-- HL7 v2 core delimiter unescaping matching `crates/hl7hippo-core/src/escape.rs`. -/
def unescape (d : Delimiters) : List UInt8 → List UInt8
  | [] => []
  | b :: rest =>
      if b = d.esc then
        match rest with
        | 0x46 :: e2 :: tail =>
            if e2 = d.esc then d.field :: unescape d tail
            else b :: unescape d rest
        | 0x53 :: e2 :: tail =>
            if e2 = d.esc then d.comp :: unescape d tail
            else b :: unescape d rest
        | 0x52 :: e2 :: tail =>
            if e2 = d.esc then d.rep :: unescape d tail
            else b :: unescape d rest
        | 0x45 :: e2 :: tail =>
            if e2 = d.esc then d.esc :: unescape d tail
            else b :: unescape d rest
        | 0x54 :: e2 :: tail =>
            if e2 = d.esc then d.sub :: unescape d tail
            else b :: unescape d rest
        | _ => b :: unescape d rest
      else
        b :: unescape d rest

/--
**Theorem 6 (Escape / Unescape Lossless Round-Trip)**:
For EVERY valid distinct HL7 delimiter set `d` and EVERY arbitrary finite byte
list `s : List UInt8` of any length, escaping and then unescaping recovers `s`
byte-for-byte identically.
-/
theorem unescape_escape_id (d : Delimiters) (s : List UInt8) :
    unescape d (escape d s) = s := by
  induction s with
  | nil => rfl
  | cons b rest ih =>
      simp only [escape]
      by_cases hF : b = d.field
      · subst hF; simp [unescape, ih]
      · simp only [if_neg hF]
        by_cases hS : b = d.comp
        · subst hS; simp [unescape, ih]
        · simp only [if_neg hS]
          by_cases hR : b = d.rep
          · subst hR; simp [unescape, ih]
          · simp only [if_neg hR]
            by_cases hE : b = d.esc
            · subst hE; simp [unescape, ih]
            · simp only [if_neg hE]
              by_cases hT : b = d.sub
              · subst hT; simp [unescape, ih]
              · simp [if_neg hT, unescape, hE, ih]

end Hl7Hippo.Escape
