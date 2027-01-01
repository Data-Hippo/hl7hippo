/-!
# Unbounded HL7 v2 Escape / Unescape Round-Trip & Non-Desync Proofs

Proves by structural induction over arbitrary finite byte lists `s : List UInt8`
that `unescape d (escape d s) = s` for every valid HL7 delimiter configuration `d`,
and proves that an odd literal escape byte never desynchronizes a subsequent real
HL7 escape sequence such as `\F\`.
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

/--
Non-desyncing HL7 v2 core delimiter unescaping matching `crates/hl7hippo-core/src/escape.rs`:
unrecognized sequences emit only the single literal escape byte and advance by 1.
-/
def unescape (d : Delimiters) : List UInt8 → List UInt8
  | [] => []
  | b :: rest =>
      if b = d.esc then
        match rest with
        | c :: e2 :: tail =>
            if e2 = d.esc then
              if c = 0x46 then d.field :: unescape d tail
              else if c = 0x53 then d.comp :: unescape d tail
              else if c = 0x52 then d.rep :: unescape d tail
              else if c = 0x45 then d.esc :: unescape d tail
              else if c = 0x54 then d.sub :: unescape d tail
              else b :: unescape d (c :: e2 :: tail)
            else b :: unescape d (c :: e2 :: tail)
        | other => b :: unescape d other
      else
        b :: unescape d rest

private theorem unescape_nil (d : Delimiters) : unescape d [] = [] := rfl

private theorem unescape_cons (d : Delimiters) (b : UInt8) (rest : List UInt8) :
    unescape d (b :: rest) =
      if b = d.esc then
        match rest with
        | c :: e2 :: tail =>
            if e2 = d.esc then
              if c = 0x46 then d.field :: unescape d tail
              else if c = 0x53 then d.comp :: unescape d tail
              else if c = 0x52 then d.rep :: unescape d tail
              else if c = 0x45 then d.esc :: unescape d tail
              else if c = 0x54 then d.sub :: unescape d tail
              else b :: unescape d (c :: e2 :: tail)
            else b :: unescape d (c :: e2 :: tail)
        | other => b :: unescape d other
      else
        b :: unescape d rest := by
  cases rest with
  | nil => rfl
  | cons c rest' =>
      cases rest' with
      | nil => rfl
      | cons e2 tail => rfl

/--
**Theorem 6 (Escape / Unescape Lossless Round-Trip)**:
For EVERY valid distinct HL7 delimiter set `d` and EVERY arbitrary finite byte
list `s : List UInt8` of any length, escaping and then unescaping recovers `s`
byte-for-byte identically.
-/
theorem unescape_escape_id (d : Delimiters) (s : List UInt8) :
    unescape d (escape d s) = s := by
  have h53_46 : (0x53 : UInt8) ≠ 0x46 := by decide
  have h52_46 : (0x52 : UInt8) ≠ 0x46 := by decide
  have h52_53 : (0x52 : UInt8) ≠ 0x53 := by decide
  have h45_46 : (0x45 : UInt8) ≠ 0x46 := by decide
  have h45_53 : (0x45 : UInt8) ≠ 0x53 := by decide
  have h45_52 : (0x45 : UInt8) ≠ 0x52 := by decide
  have h54_46 : (0x54 : UInt8) ≠ 0x46 := by decide
  have h54_53 : (0x54 : UInt8) ≠ 0x53 := by decide
  have h54_52 : (0x54 : UInt8) ≠ 0x52 := by decide
  have h54_45 : (0x54 : UInt8) ≠ 0x45 := by decide
  induction s with
  | nil => simp only [escape, unescape_nil]
  | cons b rest ih =>
      simp only [escape]
      by_cases hF : b = d.field
      · subst hF
        simp only [↓reduceIte, List.cons_append, List.nil_append]
        rw [unescape_cons]
        simp only [↓reduceIte, ih]
      · simp only [if_neg hF]
        by_cases hS : b = d.comp
        · subst hS
          simp only [↓reduceIte, List.cons_append, List.nil_append]
          rw [unescape_cons]
          simp only [↓reduceIte, if_neg h53_46, ih]
        · simp only [if_neg hS]
          by_cases hR : b = d.rep
          · subst hR
            simp only [↓reduceIte, List.cons_append, List.nil_append]
            rw [unescape_cons]
            simp only [↓reduceIte, if_neg h52_46, if_neg h52_53, ih]
          · simp only [if_neg hR]
            by_cases hE : b = d.esc
            · subst hE
              simp only [↓reduceIte, List.cons_append, List.nil_append]
              rw [unescape_cons]
              simp only [↓reduceIte, if_neg h45_46, if_neg h45_53, if_neg h45_52, ih]
            · simp only [if_neg hE]
              by_cases hT : b = d.sub
              · subst hT
                simp only [↓reduceIte, List.cons_append, List.nil_append]
                rw [unescape_cons]
                simp only [↓reduceIte, if_neg h54_46, if_neg h54_53, if_neg h54_52, if_neg h54_45, ih]
              · simp only [if_neg hT]
                rw [unescape_cons]
                simp only [if_neg hE, ih]

/--
**Theorem 8 (No Escape Desynchronization After Odd Literal Escape)**:
If a literal escape byte `d.esc` is followed by a byte `b` that is neither
`d.esc` nor a valid 1-byte HL7 escape code (`F`, `S`, `R`, `E`, `T`), then a
subsequent `\F\` escape sequence is still decoded to `d.field` without flipping
escape parity across the rest of the message.
-/
theorem unescape_no_desync_after_literal_esc
    (d : Delimiters) (b : UInt8) (tail : List UInt8)
    (hb_esc : b ≠ d.esc)
    (hbF : b ≠ 0x46) (hbS : b ≠ 0x53) (hbR : b ≠ 0x52) (hbE : b ≠ 0x45) (hbT : b ≠ 0x54) :
    unescape d (d.esc :: b :: d.esc :: 0x46 :: d.esc :: tail) =
    d.esc :: b :: d.field :: unescape d tail := by
  rw [unescape_cons]
  simp only [↓reduceIte, if_neg hbF, if_neg hbS, if_neg hbR, if_neg hbE, if_neg hbT]
  congr 1
  rw [unescape_cons]
  simp only [if_neg hb_esc]
  congr 1
  rw [unescape_cons]
  simp only [↓reduceIte]

end Hl7Hippo.Escape
