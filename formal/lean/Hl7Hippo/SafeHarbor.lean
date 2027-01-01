import Hl7Hippo.TypedHl7

/-!
# Provable HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification Proofs

Formalizes the HIPAA Safe Harbor HL7 v2 field classification policy, 3-digit ZIP
prefix generalization (including all 17 federal low-population restricted ZIP3s),
year-only date generalization with age > 89 suppression, and machine-checked
non-interference, zero-leak, clinical-preservation, and idempotence theorems with
zero unproven axioms.
-/

namespace Hl7Hippo.SafeHarbor

open Hl7Hippo.Typed

/-- HIPAA 45 CFR § 164.514(b)(2) Safe Harbor action per HL7 v2 field. -/
inductive PhiAction where
  /-- Clinical / structural non-PHI element: preserved byte-for-byte. -/
  | keep
  /-- Direct identifier (Name, MRN, SSN, Account, Phone/Fax/Email, License, etc.): replaced with marker. -/
  | redact
  /-- Date element (§164.514(b)(2)(i)(C)): retain 4-digit year only; suppress to empty if `isBirthDate` and age > 89. -/
  | yearOnly (isBirthDate : Bool)
  /-- Geographic subdivision (§164.514(b)(2)(i)(B)): retain 3-digit ZIP prefix unless restricted (17 federal ZIP3s → `"000"`). -/
  | zip3
  deriving Repr, DecidableEq

/-- Full HIPAA 45 CFR § 164.514(b)(2) Safe Harbor field classification matrix across HL7 v2 segments. -/
def classifyField (kind : SegmentKind) (fieldIdx : Nat) : PhiAction :=
  match kind with
  | .msh =>
      match fieldIdx with
      | 7 => .yearOnly false
      | _ => .keep
  | .evn =>
      match fieldIdx with
      | 2 | 6 => .yearOnly false
      | 5 => .redact
      | _ => .keep
  | .pid =>
      match fieldIdx with
      | 2 | 3 | 4 | 5 | 6 | 9 | 12 | 13 | 14 | 18 | 19 | 20 | 21 => .redact
      | 7 => .yearOnly true
      | 29 => .yearOnly false
      | 11 => .zip3
      | _ => .keep
  | .pd1 =>
      match fieldIdx with
      | 3 | 4 => .redact
      | _ => .keep
  | .nk1 =>
      match fieldIdx with
      | 2 | 5 | 6 | 7 | 13 | 30 | 31 | 32 | 33 => .redact
      | 4 => .zip3
      | 16 => .yearOnly true
      | _ => .keep
  | .pv1 =>
      match fieldIdx with
      | 7 | 8 | 9 | 17 | 19 | 50 | 52 => .redact
      | 44 | 45 => .yearOnly false
      | _ => .keep
  | .pv2 =>
      match fieldIdx with
      | 8 | 9 => .yearOnly false
      | _ => .keep
  | .orc =>
      match fieldIdx with
      | 10 | 11 | 12 | 14 | 19 => .redact
      | 9 | 15 => .yearOnly false
      | _ => .keep
  | .obr =>
      match fieldIdx with
      | 10 | 16 | 17 | 28 | 32 | 33 | 34 | 35 => .redact
      | 6 | 7 | 8 | 14 | 22 => .yearOnly false
      | _ => .keep
  | .obx =>
      match fieldIdx with
      | 14 | 19 => .yearOnly false
      | 16 | 23 | 25 => .redact
      | _ => .keep
  | .nte =>
      match fieldIdx with
      | 3 => .redact
      | _ => .keep
  | .al1 =>
      match fieldIdx with
      | 6 => .yearOnly false
      | _ => .keep
  | .dg1 =>
      match fieldIdx with
      | 5 => .yearOnly false
      | 16 => .redact
      | _ => .keep
  | .in1 =>
      match fieldIdx with
      | 2 | 10 | 16 | 17 | 36 | 49 => .redact
      | 18 => .yearOnly true
      | 19 => .zip3
      | _ => .keep
  | .in2 =>
      match fieldIdx with
      | 1 | 2 | 6 | 7 | 8 | 63 => .redact
      | _ => .keep
  | .gt1 =>
      match fieldIdx with
      | 1 | 2 | 3 | 4 | 6 | 7 | 12 | 16 => .redact
      | 5 => .zip3
      | 8 => .yearOnly true
      | _ => .keep
  | .mrg =>
      match fieldIdx with
      | 1 | 2 | 3 | 4 | 5 | 6 | 7 => .redact
      | _ => .keep
  | .txa =>
      match fieldIdx with
      | 5 | 9 | 10 | 11 | 22 => .redact
      | 4 | 6 | 7 | 8 => .yearOnly false
      | _ => .keep
  | .sch =>
      match fieldIdx with
      | 1 | 2 | 12 | 13 | 16 | 17 | 20 | 21 => .redact
      | _ => .keep
  | .zseg _ => .keep
  | .other _ => .keep

/-- Segment ID (field index 0) is always preserved as structural non-PHI. -/
theorem classifyField_zero (k : SegmentKind) : classifyField k 0 = .keep := by
  cases k <;> rfl

/-- True iff byte `b` is an ASCII decimal digit (`'0'..'9'`, `0x30..=0x39`). -/
def isAsciiDigit (b : UInt8) : Bool :=
  if 0x30 ≤ b.toNat ∧ b.toNat ≤ 0x39 then true else false

/-- Exact 3-byte equality helper for 3-digit ZIP prefix checks. -/
def zip3Eq (z0 z1 z2 a0 a1 a2 : UInt8) : Bool :=
  z0 == a0 && z1 == a1 && z2 == a2

/--
Exact 17 federal restricted low-population 3-digit ZIP prefixes under
HIPAA 45 CFR § 164.514(b)(2)(i)(B) (initial 3 digits with population ≤ 20,000):
`036, 059, 063, 102, 203, 556, 692, 790, 821, 823, 830, 831, 878, 879, 884, 890, 893`.
-/
def isRestrictedZip3 (z0 z1 z2 : UInt8) : Bool :=
  zip3Eq z0 z1 z2 0x30 0x33 0x36 || -- 036
  zip3Eq z0 z1 z2 0x30 0x35 0x39 || -- 059
  zip3Eq z0 z1 z2 0x30 0x36 0x33 || -- 063
  zip3Eq z0 z1 z2 0x31 0x30 0x32 || -- 102
  zip3Eq z0 z1 z2 0x32 0x30 0x33 || -- 203
  zip3Eq z0 z1 z2 0x35 0x35 0x36 || -- 556
  zip3Eq z0 z1 z2 0x36 0x39 0x32 || -- 692
  zip3Eq z0 z1 z2 0x37 0x39 0x30 || -- 790
  zip3Eq z0 z1 z2 0x38 0x32 0x31 || -- 821
  zip3Eq z0 z1 z2 0x38 0x32 0x33 || -- 823
  zip3Eq z0 z1 z2 0x38 0x33 0x30 || -- 830
  zip3Eq z0 z1 z2 0x38 0x33 0x31 || -- 831
  zip3Eq z0 z1 z2 0x38 0x37 0x38 || -- 878
  zip3Eq z0 z1 z2 0x38 0x37 0x39 || -- 879
  zip3Eq z0 z1 z2 0x38 0x38 0x34 || -- 884
  zip3Eq z0 z1 z2 0x38 0x39 0x30 || -- 890
  zip3Eq z0 z1 z2 0x38 0x39 0x33    -- 893

/--
HIPAA §164.514(b)(2)(i)(B) 3-digit ZIP generalization:
returns `"000"` (`[0x30, 0x30, 0x30]`) if `raw` does not start with 3 ASCII digits
or if its 3-digit prefix is in the 17 restricted low-population prefixes;
otherwise returns the exact 3-byte prefix `[z0, z1, z2]`.
-/
def safeHarborZip3 (raw : List UInt8) : List UInt8 :=
  match raw with
  | z0 :: z1 :: z2 :: _ =>
      if isAsciiDigit z0 && isAsciiDigit z1 && isAsciiDigit z2 then
        if isRestrictedZip3 z0 z1 z2 then
          [0x30, 0x30, 0x30]
        else
          [z0, z1, z2]
      else
        [0x30, 0x30, 0x30]
  | _ => [0x30, 0x30, 0x30]

private theorem safeHarborZip3_cons3 (z0 z1 z2 : UInt8) (rest : List UInt8) :
    safeHarborZip3 (z0 :: z1 :: z2 :: rest) =
      if isAsciiDigit z0 && isAsciiDigit z1 && isAsciiDigit z2 then
        if isRestrictedZip3 z0 z1 z2 then
          [0x30, 0x30, 0x30]
        else
          [z0, z1, z2]
      else
        [0x30, 0x30, 0x30] := rfl

private theorem safeHarborZip3_zero_id :
    safeHarborZip3 [0x30, 0x30, 0x30] = [0x30, 0x30, 0x30] := by
  decide

theorem safeHarborZip3_idempotent (raw : List UInt8) :
    safeHarborZip3 (safeHarborZip3 raw) = safeHarborZip3 raw := by
  cases raw with
  | nil => exact safeHarborZip3_zero_id
  | cons z0 r1 =>
    cases r1 with
    | nil => exact safeHarborZip3_zero_id
    | cons z1 r2 =>
      cases r2 with
      | nil => exact safeHarborZip3_zero_id
      | cons z2 rest =>
        rw [safeHarborZip3_cons3]
        by_cases hdig : (isAsciiDigit z0 && isAsciiDigit z1 && isAsciiDigit z2) = true
        · simp only [if_pos hdig]
          by_cases hres : isRestrictedZip3 z0 z1 z2 = true
          · simp only [if_pos hres]
            exact safeHarborZip3_zero_id
          · simp only [if_neg hres]
            rw [safeHarborZip3_cons3]
            simp only [if_pos hdig, if_neg hres]
        · simp only [if_neg hdig]
          exact safeHarborZip3_zero_id

theorem safeHarborZip3_length_eq_3 (raw : List UInt8) :
    (safeHarborZip3 raw).length = 3 := by
  cases raw with
  | nil => rfl
  | cons z0 r1 =>
    cases r1 with
    | nil => rfl
    | cons z1 r2 =>
      cases r2 with
      | nil => rfl
      | cons z2 rest =>
        rw [safeHarborZip3_cons3]
        by_cases hdig : (isAsciiDigit z0 && isAsciiDigit z1 && isAsciiDigit z2) = true
        · simp only [if_pos hdig]
          by_cases hres : isRestrictedZip3 z0 z1 z2 = true
          · simp only [if_pos hres]; rfl
          · simp only [if_neg hres]; rfl
        · simp only [if_neg hdig]; rfl

theorem safeHarborZip3_of_restricted (z0 z1 z2 : UInt8) (rest : List UInt8)
    (hres : isRestrictedZip3 z0 z1 z2 = true) :
    safeHarborZip3 (z0 :: z1 :: z2 :: rest) = [0x30, 0x30, 0x30] := by
  rw [safeHarborZip3_cons3]
  by_cases hdig : (isAsciiDigit z0 && isAsciiDigit z1 && isAsciiDigit z2) = true
  · simp only [if_pos hdig, if_pos hres]
  · simp only [if_neg hdig]

/-- Compute 4-digit decimal year from 4 ASCII digit bytes `y0..y3`. -/
def parseYear4 (y0 y1 y2 y3 : UInt8) : Nat :=
  (y0.toNat - 0x30) * 1000 +
  (y1.toNat - 0x30) * 100 +
  (y2.toNat - 0x30) * 10 +
  (y3.toNat - 0x30)

/--
HIPAA §164.514(b)(2)(i)(C) date generalization:
extracts the first 4 ASCII digit bytes `y0..y3` (dropping month, day, hour, minute,
second, and timezone), returning `[]` if `isBirthDate = true` and `refYear > year + 89`
(age > 89 suppression) or if fewer than 4 leading ASCII digits are present.
-/
def safeHarborDate (refYear : Nat) (isBirthDate : Bool) (raw : List UInt8) : List UInt8 :=
  match raw with
  | y0 :: y1 :: y2 :: y3 :: _ =>
      if isAsciiDigit y0 && isAsciiDigit y1 && isAsciiDigit y2 && isAsciiDigit y3 then
        if isBirthDate = true ∧ refYear > parseYear4 y0 y1 y2 y3 + 89 then
          []
        else
          [y0, y1, y2, y3]
      else
        []
  | _ => []

private theorem safeHarborDate_cons4 (refYear : Nat) (isBirthDate : Bool)
    (y0 y1 y2 y3 : UInt8) (rest : List UInt8) :
    safeHarborDate refYear isBirthDate (y0 :: y1 :: y2 :: y3 :: rest) =
      if isAsciiDigit y0 && isAsciiDigit y1 && isAsciiDigit y2 && isAsciiDigit y3 then
        if isBirthDate = true ∧ refYear > parseYear4 y0 y1 y2 y3 + 89 then
          []
        else
          [y0, y1, y2, y3]
      else
        [] := rfl

theorem safeHarborDate_idempotent (refYear : Nat) (isBirthDate : Bool) (raw : List UInt8) :
    safeHarborDate refYear isBirthDate (safeHarborDate refYear isBirthDate raw) =
      safeHarborDate refYear isBirthDate raw := by
  cases raw with
  | nil => rfl
  | cons y0 r1 =>
    cases r1 with
    | nil => rfl
    | cons y1 r2 =>
      cases r2 with
      | nil => rfl
      | cons y2 r3 =>
        cases r3 with
        | nil => rfl
        | cons y3 rest =>
          rw [safeHarborDate_cons4]
          by_cases hdig :
              (isAsciiDigit y0 && isAsciiDigit y1 && isAsciiDigit y2 && isAsciiDigit y3) = true
          · simp only [if_pos hdig]
            by_cases hage : isBirthDate = true ∧ refYear > parseYear4 y0 y1 y2 y3 + 89
            · simp only [if_pos hage]
              rfl
            · simp only [if_neg hage]
              rw [safeHarborDate_cons4]
              simp only [if_pos hdig, if_neg hage]
          · simp only [if_neg hdig]
            rfl

theorem safeHarborDate_length_le_4 (refYear : Nat) (isBirthDate : Bool) (raw : List UInt8) :
    (safeHarborDate refYear isBirthDate raw).length ≤ 4 := by
  cases raw with
  | nil => exact Nat.zero_le 4
  | cons y0 r1 =>
    cases r1 with
    | nil => exact Nat.zero_le 4
    | cons y1 r2 =>
      cases r2 with
      | nil => exact Nat.zero_le 4
      | cons y2 r3 =>
        cases r3 with
        | nil => exact Nat.zero_le 4
        | cons y3 rest =>
          rw [safeHarborDate_cons4]
          by_cases hdig :
              (isAsciiDigit y0 && isAsciiDigit y1 && isAsciiDigit y2 && isAsciiDigit y3) = true
          · simp only [if_pos hdig]
            by_cases hage : isBirthDate = true ∧ refYear > parseYear4 y0 y1 y2 y3 + 89
            · simp only [if_pos hage]
              exact Nat.zero_le 4
            · simp only [if_neg hage]
              exact Nat.le_refl 4
          · simp only [if_neg hdig]
            exact Nat.zero_le 4

theorem safeHarborDate_age_over_89_suppressed
    (refYear : Nat) (y0 y1 y2 y3 : UInt8) (rest : List UInt8)
    (hage : refYear > parseYear4 y0 y1 y2 y3 + 89) :
    safeHarborDate refYear true (y0 :: y1 :: y2 :: y3 :: rest) = [] := by
  rw [safeHarborDate_cons4]
  by_cases hdig :
      (isAsciiDigit y0 && isAsciiDigit y1 && isAsciiDigit y2 && isAsciiDigit y3) = true
  · have hcond : true = true ∧ refYear > parseYear4 y0 y1 y2 y3 + 89 := ⟨rfl, hage⟩
    simp only [if_pos hdig, if_pos hcond]
  · simp only [if_neg hdig]

/-- Per-field HIPAA Safe Harbor transformation. -/
def transformField (marker : List UInt8) (refYear : Nat)
    (kind : SegmentKind) (idx : Nat) (raw : List UInt8) : List UInt8 :=
  match classifyField kind idx with
  | .keep => raw
  | .redact => marker
  | .yearOnly isBirth => safeHarborDate refYear isBirth raw
  | .zip3 => safeHarborZip3 raw

/-- Full message-level HIPAA Safe Harbor de-identification over a `TypedMessage`. -/
def redactSafeHarbor (marker : List UInt8) (refYear : Nat) (msg : TypedMessage) : TypedMessage :=
  mapMessageFields (transformField marker refYear) msg

theorem transformField_idempotent (marker : List UInt8) (refYear : Nat)
    (kind : SegmentKind) (idx : Nat) (raw : List UInt8) :
    transformField marker refYear kind idx (transformField marker refYear kind idx raw) =
      transformField marker refYear kind idx raw := by
  unfold transformField
  cases classifyField kind idx with
  | keep => rfl
  | redact => rfl
  | yearOnly isBirth => exact safeHarborDate_idempotent refYear isBirth raw
  | zip3 => exact safeHarborZip3_idempotent raw

/--
Segment-level clinical equivalence at `refYear`: identical `kind`, `rawTag`, and field count,
identical bytes on `.keep` fields, identical Safe Harbor year on `.yearOnly` fields,
identical Safe Harbor ZIP3 on `.zip3` fields, and **completely unconstrained** on `.redact` fields.
-/
def SegmentClinicalEquiv (refYear : Nat) (s1 s2 : TypedSegment) : Prop :=
  s1.kind = s2.kind ∧
  s1.rawTag = s2.rawTag ∧
  s1.fields.length = s2.fields.length ∧
  ∀ (n : Nat) (raw1 raw2 : List UInt8),
    getAt s1.fields n = some raw1 →
    getAt s2.fields n = some raw2 →
    match classifyField s1.kind (n + 1) with
    | .keep => raw1 = raw2
    | .redact => True
    | .yearOnly isBirth =>
        safeHarborDate refYear isBirth raw1 = safeHarborDate refYear isBirth raw2
    | .zip3 =>
        safeHarborZip3 raw1 = safeHarborZip3 raw2

/--
Message-level clinical equivalence at `refYear`: identical `delims`, same segment count,
and pairwise `SegmentClinicalEquiv` across all segments. Direct PHI (`.redact`) fields
may differ arbitrarily.
-/
def ClinicalEquiv (refYear : Nat) (m1 m2 : TypedMessage) : Prop :=
  m1.delims = m2.delims ∧
  m1.segments.length = m2.segments.length ∧
  ∀ (i : Nat) (s1 s2 : TypedSegment),
    getAt m1.segments i = some s1 →
    getAt m2.segments i = some s2 →
    SegmentClinicalEquiv refYear s1 s2

private theorem list_map_eq_of_getAt {α β : Type} (f : α → β) :
    ∀ (xs ys : List α),
      xs.length = ys.length →
      (∀ i x y, getAt xs i = some x → getAt ys i = some y → f x = f y) →
      xs.map f = ys.map f
  | [], [], _, _ => rfl
  | [], _ :: _, hlen, _ => by cases hlen
  | _ :: _, [], hlen, _ => by cases hlen
  | x :: xs, y :: ys, hlen, hpt => by
      simp only [List.map]
      have hhead : f x = f y := hpt 0 x y rfl rfl
      have hlen' : xs.length = ys.length := Nat.succ.inj hlen
      have htail : xs.map f = ys.map f := by
        apply list_map_eq_of_getAt f xs ys hlen'
        intro i x' y' hx' hy'
        exact hpt (i + 1) x' y' hx' hy'
      rw [hhead, htail]

private theorem mem_map_elim {α β : Type} {f : α → β} {y : β} :
    ∀ {xs : List α}, y ∈ xs.map f → ∃ x ∈ xs, f x = y
  | [], h => by cases h
  | x :: _, h => by
      simp only [List.map, List.mem_cons] at h
      rcases h with rfl | htail
      · exact ⟨x, by rw [List.mem_cons]; exact Or.inl rfl, rfl⟩
      · rcases mem_map_elim htail with ⟨x', hx', hfx⟩
        exact ⟨x', by rw [List.mem_cons]; exact Or.inr hx', hfx⟩

private theorem mapSegmentFields_safeHarbor_eq_of_equiv
    (marker : List UInt8) (refYear : Nat) {s1 s2 : TypedSegment}
    (heq : SegmentClinicalEquiv refYear s1 s2) :
    mapSegmentFields (transformField marker refYear) s1 =
      mapSegmentFields (transformField marker refYear) s2 := by
  rcases heq with ⟨hkind, htag, hflen, hfields⟩
  cases s1 with
  | mk k1 t1 fs1 =>
    cases s2 with
    | mk k2 t2 fs2 =>
      dsimp only at hkind htag hflen hfields
      subst hkind
      subst htag
      simp only [mapSegmentFields]
      congr 1
      apply mapIndexedFrom_eq_of_pointwise (transformField marker refYear k1) 1 fs1 fs2 hflen
      intro n r1 r2 hr1 hr2
      have hidx : 1 + n = n + 1 := by omega
      rw [hidx]
      have hf := hfields n r1 r2 hr1 hr2
      unfold transformField
      cases hact : classifyField k1 (n + 1) with
      | keep =>
          rw [hact] at hf
          exact hf
      | redact => rfl
      | yearOnly isBirth =>
          rw [hact] at hf
          exact hf
      | zip3 =>
          rw [hact] at hf
          exact hf

/--
**Flagship Theorem 1 (`safeHarbor_non_interference`)**:
If two `TypedMessage`s `m1` and `m2` satisfy `ClinicalEquiv refYear m1 m2` (with
**completely arbitrary, unconstrained** direct PHI in every `.redact` field), then
`redactSafeHarbor marker refYear m1 = redactSafeHarbor marker refYear m2`.
Proves strictly zero bits of direct PHI can leak into the de-identified output.
-/
theorem safeHarbor_non_interference
    (marker : List UInt8) (refYear : Nat) (m1 m2 : TypedMessage)
    (heq : ClinicalEquiv refYear m1 m2) :
    redactSafeHarbor marker refYear m1 = redactSafeHarbor marker refYear m2 := by
  rcases heq with ⟨hdelims, hlen, hsegs⟩
  cases m1 with
  | mk d1 ss1 =>
    cases m2 with
    | mk d2 ss2 =>
      dsimp only at hdelims hlen hsegs
      subst hdelims
      simp only [redactSafeHarbor, mapMessageFields]
      congr 1
      apply list_map_eq_of_getAt (mapSegmentFields (transformField marker refYear)) ss1 ss2 hlen
      intro i s1 s2 hs1 hs2
      exact mapSegmentFields_safeHarbor_eq_of_equiv marker refYear (hsegs i s1 s2 hs1 hs2)

/--
**Flagship Theorem 2 (`safeHarbor_zero_direct_phi_leak`)**:
For EVERY segment `s` in `(redactSafeHarbor marker refYear msg).segments` and EVERY
field `(idx, val)` classified as `.redact`, `val = marker` — zero original direct
PHI bytes can ever survive.
-/
theorem safeHarbor_zero_direct_phi_leak
    (marker : List UInt8) (refYear : Nat) (msg : TypedMessage)
    (s : TypedSegment) (hs : s ∈ (redactSafeHarbor marker refYear msg).segments)
    (idx : Nat) (val : List UInt8)
    (hget : getField s idx = some val)
    (hred : classifyField s.kind idx = .redact) :
    val = marker := by
  simp only [redactSafeHarbor, mapMessageFields] at hs
  rcases mem_map_elim hs with ⟨s0, _, hs0⟩
  subst hs0
  cases idx with
  | zero =>
      rw [classifyField_zero] at hred
      cases hred
  | succ n =>
      rcases getField_mapSegmentFields_of_some (transformField marker refYear) s0 n val hget with
        ⟨raw, _, hval⟩
      dsimp only [mapSegmentFields] at hred
      rw [hval]
      unfold transformField
      simp only [hred]

/--
**Flagship Theorem 3 (`safeHarbor_preserves_clinical_fields`)**:
`redactSafeHarbor` preserves delimiters, segment count, segment kinds, and field counts,
AND every field with `classifyField s.kind idx = .keep` is byte-for-byte identical
before and after Safe Harbor de-identification.
-/
theorem safeHarbor_preserves_clinical_fields
    (marker : List UInt8) (refYear : Nat) (msg : TypedMessage) :
    let msg' := redactSafeHarbor marker refYear msg
    msg'.delims = msg.delims ∧
    msg'.segments.length = msg.segments.length ∧
    msg'.segments.map TypedSegment.kind = msg.segments.map TypedSegment.kind ∧
    msg'.segments.map (fun s => s.fields.length) = msg.segments.map (fun s => s.fields.length) ∧
    ∀ (i : Nat) (s s' : TypedSegment),
      getAt msg.segments i = some s →
      getAt msg'.segments i = some s' →
      ∀ (idx : Nat), classifyField s.kind idx = .keep →
        getField s' idx = getField s idx := by
  have hstruct := typedSegment_preserves_field_count (transformField marker refYear) msg
  rcases hstruct with ⟨hd, hlen, hkinds, _, hflens⟩
  refine ⟨hd, hlen, hkinds, hflens, ?_⟩
  intro i s s' hs hs' idx hkeep
  dsimp only [redactSafeHarbor, mapMessageFields] at hs'
  have hseg : s' = mapSegmentFields (transformField marker refYear) s := by
    have hmap := getAt_map_some (mapSegmentFields (transformField marker refYear)) msg.segments i s hs
    rw [hmap] at hs'
    cases hs'
    rfl
  subst hseg
  cases idx with
  | zero => rfl
  | succ n =>
      cases hraw : getField s (n + 1) with
      | none =>
          exact getAt_mapIndexedFrom_none (transformField marker refYear s.kind) 1 s.fields n hraw
      | some raw =>
          have hsome := getField_mapSegmentFields_some (transformField marker refYear) s n raw hraw
          rw [hsome]
          congr 1
          unfold transformField
          simp only [hkeep]

/--
**Flagship Theorem 4 (`safeHarbor_idempotent`)**:
Applying `redactSafeHarbor` twice produces the exact same `TypedMessage` as applying
it once across every segment and field.
-/
theorem safeHarbor_idempotent
    (marker : List UInt8) (refYear : Nat) (msg : TypedMessage) :
    redactSafeHarbor marker refYear (redactSafeHarbor marker refYear msg) =
      redactSafeHarbor marker refYear msg := by
  cases msg with
  | mk delims segs =>
    simp only [redactSafeHarbor, mapMessageFields]
    congr 1
    induction segs with
    | nil => rfl
    | cons s _ ih =>
        simp only [List.map]
        rw [ih]
        congr 1
        cases s with
        | mk kind rawTag fields =>
          simp only [mapSegmentFields]
          congr 1
          rw [mapIndexedFrom_comp]
          apply mapIndexedFrom_congr
          intro i x
          exact transformField_idempotent marker refYear kind i x

/--
**Flagship Theorem 5 (`safeHarbor_date_length_le_4_and_age89`)**:
1. For EVERY byte list `raw`, `(safeHarborDate refYear isBirth raw).length ≤ 4`
   (month, day, time, and timezone can never survive).
2. Whenever `isBirth = true` and `refYear > parseYear4 y0 y1 y2 y3 + 89` (age > 89),
   `safeHarborDate` unconditionally suppresses the birth date to `[]`.
-/
theorem safeHarbor_date_length_le_4_and_age89 (refYear : Nat) :
    (∀ (isBirth : Bool) (raw : List UInt8),
      (safeHarborDate refYear isBirth raw).length ≤ 4) ∧
    (∀ (y0 y1 y2 y3 : UInt8) (rest : List UInt8),
      refYear > parseYear4 y0 y1 y2 y3 + 89 →
      safeHarborDate refYear true (y0 :: y1 :: y2 :: y3 :: rest) = []) :=
  ⟨fun isBirth raw => safeHarborDate_length_le_4 refYear isBirth raw,
   fun y0 y1 y2 y3 rest hage => safeHarborDate_age_over_89_suppressed refYear y0 y1 y2 y3 rest hage⟩

/--
**Flagship Theorem 6 (`safeHarbor_zip3_restricted_all_zeroed`)**:
1. For EVERY byte list `raw`, `(safeHarborZip3 raw).length = 3` (never leaks 5-digit or ZIP+4).
2. For EVERY ONE of the 17 federal restricted low-population 3-digit ZIP prefixes
   (`036, 059, 063, 102, 203, 556, 692, 790, 821, 823, 830, 831, 878, 879, 884, 890, 893`)
   with ANY arbitrary suffix `rest : List UInt8`, `safeHarborZip3` emits `"000"` (`[0x30, 0x30, 0x30]`).
-/
theorem safeHarbor_zip3_restricted_all_zeroed (rest : List UInt8) :
    (∀ raw : List UInt8, (safeHarborZip3 raw).length = 3) ∧
    safeHarborZip3 (0x30 :: 0x33 :: 0x36 :: rest) = [0x30, 0x30, 0x30] ∧ -- 036
    safeHarborZip3 (0x30 :: 0x35 :: 0x39 :: rest) = [0x30, 0x30, 0x30] ∧ -- 059
    safeHarborZip3 (0x30 :: 0x36 :: 0x33 :: rest) = [0x30, 0x30, 0x30] ∧ -- 063
    safeHarborZip3 (0x31 :: 0x30 :: 0x32 :: rest) = [0x30, 0x30, 0x30] ∧ -- 102
    safeHarborZip3 (0x32 :: 0x30 :: 0x33 :: rest) = [0x30, 0x30, 0x30] ∧ -- 203
    safeHarborZip3 (0x35 :: 0x35 :: 0x36 :: rest) = [0x30, 0x30, 0x30] ∧ -- 556
    safeHarborZip3 (0x36 :: 0x39 :: 0x32 :: rest) = [0x30, 0x30, 0x30] ∧ -- 692
    safeHarborZip3 (0x37 :: 0x39 :: 0x30 :: rest) = [0x30, 0x30, 0x30] ∧ -- 790
    safeHarborZip3 (0x38 :: 0x32 :: 0x31 :: rest) = [0x30, 0x30, 0x30] ∧ -- 821
    safeHarborZip3 (0x38 :: 0x32 :: 0x33 :: rest) = [0x30, 0x30, 0x30] ∧ -- 823
    safeHarborZip3 (0x38 :: 0x33 :: 0x30 :: rest) = [0x30, 0x30, 0x30] ∧ -- 830
    safeHarborZip3 (0x38 :: 0x33 :: 0x31 :: rest) = [0x30, 0x30, 0x30] ∧ -- 831
    safeHarborZip3 (0x38 :: 0x37 :: 0x38 :: rest) = [0x30, 0x30, 0x30] ∧ -- 878
    safeHarborZip3 (0x38 :: 0x37 :: 0x39 :: rest) = [0x30, 0x30, 0x30] ∧ -- 879
    safeHarborZip3 (0x38 :: 0x38 :: 0x34 :: rest) = [0x30, 0x30, 0x30] ∧ -- 884
    safeHarborZip3 (0x38 :: 0x39 :: 0x30 :: rest) = [0x30, 0x30, 0x30] ∧ -- 890
    safeHarborZip3 (0x38 :: 0x39 :: 0x33 :: rest) = [0x30, 0x30, 0x30]   -- 893
    :=
  ⟨safeHarborZip3_length_eq_3,
   safeHarborZip3_of_restricted 0x30 0x33 0x36 rest (by decide),
   safeHarborZip3_of_restricted 0x30 0x35 0x39 rest (by decide),
   safeHarborZip3_of_restricted 0x30 0x36 0x33 rest (by decide),
   safeHarborZip3_of_restricted 0x31 0x30 0x32 rest (by decide),
   safeHarborZip3_of_restricted 0x32 0x30 0x33 rest (by decide),
   safeHarborZip3_of_restricted 0x35 0x35 0x36 rest (by decide),
   safeHarborZip3_of_restricted 0x36 0x39 0x32 rest (by decide),
   safeHarborZip3_of_restricted 0x37 0x39 0x30 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x32 0x31 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x32 0x33 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x33 0x30 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x33 0x31 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x37 0x38 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x37 0x39 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x38 0x34 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x39 0x30 rest (by decide),
   safeHarborZip3_of_restricted 0x38 0x39 0x33 rest (by decide)⟩

end Hl7Hippo.SafeHarbor
