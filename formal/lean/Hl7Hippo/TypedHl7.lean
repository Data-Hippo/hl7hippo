/-!
# Typed HL7 v2.x Grammar, Spec Parser, and Structural Preservation Proofs

Formalizes HL7 v2.5.1–v2.9 wire and domain structures (`SegmentKind`, `Delims`,
`TypedField`, `TypedSegment`, `TypedMessage`), delimiter validation, spec-compliant
1-based field lookup, wire parsing/serialization, and structural preservation
theorems with zero unproven axioms.
-/

namespace Hl7Hippo.Typed

/-- Standard HL7 v2.5.1–v2.9 segment kinds plus custom `Z`-segments and extension tags. -/
inductive SegmentKind where
  | msh
  | evn
  | pid
  | pd1
  | nk1
  | pv1
  | pv2
  | orc
  | obr
  | obx
  | nte
  | al1
  | dg1
  | in1
  | in2
  | gt1
  | mrg
  | txa
  | sch
  | zseg (tag : List UInt8)
  | other (tag : List UInt8)
  deriving Repr, DecidableEq

/-- Canonical 3-byte ASCII segment ID for standard segments, or raw tag for `zseg`/`other`. -/
def SegmentKind.toTag : SegmentKind → List UInt8
  | .msh => [0x4D, 0x53, 0x48] -- MSH
  | .evn => [0x45, 0x56, 0x4E] -- EVN
  | .pid => [0x50, 0x49, 0x44] -- PID
  | .pd1 => [0x50, 0x44, 0x31] -- PD1
  | .nk1 => [0x4E, 0x4B, 0x31] -- NK1
  | .pv1 => [0x50, 0x56, 0x31] -- PV1
  | .pv2 => [0x50, 0x56, 0x32] -- PV2
  | .orc => [0x4F, 0x52, 0x43] -- ORC
  | .obr => [0x4F, 0x42, 0x52] -- OBR
  | .obx => [0x4F, 0x42, 0x58] -- OBX
  | .nte => [0x4E, 0x54, 0x45] -- NTE
  | .al1 => [0x41, 0x4C, 0x31] -- AL1
  | .dg1 => [0x44, 0x47, 0x31] -- DG1
  | .in1 => [0x49, 0x4E, 0x31] -- IN1
  | .in2 => [0x49, 0x4E, 0x32] -- IN2
  | .gt1 => [0x47, 0x54, 0x31] -- GT1
  | .mrg => [0x4D, 0x52, 0x47] -- MRG
  | .txa => [0x54, 0x58, 0x41] -- TXA
  | .sch => [0x53, 0x43, 0x48] -- SCH
  | .zseg tag => tag
  | .other tag => tag

/-- Classify a raw segment tag byte list into a typed `SegmentKind`. -/
def SegmentKind.ofTag (tag : List UInt8) : SegmentKind :=
  if tag == [0x4D, 0x53, 0x48] then .msh
  else if tag == [0x45, 0x56, 0x4E] then .evn
  else if tag == [0x50, 0x49, 0x44] then .pid
  else if tag == [0x50, 0x44, 0x31] then .pd1
  else if tag == [0x4E, 0x4B, 0x31] then .nk1
  else if tag == [0x50, 0x56, 0x31] then .pv1
  else if tag == [0x50, 0x56, 0x32] then .pv2
  else if tag == [0x4F, 0x52, 0x43] then .orc
  else if tag == [0x4F, 0x42, 0x52] then .obr
  else if tag == [0x4F, 0x42, 0x58] then .obx
  else if tag == [0x4E, 0x54, 0x45] then .nte
  else if tag == [0x41, 0x4C, 0x31] then .al1
  else if tag == [0x44, 0x47, 0x31] then .dg1
  else if tag == [0x49, 0x4E, 0x31] then .in1
  else if tag == [0x49, 0x4E, 0x32] then .in2
  else if tag == [0x47, 0x54, 0x31] then .gt1
  else if tag == [0x4D, 0x52, 0x47] then .mrg
  else if tag == [0x54, 0x58, 0x41] then .txa
  else if tag == [0x53, 0x43, 0x48] then .sch
  else
    match tag with
    | b :: _ => if b == 0x5A then .zseg tag else .other tag
    | [] => .other []

/-- Predicate identifying the 19 standard HL7 v2 segment kinds. -/
def SegmentKind.isStandard : SegmentKind → Bool
  | .zseg _ => false
  | .other _ => false
  | _ => true

/--
**Theorem (`segmentKind_roundtrip_standard`)**:
For every standard 3-byte HL7 v2 segment kind (`MSH`, `EVN`, `PID`, `PD1`, `NK1`,
`PV1`, `PV2`, `ORC`, `OBR`, `OBX`, `NTE`, `AL1`, `DG1`, `IN1`, `IN2`, `GT1`, `MRG`,
`TXA`, `SCH`), `SegmentKind.ofTag k.toTag = k`.
-/
theorem segmentKind_roundtrip_standard (k : SegmentKind) (hk : k.isStandard = true) :
    SegmentKind.ofTag k.toTag = k := by
  cases k with
  | zseg _ => simp only [SegmentKind.isStandard] at hk; cases hk
  | other _ => simp only [SegmentKind.isStandard] at hk; cases hk
  | msh => decide
  | evn => decide
  | pid => decide
  | pd1 => decide
  | nk1 => decide
  | pv1 => decide
  | pv2 => decide
  | orc => decide
  | obr => decide
  | obx => decide
  | nte => decide
  | al1 => decide
  | dg1 => decide
  | in1 => decide
  | in2 => decide
  | gt1 => decide
  | mrg => decide
  | txa => decide
  | sch => decide

/-- Printable non-whitespace ASCII byte predicate (`0x21..=0x7E`). -/
def isPrintableAscii (b : UInt8) : Prop :=
  0x21 ≤ b.toNat ∧ b.toNat ≤ 0x7E

/-- Typed HL7 v2.x delimiters (5 core bytes plus optional v2.7–v2.9 truncation char). -/
structure Delims where
  field : UInt8
  comp : UInt8
  rep : UInt8
  esc : UInt8
  sub : UInt8
  trunc : Option UInt8 := none
  deriving Repr, DecidableEq

/-- Standard HL7 v2.5.1–v2.6 delimiters (`|^~\&`). -/
def Delims.standard : Delims :=
  Delims.mk 0x7C 0x5E 0x7E 0x5C 0x26 none

/-- Standard HL7 v2.7–v2.9 delimiters (`|^~\&#`). -/
def Delims.standardV27 : Delims :=
  Delims.mk 0x7C 0x5E 0x7E 0x5C 0x26 (some 0x23)

/-- `MSH-2` encoding characters (4 bytes for v2.1–v2.6, 5 bytes for v2.7–v2.9). -/
def Delims.encodingChars (d : Delims) : List UInt8 :=
  match d.trunc with
  | none => [d.comp, d.rep, d.esc, d.sub]
  | some t => [d.comp, d.rep, d.esc, d.sub, t]

/-- Well-formedness of HL7 v2 delimiters: printable ASCII (`0x21..=0x7E`) and pairwise distinct. -/
def Delims.Valid (d : Delims) : Prop :=
  isPrintableAscii d.field ∧
  isPrintableAscii d.comp ∧
  isPrintableAscii d.rep ∧
  isPrintableAscii d.esc ∧
  isPrintableAscii d.sub ∧
  d.field ≠ d.comp ∧ d.field ≠ d.rep ∧ d.field ≠ d.esc ∧ d.field ≠ d.sub ∧
  d.comp ≠ d.rep ∧ d.comp ≠ d.esc ∧ d.comp ≠ d.sub ∧
  d.rep ≠ d.esc ∧ d.rep ≠ d.sub ∧
  d.esc ≠ d.sub ∧
  match d.trunc with
  | none => True
  | some t =>
      isPrintableAscii t ∧
      t ≠ d.field ∧ t ≠ d.comp ∧ t ≠ d.rep ∧ t ≠ d.esc ∧ t ≠ d.sub

theorem delims_standard_valid : Delims.standard.Valid := by
  dsimp only [Delims.Valid, Delims.standard, isPrintableAscii]
  decide

theorem delims_standardV27_valid : Delims.standardV27.Valid := by
  dsimp only [Delims.Valid, Delims.standardV27, isPrintableAscii]
  decide

/-- Typed HL7 v2 field with 1-based HL7 field index (`0` denotes the segment ID). -/
structure TypedField where
  index : Nat
  raw : List UInt8
  deriving Repr, DecidableEq

/-- Typed HL7 v2 segment (`fields` holds 1-based fields uniformly, including `MSH-1` and `MSH-2`). -/
structure TypedSegment where
  kind : SegmentKind
  rawTag : List UInt8
  fields : List (List UInt8)
  deriving Repr, DecidableEq

/-- Typed HL7 v2 message pairing validated delimiters with its ordered segment list. -/
structure TypedMessage where
  delims : Delims
  segments : List TypedSegment
  deriving Repr, DecidableEq

/-- Safe 0-based list lookup. -/
def getAt {α : Type} : List α → Nat → Option α
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, n + 1 => getAt xs n

/-- Map over a list passing a monotonically increasing index starting at `idx`. -/
def mapIndexedFrom {α β : Type} (f : Nat → α → β) : Nat → List α → List β
  | _, [] => []
  | idx, x :: xs => f idx x :: mapIndexedFrom f (idx + 1) xs

theorem mapIndexedFrom_length {α β : Type} (f : Nat → α → β) :
    ∀ (idx : Nat) (xs : List α), (mapIndexedFrom f idx xs).length = xs.length
  | _, [] => rfl
  | idx, _ :: xs => congrArg Nat.succ (mapIndexedFrom_length f (idx + 1) xs)

theorem getAt_map_some {α β : Type} (f : α → β) :
    ∀ (xs : List α) (i : Nat) (x : α),
      getAt xs i = some x → getAt (xs.map f) i = some (f x)
  | [], _, _, h => by cases h
  | _ :: _, 0, _, h => by cases h; rfl
  | _ :: xs, i + 1, x, h => getAt_map_some f xs i x h

theorem getAt_mapIndexedFrom_some {α β : Type} (f : Nat → α → β) :
    ∀ (idx : Nat) (xs : List α) (n : Nat) (x : α),
      getAt xs n = some x →
      getAt (mapIndexedFrom f idx xs) n = some (f (idx + n) x)
  | _, [], _, _, h => by cases h
  | idx, _ :: _, 0, _, h => by
      cases h
      simp only [mapIndexedFrom, getAt, Nat.add_zero]
  | idx, _ :: xs, n + 1, x, h => by
      simp only [mapIndexedFrom, getAt]
      have hrec := getAt_mapIndexedFrom_some f (idx + 1) xs n x h
      have hidx : idx + 1 + n = idx + (n + 1) := by omega
      rw [hidx] at hrec
      exact hrec

theorem getAt_mapIndexedFrom_none {α β : Type} (f : Nat → α → β) :
    ∀ (idx : Nat) (xs : List α) (n : Nat),
      getAt xs n = none → getAt (mapIndexedFrom f idx xs) n = none
  | _, [], _, _ => rfl
  | _, _ :: _, 0, h => by cases h
  | idx, _ :: xs, n + 1, h => getAt_mapIndexedFrom_none f (idx + 1) xs n h

theorem getAt_mapIndexedFrom_iff {α β : Type} (f : Nat → α → β) :
    ∀ (idx : Nat) (xs : List α) (n : Nat) (y : β),
      getAt (mapIndexedFrom f idx xs) n = some y →
      ∃ x, getAt xs n = some x ∧ y = f (idx + n) x
  | _, [], _, _, h => by cases h
  | idx, x :: _, 0, y, h => by
      simp only [mapIndexedFrom, getAt] at h
      cases h
      exact ⟨x, rfl, by simp only [Nat.add_zero]⟩
  | idx, _ :: xs, n + 1, y, h => by
      simp only [mapIndexedFrom, getAt] at h
      rcases getAt_mapIndexedFrom_iff f (idx + 1) xs n y h with ⟨x, hx, hy⟩
      have hidx : idx + 1 + n = idx + (n + 1) := by omega
      rw [hidx] at hy
      exact ⟨x, hx, hy⟩

theorem mapIndexedFrom_comp {α β γ : Type} (g : Nat → β → γ) (f : Nat → α → β) :
    ∀ (idx : Nat) (xs : List α),
      mapIndexedFrom g idx (mapIndexedFrom f idx xs) =
        mapIndexedFrom (fun i x => g i (f i x)) idx xs
  | _, [] => rfl
  | idx, _ :: xs => by
      simp only [mapIndexedFrom]
      rw [mapIndexedFrom_comp g f (idx + 1) xs]

theorem mapIndexedFrom_congr {α β : Type} {f g : Nat → α → β}
    (h : ∀ idx x, f idx x = g idx x) :
    ∀ (idx : Nat) (xs : List α),
      mapIndexedFrom f idx xs = mapIndexedFrom g idx xs
  | _, [] => rfl
  | idx, x :: xs => by
      simp only [mapIndexedFrom]
      rw [h idx x, mapIndexedFrom_congr h (idx + 1) xs]

theorem mapIndexedFrom_eq_of_pointwise {α β : Type} (f : Nat → α → β) :
    ∀ (idx : Nat) (xs ys : List α),
      xs.length = ys.length →
      (∀ n x y, getAt xs n = some x → getAt ys n = some y → f (idx + n) x = f (idx + n) y) →
      mapIndexedFrom f idx xs = mapIndexedFrom f idx ys
  | _, [], [], _, _ => rfl
  | _, [], _ :: _, hlen, _ => by cases hlen
  | _, _ :: _, [], hlen, _ => by cases hlen
  | idx, x :: xs, y :: ys, hlen, hpt => by
      simp only [mapIndexedFrom]
      have hhead : f idx x = f idx y := by
        have h0 := hpt 0 x y rfl rfl
        rw [Nat.add_zero] at h0
        exact h0
      have hlen' : xs.length = ys.length := Nat.succ.inj hlen
      have htail : mapIndexedFrom f (idx + 1) xs = mapIndexedFrom f (idx + 1) ys := by
        apply mapIndexedFrom_eq_of_pointwise f (idx + 1) xs ys hlen'
        intro n x' y' hx' hy'
        have h1 := hpt (n + 1) x' y' hx' hy'
        have hidx : idx + 1 + n = idx + (n + 1) := by omega
        rw [hidx]
        exact h1
      rw [hhead, htail]

/-- Spec-compliant HL7 field lookup (`0` returns segment ID `rawTag`, `k ≥ 1` returns `fields[k-1]?`). -/
def getField (seg : TypedSegment) : Nat → Option (List UInt8)
  | 0 => some seg.rawTag
  | n + 1 => getAt seg.fields n

/-- Materialize a segment's fields as explicit 1-based `TypedField` entries. -/
def TypedSegment.toTypedFields (seg : TypedSegment) : List TypedField :=
  mapIndexedFrom TypedField.mk 1 seg.fields

/-- HL7 v2 MSH header validity: valid delimiters and leading `MSH` segment with matching `MSH-1` and `MSH-2`. -/
def ValidMshHeader (msg : TypedMessage) : Prop :=
  msg.delims.Valid ∧
  match msg.segments with
  | [] => False
  | s :: _ =>
      s.kind = .msh ∧
      s.rawTag = SegmentKind.msh.toTag ∧
      getField s 1 = some [msg.delims.field] ∧
      getField s 2 = some msg.delims.encodingChars

/-- Structural helper splitting a byte list on separator `sep`. -/
def splitByAux (sep : UInt8) : List UInt8 → List UInt8 → List (List UInt8)
  | [], cur => [cur.reverse]
  | b :: rest, cur =>
      if b = sep then
        cur.reverse :: splitByAux sep rest []
      else
        splitByAux sep rest (b :: cur)

/-- Split a byte list on separator `sep`, preserving empty fields. -/
def splitBy (sep : UInt8) (bs : List UInt8) : List (List UInt8) :=
  splitByAux sep bs []

/-- Join a list of byte fields using separator `sep`. -/
def joinBy (sep : UInt8) : List (List UInt8) → List UInt8
  | [] => []
  | [x] => x
  | x :: xs => x ++ sep :: joinBy sep xs

/--
Parse a single HL7 segment line (without `\r`/`\n` terminator) into a `TypedSegment`.
For `MSH`, prepends `MSH-1` (`[d.field]`) so `fields` is uniformly 1-based across all segments.
-/
def parseTypedSegment (d : Delims) (line : List UInt8) : TypedSegment :=
  match splitBy d.field line with
  | [] => TypedSegment.mk (.other []) [] []
  | tag :: rest =>
      let kind := SegmentKind.ofTag tag
      match kind with
      | .msh => TypedSegment.mk .msh tag ([d.field] :: rest)
      | _ => TypedSegment.mk kind tag rest

/-- Serialize a `TypedSegment` back to HL7 wire bytes (without trailing `\r`). -/
def serializeSegment (d : Delims) (seg : TypedSegment) : List UInt8 :=
  match seg.kind with
  | .msh =>
      match seg.fields with
      | [] => seg.rawTag
      | [_] => seg.rawTag ++ [d.field]
      | _ :: rest => seg.rawTag ++ [d.field] ++ joinBy d.field rest
  | _ =>
      match seg.fields with
      | [] => seg.rawTag
      | fs => seg.rawTag ++ [d.field] ++ joinBy d.field fs

/-- Apply a 1-based field-level transform `f kind fieldIdx raw` to every field of a segment. -/
def mapSegmentFields (f : SegmentKind → Nat → List UInt8 → List UInt8) (seg : TypedSegment) : TypedSegment :=
  TypedSegment.mk seg.kind seg.rawTag (mapIndexedFrom (f seg.kind) 1 seg.fields)

/-- Apply a 1-based field-level transform to every segment of a `TypedMessage`, preserving `delims`. -/
def mapMessageFields (f : SegmentKind → Nat → List UInt8 → List UInt8) (msg : TypedMessage) : TypedMessage :=
  TypedMessage.mk msg.delims (msg.segments.map (mapSegmentFields f))

theorem getField_mapSegmentFields_some
    (f : SegmentKind → Nat → List UInt8 → List UInt8)
    (seg : TypedSegment) (n : Nat) (raw : List UInt8)
    (h : getField seg (n + 1) = some raw) :
    getField (mapSegmentFields f seg) (n + 1) = some (f seg.kind (n + 1) raw) := by
  simp only [getField, mapSegmentFields] at h ⊢
  have hrec := getAt_mapIndexedFrom_some (f seg.kind) 1 seg.fields n raw h
  have hidx : 1 + n = n + 1 := by omega
  rw [hidx] at hrec
  exact hrec

theorem getField_mapSegmentFields_of_some
    (f : SegmentKind → Nat → List UInt8 → List UInt8)
    (seg : TypedSegment) (n : Nat) (val : List UInt8)
    (h : getField (mapSegmentFields f seg) (n + 1) = some val) :
    ∃ raw, getField seg (n + 1) = some raw ∧ val = f seg.kind (n + 1) raw := by
  simp only [getField, mapSegmentFields] at h ⊢
  rcases getAt_mapIndexedFrom_iff (f seg.kind) 1 seg.fields n val h with ⟨raw, hraw, hval⟩
  have hidx : 1 + n = n + 1 := by omega
  rw [hidx] at hval
  exact ⟨raw, hraw, hval⟩

/--
**Theorem (`typedSegment_preserves_field_count`)**:
Mapping ANY field-level transform `f : SegmentKind → Nat → List UInt8 → List UInt8`
over a `TypedMessage` strictly preserves:
1. delimiters (`delims`),
2. segment count (`segments.length`),
3. every segment's `SegmentKind`,
4. every segment's raw segment tag, and
5. every segment's field count.
-/
theorem typedSegment_preserves_field_count
    (f : SegmentKind → Nat → List UInt8 → List UInt8) (msg : TypedMessage) :
    let msg' := mapMessageFields f msg
    msg'.delims = msg.delims ∧
    msg'.segments.length = msg.segments.length ∧
    msg'.segments.map TypedSegment.kind = msg.segments.map TypedSegment.kind ∧
    msg'.segments.map TypedSegment.rawTag = msg.segments.map TypedSegment.rawTag ∧
    msg'.segments.map (fun s => s.fields.length) = msg.segments.map (fun s => s.fields.length) := by
  cases msg with
  | mk delims segs =>
    dsimp only [mapMessageFields]
    refine ⟨rfl, ?_, ?_, ?_, ?_⟩
    · induction segs with
      | nil => rfl
      | cons _ _ ih =>
          simp only [List.map]
          exact congrArg Nat.succ ih
    · induction segs with
      | nil => rfl
      | cons s _ ih =>
          simp only [List.map, mapSegmentFields]
          exact congrArg (List.cons s.kind) ih
    · induction segs with
      | nil => rfl
      | cons s _ ih =>
          simp only [List.map, mapSegmentFields]
          exact congrArg (List.cons s.rawTag) ih
    · induction segs with
      | nil => rfl
      | cons s _ ih =>
          simp only [List.map, mapSegmentFields]
          rw [mapIndexedFrom_length (f s.kind) 1 s.fields]
          exact congrArg (List.cons s.fields.length) ih

end Hl7Hippo.Typed
