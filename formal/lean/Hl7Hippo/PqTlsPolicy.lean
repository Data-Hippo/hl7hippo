import Hl7Hippo.VaultTokenization

/-!
# Formally Verified Post-Quantum TLS 1.3, CNSA 2.0 & End-to-End Envelope Security Proofs

Machine-checked Lean 4 theorems (zero unproven axioms or proof gaps) verifying the
core transport and end-to-end cryptographic policy invariants of `hl7hippo-mllp`
and `hl7hippo-vault`:

1. `validateHandshake_requires_tls13`: Every security profile strictly rejects TLS 1.2
   and legacy protocol downgrades.
2. `validateHandshake_requires_256bit_aead`: Every security profile requires >= 128-bit
   post-quantum symmetric security (256-bit AEAD suites).
3. `strict_pq_mandates_pq_kx_and_mtls`: `PostQuantumStrict` and `Cnsa2Strict` provably
   reject any classical-only key exchange and any unauthenticated peer.
4. `cnsa2_strict_complete_compliance`: `Cnsa2Strict` provably admits ONLY sessions with
   TLS 1.3 + ML-KEM post-quantum KX + `TLS13_AES_256_GCM_SHA384` + verified mTLS cert.
5. `pin_enforcement_sound`: Whenever SHA-256 certificate pins are configured, no session
   is admitted unless the peer certificate is verified and matches a configured pin.
6. `envelopeAad_injective` & `envelopeAad_anti_reflection`: Length-prefixed Layer-7
   envelope AAD `(tenant, sender, recipient, contentType, seqNo)` is strictly injective,
   provably eliminating cross-tenant substitution and `A->B` / `B->A` reflection attacks.
7. `replay_zero_rejected`, `replay_highest_monotone`, `replay_no_duplicate_accept`, and
   `replay_prior_seen_rejected`: Anti-replay window provably rejects `seq = 0`, maintains
   monotonic `highest`, and never accepts any previously seen sequence number a second time.
-/

namespace Hl7Hippo.PqTlsPolicy

open Hl7Hippo.VaultTokenization

inductive SecurityProfile where
  | cnsa2Strict
  | postQuantumStrict
  | postQuantumHybrid
  deriving DecidableEq, Repr

def SecurityProfile.mandatesPqKx : SecurityProfile → Bool
  | .cnsa2Strict => true
  | .postQuantumStrict => true
  | .postQuantumHybrid => false

def SecurityProfile.mandatesMtls : SecurityProfile → Bool
  | .cnsa2Strict => true
  | .postQuantumStrict => true
  | .postQuantumHybrid => false

inductive ProtocolVersion where
  | tls13
  | tls12
  | legacy
  deriving DecidableEq, Repr

inductive KxGroupKind where
  | x25519MlKem768
  | mlKem768
  | mlKem1024
  | x25519
  | secp384r1
  | secp256r1
  | other
  deriving DecidableEq, Repr

def KxGroupKind.isPostQuantum : KxGroupKind → Bool
  | .x25519MlKem768 => true
  | .mlKem768 => true
  | .mlKem1024 => true
  | _ => false

inductive CipherSuiteKind where
  | aes256GcmSha384
  | chacha20Poly1305Sha256
  | aes128GcmSha256
  | other
  deriving DecidableEq, Repr

def CipherSuiteKind.quantumBits : CipherSuiteKind → Nat
  | .aes256GcmSha384 => 128
  | .chacha20Poly1305Sha256 => 128
  | .aes128GcmSha256 => 64
  | .other => 0

def CipherSuiteKind.isCnsa2Approved : CipherSuiteKind → Bool
  | .aes256GcmSha384 => true
  | _ => false

structure HandshakeObservation where
  version : ProtocolVersion
  kxGroup : KxGroupKind
  cipherSuite : CipherSuiteKind
  peerCertVerified : Bool
  hasConfiguredPins : Bool
  peerPinMatched : Bool
  deriving DecidableEq, Repr

/-- Exact specification of `hl7hippo_mllp::tls_policy::validate_handshake`. -/
def validateHandshake (profile : SecurityProfile) (requirePeerCert : Bool)
    (obs : HandshakeObservation) : Bool :=
  (obs.version == .tls13) &&
  (!profile.mandatesPqKx || obs.kxGroup.isPostQuantum) &&
  (decide (obs.cipherSuite.quantumBits ≥ 128)) &&
  (profile != .cnsa2Strict || obs.cipherSuite.isCnsa2Approved) &&
  (!(requirePeerCert || profile.mandatesMtls) || obs.peerCertVerified) &&
  (!obs.hasConfiguredPins || (obs.peerCertVerified && obs.peerPinMatched))

/-- Theorem 1 (Zero Downgrade): Any accepted handshake under any profile MUST be TLS 1.3. -/
theorem validateHandshake_requires_tls13
    (profile : SecurityProfile) (reqCert : Bool) (obs : HandshakeObservation)
    (h : validateHandshake profile reqCert obs = true) :
    obs.version = .tls13 := by
  unfold validateHandshake at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact h.1.1.1.1.1

/-- Theorem 2 (Post-Quantum Symmetric Floor): Every accepted session has >= 128 quantum bits. -/
theorem validateHandshake_requires_256bit_aead
    (profile : SecurityProfile) (reqCert : Bool) (obs : HandshakeObservation)
    (h : validateHandshake profile reqCert obs = true) :
    obs.cipherSuite.quantumBits ≥ 128 := by
  unfold validateHandshake at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1.1.1.2

/-- Theorem 3 (Strict PQ & mTLS Enforcement): `PostQuantumStrict` and `Cnsa2Strict`
    provably reject classical-only key exchange and unauthenticated peers. -/
theorem strict_pq_mandates_pq_kx_and_mtls
    (profile : SecurityProfile) (reqCert : Bool) (obs : HandshakeObservation)
    (hstrict : profile = .postQuantumStrict ∨ profile = .cnsa2Strict)
    (h : validateHandshake profile reqCert obs = true) :
    obs.kxGroup.isPostQuantum = true ∧ obs.peerCertVerified = true := by
  unfold validateHandshake at h
  rcases hstrict with rfl | rfl <;>
    simp only [SecurityProfile.mandatesPqKx, SecurityProfile.mandatesMtls,
               Bool.not_true, Bool.or_true, Bool.false_or, Bool.and_eq_true] at h <;>
    exact ⟨h.1.1.1.1.2, h.1.2⟩

/-- Theorem 4 (CNSA 2.0 Completeness): `Cnsa2Strict` admits ONLY TLS 1.3 + ML-KEM PQ KX +
    `TLS13_AES_256_GCM_SHA384` + verified mTLS peer certificate. -/
theorem cnsa2_strict_complete_compliance
    (reqCert : Bool) (obs : HandshakeObservation)
    (h : validateHandshake .cnsa2Strict reqCert obs = true) :
    obs.version = .tls13 ∧
    obs.kxGroup.isPostQuantum = true ∧
    obs.cipherSuite = .aes256GcmSha384 ∧
    obs.peerCertVerified = true := by
  have h13 := validateHandshake_requires_tls13 .cnsa2Strict reqCert obs h
  have ⟨hpq, hmtls⟩ := strict_pq_mandates_pq_kx_and_mtls .cnsa2Strict reqCert obs (Or.inr rfl) h
  unfold validateHandshake at h
  simp only [bne_self_eq_false, Bool.false_or, Bool.and_eq_true] at h
  have hcnsa := h.1.1.2
  cases hcs : obs.cipherSuite with
  | aes256GcmSha384 => exact ⟨h13, hpq, rfl, hmtls⟩
  | chacha20Poly1305Sha256 => simp [hcs, CipherSuiteKind.isCnsa2Approved] at hcnsa
  | aes128GcmSha256 => simp [hcs, CipherSuiteKind.isCnsa2Approved] at hcnsa
  | other => simp [hcs, CipherSuiteKind.isCnsa2Approved] at hcnsa

/-- Theorem 5 (Certificate Pin Soundness): When pins are configured, acceptance implies
    both peer certificate verification and an exact pin match. -/
theorem pin_enforcement_sound
    (profile : SecurityProfile) (reqCert : Bool) (obs : HandshakeObservation)
    (hpins : obs.hasConfiguredPins = true)
    (h : validateHandshake profile reqCert obs = true) :
    obs.peerCertVerified = true ∧ obs.peerPinMatched = true := by
  unfold validateHandshake at h
  simp only [hpins, Bool.not_true, Bool.false_or, Bool.and_eq_true] at h
  exact h.2

/-- Layer-7 Post-Quantum Envelope directional AAD encoding matching
    `hl7hippo_vault::envelope::encode_envelope_aad`. -/
def envelopeAad (tenant sender recipient contentType seqBytes : List Nat) : List Nat :=
  framePart tenant ++ framePart sender ++ framePart recipient ++
  framePart contentType ++ framePart seqBytes

/-- Theorem 6 (Envelope AAD Injectivity): Distinct `(tenant, sender, recipient, contentType, seq)`
    tuples can never produce colliding AEAD associated data. -/
theorem envelopeAad_injective
    {t1 s1 r1 c1 q1 t2 s2 r2 c2 q2 : List Nat}
    (h : envelopeAad t1 s1 r1 c1 q1 = envelopeAad t2 s2 r2 c2 q2) :
    t1 = t2 ∧ s1 = s2 ∧ r1 = r2 ∧ c1 = c2 ∧ q1 = q2 := by
  simp only [envelopeAad, List.append_assoc] at h
  obtain ⟨ht, h1⟩ := framePart_append_inj h
  obtain ⟨hs, h2⟩ := framePart_append_inj h1
  obtain ⟨hr, h3⟩ := framePart_append_inj h2
  obtain ⟨hc, hq_framed⟩ := framePart_append_inj h3
  have hq_eq : framePart q1 ++ [] = framePart q2 ++ [] := by simpa using hq_framed
  obtain ⟨hq, _⟩ := framePart_append_inj hq_eq
  exact ⟨ht, hs, hr, hc, hq⟩

/-- Theorem 7 (Anti-Reflection): Swapping sender and recipient (`A -> B` vs `B -> A`)
    for `A ≠ B` always produces distinct AEAD associated data. -/
theorem envelopeAad_anti_reflection
    {t a b c1 c2 q1 q2 : List Nat} (hne : a ≠ b) :
    envelopeAad t a b c1 q1 ≠ envelopeAad t b a c2 q2 := by
  intro heq
  exact hne (envelopeAad_injective heq).2.1

/-- Anti-replay sliding window state matching `hl7hippo_vault::envelope::ReplayWindow`. -/
structure ReplayWindow where
  highest : Nat
  seen : List Nat
  bounded : ∀ s ∈ seen, s ≤ highest

def windowSize : Nat := 64

/-- Atomic check-and-record operation for incoming envelope sequence numbers. -/
def acceptSeq (w : ReplayWindow) (seq : Nat) : Option ReplayWindow :=
  if _hzero : seq = 0 then
    none
  else if hgt : seq > w.highest then
    some
      { highest := seq
        seen := seq :: w.seen
        bounded := by
          intro s hs
          simp only [List.mem_cons] at hs
          cases hs with
          | inl hEq => subst hEq; omega
          | inr hMem =>
              have hle := w.bounded s hMem
              omega }
  else if _hstale : w.highest - seq ≥ windowSize then
    none
  else if _hdup : seq ∈ w.seen then
    none
  else
    some
      { highest := w.highest
        seen := seq :: w.seen
        bounded := by
          intro s hs
          simp only [List.mem_cons] at hs
          cases hs with
          | inl hEq => subst hEq; omega
          | inr hMem => exact w.bounded s hMem }

/-- Theorem 8 (Zero Sequence Rejected): Sequence number `0` is always rejected. -/
theorem replay_zero_rejected (w : ReplayWindow) : acceptSeq w 0 = none := by
  simp [acceptSeq]

/-- Theorem 9 (Monotonic High-Water Mark): Every accepted sequence preserves `w.highest ≤ w'.highest`. -/
theorem replay_highest_monotone (w w' : ReplayWindow) (seq : Nat)
    (h : acceptSeq w seq = some w') :
    w.highest ≤ w'.highest := by
  unfold acceptSeq at h
  split at h
  · contradiction
  · split at h
    · injection h with hw
      subst hw
      dsimp only
      omega
    · split at h
      · contradiction
      · split at h
        · contradiction
        · injection h with hw
          subst hw
          dsimp only
          omega

/-- Theorem 10 (No Duplicate Acceptance): Once `seq` is accepted, any immediate replay
    of `seq` against the updated window is provably rejected. -/
theorem replay_no_duplicate_accept (w w' : ReplayWindow) (seq : Nat)
    (h : acceptSeq w seq = some w') :
    acceptSeq w' seq = none := by
  unfold acceptSeq at h
  split at h
  · contradiction
  · rename_i hne0
    split at h
    · injection h with hw
      subst hw
      unfold acceptSeq
      simp [hne0, windowSize]
    · split at h
      · contradiction
      · split at h
        · contradiction
        · rename_i hnotgt hnotstale _
          injection h with hw
          subst hw
          unfold acceptSeq
          simp [hne0, hnotgt, hnotstale]

/-- Theorem 11 (Persistent Replay Immunity): Any previously seen sequence `s ∈ w.seen`
    remains rejected after accepting any new sequence `seq`. -/
theorem replay_prior_seen_rejected (w w' : ReplayWindow) (seq s : Nat)
    (hs_mem : s ∈ w.seen)
    (h : acceptSeq w seq = some w') :
    acceptSeq w' s = none := by
  have hle_old : s ≤ w.highest := w.bounded s hs_mem
  have hmon : w.highest ≤ w'.highest := replay_highest_monotone w w' seq h
  have hle_new : s ≤ w'.highest := Nat.le_trans hle_old hmon
  have hs_in_new : s ∈ w'.seen := by
    unfold acceptSeq at h
    split at h
    · contradiction
    · split at h
      · injection h with hw
        subst hw
        exact List.mem_cons_of_mem _ hs_mem
      · split at h
        · contradiction
        · split at h
          · contradiction
          · injection h with hw
            subst hw
            exact List.mem_cons_of_mem _ hs_mem
  unfold acceptSeq
  split
  · rfl
  · split
    · omega
    · split
      · rfl
      · simp [hs_in_new]

end Hl7Hippo.PqTlsPolicy
