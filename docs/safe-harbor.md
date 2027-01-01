# Provable HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification

`hl7hippo` includes a **zero-dependency, zero-allocation (steady-state), formally verified HIPAA Safe Harbor de-identification engine** built directly into `hl7hippo-core` and exposed across **Rust**, **Python**, and **C99 FFI**.

Instead of constructing an intermediate AST or mutating heap-allocated strings, `redact_safe_harbor_into` walks the SIMD-indexed `Tape` in a single pass using a **64-bit per-segment PHI field bitmask (`O(popcnt)`)** and **coalesced `memcpy`** of untouched clinical spans — achieving **>2.0 GiB/s single-core (3.12M msg/s, 0.0 allocs/msg)** and **3.74 GiB/s 16-core (5.66M msg/s)** on 100,000 mixed clinical HL7 v2 messages.

---

## Verified Throughput (`batch_100k.hl7`, 100,000 messages, 66.11 MiB)

Measured on Apple M4 Max (16 cores, `arm64`, `aarch64-neon-64B`, release build with LTO):

| Workload | Language / API | Wall Time | Throughput (MiB/s) | Messages/s | Latency (µs/msg) | Allocs/msg |
|---|---|---:|---:|---:|---:|---:|
| 16-core `batch_redact_safe_harbor` (default) | Rust (`hl7hippo`) | **17.67 ms** | **3,742.16** | **5,660,858** | **0.177** | — |
| 16-core `batch_redact_safe_harbor` (SipHash-2-4 key) | Rust (`hl7hippo`) | **18.87 ms** | **3,503.42** | **5,299,709** | **0.189** | — |
| 16-core `batch_safe_harbor` (GIL-released) | Python (`hl7hippo`) | **23.11 ms** | **2,860.96** | **4,327,841** | **0.231** | — |
| 1-core `parse` + `redact_safe_harbor_into` (default) | Rust (`hl7hippo-core`) | **32.06 ms** | **2,061.76** | **3,118,880** | **0.321** | **0.0** |
| 1-core `parse` + `redact_safe_harbor_into` (SipHash-2-4 key) | Rust (`hl7hippo-core`) | **36.69 ms** | **1,801.65** | **2,725,408** | **0.367** | **0.0** |

Steady-state **0 heap allocations/msg** for both standard redaction and keyed SipHash-2-4 pseudonymization is enforced on every test run via a global counting allocator in [`crates/hl7hippo-core/tests/zero_alloc.rs`](../crates/hl7hippo-core/tests/zero_alloc.rs).

---

## HIPAA 45 CFR § 164.514(b)(2) Policy Coverage

### Field Classification Matrix (`classify_hipaa_field`)

| Segment | Redacted (`Redact`) | Pseudonymized or Redacted (`Pseudonymize`) | Generalized to Year (`YearOnly`) | Generalized to 3-Digit ZIP (`Zip3`) | Clinical / Structural Preserved (`Keep`) |
|---|---|---|---|---|---|
| `MSH` | — | `MSH-10` (if `pseudonym_key` set, else `Keep`) | `MSH-7` | — | `MSH-1`, `MSH-2`, `MSH-3..6`, `MSH-9`, `MSH-11`, `MSH-12` |
| `EVN` | `EVN-5` | — | `EVN-2`, `EVN-6` | — | `EVN-1` (event type) |
| `PID` | `PID-5/6/9` (names), `PID-12` (county), `PID-13/14` (phone/fax/email), `PID-19` (SSN), `PID-20` (license), `PID-21` (mother ID) | `PID-2/3/4` (MRN), `PID-18` (account) | `PID-7` (**birth date**, age > 89 suppressed), `PID-29` (death date) | `PID-11` (address → `^^^^<zip3>`) | `PID-1`, `PID-8` (sex), `PID-10` (race), `PID-22` (ethnicity) |
| `PD1` | `PD1-3`, `PD1-4` | — | — | — | all other fields |
| `NK1` | `NK1-2/13/30/31/32` (names/org), `NK1-5/6/7/33` (phones) | — | `NK1-16` (**birth date**, age > 89 suppressed) | `NK1-4` | `NK1-1`, `NK1-3` (relationship) |
| `PV1` | `PV1-7/8/9/17/52` (clinicians) | `PV1-19`, `PV1-50` (visit IDs) | `PV1-44`, `PV1-45` (admit/discharge) | — | `PV1-2` (patient class), `PV1-3`, `PV1-4`, `PV1-10` (service) |
| `ORC` | `ORC-10/11/12/14/19` (providers/phone) | — | `ORC-9`, `ORC-15` | — | `ORC-1` (order control) |
| `OBR` | `OBR-10/16/17/28/32/33/34/35` (providers/phone) | — | `OBR-6/7/8/14/22` | — | `OBR-4` (LOINC/CPT service ID), `OBR-25` (status) |
| `OBX` | `OBX-16/23/25` (observer/org); optional `OBX-5` when `redact_obx_narrative=true` and `OBX-2 ∈ {ST, TX, FT}` | — | `OBX-14`, `OBX-19` | — | `OBX-1/2/3/4`, `OBX-5` (numeric/coded), `OBX-6/7/8/11` |
| `NTE` | `NTE-3` (comment, default `redact_nte=true`) | — | — | — | `NTE-1`, `NTE-2` |
| `AL1` | — | — | `AL1-6` | — | `AL1-2/3/4` (allergen & severity) |
| `DG1` | `DG1-16` (clinician) | — | `DG1-5` | — | `DG1-3` (ICD-10 diagnosis code) |
| `IN1` | `IN1-2/10/16/17/36/49` (plan/insured/policy) | — | `IN1-18` (**birth date**, age > 89 suppressed) | `IN1-19` | all other fields |
| `GT1` | `GT1-1/2/3/4/6/7/12/16` (ID/name/phone/SSN) | — | `GT1-8` (**birth date**, age > 89 suppressed) | `GT1-5` | all other fields |
| `MRG` | `MRG-7` (prior name) | `MRG-1/2/3/4/5/6` (prior MRN/account/visit) | — | — | all other fields |
| `TXA` | `TXA-5/9/10/11/22` (providers) | — | `TXA-4/6/7/8` | — | `TXA-2` (doc type), `TXA-3` (content presentation) |
| `SCH` | `SCH-1/2/12/13/16/17/20/21` (IDs/contacts/phones) | — | — | — | all other fields |

### Federal 17 Low-Population 3-Digit ZIP Rule (§ 164.514(b)(2)(i)(B))

Component 5 (Postal Code) of every HL7 XAD address field (`PID-11`, `NK1-4`, `IN1-19`, `GT1-5`) is generalized to `^^^^<zip3>` (dropping street, apartment, city, state, county, and sub-ZIP digits). If the 3-digit prefix matches any of the **17 federal restricted low-population ZIP3 prefixes** (US Census population ≤ 20,000):

```text
036, 059, 063, 102, 203, 556, 692, 790, 821, 823, 830, 831, 878, 879, 884, 890, 893
```

it is automatically mapped to `^^^^000`.

### Age > 89 Birth-Year Suppression (§ 164.514(b)(2)(i)(C))

All date fields drop month, day, hour, minute, second, and timezone, emitting only the 4-digit year `YYYY`. On birth date fields (`PID-7`, `NK1-16`, `IN1-18`, `GT1-8`), whenever `reference_year - birth_year > 89`, the year is suppressed to empty `""` (e.g., for `reference_year = 2026`, `1937` is preserved as age 89, while `1936` and earlier are suppressed).

### Deterministic Longitudinal Pseudonymization (Zero External Deps)

When a 16-byte `pseudonym_key` is provided, `hl7hippo` uses a **pure-Rust, stack-allocated SipHash-2-4 PRF** (domain-separated across `MRN`, `ACC`, and `CTRL`) to replace MRNs (`PID-2/3/4`, `MRG-1/2/4/5/6`), account/visit numbers (`PID-18`, `PV1-19/50`, `MRG-3`), and `MSH-10` control IDs with `P_<16hex>`. This enables longitudinal patient record linkage across ADT, ORU, and ORM feeds without storing PHI or allocating on the heap.

---

## API Examples

### Python

```python
import hl7hippo

raw = (
    "MSH|^~\\&|HIS|HOSP|RIS|RAD|20260115143022||ADT^A01|MSG001|P|2.5.1\r"
    "PID|1||MRN12345||DOE^JANE||19350512|F|||123 MAIN ST^^CHARLESTOWN^NH^03603^USA||(617)555-0100|||||ACC9|123-45-6789\r"
    "OBX|1|NM|2345-7^Glucose^LN||95|mg/dL|70-99|N|||F\r"
    "NTE|1|L|Call Jane at 617-555-0100\r"
)

# 1. Single-message Safe Harbor (returns de-identified ER7 bytes)
deid_bytes = hl7hippo.safe_harbor(raw)

# 2. Method on parsed Message
msg = hl7hippo.parse(raw)
deid_bytes = msg.safe_harbor(replacement="[REDACTED]", reference_year=2026)

# 3. Single-message Safe Harbor with audit counts & longitudinal pseudonymization
deid_bytes, audit = hl7hippo.safe_harbor_with_audit(
    raw,
    reference_year=2026,
    redact_obx_narrative=True,
    pseudonym_key=b"0123456789abcdef",
)
print(audit)
# {'fields_redacted': 4, 'dates_generalized': 1, 'ages_over_89_suppressed': 1,
#  'zips_generalized': 1, 'restricted_zips_zeroed': 1, 'fields_pseudonymized': 3, ...}

# 4. 16-core Rayon parallel batch Safe Harbor (GIL released)
with open("benchmarks/data/batch_100k.hl7", "rb") as f:
    deid_batch, batch_audit = hl7hippo.batch_safe_harbor(f.read(), replacement="")
```

### Rust

```rust
use hl7hippo::{
    ParseMode, Parser, PhiAction, SafeHarborConfig, batch_redact_safe_harbor,
    redact_safe_harbor_into,
};

let mut parser = Parser::new();
let mut out = Vec::with_capacity(4096);
let cfg = SafeHarborConfig::default()
    .with_reference_year(2026)
    .with_pseudonym_key(*b"0123456789abcdef")
    .with_custom_rule("PV1", 3, PhiAction::Redact); // optional override

let msg = parser.parse(raw)?;
let audit = redact_safe_harbor_into(&msg, &cfg, &mut out); // 0 heap allocs in steady state!

// Parallel multi-message batch de-identification:
let (batch_out, batch_audit) = batch_redact_safe_harbor(raw_batch, ParseMode::Lenient, &cfg)?;
```

### C99 FFI (`hl7hippo.h`)

```c
#include "hl7hippo.h"

Hl7Parser* parser = hl7_parser_new();
Hl7Message* msg = hl7_parse(parser, raw_bytes, raw_len);

/* Query exact required buffer size (replacement_ptr = NULL uses default "[REDACTED]") */
int64_t needed = hl7_message_redact_safe_harbor(msg, 2026, NULL, 0, NULL, 0);
uint8_t* out = malloc((size_t)needed);
int64_t written = hl7_message_redact_safe_harbor(msg, 2026, NULL, 0, out, (size_t)needed);

free(out);
hl7_parser_free(parser);
```

---

## Formal Verification Proofs

The Safe Harbor engine is verified across both **unbounded Lean 4 mathematical proofs (0 `sorry`, 0 Mathlib)** and **AWS Kani bounded model checking on the compiled Rust code** (see [`formal/README.md`](../formal/README.md)):

- **Lean 4 — [`formal/lean/Hl7Hippo/TypedHl7.lean`](../formal/lean/Hl7Hippo/TypedHl7.lean) & [`formal/lean/Hl7Hippo/SafeHarbor.lean`](../formal/lean/Hl7Hippo/SafeHarbor.lean)**:
  - `Hl7Hippo.Typed.segmentKind_roundtrip_standard`
  - `Hl7Hippo.Typed.typedSegment_preserves_field_count`
  - `Hl7Hippo.SafeHarbor.safeHarbor_non_interference` — proves **zero bits of direct PHI can leak** across clinically equivalent messages
  - `Hl7Hippo.SafeHarbor.safeHarbor_zero_direct_phi_leak`
  - `Hl7Hippo.SafeHarbor.safeHarbor_preserves_clinical_fields`
  - `Hl7Hippo.SafeHarbor.safeHarbor_idempotent`
  - `Hl7Hippo.SafeHarbor.safeHarbor_date_length_le_4_and_age89`
  - `Hl7Hippo.SafeHarbor.safeHarbor_zip3_restricted_all_zeroed`
- **AWS Kani — [`crates/hl7hippo-core/src/kani_proofs.rs`](../crates/hl7hippo-core/src/kani_proofs.rs)**:
  - `proof_safe_harbor_zip3_restricted_exact`
  - `proof_safe_harbor_date_year_only_and_age89`
  - `proof_safe_harbor_classify_total_and_clinical_safe`
