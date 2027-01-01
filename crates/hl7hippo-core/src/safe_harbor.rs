//! Zero-dependency, zero-allocation (steady-state) HIPAA 45 CFR § 164.514(b)(2)
//! Safe Harbor De-Identification engine for HL7 v2.x messages.
//!
//! Operates directly over the SIMD-indexed `Tape` in a single pass with coalesced
//! `memcpy` of untouched clinical spans and stack-allocated SipHash-2-4
//! pseudonymization (`P_<16hex>`), achieving multi-GiB/s throughput with 0 heap
//! allocations per message in steady state.

#[cfg(feature = "parallel")]
use crate::delimiters::ParseMode;
use crate::message::Message;
use crate::tape::SegmentEntry;

#[cfg(feature = "parallel")]
use crate::delimiters::ParseError;

/// HIPAA 45 CFR § 164.514(b)(2) Safe Harbor identifier category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HipaaCategory {
    Name,
    GeographicSubdivision,
    DateElement,
    BirthDate,
    PhoneFax,
    Email,
    Ssn,
    Mrn,
    AccountNumber,
    LicenseOrDevice,
    FreeTextNarrative,
    OtherIdentifier,
}

/// De-identification action applied to an HL7 field under Safe Harbor policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhiAction {
    /// Preserve clinical/non-PHI bytes verbatim.
    Keep,
    /// Replace non-empty field with `SafeHarborConfig::replacement`.
    Redact,
    /// Generalize HL7 TS/DT date to 4-digit year (`YYYY`), suppressing birth years
    /// where age > 89 (`reference_year - birth_year > 89`) per § 164.514(b)(2)(i)(C).
    YearOnly { is_birth_date: bool },
    /// Generalize HL7 XAD address to `^^^^<zip3>`, zeroing the 17 federal restricted
    /// low-population 3-digit ZIP prefixes to `000` per § 164.514(b)(2)(i)(B).
    Zip3,
    /// Replace with deterministic keyed SipHash-2-4 token `P_<16hex>` when
    /// `SafeHarborConfig::pseudonym_key` is `Some`; otherwise fall back to `Redact`
    /// (or `Keep` for `MSH-10` control ID).
    Pseudonymize,
}

/// Outcome of generalizing an HL7 XAD address field to a HIPAA Safe Harbor 3-digit ZIP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zip3Result {
    /// Safe 3-digit ZIP prefix (population > 20,000).
    Safe([u8; 3]),
    /// Federal restricted low-population 3-digit ZIP mapped to `000`.
    RestrictedZeroed,
    /// No valid 3-digit numeric postal code found in component 5.
    Missing,
}

/// Configuration for HIPAA 45 CFR § 164.514(b)(2) Safe Harbor de-identification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeHarborConfig {
    /// Replacement string for redacted fields (default: `"[REDACTED]"`). May be `""`.
    pub replacement: String,
    /// Reference year used for § 164.514(b)(2)(i)(C) age > 89 birth-year suppression (default: `2026`).
    pub reference_year: u16,
    /// Suppress birth dates where `reference_year - birth_year > 89` (default: `true`).
    pub suppress_age_over_89: bool,
    /// Keep 4-digit year on date fields (`true`) or fully redact them (`false`) (default: `true`).
    pub preserve_year_only: bool,
    /// Keep safe 3-digit ZIP (`^^^^<zip3>`) on address fields (`true`) or fully redact (`false`) (default: `true`).
    pub preserve_zip3: bool,
    /// If `false` (default), empty PHI fields remain empty `||` to preserve HL7 sparsity.
    pub redact_empty_fields: bool,
    /// If `true`, redact free-text `OBX-5` observations when `OBX-2` is `ST`, `TX`, or `FT` (default: `false`).
    pub redact_obx_narrative: bool,
    /// If `true` (default), redact `NTE-3` free-text comments which commonly contain PHI.
    pub redact_nte: bool,
    /// Optional 128-bit SipHash-2-4 key for deterministic longitudinal pseudonymization (`P_<16hex>`)
    /// of MRNs, Account/Visit numbers, and `MSH-10` control IDs (default: `None`).
    pub pseudonym_key: Option<[u8; 16]>,
    /// Optional user policy overrides `(segment_id, field_1based, PhiAction)`.
    /// Later rules take precedence over earlier rules.
    pub custom_rules: Vec<(String, usize, PhiAction)>,
}

impl Default for SafeHarborConfig {
    fn default() -> Self {
        Self {
            replacement: "[REDACTED]".to_string(),
            reference_year: 2026,
            suppress_age_over_89: true,
            preserve_year_only: true,
            preserve_zip3: true,
            redact_empty_fields: false,
            redact_obx_narrative: false,
            redact_nte: true,
            pseudonym_key: None,
            custom_rules: Vec::new(),
        }
    }
}

impl SafeHarborConfig {
    /// Create a default HIPAA Safe Harbor configuration.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_replacement(mut self, replacement: impl Into<String>) -> Self {
        self.replacement = replacement.into();
        self
    }

    pub fn with_reference_year(mut self, year: u16) -> Self {
        self.reference_year = year;
        self
    }

    pub fn with_pseudonym_key(mut self, key: [u8; 16]) -> Self {
        self.pseudonym_key = Some(key);
        self
    }

    pub fn with_custom_rule(
        mut self,
        segment_id: impl Into<String>,
        field_1based: usize,
        action: PhiAction,
    ) -> Self {
        self.custom_rules.push((segment_id.into(), field_1based, action));
        self
    }
}

/// Audit counters produced during Safe Harbor de-identification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SafeHarborAudit {
    /// Number of fields replaced with `replacement` (or stripped due to missing ZIP3/malformed date).
    pub fields_redacted: usize,
    /// Number of date fields generalized to 4-digit year (`YYYY`).
    pub dates_generalized: usize,
    /// Number of birth dates suppressed because age > 89 per § 164.514(b)(2)(i)(C).
    pub ages_over_89_suppressed: usize,
    /// Number of address fields generalized to 3-digit ZIP (`^^^^<zip3>` or `^^^^000`).
    pub zips_generalized: usize,
    /// Subset of `zips_generalized` whose 3-digit prefix matched the 17 federal restricted ZIP3s and was zeroed to `000`.
    pub restricted_zips_zeroed: usize,
    /// Number of identifier fields pseudonymized with `P_<16hex>`.
    pub fields_pseudonymized: usize,
    /// Number of non-PHI clinical/structural fields preserved verbatim.
    pub fields_preserved: usize,
}

impl SafeHarborAudit {
    /// Accumulate another audit summary into `self`.
    #[inline]
    pub fn merge(&mut self, other: Self) {
        self.fields_redacted += other.fields_redacted;
        self.dates_generalized += other.dates_generalized;
        self.ages_over_89_suppressed += other.ages_over_89_suppressed;
        self.zips_generalized += other.zips_generalized;
        self.restricted_zips_zeroed += other.restricted_zips_zeroed;
        self.fields_pseudonymized += other.fields_pseudonymized;
        self.fields_preserved += other.fields_preserved;
    }
}

/// Exact table of all 17 federal restricted low-population 3-digit ZIP code prefixes
/// under 45 CFR § 164.514(b)(2)(i)(B) (US Census population <= 20,000):
///
/// `036, 059, 063, 102, 203, 556, 692, 790, 821, 823, 830, 831, 878, 879, 884, 890, 893`.
#[inline(always)]
pub const fn is_restricted_hipaa_zip3(z: [u8; 3]) -> bool {
    matches!(
        &z,
        b"036"
            | b"059"
            | b"063"
            | b"102"
            | b"203"
            | b"556"
            | b"692"
            | b"790"
            | b"821"
            | b"823"
            | b"830"
            | b"831"
            | b"878"
            | b"879"
            | b"884"
            | b"890"
            | b"893"
    )
}

/// Generalize an HL7 TS/DT date byte slice to its 4-digit ASCII year (`YYYY`)
/// without heap allocations.
///
/// Drops month, day, hour, minute, second, fractional second, and timezone.
/// When `is_birth_date && suppress_age_over_89` and `reference_year - year > 89`,
/// returns `None` per 45 CFR § 164.514(b)(2)(i)(C).
/// Also returns `None` if `raw` does not begin with 4 ASCII digits.
#[inline(always)]
pub const fn generalize_hl7_date(
    raw: &[u8],
    reference_year: u16,
    is_birth_date: bool,
    suppress_age_over_89: bool,
) -> Option<[u8; 4]> {
    if raw.len() < 4 {
        return None;
    }
    let y0 = raw[0];
    let y1 = raw[1];
    let y2 = raw[2];
    let y3 = raw[3];
    if !y0.is_ascii_digit()
        || !y1.is_ascii_digit()
        || !y2.is_ascii_digit()
        || !y3.is_ascii_digit()
    {
        return None;
    }
    let year: u16 = ((y0 - b'0') as u16) * 1000
        + ((y1 - b'0') as u16) * 100
        + ((y2 - b'0') as u16) * 10
        + ((y3 - b'0') as u16);
    if is_birth_date && suppress_age_over_89 && (reference_year as i32 - year as i32 > 89) {
        return None;
    }
    Some([y0, y1, y2, y3])
}

/// Extract and generalize component 5 (Postal Code) from an HL7 XAD address field
/// (e.g., `123 MAIN ST^APT 4B^BOSTON^MA^02115^USA`) into a Safe Harbor 3-digit ZIP.
///
/// Only inspects component 5 of the first repetition so street numbers in component 1
/// can never be mistaken for postal codes. Zero heap allocations.
#[inline]
pub fn generalize_hl7_zip3(raw: &[u8], comp_sep: u8, rep_sep: u8) -> Zip3Result {
    let mut comp_idx = 0usize;
    let mut i = 0usize;
    let len = raw.len();

    while i < len {
        let b = raw[i];
        if b == rep_sep {
            return Zip3Result::Missing;
        }
        if b == comp_sep {
            comp_idx += 1;
            if comp_idx == 4 {
                let start = i + 1;
                if start + 3 <= len {
                    let z0 = raw[start];
                    let z1 = raw[start + 1];
                    let z2 = raw[start + 2];
                    if z0.is_ascii_digit() && z1.is_ascii_digit() && z2.is_ascii_digit() {
                        let z = [z0, z1, z2];
                        return if is_restricted_hipaa_zip3(z) {
                            Zip3Result::RestrictedZeroed
                        } else {
                            Zip3Result::Safe(z)
                        };
                    }
                }
                return Zip3Result::Missing;
            }
        }
        i += 1;
    }
    Zip3Result::Missing
}

/// Exact HIPAA 45 CFR § 164.514(b)(2) Safe Harbor classification for HL7 v2 segments and
/// 1-based field indices.
///
/// Returns `(Option<HipaaCategory>, PhiAction)`. Unknown segments, Z-segments, non-3-byte
/// segment IDs (e.g., `MSHX`), and clinical non-PHI fields (`MSH-1/2/9/11/12`, `PID-8/10/22`,
/// `OBX-2/3/5/6/7/8/11`, `DG1-3`, `AL1-2/3/4`) always return `PhiAction::Keep`.
#[inline]
pub const fn classify_hipaa_field(
    seg_id: &[u8],
    field_1based: usize,
) -> (Option<HipaaCategory>, PhiAction) {
    if seg_id.len() != 3 || field_1based == 0 {
        return (None, PhiAction::Keep);
    }
    let id = [seg_id[0], seg_id[1], seg_id[2]];
    match &id {
        b"MSH" => match field_1based {
            7 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            10 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Keep),
            _ => (None, PhiAction::Keep),
        },
        b"EVN" => match field_1based {
            2 | 6 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            5 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"PID" => match field_1based {
            2..=4 => (Some(HipaaCategory::Mrn), PhiAction::Pseudonymize),
            5 | 6 | 9 => (Some(HipaaCategory::Name), PhiAction::Redact),
            7 => (
                Some(HipaaCategory::BirthDate),
                PhiAction::YearOnly { is_birth_date: true },
            ),
            11 => (Some(HipaaCategory::GeographicSubdivision), PhiAction::Zip3),
            12 => (
                Some(HipaaCategory::GeographicSubdivision),
                PhiAction::Redact,
            ),
            13 | 14 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            18 => (Some(HipaaCategory::AccountNumber), PhiAction::Pseudonymize),
            19 => (Some(HipaaCategory::Ssn), PhiAction::Redact),
            20 => (Some(HipaaCategory::LicenseOrDevice), PhiAction::Redact),
            21 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Redact),
            29 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            _ => (None, PhiAction::Keep),
        },
        b"PD1" => match field_1based {
            3 | 4 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"NK1" => match field_1based {
            2 | 13 | 30..=32 => (Some(HipaaCategory::Name), PhiAction::Redact),
            4 => (Some(HipaaCategory::GeographicSubdivision), PhiAction::Zip3),
            5..=7 | 33 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            16 => (
                Some(HipaaCategory::BirthDate),
                PhiAction::YearOnly { is_birth_date: true },
            ),
            _ => (None, PhiAction::Keep),
        },
        b"PV1" => match field_1based {
            7..=9 | 17 | 52 => (Some(HipaaCategory::Name), PhiAction::Redact),
            19 | 50 => (Some(HipaaCategory::AccountNumber), PhiAction::Pseudonymize),
            44 | 45 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            _ => (None, PhiAction::Keep),
        },
        b"ORC" => match field_1based {
            9 | 15 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            10..=12 | 19 => (Some(HipaaCategory::Name), PhiAction::Redact),
            14 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"OBR" => match field_1based {
            6..=8 | 14 | 22 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            10 | 16 | 28 | 32..=35 => (Some(HipaaCategory::Name), PhiAction::Redact),
            17 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"OBX" => match field_1based {
            14 | 19 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            16 | 23 | 25 => (Some(HipaaCategory::Name), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"NTE" => match field_1based {
            3 => (Some(HipaaCategory::FreeTextNarrative), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"AL1" => match field_1based {
            6 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            _ => (None, PhiAction::Keep),
        },
        b"DG1" => match field_1based {
            5 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            16 => (Some(HipaaCategory::Name), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"IN1" => match field_1based {
            2 | 10 | 36 | 49 => (Some(HipaaCategory::AccountNumber), PhiAction::Redact),
            16 | 17 => (Some(HipaaCategory::Name), PhiAction::Redact),
            18 => (
                Some(HipaaCategory::BirthDate),
                PhiAction::YearOnly { is_birth_date: true },
            ),
            19 => (Some(HipaaCategory::GeographicSubdivision), PhiAction::Zip3),
            _ => (None, PhiAction::Keep),
        },
        b"GT1" => match field_1based {
            1 | 2 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Redact),
            3 | 4 | 16 => (Some(HipaaCategory::Name), PhiAction::Redact),
            5 => (Some(HipaaCategory::GeographicSubdivision), PhiAction::Zip3),
            6 | 7 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            8 => (
                Some(HipaaCategory::BirthDate),
                PhiAction::YearOnly { is_birth_date: true },
            ),
            12 => (Some(HipaaCategory::Ssn), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"MRG" => match field_1based {
            1 | 2 | 4..=6 => (Some(HipaaCategory::Mrn), PhiAction::Pseudonymize),
            3 => (Some(HipaaCategory::AccountNumber), PhiAction::Pseudonymize),
            7 => (Some(HipaaCategory::Name), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"TXA" => match field_1based {
            4 | 6..=8 => (
                Some(HipaaCategory::DateElement),
                PhiAction::YearOnly { is_birth_date: false },
            ),
            5 | 9..=11 | 22 => (Some(HipaaCategory::Name), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        b"SCH" => match field_1based {
            1 | 2 => (Some(HipaaCategory::OtherIdentifier), PhiAction::Redact),
            12 | 16 | 20 => (Some(HipaaCategory::Name), PhiAction::Redact),
            13 | 17 | 21 => (Some(HipaaCategory::PhoneFax), PhiAction::Redact),
            _ => (None, PhiAction::Keep),
        },
        _ => (None, PhiAction::Keep),
    }
}

// ============================================================================
// Pure-Rust SipHash-2-4 Pseudonymizer (0 external dependencies, 0 heap allocs)
// ============================================================================

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Pure-Rust streaming SipHash-2-4 over multiple byte slices (RFC / Aumasson-Bernstein spec).
#[inline]
pub(crate) fn siphash24_parts(key: &[u8; 16], parts: &[&[u8]]) -> u64 {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);

    let mut v0 = k0 ^ 0x736f_6d65_7073_6575u64;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6du64;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261u64;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573u64;

    let mut buf = [0u8; 8];
    let mut buf_len = 0usize;
    let mut total_len = 0usize;

    for &part in parts {
        total_len = total_len.wrapping_add(part.len());
        let mut slice = part;
        if buf_len > 0 {
            let take = (8 - buf_len).min(slice.len());
            buf[buf_len..buf_len + take].copy_from_slice(&slice[..take]);
            buf_len += take;
            slice = &slice[take..];
            if buf_len == 8 {
                let m = u64::from_le_bytes(buf);
                v3 ^= m;
                sipround(&mut v0, &mut v1, &mut v2, &mut v3);
                sipround(&mut v0, &mut v1, &mut v2, &mut v3);
                v0 ^= m;
                buf_len = 0;
            }
        }
        while slice.len() >= 8 {
            let m = u64::from_le_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            v3 ^= m;
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
            v0 ^= m;
            slice = &slice[8..];
        }
        if !slice.is_empty() {
            buf[..slice.len()].copy_from_slice(slice);
            buf_len = slice.len();
        }
    }

    let mut b: u64 = ((total_len & 0xFF) as u64) << 56;
    for (idx, &byte) in buf[..buf_len].iter().enumerate() {
        b |= (byte as u64) << (idx * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xFF;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Compute a deterministic, domain-separated SipHash-2-4 pseudonym token `P_<16hex>`
/// directly into the caller's 18-byte stack buffer (zero heap allocations).
#[inline]
pub fn pseudonymize_bytes(key: &[u8; 16], domain: &[u8], val: &[u8], out: &mut [u8; 18]) {
    let hash = siphash24_parts(key, &[domain, &[0xFF], val]);
    out[0] = b'P';
    out[1] = b'_';
    let mut i = 0usize;
    while i < 16 {
        let shift = (15 - i) * 4;
        out[2 + i] = HEX_LOWER[((hash >> shift) & 0x0F) as usize];
        i += 1;
    }
}

#[inline(always)]
fn domain_for_category(cat: Option<HipaaCategory>) -> &'static [u8] {
    match cat {
        Some(HipaaCategory::Mrn) => b"MRN",
        Some(HipaaCategory::AccountNumber) => b"ACC",
        Some(HipaaCategory::OtherIdentifier) => b"CTRL",
        _ => b"PHI",
    }
}

// ============================================================================
// Packed Segment IDs for O(1) Fast-Path Dispatch
// ============================================================================

const ID_MSH: u32 = SegmentEntry::pack_id(*b"MSH");
const ID_EVN: u32 = SegmentEntry::pack_id(*b"EVN");
const ID_PID: u32 = SegmentEntry::pack_id(*b"PID");
const ID_PD1: u32 = SegmentEntry::pack_id(*b"PD1");
const ID_NK1: u32 = SegmentEntry::pack_id(*b"NK1");
const ID_PV1: u32 = SegmentEntry::pack_id(*b"PV1");
const ID_ORC: u32 = SegmentEntry::pack_id(*b"ORC");
const ID_OBR: u32 = SegmentEntry::pack_id(*b"OBR");
const ID_OBX: u32 = SegmentEntry::pack_id(*b"OBX");
const ID_NTE: u32 = SegmentEntry::pack_id(*b"NTE");
const ID_AL1: u32 = SegmentEntry::pack_id(*b"AL1");
const ID_DG1: u32 = SegmentEntry::pack_id(*b"DG1");
const ID_IN1: u32 = SegmentEntry::pack_id(*b"IN1");
const ID_GT1: u32 = SegmentEntry::pack_id(*b"GT1");
const ID_MRG: u32 = SegmentEntry::pack_id(*b"MRG");
const ID_TXA: u32 = SegmentEntry::pack_id(*b"TXA");
const ID_SCH: u32 = SegmentEntry::pack_id(*b"SCH");

/// Exact 64-bit bitmask of 1-based field indices that may have a non-`Keep` HIPAA Safe Harbor
/// action for a standard 3-byte segment ID (highest HIPAA field is `PV1-52` < 64).
#[inline(always)]
const fn segment_phi_mask(
    id_u32: u32,
    has_pseudonym_key: bool,
    redact_nte: bool,
    obx_is_narrative: bool,
) -> u64 {
    match id_u32 {
        ID_MSH => {
            if has_pseudonym_key {
                (1u64 << 7) | (1u64 << 10)
            } else {
                1u64 << 7
            }
        }
        ID_EVN => (1u64 << 2) | (1u64 << 5) | (1u64 << 6),
        ID_PID => {
            (1u64 << 2)
                | (1u64 << 3)
                | (1u64 << 4)
                | (1u64 << 5)
                | (1u64 << 6)
                | (1u64 << 7)
                | (1u64 << 9)
                | (1u64 << 11)
                | (1u64 << 12)
                | (1u64 << 13)
                | (1u64 << 14)
                | (1u64 << 18)
                | (1u64 << 19)
                | (1u64 << 20)
                | (1u64 << 21)
                | (1u64 << 29)
        }
        ID_PD1 => (1u64 << 3) | (1u64 << 4),
        ID_NK1 => {
            (1u64 << 2)
                | (1u64 << 4)
                | (1u64 << 5)
                | (1u64 << 6)
                | (1u64 << 7)
                | (1u64 << 13)
                | (1u64 << 16)
                | (1u64 << 30)
                | (1u64 << 31)
                | (1u64 << 32)
                | (1u64 << 33)
        }
        ID_PV1 => {
            (1u64 << 7)
                | (1u64 << 8)
                | (1u64 << 9)
                | (1u64 << 17)
                | (1u64 << 19)
                | (1u64 << 44)
                | (1u64 << 45)
                | (1u64 << 50)
                | (1u64 << 52)
        }
        ID_ORC => {
            (1u64 << 9)
                | (1u64 << 10)
                | (1u64 << 11)
                | (1u64 << 12)
                | (1u64 << 14)
                | (1u64 << 15)
                | (1u64 << 19)
        }
        ID_OBR => {
            (1u64 << 6)
                | (1u64 << 7)
                | (1u64 << 8)
                | (1u64 << 10)
                | (1u64 << 14)
                | (1u64 << 16)
                | (1u64 << 17)
                | (1u64 << 22)
                | (1u64 << 28)
                | (1u64 << 32)
                | (1u64 << 33)
                | (1u64 << 34)
                | (1u64 << 35)
        }
        ID_OBX => {
            let base = (1u64 << 14) | (1u64 << 16) | (1u64 << 19) | (1u64 << 23) | (1u64 << 25);
            if obx_is_narrative {
                base | (1u64 << 5)
            } else {
                base
            }
        }
        ID_NTE => {
            if redact_nte {
                1u64 << 3
            } else {
                0
            }
        }
        ID_AL1 => 1u64 << 6,
        ID_DG1 => (1u64 << 5) | (1u64 << 16),
        ID_IN1 => {
            (1u64 << 2)
                | (1u64 << 10)
                | (1u64 << 16)
                | (1u64 << 17)
                | (1u64 << 18)
                | (1u64 << 19)
                | (1u64 << 36)
                | (1u64 << 49)
        }
        ID_GT1 => {
            (1u64 << 1)
                | (1u64 << 2)
                | (1u64 << 3)
                | (1u64 << 4)
                | (1u64 << 5)
                | (1u64 << 6)
                | (1u64 << 7)
                | (1u64 << 8)
                | (1u64 << 12)
                | (1u64 << 16)
        }
        ID_MRG => {
            (1u64 << 1)
                | (1u64 << 2)
                | (1u64 << 3)
                | (1u64 << 4)
                | (1u64 << 5)
                | (1u64 << 6)
                | (1u64 << 7)
        }
        ID_TXA => {
            (1u64 << 4)
                | (1u64 << 5)
                | (1u64 << 6)
                | (1u64 << 7)
                | (1u64 << 8)
                | (1u64 << 9)
                | (1u64 << 10)
                | (1u64 << 11)
                | (1u64 << 22)
        }
        ID_SCH => {
            (1u64 << 1)
                | (1u64 << 2)
                | (1u64 << 12)
                | (1u64 << 13)
                | (1u64 << 16)
                | (1u64 << 17)
                | (1u64 << 20)
                | (1u64 << 21)
        }
        _ => 0,
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn apply_phi_action(
    action: PhiAction,
    cat: Option<HipaaCategory>,
    f_bytes: &[u8],
    cfg: &SafeHarborConfig,
    repl_bytes: &[u8],
    comp_sep: u8,
    rep_sep: u8,
    out: &mut Vec<u8>,
    audit: &mut SafeHarborAudit,
) {
    match action {
        PhiAction::Keep => unreachable!(),
        PhiAction::Redact => {
            out.extend_from_slice(repl_bytes);
            audit.fields_redacted += 1;
        }
        PhiAction::YearOnly { is_birth_date } => {
            if !cfg.preserve_year_only {
                out.extend_from_slice(repl_bytes);
                audit.fields_redacted += 1;
            } else if f_bytes.len() >= 4
                && f_bytes[0].is_ascii_digit()
                && f_bytes[1].is_ascii_digit()
                && f_bytes[2].is_ascii_digit()
                && f_bytes[3].is_ascii_digit()
            {
                match generalize_hl7_date(
                    f_bytes,
                    cfg.reference_year,
                    is_birth_date,
                    cfg.suppress_age_over_89,
                ) {
                    Some(year_bytes) => {
                        out.extend_from_slice(&year_bytes);
                        audit.dates_generalized += 1;
                    }
                    None => {
                        // Age > 89 suppressed per 45 CFR § 164.514(b)(2)(i)(C): emit empty.
                        audit.ages_over_89_suppressed += 1;
                    }
                }
            } else {
                // Non-empty malformed date value: redact to prevent accidental PHI leakage.
                out.extend_from_slice(repl_bytes);
                audit.fields_redacted += 1;
            }
        }
        PhiAction::Zip3 => {
            if !cfg.preserve_zip3 {
                out.extend_from_slice(repl_bytes);
                audit.fields_redacted += 1;
            } else {
                match generalize_hl7_zip3(f_bytes, comp_sep, rep_sep) {
                    Zip3Result::Safe(z) => {
                        let out_zip = [comp_sep, comp_sep, comp_sep, comp_sep, z[0], z[1], z[2]];
                        out.extend_from_slice(&out_zip);
                        audit.zips_generalized += 1;
                    }
                    Zip3Result::RestrictedZeroed => {
                        let out_zip = [comp_sep, comp_sep, comp_sep, comp_sep, b'0', b'0', b'0'];
                        out.extend_from_slice(&out_zip);
                        audit.zips_generalized += 1;
                        audit.restricted_zips_zeroed += 1;
                    }
                    Zip3Result::Missing => {
                        // Strip street/city/state/county without leaking anything.
                        audit.fields_redacted += 1;
                    }
                }
            }
        }
        PhiAction::Pseudonymize => {
            if let Some(ref key) = cfg.pseudonym_key {
                if f_bytes.is_empty() {
                    out.extend_from_slice(repl_bytes);
                    audit.fields_redacted += 1;
                } else {
                    let mut tok = [0u8; 18];
                    pseudonymize_bytes(key, domain_for_category(cat), f_bytes, &mut tok);
                    out.extend_from_slice(&tok);
                    audit.fields_pseudonymized += 1;
                }
            } else {
                out.extend_from_slice(repl_bytes);
                audit.fields_redacted += 1;
            }
        }
    }
}

#[inline(always)]
fn lookup_custom_rule(
    rules: &[(String, usize, PhiAction)],
    seg_id: &[u8],
    field_1based: usize,
) -> Option<PhiAction> {
    for (r_seg, r_field, r_action) in rules.iter().rev() {
        if *r_field == field_1based && r_seg.as_bytes() == seg_id {
            return Some(*r_action);
        }
    }
    None
}

/// Core single-pass Safe Harbor serializer that appends directly into `out`.
/// Performs strictly 0 heap allocations once `out` has sufficient capacity.
pub(crate) fn redact_safe_harbor_append(
    msg: &Message<'_, '_>,
    cfg: &SafeHarborConfig,
    out: &mut Vec<u8>,
) -> SafeHarborAudit {
    let raw = msg.raw_bytes();
    let tape = msg.tape();
    let delims = tape.delimiters;
    let comp_sep = delims.component;
    let rep_sep = delims.repetition;
    let repl_bytes = cfg.replacement.as_bytes();
    let has_custom = !cfg.custom_rules.is_empty();
    let has_key = cfg.pseudonym_key.is_some();
    let redact_empty = cfg.redact_empty_fields;
    let mut audit = SafeHarborAudit::default();

    for seg in &tape.segments {
        let first_field = seg.first_field as usize;
        let field_count = seg.field_count as usize;
        let f0 = tape.fields[first_field];
        let seg_id_bytes = &raw[f0.start as usize..f0.end()];

        // Pre-check OBX-2 value type once per OBX segment when `redact_obx_narrative` is enabled.
        let obx_is_narrative = cfg.redact_obx_narrative
            && f0.len() == 3
            && seg.id_u32 == ID_OBX
            && field_count > 2
            && {
                let f2 = tape.fields[first_field + 2];
                let vt = &raw[f2.start as usize..f2.end()];
                matches!(vt, b"ST" | b"TX" | b"FT")
            };

        // Fast path (no custom rules): O(popcnt) bitmask jump directly to PHI fields,
        // skipping all untouched clinical fields and memcpy'ing whole segments or coalesced spans!
        if !has_custom {
            let mut mask = if f0.len() == 3 {
                segment_phi_mask(seg.id_u32, has_key, cfg.redact_nte, obx_is_narrative)
            } else {
                0
            };
            if field_count < 64 {
                mask &= (1u64 << field_count) - 1;
            }
            if mask == 0 {
                out.extend_from_slice(&raw[seg.start as usize..seg.end as usize]);
                out.push(b'\r');
                audit.fields_preserved += field_count.saturating_sub(1);
                continue;
            }

            let mut copy_start = seg.start as usize;
            let mut modified_fields = 0usize;

            while mask != 0 {
                let fi = mask.trailing_zeros() as usize;
                mask &= mask - 1;

                let span = tape.fields[first_field + fi];
                if span.is_verbatim() {
                    continue;
                }
                let f_start = span.start as usize;
                let f_end = span.end();
                let f_bytes = &raw[f_start..f_end];
                if f_bytes.is_empty() && !redact_empty {
                    continue;
                }

                let (cat, mut action) = classify_hipaa_field(seg_id_bytes, fi);
                if seg.id_u32 == ID_MSH && fi == 10 && has_key {
                    action = PhiAction::Pseudonymize;
                } else if obx_is_narrative && fi == 5 {
                    action = PhiAction::Redact;
                }

                out.extend_from_slice(&raw[copy_start..f_start]);
                apply_phi_action(
                    action,
                    cat,
                    f_bytes,
                    cfg,
                    repl_bytes,
                    comp_sep,
                    rep_sep,
                    out,
                    &mut audit,
                );
                copy_start = f_end;
                modified_fields += 1;
            }

            audit.fields_preserved += field_count.saturating_sub(1) - modified_fields;
            out.extend_from_slice(&raw[copy_start..seg.end as usize]);
            out.push(b'\r');
            continue;
        }

        // General path (with user `custom_rules`): evaluates every field with coalesced span memcpy.
        let mut copy_start = seg.start as usize;
        for fi in 1..field_count {
            let span = tape.fields[first_field + fi];
            if span.is_verbatim() {
                audit.fields_preserved += 1;
                continue;
            }

            let (cat, mut action) = classify_hipaa_field(seg_id_bytes, fi);
            if f0.len() == 3 {
                if seg.id_u32 == ID_MSH && fi == 10 && has_key {
                    action = PhiAction::Pseudonymize;
                } else if seg.id_u32 == ID_NTE && fi == 3 && !cfg.redact_nte {
                    action = PhiAction::Keep;
                } else if obx_is_narrative && fi == 5 {
                    action = PhiAction::Redact;
                }
            }

            if let Some(custom_act) = lookup_custom_rule(&cfg.custom_rules, seg_id_bytes, fi) {
                action = custom_act;
            }

            if action == PhiAction::Keep {
                audit.fields_preserved += 1;
                continue;
            }

            let f_start = span.start as usize;
            let f_end = span.end();
            let f_bytes = &raw[f_start..f_end];

            if f_bytes.is_empty() && !redact_empty {
                audit.fields_preserved += 1;
                continue;
            }

            out.extend_from_slice(&raw[copy_start..f_start]);
            apply_phi_action(
                action,
                cat,
                f_bytes,
                cfg,
                repl_bytes,
                comp_sep,
                rep_sep,
                out,
                &mut audit,
            );
            copy_start = f_end;
        }

        out.extend_from_slice(&raw[copy_start..seg.end as usize]);
        out.push(b'\r');
    }

    audit
}

/// De-identify a parsed HL7 v2 `Message` according to HIPAA 45 CFR § 164.514(b)(2)
/// Safe Harbor rules, writing ER7 bytes directly into the caller's reusable `out` buffer.
///
/// Performs **strictly 0 heap allocations** once `out` has capacity for the output message.
pub fn redact_safe_harbor_into(
    msg: &Message<'_, '_>,
    cfg: &SafeHarborConfig,
    out: &mut Vec<u8>,
) -> SafeHarborAudit {
    out.clear();
    let min_cap = msg.raw_bytes().len().saturating_add(64);
    if out.capacity() < min_cap {
        out.reserve(min_cap - out.capacity());
    }
    redact_safe_harbor_append(msg, cfg, out)
}

/// De-identify a parsed HL7 v2 `Message` according to HIPAA 45 CFR § 164.514(b)(2)
/// Safe Harbor rules, returning the de-identified ER7 bytes and audit summary.
pub fn redact_safe_harbor(
    msg: &Message<'_, '_>,
    cfg: &SafeHarborConfig,
) -> (Vec<u8>, SafeHarborAudit) {
    let mut out = Vec::with_capacity(msg.raw_bytes().len().saturating_add(128));
    let audit = redact_safe_harbor_append(msg, cfg, &mut out);
    (out, audit)
}

/// Parallel multi-message HIPAA Safe Harbor de-identification powered by Rayon
/// with thread-local reusable `Parser` arenas and coalesced output buffers.
#[cfg(feature = "parallel")]
pub fn batch_redact_safe_harbor(
    input: &[u8],
    mode: ParseMode,
    cfg: &SafeHarborConfig,
) -> Result<(Vec<u8>, SafeHarborAudit), ParseError> {
    use rayon::prelude::*;

    let msgs = crate::batch::split_messages(input);
    if msgs.is_empty() {
        return Ok((Vec::new(), SafeHarborAudit::default()));
    }

    let chunk_size = (msgs.len() / (rayon::current_num_threads() * 4)).clamp(64, 4096);
    let chunks: Result<Vec<(Vec<u8>, SafeHarborAudit)>, ParseError> = msgs
        .par_chunks(chunk_size)
        .map(|chunk| {
            let est_bytes: usize = chunk.iter().map(|m| m.len() + 32).sum();
            let mut parser = crate::tape::Parser::with_mode(mode);
            let mut chunk_out = Vec::with_capacity(est_bytes);
            let mut chunk_audit = SafeHarborAudit::default();
            for &raw in chunk {
                let msg = parser.parse(raw)?;
                let a = redact_safe_harbor_append(&msg, cfg, &mut chunk_out);
                chunk_audit.merge(a);
            }
            Ok((chunk_out, chunk_audit))
        })
        .collect();

    let chunks = chunks?;
    let total_bytes: usize = chunks.iter().map(|(b, _)| b.len()).sum();
    let mut total_audit = SafeHarborAudit::default();
    for (_, a) in &chunks {
        total_audit.merge(*a);
    }

    // Parallel copy into demand-zeroed `merged` buffer (100% safe Rust; avoids single-threaded
    // OS page-fault bottleneck on multi-tens-of-MiB batches).
    let mut merged = vec![0u8; total_bytes];
    let mut dst_slices: Vec<&mut [u8]> = Vec::with_capacity(chunks.len());
    let mut rem = merged.as_mut_slice();
    for (buf, _) in &chunks {
        let (head, tail) = rem.split_at_mut(buf.len());
        dst_slices.push(head);
        rem = tail;
    }
    dst_slices
        .into_par_iter()
        .zip(chunks.par_iter())
        .for_each(|(dst, (src, _))| {
            dst.copy_from_slice(src);
        });

    Ok((merged, total_audit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::Parser;

    const FULL_CLINICAL_MSG: &[u8] = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r",
        "EVN|A01|20260115143022|||OP99^CLERK^SAM|20260115140000\r",
        "PID|1|EXT01|MRN12345^^^METRO^MR|ALT99|DOE^JANE^M^JR|MAIDEN|19840719|F|ALIAS^J|2106-3^White^CDCREC|123 MAIN ST^APT 4B^BOSTON^MA^02115-1234^USA|SUFFOLK|(617)555-0100|(617)555-0199||||ACC777|123-45-6789|DL998877|MOM123|2186-5^Not Hispanic|||||||20260114120000\r",
        "PD1|||CLINIC_A|1234^PCP^DOC\r",
        "NK1|1|DOE^JOHN|SPO|456 OAK AVE^^CHARLESTOWN^NH^03603^USA|(603)555-1212|(603)555-1313|(603)555-1414||||||ACME CORP|||19300515\r",
        "PV1|1|I|ICU^201^A^METRO|E|||111^ATTEND^DR|222^REFER^DR|333^CONSULT^DR|MED|||||||444^ADMIT^DR||V987654|||||||||||||||||||||||||202601100800|202601151200|||||ALT_V1||555^OTHER^DR\r",
        "ORC|NW|PL1|FL1||||||202601150900|ENT1^USER|VER1^USER|ORD1^DOC||(617)555-2222|202601150905||||ACT1^USER\r",
        "OBR|1|PL1|FL1|24323-8^CMP^LN||202601150910|202601150915|202601150920||COLL1^TECH||||202601150930||ORD1^DOC|(617)555-3333|||||202601151000||||||COPY1^DOC||||PRIN1^DOC|ASST1^DOC|TECH1^DOC|TRAN1^DOC\r",
        "OBX|1|NM|2345-7^Glucose^LN|1|95|mg/dL|70-99|N|||F|||202601150950||OBS1^TECH|||202601150955||||LAB_ORG||MED_DIR\r",
        "OBX|2|ST|NOTE^Clinical Note^L|1|Patient Jane Doe lives at 123 Main St||||||F\r",
        "NTE|1|L|Call Jane at 617-555-0100\r",
        "AL1|1|DA|00000741^Penicillin^RXNORM|SV|Anaphylaxis|20200315\r",
        "DG1|1|I10|E11.9^Type 2 diabetes^I10||202601151000|||||||||||DIAG1^DOC\r",
        "IN1|1|PLAN99|COMP1|||||||GRP55||||||DOE^JANE|SEL|19840719|123 MAIN ST^^BOSTON^MA^02115|||||||||||||||||POL888|||||||||||||INS_ID42\r",
        "GT1|1|G999|DOE^JOHN|DOE^JANE|99 ELM ST^^BUFFALO^NY^10280|(716)555-0001|(716)555-0002|19350101||||999-88-7777||||EMPLOYER_INC\r",
        "MRG|OLD_MRN1|OLD_ALT|OLD_ACC|OLD_PID|OLD_VIS|OLD_AVIS|DOE^JANE_OLD\r",
        "TXA|1|CN|TX|202601150800|AUTH1^DOC|202601150810|202601150820|202601150830|ORIG1^DOC|ASSIGN1^DOC|TRANS1^USER|||||||||||AUTH2^DOC\r",
        "SCH|PL_SCH1|FL_SCH1||||||||||CON1^USER|(617)555-4444|||FILL1^USER|(617)555-5555|||ENT2^USER|(617)555-6666\r",
    )
    .as_bytes();

    #[test]
    fn siphash24_matches_official_reference_vector() {
        // Official SipHash-2-4 test vector from Aumasson & Bernstein (2012):
        // key = 00 01 .. 0f, input = 00 01 .. 0e (15 bytes) => 0xa129ca6149be45e5
        let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        assert_eq!(siphash24_parts(&key, &[&msg]), 0xa129_ca61_49be_45e5);
        // Streaming split across arbitrary chunk boundaries must produce identical hash.
        assert_eq!(
            siphash24_parts(&key, &[&msg[..3], &msg[3..10], &msg[10..]]),
            0xa129_ca61_49be_45e5
        );
    }

    #[test]
    fn all_17_restricted_zip3_prefixes_zeroed_and_safe_preserved() {
        const RESTRICTED: [[u8; 3]; 17] = [
            *b"036", *b"059", *b"063", *b"102", *b"203", *b"556", *b"692", *b"790", *b"821",
            *b"823", *b"830", *b"831", *b"878", *b"879", *b"884", *b"890", *b"893",
        ];
        for z in RESTRICTED {
            assert!(is_restricted_hipaa_zip3(z), "must be restricted: {:?}", z);
            let xad = format!("123 MAIN ST^^TOWN^ST^{}99^USA", std::str::from_utf8(&z).unwrap());
            assert_eq!(
                generalize_hl7_zip3(xad.as_bytes(), b'^', b'~'),
                Zip3Result::RestrictedZeroed
            );
        }

        // Verify exact count across all 1000 numeric 3-digit ZIP prefixes (000..=999).
        let mut count = 0usize;
        for n in 0u16..1000 {
            let z = [
                b'0' + (n / 100) as u8,
                b'0' + ((n / 10) % 10) as u8,
                b'0' + (n % 10) as u8,
            ];
            if is_restricted_hipaa_zip3(z) {
                count += 1;
            }
        }
        assert_eq!(count, 17);

        // Safe ZIP3 (02115 -> 021)
        assert_eq!(
            generalize_hl7_zip3(b"123 MAIN ST^APT 4B^BOSTON^MA^02115-1234^USA", b'^', b'~'),
            Zip3Result::Safe(*b"021")
        );
        // Street number alone must NEVER leak as a ZIP3
        assert_eq!(
            generalize_hl7_zip3(b"123 MAIN ST^^BOSTON^MA", b'^', b'~'),
            Zip3Result::Missing
        );
    }

    #[test]
    fn date_generalization_and_age_89_vs_90_boundary() {
        // Age 89 in 2026 (born 1937): preserved as 1937
        assert_eq!(
            generalize_hl7_date(b"19370101", 2026, true, true),
            Some(*b"1937")
        );
        // Age 90 in 2026 (born 1936): suppressed!
        assert_eq!(generalize_hl7_date(b"19361231", 2026, true, true), None);
        // Non-birth date in 1920 is NOT suppressed as age > 89
        assert_eq!(
            generalize_hl7_date(b"19200501123000-0500", 2026, false, true),
            Some(*b"1920")
        );
        // Suppress disabled => age 90 birth year preserved
        assert_eq!(
            generalize_hl7_date(b"19361231", 2026, true, false),
            Some(*b"1936")
        );
        // Short / non-numeric date => None
        assert_eq!(generalize_hl7_date(b"198", 2026, false, true), None);
        assert_eq!(generalize_hl7_date(b"ABCD0101", 2026, false, true), None);
    }

    #[test]
    fn full_clinical_message_safe_harbor_preserves_clinical_and_strips_phi() {
        let mut parser = Parser::new();
        let cfg = SafeHarborConfig::default();

        let (orig_seg_count, out, audit) = {
            let msg = parser.parse(FULL_CLINICAL_MSG).unwrap();
            let (out, audit) = redact_safe_harbor(&msg, &cfg);
            (msg.segment_count(), out, audit)
        };
        let red = parser.parse(&out).unwrap();

        // Structural & clinical fields preserved byte-for-byte:
        assert_eq!(red.segment_count(), orig_seg_count);
        assert_eq!(red.get("MSH.1").as_deref(), Some("|"));
        assert_eq!(red.get("MSH.2").as_deref(), Some("^~\\&"));
        assert_eq!(red.get("MSH.9.1").as_deref(), Some("ADT"));
        assert_eq!(red.get("MSH.9.2").as_deref(), Some("A01"));
        assert_eq!(red.get("MSH.10").as_deref(), Some("MSG00001")); // preserved without pseudonym key
        assert_eq!(red.get("MSH.11").as_deref(), Some("P"));
        assert_eq!(red.get("MSH.12").as_deref(), Some("2.5.1"));
        assert_eq!(red.get("PID.1").as_deref(), Some("1"));
        assert_eq!(red.get("PID.8").as_deref(), Some("F"));
        assert_eq!(red.get("PID.10.1").as_deref(), Some("2106-3"));
        assert_eq!(red.get("PID.22.1").as_deref(), Some("2186-5"));
        assert_eq!(red.get("PV1.2").as_deref(), Some("I"));
        assert_eq!(red.get("PV1.10").as_deref(), Some("MED"));
        assert_eq!(red.get("OBX[0].2").as_deref(), Some("NM"));
        assert_eq!(red.get("OBX[0].3.1").as_deref(), Some("2345-7"));
        assert_eq!(red.get("OBX[0].5").as_deref(), Some("95"));
        assert_eq!(red.get("OBX[0].6").as_deref(), Some("mg/dL"));
        assert_eq!(red.get("OBX[0].7").as_deref(), Some("70-99"));
        assert_eq!(red.get("OBX[0].8").as_deref(), Some("N"));
        assert_eq!(red.get("OBX[0].11").as_deref(), Some("F"));
        assert_eq!(red.get("AL1.3.1").as_deref(), Some("00000741"));
        assert_eq!(red.get("DG1.3.1").as_deref(), Some("E11.9"));

        // Dates generalized to 4-digit year; ages > 89 suppressed:
        assert_eq!(red.get("MSH.7").as_deref(), Some("2026"));
        assert_eq!(red.get("EVN.2").as_deref(), Some("2026"));
        assert_eq!(red.get("PID.7").as_deref(), Some("1984")); // age 42 -> preserved year
        assert_eq!(red.get("PID.29").as_deref(), Some("2026"));
        assert_eq!(red.get("NK1.16").as_deref(), Some("")); // 1930 -> age 96 > 89 -> suppressed!
        assert_eq!(red.get("GT1.8").as_deref(), Some("")); // 1935 -> age 91 > 89 -> suppressed!
        assert_eq!(red.get("PV1.44").as_deref(), Some("2026"));
        assert_eq!(red.get("OBX[0].14").as_deref(), Some("2026"));
        assert_eq!(red.get("AL1.6").as_deref(), Some("2020"));
        assert_eq!(red.get("DG1.5").as_deref(), Some("2026"));

        // Addresses generalized to safe ZIP3 or zeroed restricted ZIP3:
        assert_eq!(red.get("PID.11").as_deref(), Some("^^^^021")); // 02115 -> 021
        assert_eq!(red.get("NK1.4").as_deref(), Some("^^^^000")); // 03603 -> 000 (restricted!)
        assert_eq!(red.get("IN1.19").as_deref(), Some("^^^^021")); // 02115 -> 021
        assert_eq!(red.get("GT1.5").as_deref(), Some("^^^^000")); // 10280 -> 000 (restricted!)

        // Direct PHI redacted:
        assert_eq!(red.get("PID.3").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PID.5").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PID.12").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PID.13").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PID.18").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PID.19").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("PV1.19").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("NTE.3").as_deref(), Some("[REDACTED]"));
        assert_eq!(red.get("GT1.12").as_deref(), Some("[REDACTED]"));

        // No raw PHI substrings survive anywhere in output (except OBX-5 narrative when flag=false):
        let out_str = std::str::from_utf8(&out).unwrap();
        for forbidden in [
            "MRN12345",
            "123-45-6789",
            "999-88-7777",
            "555-0100",
            "02115",
            "03603",
            "10280",
            "BOSTON",
            "BUFFALO",
            "19840719",
            "19300515",
            "19350101",
            "V987654",
            "ACC777",
            "POL888",
            "OLD_MRN1",
        ] {
            assert!(
                !out_str.contains(forbidden),
                "PHI token {forbidden:?} leaked into Safe Harbor output!"
            );
        }

        // Audit counts match:
        assert_eq!(audit.ages_over_89_suppressed, 2); // NK1-16 (1930) + GT1-8 (1935)
        assert_eq!(audit.zips_generalized, 4); // PID-11, NK1-4, IN1-19, GT1-5
        assert_eq!(audit.restricted_zips_zeroed, 2); // NK1-4 (036), GT1-5 (102)
        assert!(audit.dates_generalized >= 15);
        assert!(audit.fields_redacted >= 40);
        assert_eq!(audit.fields_pseudonymized, 0);

        // Idempotence: running Safe Harbor twice yields byte-for-byte identical output!
        let (out2, _) = redact_safe_harbor(&red, &cfg);
        assert_eq!(out, out2, "Safe Harbor must be strictly idempotent!");

        // Optional OBX narrative redaction removes ST/TX/FT OBX-5 while preserving NM OBX-5:
        let mut cfg_narr = cfg.clone();
        cfg_narr.redact_obx_narrative = true;
        let (out_narr, _) = {
            let msg = parser.parse(FULL_CLINICAL_MSG).unwrap();
            redact_safe_harbor(&msg, &cfg_narr)
        };
        let red_narr = parser.parse(&out_narr).unwrap();
        assert_eq!(red_narr.get("OBX[0].5").as_deref(), Some("95"));
        assert_eq!(red_narr.get("OBX[1].5").as_deref(), Some("[REDACTED]"));
        assert!(!std::str::from_utf8(&out_narr).unwrap().contains("Jane Doe"));
    }

    #[test]
    fn non_interference_arbitrary_direct_phi_yields_identical_output() {
        let m1 = b"MSH|^~\\&|APP|FAC|R|RF|202601151000||ADT^A01|C1|P|2.5.1\rPID|1||MRN_ALPHA||SMITH^ALICE||19800412|F|||10 OAK ST^^BOSTON^MA^02115||(617)555-1111|||||ACC1|111-11-1111\rOBX|1|NM|GLU||102|mg/dL\r";
        let m2 = b"MSH|^~\\&|APP|FAC|R|RF|202612312359||ADT^A01|C1|P|2.5.1\rPID|1||MRN_OMEGA_99999||ZIMMERMAN^ROBERT^Q||19801129|F|||999 PINE BLVD^SUITE 9^CAMBRIDGE^MA^02139||(999)888-7777|||||ACC9999|999-99-9999\rOBX|1|NM|GLU||102|mg/dL\r";

        let mut parser = Parser::new();
        let cfg = SafeHarborConfig::default();
        let (r1, _) = redact_safe_harbor(&parser.parse(m1).unwrap(), &cfg);
        let (r2, _) = redact_safe_harbor(&parser.parse(m2).unwrap(), &cfg);
        assert_eq!(r1, r2, "Non-interference violated: direct PHI influenced output");
    }

    #[test]
    fn deterministic_keyed_pseudonymization_links_across_messages() {
        let adt = b"MSH|^~\\&|HIS|HOSP|RIS|RAD|20260115||ADT^A01|CTRL1|P|2.5.1\rPID|1||MRN4242||DOE^JANE||19850101|F||||||||||ACC900\rPV1|1|I|||||||||||||||||VIS700\r";
        let oru = b"MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260116||ORU^R01|CTRL2|P|2.5.1\rPID|1||MRN4242||DOE^JANE||19850101|F||||||||||ACC900\rOBX|1|NM|GLU||98|mg/dL\r";

        let key1 = *b"0123456789abcdef";
        let key2 = *b"fedcba9876543210";
        let cfg1 = SafeHarborConfig::default().with_pseudonym_key(key1);
        let cfg2 = SafeHarborConfig::default().with_pseudonym_key(key2);

        let mut parser = Parser::new();
        let mut parser2 = Parser::new();
        let mut parser3 = Parser::new();
        let (r_adt, a_adt) = redact_safe_harbor(&parser.parse(adt).unwrap(), &cfg1);
        let (r_oru, _) = redact_safe_harbor(&parser.parse(oru).unwrap(), &cfg1);
        let (r_adt_k2, _) = redact_safe_harbor(&parser.parse(adt).unwrap(), &cfg2);

        let p_adt = parser.parse(&r_adt).unwrap();
        let p_oru = parser2.parse(&r_oru).unwrap();
        let p_k2 = parser3.parse(&r_adt_k2).unwrap();

        let mrn_adt = p_adt.get("PID.3").unwrap().into_owned();
        let mrn_oru = p_oru.get("PID.3").unwrap().into_owned();
        let mrn_k2 = p_k2.get("PID.3").unwrap().into_owned();

        assert!(mrn_adt.starts_with("P_") && mrn_adt.len() == 18);
        assert_eq!(mrn_adt, mrn_oru, "Same MRN + key must produce identical pseudonym");
        assert_ne!(mrn_adt, mrn_k2, "Different key must produce different pseudonym");
        assert_eq!(p_adt.get("PID.18"), p_oru.get("PID.18"));
        assert_ne!(p_adt.get("MSH.10"), p_oru.get("MSH.10"));
        assert!(p_adt.get("MSH.10").unwrap().starts_with("P_"));
        assert_eq!(a_adt.fields_pseudonymized, 4); // MSH-10, PID-3, PID-18, PV1-19
    }

    #[test]
    fn custom_rules_and_non_standard_delimiters() {
        let exotic = b"MSH!@$%*!APP!FAC!R!RF!20260115!!ADT@A01!C1!P!2.5.1\rPID!1!!MRN1!!DOE@JANE!!19840719!F!!!123 ST@@BOSTON@MA@02115\r";
        let mut parser = Parser::new();
        let msg = parser.parse(exotic).unwrap();
        let cfg = SafeHarborConfig::default()
            .with_replacement("XXX")
            .with_custom_rule("PID", 8, PhiAction::Redact);
        let (out, _) = redact_safe_harbor(&msg, &cfg);
        let reparsed = parser.parse(&out).unwrap();
        assert_eq!(reparsed.delimiters().field, b'!');
        assert_eq!(reparsed.delimiters().component, b'@');
        assert_eq!(reparsed.get("PID.5").as_deref(), Some("XXX"));
        assert_eq!(reparsed.get("PID.8").as_deref(), Some("XXX")); // custom rule
        assert_eq!(reparsed.get("PID.11").as_deref(), Some("@@@@021")); // preserves custom component sep!
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn parallel_batch_safe_harbor_matches_sequential() {
        let mut batch = Vec::new();
        for _ in 0..200 {
            batch.extend_from_slice(FULL_CLINICAL_MSG);
        }
        let cfg = SafeHarborConfig::default();
        let (par_out, par_audit) =
            batch_redact_safe_harbor(&batch, ParseMode::Lenient, &cfg).unwrap();

        let split = crate::batch::split_messages(&par_out);
        assert_eq!(split.len(), 200);
        assert_eq!(par_audit.ages_over_89_suppressed, 400);
        assert_eq!(par_audit.zips_generalized, 800);
        assert_eq!(par_audit.restricted_zips_zeroed, 400);
        assert!(!std::str::from_utf8(&par_out).unwrap().contains("123-45-6789"));
    }

    #[test]
    fn segment_phi_mask_matches_classify_hipaa_field_bit_for_bit() {
        const SEGS: [&[u8; 3]; 17] = [
            b"MSH", b"EVN", b"PID", b"PD1", b"NK1", b"PV1", b"ORC", b"OBR", b"OBX", b"NTE",
            b"AL1", b"DG1", b"IN1", b"GT1", b"MRG", b"TXA", b"SCH",
        ];
        for has_key in [false, true] {
            for redact_nte in [false, true] {
                for obx_narr in [false, true] {
                    for seg in SEGS {
                        let id = SegmentEntry::pack_id(*seg);
                        let mask = segment_phi_mask(id, has_key, redact_nte, obx_narr);
                        for fi in 1..64usize {
                            let (_, mut act) = classify_hipaa_field(seg, fi);
                            if seg == b"MSH" && fi == 10 && has_key {
                                act = PhiAction::Pseudonymize;
                            } else if seg == b"NTE" && fi == 3 && !redact_nte {
                                act = PhiAction::Keep;
                            } else if seg == b"OBX" && fi == 5 && obx_narr {
                                act = PhiAction::Redact;
                            }
                            let in_mask = (mask & (1u64 << fi)) != 0;
                            assert_eq!(
                                in_mask,
                                act != PhiAction::Keep,
                                "mismatch for {:?}-{} (key={}, nte={}, obx={})",
                                std::str::from_utf8(seg).unwrap(),
                                fi,
                                has_key,
                                redact_nte,
                                obx_narr
                            );
                        }
                    }
                }
            }
        }
    }
}
