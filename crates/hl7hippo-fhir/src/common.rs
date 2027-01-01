use serde::{Deserialize, Serialize};

/// Zero-dependency stack formatter for signed/unsigned integers (replaces `itoa`).
#[inline]
pub(crate) fn fmt_usize(mut n: usize, buf: &mut [u8; 20]) -> &str {
    let mut i = 20;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // SAFETY: ASCII digits only.
    unsafe { std::str::from_utf8_unchecked(&buf[i..]) }
}

/// Zero-dependency stack formatter for `i64`.
#[inline]
pub(crate) fn fmt_i64(n: i64, buf: &mut [u8; 21]) -> &str {
    let neg = n < 0;
    let mut v = n.unsigned_abs();
    let mut i = 21;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    // SAFETY: ASCII digits + optional '-'.
    unsafe { std::str::from_utf8_unchecked(&buf[i..]) }
}

/// Target FHIR specification release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FhirVersion {
    /// FHIR R4 (4.0.1) — most widely deployed production EHR standard.
    #[default]
    R4,
    /// FHIR R5 (5.0.0) — latest normative release (e.g., `Encounter.class` as array of CodeableConcept).
    R5,
}

impl FhirVersion {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R4 => "4.0.1",
            Self::R5 => "5.0.0",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "R4" | "4" | "4.0" | "4.0.1" => Some(Self::R4),
            "R5" | "5" | "5.0" | "5.0.0" => Some(Self::R5),
            _ => None,
        }
    }
}

/// Stack-allocated UTF-8 buffer for formatted FHIR `date`, `dateTime`, or `instant` values.
#[derive(Clone, Copy)]
pub struct FhirDateBuf {
    buf: [u8; 32],
    len: u8,
}

impl FhirDateBuf {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0u8; 32],
            len: 0,
        }
    }

    #[inline]
    fn push_byte(&mut self, b: u8) {
        let idx = self.len as usize;
        if idx < self.buf.len() {
            self.buf[idx] = b;
            self.len += 1;
        }
    }

    #[inline]
    fn push_bytes(&mut self, s: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len as usize);
        let n = s.len().min(avail);
        let idx = self.len as usize;
        self.buf[idx..idx + n].copy_from_slice(&s[..n]);
        self.len += n as u8;
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: only ASCII bytes are ever written to `self.buf`.
        unsafe { std::str::from_utf8_unchecked(&self.buf[..self.len as usize]) }
    }
}

#[inline]
fn parse_two_digits(b: &[u8]) -> Option<u8> {
    if b.len() >= 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit() {
        Some((b[0] - b'0') * 10 + (b[1] - b'0'))
    } else {
        None
    }
}

#[inline]
fn split_hl7_datetime_tz(s: &str) -> (&str, Option<&str>) {
    if s.len() > 4 {
        if let Some(idx) = s[4..].find(['+', '-']) {
            let split = 4 + idx;
            return (&s[..split], Some(&s[split..]));
        }
    }
    (s, None)
}

#[inline]
fn write_tz(out: &mut FhirDateBuf, tz: Option<&str>) {
    if let Some(t) = tz {
        let tb = t.as_bytes();
        if tb.len() == 5
            && (tb[0] == b'+' || tb[0] == b'-')
            && tb[1..5].iter().all(u8::is_ascii_digit)
        {
            out.push_bytes(&tb[..3]);
            out.push_byte(b':');
            out.push_bytes(&tb[3..5]);
            return;
        }
        if tb.len() == 6
            && (tb[0] == b'+' || tb[0] == b'-')
            && tb[3] == b':'
            && tb[1..3].iter().all(u8::is_ascii_digit)
            && tb[4..6].iter().all(u8::is_ascii_digit)
        {
            out.push_bytes(tb);
            return;
        }
    }
    out.push_byte(b'Z');
}

/// Convert an HL7 v2 DTM/TS timestamp (`YYYY[MM[DD[HH[MM[SS[.S+]]]]]][±ZZZZ]`)
/// into a stack-allocated FHIR `dateTime` or `date` buffer (zero heap allocations).
#[inline]
pub fn hl7_datetime_to_fhir_buf(raw: &str, date_only: bool) -> Option<FhirDateBuf> {
    let s = raw.trim();
    if s.len() < 4 || !s.as_bytes()[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }

    let (main, tz) = split_hl7_datetime_tz(s);
    let b = main.as_bytes();
    let mut out = FhirDateBuf::new();
    // YYYY
    out.push_bytes(&b[..4]);

    if b.len() >= 6 {
        if let Some(month) = parse_two_digits(&b[4..6]) {
            if (1..=12).contains(&month) {
                out.push_byte(b'-');
                out.push_bytes(&b[4..6]);

                if b.len() >= 8 {
                    if let Some(day) = parse_two_digits(&b[6..8]) {
                        if (1..=31).contains(&day) {
                            out.push_byte(b'-');
                            out.push_bytes(&b[6..8]);

                            if !date_only && b.len() >= 10 {
                                if let Some(hour) = parse_two_digits(&b[8..10]) {
                                    if hour <= 23 {
                                        out.push_byte(b'T');
                                        out.push_bytes(&b[8..10]);
                                        out.push_byte(b':');
                                        if b.len() >= 12 {
                                            if let Some(min) = parse_two_digits(&b[10..12]) {
                                                if min <= 59 {
                                                    out.push_bytes(&b[10..12]);
                                                } else {
                                                    out.push_bytes(b"00");
                                                }
                                            } else {
                                                out.push_bytes(b"00");
                                            }
                                        } else {
                                            out.push_bytes(b"00");
                                        }
                                        out.push_byte(b':');
                                        if b.len() >= 14 {
                                            if let Some(sec) = parse_two_digits(&b[12..14]) {
                                                if sec <= 59 {
                                                    out.push_bytes(&b[12..14]);
                                                } else {
                                                    out.push_bytes(b"00");
                                                }
                                            } else {
                                                out.push_bytes(b"00");
                                            }
                                        } else {
                                            out.push_bytes(b"00");
                                        }
                                        // Optional fractional seconds (.S+)
                                        if b.len() > 15 && b[14] == b'.' {
                                            let frac_end = b[15..]
                                                .iter()
                                                .position(|c| !c.is_ascii_digit())
                                                .map(|p| 15 + p)
                                                .unwrap_or(b.len());
                                            if frac_end > 15 {
                                                let capped = frac_end.min(15 + 6);
                                                out.push_bytes(&b[14..capped]);
                                            }
                                        }
                                        write_tz(&mut out, tz);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Some(out)
}

/// Convert an HL7 v2 DTM/TS timestamp into a strict FHIR `instant` (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`).
///
/// Requires at least `YYYYMMDD` (8 valid date digits). If time components are absent, defaults to `00:00:00Z`.
#[inline]
pub fn hl7_datetime_to_fhir_instant_buf(raw: &str) -> Option<FhirDateBuf> {
    let s = raw.trim();
    if s.len() < 8 || !s.as_bytes()[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }

    let (main, tz) = split_hl7_datetime_tz(s);
    let b = main.as_bytes();
    if b.len() < 8 {
        return None;
    }
    let month = parse_two_digits(&b[4..6])?;
    let day = parse_two_digits(&b[6..8])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut out = FhirDateBuf::new();
    out.push_bytes(&b[..4]);
    out.push_byte(b'-');
    out.push_bytes(&b[4..6]);
    out.push_byte(b'-');
    out.push_bytes(&b[6..8]);
    out.push_byte(b'T');

    if b.len() >= 10 {
        let hour = parse_two_digits(&b[8..10]).filter(|&h| h <= 23);
        if hour.is_some() {
            out.push_bytes(&b[8..10]);
        } else {
            out.push_bytes(b"00");
        }
    } else {
        out.push_bytes(b"00");
    }
    out.push_byte(b':');

    if b.len() >= 12 {
        let min = parse_two_digits(&b[10..12]).filter(|&m| m <= 59);
        if min.is_some() {
            out.push_bytes(&b[10..12]);
        } else {
            out.push_bytes(b"00");
        }
    } else {
        out.push_bytes(b"00");
    }
    out.push_byte(b':');

    if b.len() >= 14 {
        let sec = parse_two_digits(&b[12..14]).filter(|&s| s <= 59);
        if sec.is_some() {
            out.push_bytes(&b[12..14]);
        } else {
            out.push_bytes(b"00");
        }
    } else {
        out.push_bytes(b"00");
    }

    if b.len() > 15 && b[14] == b'.' {
        let frac_end = b[15..]
            .iter()
            .position(|c| !c.is_ascii_digit())
            .map(|p| 15 + p)
            .unwrap_or(b.len());
        if frac_end > 15 {
            let capped = frac_end.min(15 + 6);
            out.push_bytes(&b[14..capped]);
        }
    }

    write_tz(&mut out, tz);
    Some(out)
}

/// Convert an HL7 v2 DTM/TS timestamp (`YYYY[MM[DD[HH[MM[SS[.S+]]]]]][±ZZZZ]`)
/// into a FHIR `dateTime` or `date` string.
#[inline]
pub fn hl7_datetime_to_fhir(raw: &str, date_only: bool) -> Option<String> {
    hl7_datetime_to_fhir_buf(raw, date_only).map(|b| b.as_str().to_string())
}

/// Convert an HL7 v2 DTM/TS timestamp into a strict FHIR `instant` string.
#[inline]
pub fn hl7_datetime_to_fhir_instant(raw: &str) -> Option<String> {
    hl7_datetime_to_fhir_instant_buf(raw).map(|b| b.as_str().to_string())
}

/// Convert a FHIR `date` / `dateTime` (`YYYY-MM-DD[THH:MM:SS[Z|±HH:MM]]`) back into HL7 DTM.
#[inline]
pub fn fhir_datetime_to_hl7(raw: &str) -> String {
    let mut out = String::with_capacity(14);
    for &b in raw.as_bytes() {
        if b.is_ascii_digit() {
            out.push(b as char);
            if out.len() == 14 {
                break;
            }
        } else if b == b'Z' || b == b'+' || (b == b'-' && out.len() >= 12) || b == b'.' {
            break;
        }
    }
    out
}

/// Map HL7 v2 Administrative Sex (`PID-8`) → FHIR `Patient.gender`.
#[inline]
pub fn map_gender_v2_to_fhir(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "M" => "male",
        "F" => "female",
        "O" | "A" | "N" => "other",
        _ => "unknown",
    }
}

/// Map FHIR `Patient.gender` → HL7 v2 `PID-8`.
#[inline]
pub fn map_gender_fhir_to_v2(gender: &str) -> &'static str {
    match gender.trim().to_ascii_lowercase().as_str() {
        "male" => "M",
        "female" => "F",
        "other" => "O",
        _ => "U",
    }
}

/// Map HL7 v2 `OBX-11` Observation Result Status → FHIR `Observation.status`.
#[inline]
pub fn map_obx_status_v2_to_fhir(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "F" => "final",
        "P" | "R" | "I" | "S" => "preliminary",
        "C" => "corrected",
        "A" => "amended",
        "X" | "D" => "cancelled",
        "W" => "entered-in-error",
        "O" | "N" => "registered",
        _ => "unknown",
    }
}

/// Map FHIR `Observation.status` → HL7 v2 `OBX-11`.
#[inline]
pub fn map_obx_status_fhir_to_v2(status: &str) -> &'static str {
    match status.trim().to_ascii_lowercase().as_str() {
        "final" => "F",
        "preliminary" => "P",
        "corrected" => "C",
        "amended" => "A",
        "cancelled" => "X",
        "entered-in-error" => "W",
        "registered" => "O",
        _ => "U",
    }
}

/// Map HL7 v2 `OBR-25` Result Status → FHIR `DiagnosticReport.status`.
#[inline]
pub fn map_obr_status_v2_to_fhir(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "F" => "final",
        "P" | "R" => "preliminary",
        "C" => "corrected",
        "A" => "partial",
        "X" => "cancelled",
        "O" | "I" | "S" => "registered",
        _ => "unknown",
    }
}

/// Map HL7 v2 `PV1-2` Patient Class → FHIR ActEncounterCode `(code, display)`.
#[inline]
pub fn map_patient_class_v2_to_fhir(code: &str) -> (&'static str, &'static str) {
    match code.trim().to_ascii_uppercase().as_str() {
        "I" => ("IMP", "inpatient encounter"),
        "O" => ("AMB", "ambulatory"),
        "E" => ("EMER", "emergency"),
        "P" => ("PRENC", "pre-admission"),
        "R" => ("AMB", "recurring patient"),
        "B" => ("IMP", "obstetrics"),
        _ => ("AMB", "ambulatory"),
    }
}

/// Map FHIR ActEncounterCode (`IMP`/`AMB`/`EMER`/`PRENC`) → HL7 v2 `PV1-2`.
#[inline]
pub fn map_patient_class_fhir_to_v2(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "IMP" | "ACUTE" | "NONAC" => "I",
        "EMER" => "E",
        "PRENC" => "P",
        _ => "O",
    }
}

/// Map ADT trigger event + discharge presence → version-compliant FHIR `Encounter.status`.
#[inline]
pub fn map_encounter_status_v2_to_fhir(
    trigger: &str,
    has_discharge: bool,
    version: FhirVersion,
) -> &'static str {
    if trigger.eq_ignore_ascii_case("A11") {
        return "cancelled";
    }
    if trigger.eq_ignore_ascii_case("A03") || has_discharge {
        return match version {
            FhirVersion::R4 => "finished",
            FhirVersion::R5 => "completed",
        };
    }
    "in-progress"
}

/// Map HL7 v2 `AL1-2` Allergen Type Code → FHIR `AllergyIntolerance.category`.
#[inline]
pub fn map_allergy_category_v2_to_fhir(code: &str) -> Option<&'static str> {
    match code.trim().to_ascii_uppercase().as_str() {
        "DA" => Some("medication"),
        "FA" => Some("food"),
        "EA" | "PA" | "AA" => Some("environment"),
        "MA" => Some("biologic"),
        _ => None,
    }
}

/// Map HL7 v2 `AL1-4` Allergy Severity Code → FHIR `AllergyIntolerance.criticality`.
#[inline]
pub fn map_allergy_criticality_v2_to_fhir(code: &str) -> Option<&'static str> {
    match code.trim().to_ascii_uppercase().as_str() {
        "SV" => Some("high"),
        "MI" | "MO" => Some("low"),
        "U" => Some("unable-to-assess"),
        _ => None,
    }
}

/// Map HL7 v2 `TXA-19` Document Availability Status → FHIR `DocumentReference.status`.
#[inline]
pub fn map_doc_status_v2_to_fhir(txa19: &str) -> &'static str {
    match txa19.trim().to_ascii_uppercase().as_str() {
        "OB" => "superseded",
        "CA" | "UN" => "entered-in-error",
        _ => "current",
    }
}

/// Map HL7 v2 `TXA-17` Document Completion Status → FHIR `DocumentReference.docStatus`.
#[inline]
pub fn map_doc_completion_v2_to_fhir(txa17: &str) -> Option<&'static str> {
    match txa17.trim().to_ascii_uppercase().as_str() {
        "AU" | "LA" => Some("final"),
        "IP" | "DI" | "DO" | "IN" | "PA" => Some("preliminary"),
        "CA" => Some("entered-in-error"),
        _ => None,
    }
}

/// Map HL7 v2 coding system shorthand (`LN`, `SCT`, `ICD10`, `CPT`, etc.) → canonical FHIR system URI.
#[inline]
pub fn map_coding_system(raw: &str) -> &str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "LN" | "LOINC" => "http://loinc.org",
        "SCT" | "SNM" | "SNOMED" | "SNOMEDCT" => "http://snomed.info/sct",
        "I10" | "ICD10" | "ICD10CM" => "http://hl7.org/fhir/sid/icd-10-cm",
        "I9" | "ICD9" | "ICD9CM" => "http://hl7.org/fhir/sid/icd-9-cm",
        "C4" | "CPT" | "CPT4" => "http://www.ama-assn.org/go/cpt",
        "RXNORM" | "RXN" => "http://www.nlm.nih.gov/research/umls/rxnorm",
        "UCUM" => "http://unitsofmeasure.org",
        "" => "urn:hl7-org:v2:local",
        _ => raw,
    }
}

/// Map HL7 v2 `ORC-1` / `ORC-5` → FHIR `ServiceRequest.status`.
#[inline]
pub fn map_order_status_v2_to_fhir(orc1: &str, orc5: &str) -> &'static str {
    let s = if !orc5.is_empty() { orc5 } else { orc1 };
    match s.trim().to_ascii_uppercase().as_str() {
        "NW" | "IP" | "SC" | "A" => "active",
        "CM" => "completed",
        "CA" | "DC" | "OC" | "CR" => "revoked",
        "HD" => "on-hold",
        _ => "active",
    }
}

/// Map HL7 v2 `SIU` trigger event / `SCH-25` → FHIR `Appointment.status`.
#[inline]
pub fn map_appointment_status_v2_to_fhir(trigger: &str, sch25: &str) -> &'static str {
    match sch25.trim().to_ascii_uppercase().as_str() {
        "BOOKED" | "SCHEDULED" => return "booked",
        "ARRIVED" => return "arrived",
        "COMPLETE" | "FULFILLED" => return "fulfilled",
        "CANCELLED" | "CANCELED" => return "cancelled",
        "NOSHOW" => return "noshow",
        "PENDING" => return "pending",
        _ => {}
    }
    match trigger.trim().to_ascii_uppercase().as_str() {
        "S12" | "S13" | "S14" => "booked",
        "S15" | "S17" => "cancelled",
        "S26" => "noshow",
        _ => "booked",
    }
}
