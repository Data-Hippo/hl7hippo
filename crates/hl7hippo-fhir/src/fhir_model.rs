//! Typed FHIR R4 & R5 resource model, fast JSON parser, zero-DOM streaming validator,
//! and reverse FHIR → HL7 v2 serializer.

use std::borrow::Cow;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use hl7hippo_core::{Delimiters, MessageBuilder};

use crate::common::{
    FhirVersion, fhir_datetime_to_hl7, map_gender_fhir_to_v2, map_obx_status_fhir_to_v2,
    map_patient_class_fhir_to_v2,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Coding {
    pub system: Option<String>,
    pub code: Option<String>,
    pub display: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeableConcept {
    pub coding: Option<Vec<Coding>>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identifier {
    pub system: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub id_type: Option<CodeableConcept>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanName {
    #[serde(rename = "use")]
    pub name_use: Option<String>,
    pub family: Option<String>,
    pub given: Option<Vec<String>>,
    pub prefix: Option<Vec<String>>,
    pub suffix: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Address {
    pub line: Option<Vec<String>>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactPoint {
    pub system: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reference {
    pub reference: Option<String>,
    pub display: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Quantity {
    pub value: Option<f64>,
    pub unit: Option<String>,
    pub system: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    pub start: Option<String>,
    pub end: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub content_type: Option<String>,
    pub data: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Patient {
    pub id: Option<String>,
    pub identifier: Option<Vec<Identifier>>,
    pub name: Option<Vec<HumanName>>,
    pub gender: Option<String>,
    pub birth_date: Option<String>,
    pub telecom: Option<Vec<ContactPoint>>,
    pub address: Option<Vec<Address>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Practitioner {
    pub id: Option<String>,
    pub identifier: Option<Vec<Identifier>>,
    pub name: Option<Vec<HumanName>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllergyIntolerance {
    pub id: Option<String>,
    pub clinical_status: Option<CodeableConcept>,
    pub category: Option<Vec<String>>,
    pub criticality: Option<String>,
    pub code: Option<CodeableConcept>,
    pub patient: Option<Reference>,
    pub reaction: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    pub id: Option<String>,
    pub clinical_status: Option<CodeableConcept>,
    pub code: Option<CodeableConcept>,
    pub subject: Option<Reference>,
    pub encounter: Option<Reference>,
    pub recorded_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub id: Option<String>,
    pub status: Option<String>,
    pub code: Option<CodeableConcept>,
    pub subject: Option<Reference>,
    pub encounter: Option<Reference>,
    pub effective_date_time: Option<String>,
    pub value_quantity: Option<Quantity>,
    pub value_string: Option<String>,
    pub value_codeable_concept: Option<CodeableConcept>,
    pub value_date_time: Option<String>,
    pub value_attachment: Option<Attachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticReport {
    pub id: Option<String>,
    pub status: Option<String>,
    pub code: Option<CodeableConcept>,
    pub subject: Option<Reference>,
    pub effective_date_time: Option<String>,
    pub result: Option<Vec<Reference>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Encounter {
    pub id: Option<String>,
    pub status: Option<String>,
    /// R4 uses `Coding`, R5 uses `Vec<CodeableConcept>`.
    pub class: Option<Value>,
    pub identifier: Option<Vec<Identifier>>,
    pub subject: Option<Reference>,
    pub period: Option<Period>,
    pub actual_period: Option<Period>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRequest {
    pub id: Option<String>,
    pub status: Option<String>,
    pub intent: Option<String>,
    pub identifier: Option<Vec<Identifier>>,
    pub code: Option<Value>,
    pub subject: Option<Reference>,
    pub authored_on: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Appointment {
    pub id: Option<String>,
    pub status: Option<String>,
    pub identifier: Option<Vec<Identifier>>,
    pub description: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub participant: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentReference {
    pub id: Option<String>,
    pub status: Option<String>,
    pub doc_status: Option<String>,
    pub identifier: Option<Vec<Identifier>>,
    #[serde(rename = "type")]
    pub doc_type: Option<CodeableConcept>,
    pub subject: Option<Reference>,
    pub date: Option<String>,
    pub content: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleEntryRequest {
    pub method: Option<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleEntry {
    pub full_url: Option<String>,
    pub resource: Option<FhirResource>,
    pub request: Option<BundleEntryRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bundle {
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub bundle_type: Option<String>,
    pub timestamp: Option<String>,
    pub entry: Option<Vec<BundleEntry>>,
}

/// Typed FHIR R4/R5 resource enum covering all core clinical resources plus a fallback variant.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "resourceType")]
pub enum FhirResource {
    Bundle(Bundle),
    Patient(Patient),
    Encounter(Encounter),
    Practitioner(Practitioner),
    AllergyIntolerance(AllergyIntolerance),
    Condition(Condition),
    Observation(Observation),
    DiagnosticReport(DiagnosticReport),
    ServiceRequest(ServiceRequest),
    Appointment(Appointment),
    DocumentReference(DocumentReference),
    #[serde(other)]
    Other,
}

impl FhirResource {
    pub fn resource_type(&self) -> &'static str {
        match self {
            Self::Bundle(_) => "Bundle",
            Self::Patient(_) => "Patient",
            Self::Encounter(_) => "Encounter",
            Self::Practitioner(_) => "Practitioner",
            Self::AllergyIntolerance(_) => "AllergyIntolerance",
            Self::Condition(_) => "Condition",
            Self::Observation(_) => "Observation",
            Self::DiagnosticReport(_) => "DiagnosticReport",
            Self::ServiceRequest(_) => "ServiceRequest",
            Self::Appointment(_) => "Appointment",
            Self::DocumentReference(_) => "DocumentReference",
            Self::Other => "Other",
        }
    }
}

/// Parse FHIR R4/R5 JSON bytes into a typed `FhirResource`.
#[inline]
pub fn parse_fhir_json(bytes: &[u8]) -> Result<FhirResource, serde_json::Error> {
    serde_json::from_slice(bytes)
}

/// Validation issue severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IssueSeverity {
    Error,
    Warning,
}

/// A single FHIR validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: IssueSeverity,
    pub path: String,
    pub message: String,
}

/// Outcome of validating a FHIR R4/R5 JSON payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub version: FhirVersion,
    pub resource_type: Option<String>,
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    #[inline]
    fn push_error(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.valid = false;
        self.issues.push(ValidationIssue {
            severity: IssueSeverity::Error,
            path: path.into(),
            message: message.into(),
        });
    }
}

/// Fast zero-DOM structural & value-set validator for FHIR R4 (4.0.1) and R5 (5.0.0) JSON.
pub fn validate_fhir_json(bytes: &[u8], version: FhirVersion) -> ValidationReport {
    let mut report = ValidationReport {
        valid: true,
        version,
        resource_type: None,
        issues: Vec::new(),
    };

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let seed = ResourceSeed {
        prefix: "$",
        version,
        is_root: true,
        report: &mut report,
    };
    if let Err(e) = seed.deserialize(&mut de).and_then(|_| de.end()) {
        report.push_error("$", format!("invalid JSON: {e}"));
    }
    report
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KnownResource {
    Bundle,
    Patient,
    Encounter,
    Practitioner,
    AllergyIntolerance,
    Condition,
    Observation,
    DiagnosticReport,
    ServiceRequest,
    Appointment,
    DocumentReference,
    OtherValid,
    OtherInvalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Absent,
    Object,
    Array,
    NonEmptyArray,
    Other,
}

#[derive(Clone, Copy)]
struct StackStr {
    buf: [u8; 32],
    len: u8,
}

impl StackStr {
    #[inline]
    fn from_str(s: &str) -> Self {
        let mut buf = [0u8; 32];
        let n = s.len().min(32);
        buf[..n].copy_from_slice(&s.as_bytes()[..n]);
        Self { buf, len: n as u8 }
    }

    #[inline]
    fn as_str(&self) -> &str {
        // SAFETY: copied from valid UTF-8 prefix; only ASCII FHIR codes exceed nothing.
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
}

#[derive(Clone, Copy, Default)]
struct CodeFieldInfo {
    present: bool,
    is_object: bool,
    has_concept_or_ref: bool,
    empty_text: bool,
}

/// Zero-allocation helper to classify any JSON value's shape while skipping its contents.
struct ShapeVisitor;

impl<'de> Visitor<'de> for ShapeVisitor {
    type Value = FieldKind;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_i64<E>(self, _: i64) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_str<E>(self, _: &str) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_unit<E>(self) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_none<E>(self) -> Result<FieldKind, E> {
        Ok(FieldKind::Other)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<FieldKind, A::Error> {
        let mut count = 0usize;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            count += 1;
        }
        Ok(if count > 0 {
            FieldKind::NonEmptyArray
        } else {
            FieldKind::Array
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FieldKind, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(FieldKind::Object)
    }
}

struct ShapeSeed;
impl<'de> DeserializeSeed<'de> for ShapeSeed {
    type Value = FieldKind;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<FieldKind, D::Error> {
        deserializer.deserialize_any(ShapeVisitor)
    }
}

struct CodeFieldVisitor;

impl<'de> Visitor<'de> for CodeFieldVisitor {
    type Value = CodeFieldInfo;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a CodeableConcept or CodeableReference object")
    }

    fn visit_bool<E>(self, _: bool) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_i64<E>(self, _: i64) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_u64<E>(self, _: u64) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_f64<E>(self, _: f64) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_str<E>(self, _: &str) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_unit<E>(self) -> Result<CodeFieldInfo, E> {
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<CodeFieldInfo, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(CodeFieldInfo { present: true, ..Default::default() })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CodeFieldInfo, A::Error> {
        let mut info = CodeFieldInfo {
            present: true,
            is_object: true,
            ..Default::default()
        };
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "text" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if v.0.as_deref().is_some_and(|s| s.trim().is_empty()) {
                        info.empty_text = true;
                    }
                }
                "concept" | "reference" => {
                    info.has_concept_or_ref = true;
                    let _ = map.next_value::<IgnoredAny>()?;
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(info)
    }
}

struct CodeFieldSeed;
impl<'de> DeserializeSeed<'de> for CodeFieldSeed {
    type Value = CodeFieldInfo;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<CodeFieldInfo, D::Error> {
        deserializer.deserialize_any(CodeFieldVisitor)
    }
}

struct BorrowedOptStr<'de>(Option<Cow<'de, str>>);

struct BorrowedOptStrVisitor;
impl<'de> Visitor<'de> for BorrowedOptStrVisitor {
    type Value = BorrowedOptStr<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(Some(Cow::Borrowed(v))))
    }
    fn visit_str<E>(self, v: &str) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(Some(Cow::Owned(v.to_string()))))
    }
    fn visit_string<E>(self, v: String) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(Some(Cow::Owned(v))))
    }
    fn visit_bool<E>(self, _: bool) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(None))
    }
    fn visit_i64<E>(self, _: i64) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(None))
    }
    fn visit_u64<E>(self, _: u64) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(None))
    }
    fn visit_unit<E>(self) -> Result<BorrowedOptStr<'de>, E> {
        Ok(BorrowedOptStr(None))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<BorrowedOptStr<'de>, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(BorrowedOptStr(None))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<BorrowedOptStr<'de>, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(BorrowedOptStr(None))
    }
}

impl<'de> Deserialize<'de> for BorrowedOptStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(BorrowedOptStrVisitor)
    }
}

struct BundleRequestSeed<'a> {
    prefix: &'a str,
    report: &'a mut ValidationReport,
}

impl<'de, 'a> DeserializeSeed<'de> for BundleRequestSeed<'a> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for BundleRequestSeed<'a> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Bundle.entry.request object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut method_valid = false;
        let mut url_valid = false;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "method" => {
                    let s = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(m) = s.0.as_deref() {
                        method_valid =
                            matches!(m, "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH");
                    }
                }
                "url" => {
                    let s = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(u) = s.0.as_deref() {
                        let t = u.trim();
                        url_valid = !t.is_empty()
                            && t != "."
                            && !t.bytes().any(|b| b.is_ascii_whitespace());
                    }
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if !method_valid {
            self.report.push_error(
                format!("{}.method", self.prefix),
                "Bundle.entry.request.method must be one of GET|HEAD|POST|PUT|DELETE|PATCH",
            );
        }
        if !url_valid {
            self.report.push_error(
                format!("{}.url", self.prefix),
                "Bundle.entry.request.url must be a valid non-empty relative resource URL (not `.`)",
            );
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        self.report
            .push_error(self.prefix, "Bundle.entry.request must be a JSON object");
        Ok(())
    }
}

struct BundleEntrySeed<'a> {
    prefix: &'a str,
    index: usize,
    version: FhirVersion,
    report: &'a mut ValidationReport,
}

impl<'de, 'a> DeserializeSeed<'de> for BundleEntrySeed<'a> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for BundleEntrySeed<'a> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Bundle.entry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut entry_prefix: Option<String> = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "resource" => {
                    let p = entry_prefix
                        .get_or_insert_with(|| format!("{}.entry[{}]", self.prefix, self.index));
                    let res_prefix = format!("{p}.resource");
                    map.next_value_seed(ResourceSeed {
                        prefix: &res_prefix,
                        version: self.version,
                        is_root: false,
                        report: self.report,
                    })?;
                }
                "request" => {
                    let p = entry_prefix
                        .get_or_insert_with(|| format!("{}.entry[{}]", self.prefix, self.index));
                    let req_prefix = format!("{p}.request");
                    map.next_value_seed(BundleRequestSeed {
                        prefix: &req_prefix,
                        report: self.report,
                    })?;
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> { Ok(()) }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> { Ok(()) }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> { Ok(()) }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> { Ok(()) }
    fn visit_str<E>(self, _: &str) -> Result<(), E> { Ok(()) }
    fn visit_unit<E>(self) -> Result<(), E> { Ok(()) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

struct BundleEntriesSeed<'a> {
    prefix: &'a str,
    version: FhirVersion,
    report: &'a mut ValidationReport,
}

impl<'de, 'a> DeserializeSeed<'de> for BundleEntriesSeed<'a> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for BundleEntriesSeed<'a> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Bundle.entry array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut idx = 0usize;
        while seq
            .next_element_seed(BundleEntrySeed {
                prefix: self.prefix,
                index: idx,
                version: self.version,
                report: self.report,
            })?
            .is_some()
        {
            idx += 1;
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> { Ok(()) }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> { Ok(()) }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> { Ok(()) }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> { Ok(()) }
    fn visit_str<E>(self, _: &str) -> Result<(), E> { Ok(()) }
    fn visit_unit<E>(self) -> Result<(), E> { Ok(()) }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

struct ResourceSeed<'a> {
    prefix: &'a str,
    version: FhirVersion,
    is_root: bool,
    report: &'a mut ValidationReport,
}

impl<'de, 'a> DeserializeSeed<'de> for ResourceSeed<'a> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for ResourceSeed<'a> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a FHIR JSON resource object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut rt: Option<KnownResource> = None;
        let mut bad_rt_name: Option<String> = None;
        let mut id_invalid = false;
        let mut bundle_type_valid = false;
        let mut timestamp_invalid = false;
        let mut gender_bad: Option<String> = None;
        let mut birth_date_bad: Option<String> = None;
        let mut status: Option<StackStr> = None;
        let mut intent_present = false;
        let mut class_kind = FieldKind::Absent;
        let mut period_present = false;
        let mut actual_period_present = false;
        let mut code_info = CodeFieldInfo::default();
        let mut subject_is_obj = false;
        let mut patient_is_obj = false;
        let mut clinical_status_is_obj = false;
        let mut participant_kind = FieldKind::Absent;
        let mut content_kind = FieldKind::Absent;
        let mut start_invalid = false;
        let mut end_invalid = false;
        let mut date_invalid = false;
        let mut context_kind = FieldKind::Absent;
        let mut value_attachment_present = false;

        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "resourceType" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(s) = v.0.as_deref() {
                        if self.is_root {
                            self.report.resource_type = Some(s.to_string());
                        }
                        rt = Some(match s {
                            "Bundle" => KnownResource::Bundle,
                            "Patient" => KnownResource::Patient,
                            "Encounter" => KnownResource::Encounter,
                            "Practitioner" => KnownResource::Practitioner,
                            "AllergyIntolerance" => KnownResource::AllergyIntolerance,
                            "Condition" => KnownResource::Condition,
                            "Observation" => KnownResource::Observation,
                            "DiagnosticReport" => KnownResource::DiagnosticReport,
                            "ServiceRequest" => KnownResource::ServiceRequest,
                            "Appointment" => KnownResource::Appointment,
                            "DocumentReference" => KnownResource::DocumentReference,
                            other if other.starts_with(|c: char| c.is_ascii_uppercase()) => {
                                KnownResource::OtherValid
                            }
                            other => {
                                bad_rt_name = Some(other.to_string());
                                KnownResource::OtherInvalid
                            }
                        });
                    }
                }
                "id" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if !v.0.as_deref().is_some_and(is_valid_fhir_id) {
                        id_invalid = true;
                    }
                }
                "type" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(t) = v.0.as_deref() {
                        bundle_type_valid = matches!(
                            t,
                            "document"
                                | "message"
                                | "transaction"
                                | "transaction-response"
                                | "batch"
                                | "batch-response"
                                | "history"
                                | "searchset"
                                | "collection"
                                | "subscription-notification"
                        );
                    }
                }
                "timestamp" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if !v.0.as_deref().is_some_and(is_valid_fhir_instant) {
                        timestamp_invalid = true;
                    }
                }
                "entry" => {
                    map.next_value_seed(BundleEntriesSeed {
                        prefix: self.prefix,
                        version: self.version,
                        report: self.report,
                    })?;
                }
                "gender" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(g) = v.0.as_deref() {
                        if !matches!(g, "male" | "female" | "other" | "unknown") {
                            gender_bad = Some(g.to_string());
                        }
                    }
                }
                "birthDate" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(bd) = v.0.as_deref() {
                        if !is_valid_fhir_date(bd) {
                            birth_date_bad = Some(bd.to_string());
                        }
                    }
                }
                "status" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if let Some(s) = v.0.as_deref() {
                        status = Some(StackStr::from_str(s));
                    }
                }
                "intent" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    intent_present = v.0.as_deref().is_some_and(|s| !s.is_empty());
                }
                "class" => {
                    class_kind = map.next_value_seed(ShapeSeed)?;
                }
                "period" => {
                    let _ = map.next_value::<IgnoredAny>()?;
                    period_present = true;
                }
                "actualPeriod" => {
                    let _ = map.next_value::<IgnoredAny>()?;
                    actual_period_present = true;
                }
                "code" => {
                    code_info = map.next_value_seed(CodeFieldSeed)?;
                }
                "subject" => {
                    subject_is_obj = map.next_value_seed(ShapeSeed)? == FieldKind::Object;
                }
                "patient" => {
                    patient_is_obj = map.next_value_seed(ShapeSeed)? == FieldKind::Object;
                }
                "clinicalStatus" => {
                    clinical_status_is_obj = map.next_value_seed(ShapeSeed)? == FieldKind::Object;
                }
                "participant" => {
                    participant_kind = map.next_value_seed(ShapeSeed)?;
                }
                "content" => {
                    content_kind = map.next_value_seed(ShapeSeed)?;
                }
                "start" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if !v.0.as_deref().is_some_and(is_valid_fhir_instant) {
                        start_invalid = true;
                    }
                }
                "end" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if !v.0.as_deref().is_some_and(is_valid_fhir_instant) {
                        end_invalid = true;
                    }
                }
                "date" => {
                    let v = map.next_value::<BorrowedOptStr<'de>>()?;
                    if !v.0.as_deref().is_some_and(is_valid_fhir_instant) {
                        date_invalid = true;
                    }
                }
                "context" => {
                    context_kind = map.next_value_seed(ShapeSeed)?;
                }
                "valueAttachment" => {
                    let _ = map.next_value::<IgnoredAny>()?;
                    value_attachment_present = true;
                }
                _ => {
                    let _ = map.next_value::<IgnoredAny>()?;
                }
            }
        }

        let Some(rt_kind) = rt else {
            self.report.push_error(
                format!("{}.resourceType", self.prefix),
                "missing required string field `resourceType`",
            );
            return Ok(());
        };

        if id_invalid {
            self.report.push_error(
                format!("{}.id", self.prefix),
                "FHIR `id` must match [A-Za-z0-9\\-.]{1,64}",
            );
        }

        match rt_kind {
            KnownResource::Bundle => {
                if !bundle_type_valid {
                    self.report.push_error(
                        format!("{}.type", self.prefix),
                        "Bundle.type is required and must be a valid FHIR BundleType",
                    );
                }
                if timestamp_invalid {
                    self.report.push_error(
                        format!("{}.timestamp", self.prefix),
                        "Bundle.timestamp must be a valid FHIR instant (YYYY-MM-DDTHH:MM:SSZ)",
                    );
                }
            }
            KnownResource::Patient => {
                if let Some(g) = gender_bad {
                    self.report.push_error(
                        format!("{}.gender", self.prefix),
                        format!("invalid Patient.gender `{g}`"),
                    );
                }
                if let Some(bd) = birth_date_bad {
                    self.report.push_error(
                        format!("{}.birthDate", self.prefix),
                        format!("invalid FHIR date `{bd}`"),
                    );
                }
            }
            KnownResource::Encounter => {
                let status_ok = match (self.version, status.as_ref().map(StackStr::as_str)) {
                    (FhirVersion::R4, Some(s)) => matches!(
                        s,
                        "planned"
                            | "arrived"
                            | "triaged"
                            | "in-progress"
                            | "onleave"
                            | "finished"
                            | "cancelled"
                            | "entered-in-error"
                            | "unknown"
                    ),
                    (FhirVersion::R5, Some(s)) => matches!(
                        s,
                        "planned"
                            | "in-progress"
                            | "on-hold"
                            | "discharged"
                            | "completed"
                            | "cancelled"
                            | "discontinued"
                            | "entered-in-error"
                            | "unknown"
                    ),
                    _ => false,
                };
                if !status_ok {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        format!(
                            "Encounter.status is required and must be valid for FHIR {:?}",
                            self.version
                        ),
                    );
                }
                match self.version {
                    FhirVersion::R4 => {
                        if class_kind != FieldKind::Object {
                            self.report.push_error(
                                format!("{}.class", self.prefix),
                                "FHIR R4 Encounter.class must be a Coding object",
                            );
                        }
                        if actual_period_present {
                            self.report.push_error(
                                format!("{}.actualPeriod", self.prefix),
                                "FHIR R4 Encounter uses `period`, not R5 `actualPeriod`",
                            );
                        }
                    }
                    FhirVersion::R5 => {
                        if class_kind != FieldKind::Absent
                            && class_kind != FieldKind::Array
                            && class_kind != FieldKind::NonEmptyArray
                        {
                            self.report.push_error(
                                format!("{}.class", self.prefix),
                                "FHIR R5 Encounter.class must be an array of CodeableConcept",
                            );
                        }
                        if period_present {
                            self.report.push_error(
                                format!("{}.period", self.prefix),
                                "FHIR R5 Encounter uses `actualPeriod`, not R4 `period`",
                            );
                        }
                    }
                }
            }
            KnownResource::Observation => {
                let status_ok = status.as_ref().map(StackStr::as_str).is_some_and(|s| {
                    matches!(
                        s,
                        "registered"
                            | "preliminary"
                            | "final"
                            | "amended"
                            | "corrected"
                            | "cancelled"
                            | "entered-in-error"
                            | "unknown"
                    )
                });
                if !status_ok {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        "Observation.status is required and must be a valid ObservationStatus",
                    );
                }
                if !code_info.is_object {
                    self.report.push_error(
                        format!("{}.code", self.prefix),
                        "Observation.code (CodeableConcept) is required",
                    );
                } else if code_info.empty_text {
                    self.report.push_error(
                        format!("{}.code.text", self.prefix),
                        "Observation.code.text must not be empty",
                    );
                }
                if self.version == FhirVersion::R4 && value_attachment_present {
                    self.report.push_error(
                        format!("{}.valueAttachment", self.prefix),
                        "Observation.valueAttachment is only valid in FHIR R5, not R4",
                    );
                }
            }
            KnownResource::DiagnosticReport => {
                let status_ok = status.as_ref().map(StackStr::as_str).is_some_and(|s| {
                    matches!(
                        s,
                        "registered"
                            | "partial"
                            | "preliminary"
                            | "modified"
                            | "final"
                            | "amended"
                            | "corrected"
                            | "appended"
                            | "cancelled"
                            | "entered-in-error"
                            | "unknown"
                    )
                });
                if !status_ok {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        "DiagnosticReport.status is required and must be valid",
                    );
                }
                if !code_info.is_object {
                    self.report.push_error(
                        format!("{}.code", self.prefix),
                        "DiagnosticReport.code is required",
                    );
                } else if code_info.empty_text {
                    self.report.push_error(
                        format!("{}.code.text", self.prefix),
                        "DiagnosticReport.code.text must not be empty",
                    );
                }
            }
            KnownResource::ServiceRequest => {
                if status.is_none() {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        "ServiceRequest.status is required",
                    );
                }
                if !intent_present {
                    self.report.push_error(
                        format!("{}.intent", self.prefix),
                        "ServiceRequest.intent is required",
                    );
                }
                if !subject_is_obj {
                    self.report.push_error(
                        format!("{}.subject", self.prefix),
                        "ServiceRequest.subject is required",
                    );
                }
                if code_info.present {
                    if !code_info.is_object {
                        self.report.push_error(
                            format!("{}.code", self.prefix),
                            "ServiceRequest.code must be a JSON object",
                        );
                    } else {
                        match self.version {
                            FhirVersion::R4 => {
                                if code_info.has_concept_or_ref {
                                    self.report.push_error(
                                        format!("{}.code", self.prefix),
                                        "FHIR R4 ServiceRequest.code must be a CodeableConcept, not R5 CodeableReference",
                                    );
                                }
                            }
                            FhirVersion::R5 => {
                                if !code_info.has_concept_or_ref {
                                    self.report.push_error(
                                        format!("{}.code", self.prefix),
                                        "FHIR R5 ServiceRequest.code must be a CodeableReference (`concept` or `reference`)",
                                    );
                                }
                            }
                        }
                    }
                }
            }
            KnownResource::Appointment => {
                if status.is_none() {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        "Appointment.status is required",
                    );
                }
                if participant_kind != FieldKind::NonEmptyArray {
                    self.report.push_error(
                        format!("{}.participant", self.prefix),
                        "Appointment.participant must contain at least 1 entry",
                    );
                }
                if start_invalid {
                    self.report.push_error(
                        format!("{}.start", self.prefix),
                        "Appointment.start must be a valid FHIR instant",
                    );
                }
                if end_invalid {
                    self.report.push_error(
                        format!("{}.end", self.prefix),
                        "Appointment.end must be a valid FHIR instant",
                    );
                }
            }
            KnownResource::DocumentReference => {
                if status.is_none() {
                    self.report.push_error(
                        format!("{}.status", self.prefix),
                        "DocumentReference.status is required",
                    );
                }
                if content_kind != FieldKind::NonEmptyArray {
                    self.report.push_error(
                        format!("{}.content", self.prefix),
                        "DocumentReference.content must contain at least 1 entry",
                    );
                }
                if date_invalid {
                    self.report.push_error(
                        format!("{}.date", self.prefix),
                        "DocumentReference.date must be a valid FHIR instant",
                    );
                }
                match self.version {
                    FhirVersion::R4 => {
                        if context_kind != FieldKind::Absent && context_kind != FieldKind::Object {
                            self.report.push_error(
                                format!("{}.context", self.prefix),
                                "FHIR R4 DocumentReference.context must be an object",
                            );
                        }
                    }
                    FhirVersion::R5 => {
                        if context_kind != FieldKind::Absent
                            && context_kind != FieldKind::Array
                            && context_kind != FieldKind::NonEmptyArray
                        {
                            self.report.push_error(
                                format!("{}.context", self.prefix),
                                "FHIR R5 DocumentReference.context must be an array of Reference",
                            );
                        }
                    }
                }
            }
            KnownResource::AllergyIntolerance => {
                if !patient_is_obj {
                    self.report.push_error(
                        format!("{}.patient", self.prefix),
                        "AllergyIntolerance.patient is required",
                    );
                }
            }
            KnownResource::Condition => {
                if !subject_is_obj {
                    self.report.push_error(
                        format!("{}.subject", self.prefix),
                        "Condition.subject is required",
                    );
                }
                if self.version == FhirVersion::R5 && !clinical_status_is_obj {
                    self.report.push_error(
                        format!("{}.clinicalStatus", self.prefix),
                        "FHIR R5 Condition.clinicalStatus is required",
                    );
                }
            }
            KnownResource::Practitioner | KnownResource::OtherValid => {}
            KnownResource::OtherInvalid => {
                self.report.push_error(
                    format!("{}.resourceType", self.prefix),
                    format!(
                        "unknown or malformed resourceType `{}`",
                        bad_rt_name.as_deref().unwrap_or("")
                    ),
                );
            }
        }

        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        self.report
            .push_error(self.prefix, "FHIR resource must be a JSON object");
        Ok(())
    }
}

#[inline]
fn is_valid_fhir_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

#[inline]
fn is_valid_fhir_date(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        4 => b.iter().all(u8::is_ascii_digit),
        7 => {
            b[4] == b'-'
                && b[..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
        }
        10 => {
            b[4] == b'-'
                && b[7] == b'-'
                && b[..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[8..10].iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

#[inline]
fn is_valid_fhir_instant(s: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS(.sss)?(Z|[+-]HH:MM)
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if !(b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[17..19].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let mut pos = 19usize;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return false;
        }
    }
    let rem = &b[pos..];
    if rem == b"Z" {
        return true;
    }
    rem.len() == 6
        && (rem[0] == b'+' || rem[0] == b'-')
        && rem[3] == b':'
        && rem[1..3].iter().all(u8::is_ascii_digit)
        && rem[4..6].iter().all(u8::is_ascii_digit)
}

/// Convert a FHIR R4/R5 JSON resource or `Bundle` back into a valid HL7 v2.5.1 ER7 message.
pub fn fhir_json_to_hl7_v2(bytes: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    let resource = parse_fhir_json(bytes)?;
    Ok(fhir_to_hl7_v2(&resource))
}

/// Convert a parsed `FhirResource` back into HL7 v2.5.1 ER7 bytes.
pub fn fhir_to_hl7_v2(resource: &FhirResource) -> Vec<u8> {
    let mut patients: Vec<&Patient> = Vec::new();
    let mut encounters: Vec<&Encounter> = Vec::new();
    let mut practitioners: Vec<&Practitioner> = Vec::new();
    let mut allergies: Vec<&AllergyIntolerance> = Vec::new();
    let mut conditions: Vec<&Condition> = Vec::new();
    let mut observations: Vec<&Observation> = Vec::new();
    let mut reports: Vec<&DiagnosticReport> = Vec::new();
    let mut requests: Vec<&ServiceRequest> = Vec::new();
    let mut appointments: Vec<&Appointment> = Vec::new();
    let mut docs: Vec<&DocumentReference> = Vec::new();
    let mut ctrl_id = "FHIR-1".to_string();
    let mut msg_ts = "20260101000000".to_string();

    match resource {
        FhirResource::Bundle(b) => {
            if let Some(ref id) = b.id {
                ctrl_id = id.clone();
            }
            if let Some(ref ts) = b.timestamp {
                let d = fhir_datetime_to_hl7(ts);
                if !d.is_empty() {
                    msg_ts = d;
                }
            }
            if let Some(ref entries) = b.entry {
                for e in entries {
                    if let Some(ref r) = e.resource {
                        collect_resource(
                            r,
                            &mut patients,
                            &mut encounters,
                            &mut practitioners,
                            &mut allergies,
                            &mut conditions,
                            &mut observations,
                            &mut reports,
                            &mut requests,
                            &mut appointments,
                            &mut docs,
                        );
                    }
                }
            }
        }
        other => collect_resource(
            other,
            &mut patients,
            &mut encounters,
            &mut practitioners,
            &mut allergies,
            &mut conditions,
            &mut observations,
            &mut reports,
            &mut requests,
            &mut appointments,
            &mut docs,
        ),
    }

    let msg_type = if !docs.is_empty() {
        "MDM^T02"
    } else if !requests.is_empty() {
        "ORM^O01"
    } else if !appointments.is_empty() {
        if appointments
            .first()
            .and_then(|a| a.status.as_deref())
            .is_some_and(|s| s.eq_ignore_ascii_case("cancelled"))
        {
            "SIU^S15"
        } else {
            "SIU^S12"
        }
    } else if !observations.is_empty() || !reports.is_empty() {
        "ORU^R01"
    } else if encounters
        .first()
        .and_then(|e| e.status.as_deref())
        .is_some_and(|s| s == "finished" || s == "completed" || s == "discharged")
    {
        "ADT^A03"
    } else if !encounters.is_empty() || !allergies.is_empty() || !conditions.is_empty() {
        "ADT^A01"
    } else {
        "ADT^A08"
    };

    let mut builder = MessageBuilder::new(Delimiters::STANDARD);
    {
        let msh = builder.add_segment("MSH");
        msh.set_raw(3, "HL7HIPPO_FHIR");
        msh.set_raw(4, "FHIR");
        msh.set_raw(5, "HL7V2");
        msh.set_raw(6, "DEST");
        msh.set_raw(7, &msg_ts);
        msh.set_raw(9, msg_type);
        msh.set_raw(10, &ctrl_id);
        msh.set_raw(11, "P");
        msh.set_raw(12, "2.5.1");
    }

    if let Some(pat) = patients.first() {
        let pid = builder.add_segment("PID");
        pid.set_raw(1, "1");
        let mrn = pat
            .identifier
            .as_ref()
            .and_then(|ids| ids.first())
            .and_then(|i| i.value.as_deref())
            .or(pat.id.as_deref())
            .unwrap_or("");
        pid.set_raw(3, mrn);

        if let Some(name) = pat.name.as_ref().and_then(|n| n.first()) {
            let fam = name.family.as_deref().unwrap_or("");
            let giv = name
                .given
                .as_ref()
                .and_then(|g| g.first())
                .map(String::as_str)
                .unwrap_or("");
            let mid = name
                .given
                .as_ref()
                .and_then(|g| g.get(1))
                .map(String::as_str)
                .unwrap_or("");
            let mut xpn = format!("{fam}^{giv}");
            if !mid.is_empty() {
                xpn.push('^');
                xpn.push_str(mid);
            }
            pid.set_raw(5, &xpn);
        }

        if let Some(ref dob) = pat.birth_date {
            pid.set_raw(7, &fhir_datetime_to_hl7(dob));
        }
        if let Some(ref g) = pat.gender {
            pid.set_raw(8, map_gender_fhir_to_v2(g));
        }
        if let Some(addr) = pat.address.as_ref().and_then(|a| a.first()) {
            let l1 = addr
                .line
                .as_ref()
                .and_then(|l| l.first())
                .map(String::as_str)
                .unwrap_or("");
            let l2 = addr
                .line
                .as_ref()
                .and_then(|l| l.get(1))
                .map(String::as_str)
                .unwrap_or("");
            let city = addr.city.as_deref().unwrap_or("");
            let state = addr.state.as_deref().unwrap_or("");
            let zip = addr.postal_code.as_deref().unwrap_or("");
            let country = addr.country.as_deref().unwrap_or("");
            pid.set_raw(11, &format!("{l1}^{l2}^{city}^{state}^{zip}^{country}"));
        }
        if let Some(phone) = pat
            .telecom
            .as_ref()
            .and_then(|t| t.first())
            .and_then(|c| c.value.as_deref())
        {
            pid.set_raw(13, phone);
        }
    }

    if let Some(enc) = encounters.first() {
        let pv1 = builder.add_segment("PV1");
        pv1.set_raw(1, "1");
        let v2_class = extract_encounter_class_code(enc)
            .map(map_patient_class_fhir_to_v2)
            .unwrap_or("O");
        pv1.set_raw(2, v2_class);

        if let Some(prac) = practitioners.first() {
            let npi = prac
                .identifier
                .as_ref()
                .and_then(|ids| ids.first())
                .and_then(|i| i.value.as_deref())
                .unwrap_or("");
            let fam = prac
                .name
                .as_ref()
                .and_then(|n| n.first())
                .and_then(|n| n.family.as_deref())
                .unwrap_or("");
            let giv = prac
                .name
                .as_ref()
                .and_then(|n| n.first())
                .and_then(|n| n.given.as_ref())
                .and_then(|g| g.first())
                .map(String::as_str)
                .unwrap_or("");
            if !npi.is_empty() || !fam.is_empty() || !giv.is_empty() {
                pv1.set_raw(7, &format!("{npi}^{fam}^{giv}"));
            }
        }

        if let Some(visit) = enc
            .identifier
            .as_ref()
            .and_then(|ids| ids.first())
            .and_then(|i| i.value.as_deref())
        {
            pv1.set_raw(19, visit);
        }
        let period = enc.period.as_ref().or(enc.actual_period.as_ref());
        if let Some(p) = period {
            if let Some(ref s) = p.start {
                pv1.set_raw(44, &fhir_datetime_to_hl7(s));
            }
            if let Some(ref e) = p.end {
                pv1.set_raw(45, &fhir_datetime_to_hl7(e));
            }
        }
    }

    for (idx, al) in allergies.iter().enumerate() {
        let al1 = builder.add_segment("AL1");
        al1.set_raw(1, &(idx + 1).to_string());
        if let Some(cat) = al.category.as_ref().and_then(|c| c.first()) {
            let v2_cat = match cat.as_str() {
                "medication" => "DA",
                "food" => "FA",
                "environment" => "EA",
                "biologic" => "MA",
                _ => "DA",
            };
            al1.set_raw(2, v2_cat);
        }
        if let Some(ref code) = al.code {
            al1.set_raw(3, &format_codeable_concept(code));
        }
        if let Some(ref crit) = al.criticality {
            let sev = match crit.as_str() {
                "high" => "SV",
                "low" => "MI",
                _ => "U",
            };
            al1.set_raw(4, sev);
        }
    }

    for (idx, cond) in conditions.iter().enumerate() {
        let dg1 = builder.add_segment("DG1");
        dg1.set_raw(1, &(idx + 1).to_string());
        if let Some(ref code) = cond.code {
            dg1.set_raw(3, &format_codeable_concept(code));
        }
        if let Some(ref dt) = cond.recorded_date {
            dg1.set_raw(5, &fhir_datetime_to_hl7(dt));
        }
    }

    for (idx, dr) in reports.iter().enumerate() {
        let obr = builder.add_segment("OBR");
        obr.set_raw(1, &(idx + 1).to_string());
        if let Some(ref code) = dr.code {
            obr.set_raw(4, &format_codeable_concept(code));
        }
        if let Some(ref dt) = dr.effective_date_time {
            obr.set_raw(7, &fhir_datetime_to_hl7(dt));
        }
        obr.set_raw(25, "F");
    }

    for (idx, sr) in requests.iter().enumerate() {
        let orc = builder.add_segment("ORC");
        let orc1 = match sr.status.as_deref().unwrap_or("active") {
            "revoked" => "CA",
            "on-hold" => "HD",
            _ => "NW",
        };
        orc.set_raw(1, orc1);
        if let Some(id) = sr
            .identifier
            .as_ref()
            .and_then(|ids| ids.first())
            .and_then(|i| i.value.as_deref())
        {
            orc.set_raw(2, id);
        }
        if let Some(ref dt) = sr.authored_on {
            orc.set_raw(9, &fhir_datetime_to_hl7(dt));
        }
        let obr = builder.add_segment("OBR");
        obr.set_raw(1, &(idx + 1).to_string());
        if let Some(ref code_val) = sr.code {
            let cc: Option<CodeableConcept> = code_val
                .get("concept")
                .and_then(|c| serde_json::from_value(c.clone()).ok())
                .or_else(|| serde_json::from_value(code_val.clone()).ok());
            if let Some(c) = cc {
                obr.set_raw(4, &format_codeable_concept(&c));
            }
        }
    }

    for (idx, obx_res) in observations.iter().enumerate() {
        let obx = builder.add_segment("OBX");
        obx.set_raw(1, &(idx + 1).to_string());
        if let Some(ref code) = obx_res.code {
            obx.set_raw(3, &format_codeable_concept(code));
        }
        if let Some(ref q) = obx_res.value_quantity {
            obx.set_raw(2, "NM");
            if let Some(v) = q.value {
                if v.fract() == 0.0 && v.abs() < 1e15 {
                    let mut ibuf = [0u8; 21];
                    obx.set_raw(5, crate::common::fmt_i64(v as i64, &mut ibuf));
                } else {
                    let mut rbuf = ryu::Buffer::new();
                    obx.set_raw(5, rbuf.format(v));
                }
            }
            if let Some(ref u) = q.unit {
                obx.set_raw(6, u);
            }
        } else if let Some(ref cc) = obx_res.value_codeable_concept {
            obx.set_raw(2, "CWE");
            obx.set_raw(5, &format_codeable_concept(cc));
        } else if let Some(ref dt) = obx_res.value_date_time {
            obx.set_raw(2, "DT");
            obx.set_raw(5, &fhir_datetime_to_hl7(dt));
        } else if let Some(ref att) = obx_res.value_attachment {
            obx.set_raw(2, "ED");
            let mime = att
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            let (ty, sub) = mime.split_once('/').unwrap_or(("application", "octet-stream"));
            let data = att.data.as_deref().unwrap_or("");
            obx.set_raw(5, &format!("^{ty}^{sub}^Base64^{data}"));
        } else if let Some(ref s) = obx_res.value_string {
            obx.set_raw(2, "ST");
            obx.set_escaped(5, s, &Delimiters::STANDARD);
        } else {
            obx.set_raw(2, "ST");
        }
        let st = obx_res
            .status
            .as_deref()
            .map(map_obx_status_fhir_to_v2)
            .unwrap_or("F");
        obx.set_raw(11, st);
        if let Some(ref dt) = obx_res.effective_date_time {
            obx.set_raw(14, &fhir_datetime_to_hl7(dt));
        }
    }

    for appt in &appointments {
        let sch = builder.add_segment("SCH");
        let appt_id = appt
            .identifier
            .as_ref()
            .and_then(|ids| ids.first())
            .and_then(|i| i.value.as_deref())
            .or(appt.id.as_deref());
        if let Some(id) = appt_id {
            sch.set_raw(1, id);
        }
        if let Some(ref desc) = appt.description {
            sch.set_raw(7, &format!("^{desc}"));
        }
        let st = appt
            .start
            .as_deref()
            .map(fhir_datetime_to_hl7)
            .unwrap_or_default();
        let en = appt
            .end
            .as_deref()
            .map(fhir_datetime_to_hl7)
            .unwrap_or_default();
        if !st.is_empty() || !en.is_empty() {
            sch.set_raw(11, &format!("^^^{st}^{en}"));
        }
        if let Some(ref status) = appt.status {
            sch.set_raw(25, status);
        }
    }

    for (idx, doc) in docs.iter().enumerate() {
        let txa = builder.add_segment("TXA");
        txa.set_raw(1, &(idx + 1).to_string());
        if let Some(ref dt) = doc.doc_type {
            txa.set_raw(2, &format_codeable_concept(dt));
        }
        if let Some(ref d) = doc.date {
            txa.set_raw(4, &fhir_datetime_to_hl7(d));
        }
        if let Some(doc_id) = doc
            .identifier
            .as_ref()
            .and_then(|ids| ids.first())
            .and_then(|i| i.value.as_deref())
        {
            txa.set_raw(12, doc_id);
        }
    }

    builder.to_hl7_bytes()
}

fn extract_encounter_class_code(enc: &Encounter) -> Option<&str> {
    let class = enc.class.as_ref()?;
    // R4: { "code": "IMP", ... }
    if let Some(code) = class.get("code").and_then(Value::as_str) {
        return Some(code);
    }
    // R5: [ { "coding": [ { "code": "IMP", ... } ] } ]
    class
        .as_array()?
        .first()?
        .get("coding")?
        .as_array()?
        .first()?
        .get("code")?
        .as_str()
}

#[allow(clippy::too_many_arguments)]
fn collect_resource<'a>(
    r: &'a FhirResource,
    patients: &mut Vec<&'a Patient>,
    encounters: &mut Vec<&'a Encounter>,
    practitioners: &mut Vec<&'a Practitioner>,
    allergies: &mut Vec<&'a AllergyIntolerance>,
    conditions: &mut Vec<&'a Condition>,
    observations: &mut Vec<&'a Observation>,
    reports: &mut Vec<&'a DiagnosticReport>,
    requests: &mut Vec<&'a ServiceRequest>,
    appointments: &mut Vec<&'a Appointment>,
    docs: &mut Vec<&'a DocumentReference>,
) {
    match r {
        FhirResource::Patient(p) => patients.push(p),
        FhirResource::Encounter(e) => encounters.push(e),
        FhirResource::Practitioner(p) => practitioners.push(p),
        FhirResource::AllergyIntolerance(a) => allergies.push(a),
        FhirResource::Condition(c) => conditions.push(c),
        FhirResource::Observation(o) => observations.push(o),
        FhirResource::DiagnosticReport(d) => reports.push(d),
        FhirResource::ServiceRequest(s) => requests.push(s),
        FhirResource::Appointment(a) => appointments.push(a),
        FhirResource::DocumentReference(d) => docs.push(d),
        FhirResource::Bundle(_) | FhirResource::Other => {}
    }
}

fn format_codeable_concept(cc: &CodeableConcept) -> String {
    if let Some(c) = cc.coding.as_ref().and_then(|v| v.first()) {
        let code = c.code.as_deref().unwrap_or("");
        let disp = c
            .display
            .as_deref()
            .or(cc.text.as_deref())
            .unwrap_or("");
        let sys = match c.system.as_deref().unwrap_or("") {
            "http://loinc.org" => "LN",
            "http://snomed.info/sct" => "SCT",
            "http://hl7.org/fhir/sid/icd-10-cm" => "I10",
            "http://www.ama-assn.org/go/cpt" => "CPT4",
            "http://www.nlm.nih.gov/research/umls/rxnorm" => "RXNORM",
            other => other,
        };
        format!("{code}^{disp}^{sys}")
    } else {
        cc.text.clone().unwrap_or_default()
    }
}
