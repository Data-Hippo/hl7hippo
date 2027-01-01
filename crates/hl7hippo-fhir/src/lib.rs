//! `hl7hippo-fhir`: Bidirectional HL7 v2 ↔ FHIR R4/R5 converter, typed parser, and validator.

#![forbid(unsafe_code)]

pub mod common;
pub mod fhir_model;
pub mod v2_to_fhir;

pub use common::FhirVersion;
pub use fhir_model::{
    AllergyIntolerance, Appointment, Attachment, Bundle, Condition, DiagnosticReport,
    DocumentReference, Encounter, FhirResource, IssueSeverity, Observation, Patient, Practitioner,
    ServiceRequest, ValidationIssue, ValidationReport, fhir_json_to_hl7_v2, fhir_to_hl7_v2,
    parse_fhir_json, validate_fhir_json,
};
pub use v2_to_fhir::{to_fhir_bundle_json, write_fhir_bundle_json, write_fhir_ndjson};

/// Batch convert raw HL7 v2 messages into Bulk FHIR NDJSON bytes in parallel.
#[cfg(feature = "parallel")]
pub fn batch_v2_to_fhir_ndjson(messages: &[&[u8]], version: FhirVersion) -> Vec<u8> {
    use hl7hippo_core::Parser;
    use rayon::prelude::*;

    let chunk_size = (messages.len() / (rayon::current_num_threads() * 4)).clamp(32, 2048);
    let chunks: Vec<Vec<u8>> = messages
        .par_chunks(chunk_size)
        .map(|chunk| {
            let mut parser = Parser::new();
            let mut out = Vec::with_capacity(chunk.len() * 1024);
            for &raw in chunk {
                if let Ok(msg) = parser.parse(raw) {
                    write_fhir_ndjson(&msg, version, &mut out);
                }
            }
            out
        })
        .collect();

    let total: usize = chunks.iter().map(Vec::len).sum();
    let mut merged = Vec::with_capacity(total);
    for c in chunks {
        merged.extend_from_slice(&c);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use hl7hippo_core::Parser;
    use serde_json::Value;

    const SAMPLE_ADT_A01: &[u8] = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|EHR|HOSP|20260115143022||ADT^A01^ADT_A01|ADT001|P|2.5.1\r",
        "EVN|A01|20260115143022\r",
        "PID|1||MRN12345^^^METRO&1.2.3.4&ISO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR^DR||19840719|F|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||(617)555-0100\r",
        "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654|||||||||||||||||||||||||20260115140000\r",
        "AL1|1|DA|7980^Penicillin^RXNORM|SV|Rash\r",
        "DG1|1|I10|I10^Essential hypertension^I10||20260115143022|A\r",
    )
    .as_bytes();

    const SAMPLE_ADT_A03: &[u8] = concat!(
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260118100000||ADT^A03|ADT003|P|2.5.1\r",
        "PID|1||MRN300^^^HOSP^MR||BROWN^JAMES||19700202|M\r",
        "PV1|1|I|MED^10^1||||991122^LEE^ANNA||||||||||||V300|||||||||||||||||||||||||20260115080000|20260118094500\r",
    )
    .as_bytes();

    const SAMPLE_ADT_A04: &[u8] = concat!(
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260119090000||ADT^A04|ADT004|P|2.5.1\r",
        "PID|1||MRN400^^^HOSP^MR||SINGH^RAJ||19921111|M\r",
        "PV1|1|E|ER^1^1||||||||||||||||V400\r",
    )
    .as_bytes();

    const SAMPLE_ADT_A08: &[u8] = concat!(
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260120113000||ADT^A08|ADT008|P|2.5.1\r",
        "PID|1||MRN800^^^HOSP^MR||LOPEZ^CARLOS||19850615|O\r",
        "PV1|1|O|CLINIC^2^A||||||||||||||||V800\r",
    )
    .as_bytes();

    const SAMPLE_ORU: &[u8] = concat!(
        "MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260301101500||ORU^R01|ORU999|P|2.5.1\r",
        "PID|1||MRN42^^^HOSP^MR||SMITH^ALICE^K||19900512|F|||456 OAK AVE^^AUSTIN^TX^78701^USA||512-555-0199\r",
        "PV1|1|O|CLINIC^1^1||||998877^JONES^DAVID^^^MD||||||||||||VIS100\r",
        "OBR|1|PL100|FL200|24323-8^Comprehensive metabolic panel^LN|||20260301100000||||||||||||||||||F\r",
        "OBX|1|NM|2345-7^Glucose^LN||95|mg/dL|70-99|N|||F|||20260301100500\r",
        "OBX|2|ST|NOTE^Comment^L||Fasting sample\\F\\verified||||||F\r",
        "OBX|3|CWE|29463-7^Finding^LN||260385009^Negative^SCT||||||F\r",
        "OBX|4|TX|18748-4^Narrative^LN||No acute abnormality\\.br\\Follow up in 6 months||||||F\r",
        "OBX|5|DT|DATE^Collection Date^L||20260301||||||F\r",
        "OBX|6|ED|PDF^Embedded Report^L||LIS^application^pdf^Base64^JVBERi0xLjQ=||||||F\r",
    )
    .as_bytes();

    const SAMPLE_ORM_O01: &[u8] = concat!(
        "MSH|^~\\&|EHR|HOSP|RIS|RAD|20260401093000||ORM^O01|ORM42|P|2.5.1\r",
        "PID|1||MRN42^^^HOSP^MR||PATEL^PRIYA||19890211|F\r",
        "PV1|1|O|OPD^1^A||||||||||||||||V42\r",
        "ORC|NW|PL42|FL42||SC||||20260401093000\r",
        "OBR|1|PL42|FL42|70553^MRI Brain^CPT4|||20260401093000\r",
    )
    .as_bytes();

    const SAMPLE_OMG_O19: &[u8] = concat!(
        "MSH|^~\\&|EHR|HOSP|RIS|RAD|20260402140000||OMG^O19|OMG19|P|2.5.1\r",
        "PID|1||MRN19^^^HOSP^MR||KIM^MIN||19950505|F\r",
        "PV1|1|I|WARD^4^2||||||||||||||||V19\r",
        "ORC|CA|PL19|FL19||CA||||20260402140000\r",
        "OBR|1|PL19|FL19|71046^CT Chest^CPT4|||20260402140000\r",
    )
    .as_bytes();

    const SAMPLE_SIU_S12: &[u8] = concat!(
        "MSH|^~\\&|SCHED|HOSP|RIS|RAD|20260501100000||SIU^S12|SIU77|P|2.5.1\r",
        "SCH|APT77||||||^MRI Brain Appointment||||^^^20260501100000^20260501103000||||||||||||||BOOKED\r",
        "PID|1||MRN77^^^HOSP^MR||GARCIA^MARIA||19910704|F\r",
    )
    .as_bytes();

    const SAMPLE_SIU_S15: &[u8] = concat!(
        "MSH|^~\\&|SCHED|HOSP|RIS|RAD|20260502110000||SIU^S15|SIU15|P|2.5.1\r",
        "SCH|APT15||||||^Cancelled Follow-up||||^^^20260502110000^20260502113000\r",
        "PID|1||MRN15^^^HOSP^MR||DAVIS^SARAH||19830909|F\r",
    )
    .as_bytes();

    const SAMPLE_MDM_T02: &[u8] = concat!(
        "MSH|^~\\&|TRANS|HOSP|EHR|HOSP|20260601154500||MDM^T02|MDM88|P|2.5.1\r",
        "PID|1||MRN88^^^HOSP^MR||CHEN^WEI||19750322|M\r",
        "PV1|1|I|MED^301^1||||||||||||||||V88\r",
        "TXA|1|DS^Discharge Summary^L|TX|20260601154500||||||||DOC88|||||AU||AV\r",
        "OBX|1|TX|18842-5^Discharge summary^LN||Discharged in stable condition.||||||F\r",
    )
    .as_bytes();

    fn assert_valid_transaction_requests(bundle: &Value) {
        let entries = bundle["entry"].as_array().expect("Bundle.entry array");
        assert!(!entries.is_empty());
        for entry in entries {
            let rt = entry["resource"]["resourceType"]
                .as_str()
                .expect("resourceType");
            let id = entry["resource"]["id"].as_str().expect("resource id");
            let req = &entry["request"];
            assert_eq!(req["method"].as_str(), Some("PUT"));
            assert_eq!(req["url"].as_str(), Some(format!("{rt}/{id}").as_str()));
            assert!(id.len() <= 64, "FHIR id exceeds 64 chars: {id}");
        }
    }

    #[test]
    fn converts_all_adt_variants_r4_and_r5_with_schema_fidelity_and_roundtrip() {
        let mut parser = Parser::new();
        let mut parser2 = Parser::new();

        for (raw, trigger, expected_r4_status, expected_r5_status, expected_class) in [
            (SAMPLE_ADT_A01, "A01", "in-progress", "in-progress", "IMP"),
            (SAMPLE_ADT_A03, "A03", "finished", "completed", "IMP"),
            (SAMPLE_ADT_A04, "A04", "in-progress", "in-progress", "EMER"),
            (SAMPLE_ADT_A08, "A08", "in-progress", "in-progress", "AMB"),
        ] {
            let msg = parser.parse(raw).unwrap();
            for ver in [FhirVersion::R4, FhirVersion::R5] {
                let json = to_fhir_bundle_json(&msg, ver);
                let report = validate_fhir_json(json.as_bytes(), ver);
                assert!(
                    report.valid,
                    "ADT^{trigger} FHIR {ver:?} invalid: {:?}",
                    report.issues
                );
                let val: Value = serde_json::from_str(&json).unwrap();
                assert_valid_transaction_requests(&val);

                let entries = val["entry"].as_array().unwrap();
                let enc = entries
                    .iter()
                    .find(|e| e["resource"]["resourceType"] == "Encounter")
                    .expect("Encounter present");
                let enc_res = &enc["resource"];
                match ver {
                    FhirVersion::R4 => {
                        assert_eq!(enc_res["status"].as_str(), Some(expected_r4_status));
                        assert_eq!(enc_res["class"]["code"].as_str(), Some(expected_class));
                        assert!(enc_res.get("actualPeriod").is_none());
                        if trigger == "A01" || trigger == "A03" {
                            assert!(enc_res["period"]["start"].is_string());
                        }
                    }
                    FhirVersion::R5 => {
                        assert_eq!(enc_res["status"].as_str(), Some(expected_r5_status));
                        assert_eq!(
                            enc_res["class"][0]["coding"][0]["code"].as_str(),
                            Some(expected_class)
                        );
                        assert!(enc_res.get("period").is_none());
                        if trigger == "A01" || trigger == "A03" {
                            assert!(enc_res["actualPeriod"]["start"].is_string());
                        }
                    }
                }

                // Cross-version validation must reject R4 Encounter under R5 and vice versa
                let other_ver = match ver {
                    FhirVersion::R4 => FhirVersion::R5,
                    FhirVersion::R5 => FhirVersion::R4,
                };
                let cross = validate_fhir_json(json.as_bytes(), other_ver);
                assert!(
                    !cross.valid,
                    "ADT^{trigger} {ver:?} should fail strict {other_ver:?} validation"
                );

                // Reverse FHIR -> HL7 v2 round-trip
                let back_v2 = fhir_json_to_hl7_v2(json.as_bytes()).unwrap();
                let reparsed = parser2.parse(&back_v2).unwrap();
                assert_eq!(reparsed.get("PID.5.1"), msg.get("PID.5.1"));
                assert_eq!(reparsed.get("PID.7"), msg.get("PID.7"));
                assert_eq!(reparsed.get("PV1.2"), msg.get("PV1.2"));
            }
        }

        // Verify A01 emits Patient, Encounter, Practitioner, AllergyIntolerance, Condition
        let msg = parser.parse(SAMPLE_ADT_A01).unwrap();
        let val: Value = serde_json::from_str(&to_fhir_bundle_json(&msg, FhirVersion::R5)).unwrap();
        let rts: Vec<&str> = val["entry"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["resource"]["resourceType"].as_str().unwrap())
            .collect();
        for expected in [
            "Patient",
            "Encounter",
            "Practitioner",
            "AllergyIntolerance",
            "Condition",
        ] {
            assert!(rts.contains(&expected), "missing {expected} in {rts:?}");
        }
        // Check OID extraction on PID-3.4 (`METRO&1.2.3.4&ISO` -> `urn:oid:1.2.3.4`)
        let pat = &val["entry"][0]["resource"];
        assert_eq!(pat["identifier"][0]["system"].as_str(), Some("urn:oid:1.2.3.4"));
    }

    #[test]
    fn converts_oru_all_obx_datatypes_r4_and_r5_and_roundtrips() {
        let mut parser = Parser::new();
        let mut parser2 = Parser::new();
        let msg = parser.parse(SAMPLE_ORU).unwrap();

        for ver in [FhirVersion::R4, FhirVersion::R5] {
            let json = to_fhir_bundle_json(&msg, ver);
            let report = validate_fhir_json(json.as_bytes(), ver);
            assert!(report.valid, "ORU FHIR {ver:?} invalid: {:?}", report.issues);
            let val: Value = serde_json::from_str(&json).unwrap();
            assert_valid_transaction_requests(&val);

            let obs: Vec<&Value> = val["entry"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["resource"]["resourceType"] == "Observation")
                .map(|e| &e["resource"])
                .collect();
            assert_eq!(obs.len(), 6);
            // OBX 1: NM -> valueQuantity
            assert_eq!(obs[0]["valueQuantity"]["value"].as_f64(), Some(95.0));
            assert_eq!(obs[0]["valueQuantity"]["unit"].as_str(), Some("mg/dL"));
            // OBX 2: ST -> valueString with unescaped pipe
            assert_eq!(obs[1]["valueString"].as_str(), Some("Fasting sample|verified"));
            // OBX 3: CWE -> valueCodeableConcept
            assert_eq!(
                obs[2]["valueCodeableConcept"]["coding"][0]["code"].as_str(),
                Some("260385009")
            );
            assert_eq!(
                obs[2]["valueCodeableConcept"]["coding"][0]["system"].as_str(),
                Some("http://snomed.info/sct")
            );
            // OBX 4: TX -> valueString with newline
            assert_eq!(
                obs[3]["valueString"].as_str(),
                Some("No acute abnormality\nFollow up in 6 months")
            );
            // OBX 5: DT -> valueDateTime
            assert_eq!(obs[4]["valueDateTime"].as_str(), Some("2026-03-01"));
            // OBX 6: ED -> R4 data URI valueString vs R5 valueAttachment
            match ver {
                FhirVersion::R4 => {
                    assert_eq!(
                        obs[5]["valueString"].as_str(),
                        Some("data:application/pdf;base64,JVBERi0xLjQ=")
                    );
                    assert!(obs[5].get("valueAttachment").is_none());
                }
                FhirVersion::R5 => {
                    assert_eq!(
                        obs[5]["valueAttachment"]["contentType"].as_str(),
                        Some("application/pdf")
                    );
                    assert_eq!(
                        obs[5]["valueAttachment"]["data"].as_str(),
                        Some("JVBERi0xLjQ=")
                    );
                }
            }

            // DiagnosticReport links all 6 Observations
            let dr = val["entry"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["resource"]["resourceType"] == "DiagnosticReport")
                .expect("DiagnosticReport present");
            assert_eq!(dr["resource"]["result"].as_array().unwrap().len(), 6);

            // Reverse FHIR -> HL7 v2 round-trip
            let back_v2 = fhir_json_to_hl7_v2(json.as_bytes()).unwrap();
            let reparsed = parser2.parse(&back_v2).unwrap();
            assert_eq!(reparsed.get("MSH.9.1").as_deref(), Some("ORU"));
            assert_eq!(reparsed.get("PID.5.1").as_deref(), Some("SMITH"));
            assert_eq!(reparsed.get("OBX[0].5").as_deref(), Some("95"));
            assert_eq!(reparsed.get("OBX[1].5").as_deref(), Some("Fasting sample|verified"));
            assert_eq!(reparsed.get("OBX[2].2").as_deref(), Some("CWE"));
            assert_eq!(reparsed.get("OBX[4].2").as_deref(), Some("DT"));
            assert_eq!(reparsed.get("OBX[4].5").as_deref(), Some("20260301"));
            if ver == FhirVersion::R5 {
                assert_eq!(reparsed.get("OBX[5].2").as_deref(), Some("ED"));
                assert_eq!(reparsed.get("OBX[5].5.5").as_deref(), Some("JVBERi0xLjQ="));
            }
        }
    }

    #[test]
    fn converts_orm_and_omg_service_requests_r4_vs_r5_and_roundtrips() {
        let mut parser = Parser::new();
        let mut parser2 = Parser::new();

        for (raw, expected_status, expected_code) in [
            (SAMPLE_ORM_O01, "active", "70553"),
            (SAMPLE_OMG_O19, "revoked", "71046"),
        ] {
            let msg = parser.parse(raw).unwrap();
            for ver in [FhirVersion::R4, FhirVersion::R5] {
                let json = to_fhir_bundle_json(&msg, ver);
                let report = validate_fhir_json(json.as_bytes(), ver);
                assert!(report.valid, "Order FHIR {ver:?} invalid: {:?}", report.issues);
                let val: Value = serde_json::from_str(&json).unwrap();
                assert_valid_transaction_requests(&val);

                let sr = val["entry"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["resource"]["resourceType"] == "ServiceRequest")
                    .expect("ServiceRequest present");
                assert_eq!(sr["resource"]["status"].as_str(), Some(expected_status));
                match ver {
                    FhirVersion::R4 => {
                        assert_eq!(
                            sr["resource"]["code"]["coding"][0]["code"].as_str(),
                            Some(expected_code)
                        );
                        assert!(sr["resource"]["code"].get("concept").is_none());
                    }
                    FhirVersion::R5 => {
                        assert_eq!(
                            sr["resource"]["code"]["concept"]["coding"][0]["code"].as_str(),
                            Some(expected_code)
                        );
                    }
                }

                // Reverse round-trip
                let back_v2 = fhir_json_to_hl7_v2(json.as_bytes()).unwrap();
                let reparsed = parser2.parse(&back_v2).unwrap();
                assert_eq!(reparsed.get("MSH.9.1").as_deref(), Some("ORM"));
                assert_eq!(reparsed.get("OBR.4.1").as_deref(), Some(expected_code));
            }
        }
    }

    #[test]
    fn converts_siu_s12_and_s15_appointments_r4_and_r5_and_roundtrips() {
        let mut parser = Parser::new();
        let mut parser2 = Parser::new();

        for (raw, expected_status, expected_trigger) in [
            (SAMPLE_SIU_S12, "booked", "S12"),
            (SAMPLE_SIU_S15, "cancelled", "S15"),
        ] {
            let msg = parser.parse(raw).unwrap();
            for ver in [FhirVersion::R4, FhirVersion::R5] {
                let json = to_fhir_bundle_json(&msg, ver);
                let report = validate_fhir_json(json.as_bytes(), ver);
                assert!(report.valid, "SIU FHIR {ver:?} invalid: {:?}", report.issues);
                let val: Value = serde_json::from_str(&json).unwrap();
                assert_valid_transaction_requests(&val);

                let appt = val["entry"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["resource"]["resourceType"] == "Appointment")
                    .expect("Appointment present");
                assert_eq!(appt["resource"]["status"].as_str(), Some(expected_status));
                assert!(appt["resource"]["start"].as_str().unwrap().ends_with('Z'));
                assert!(appt["resource"]["end"].as_str().unwrap().ends_with('Z'));

                let back_v2 = fhir_json_to_hl7_v2(json.as_bytes()).unwrap();
                let reparsed = parser2.parse(&back_v2).unwrap();
                assert_eq!(reparsed.get("MSH.9.1").as_deref(), Some("SIU"));
                assert_eq!(reparsed.get("MSH.9.2").as_deref(), Some(expected_trigger));
                assert_eq!(reparsed.get("PID.5.1"), msg.get("PID.5.1"));
            }
        }
    }

    #[test]
    fn converts_mdm_t02_document_reference_r4_vs_r5_and_roundtrips() {
        let mut parser = Parser::new();
        let mut parser2 = Parser::new();
        let msg = parser.parse(SAMPLE_MDM_T02).unwrap();

        for ver in [FhirVersion::R4, FhirVersion::R5] {
            let json = to_fhir_bundle_json(&msg, ver);
            let report = validate_fhir_json(json.as_bytes(), ver);
            assert!(report.valid, "MDM FHIR {ver:?} invalid: {:?}", report.issues);
            let val: Value = serde_json::from_str(&json).unwrap();
            assert_valid_transaction_requests(&val);

            let doc = val["entry"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["resource"]["resourceType"] == "DocumentReference")
                .expect("DocumentReference present");
            assert_eq!(doc["resource"]["status"].as_str(), Some("current"));
            assert_eq!(doc["resource"]["docStatus"].as_str(), Some("final"));
            assert_eq!(doc["resource"]["identifier"][0]["value"].as_str(), Some("DOC88"));
            match ver {
                FhirVersion::R4 => {
                    assert!(doc["resource"]["context"].is_object());
                    assert_eq!(
                        doc["resource"]["context"]["encounter"][0]["reference"].as_str(),
                        Some("Encounter/enc-V88")
                    );
                }
                FhirVersion::R5 => {
                    assert!(doc["resource"]["context"].is_array());
                    assert_eq!(
                        doc["resource"]["context"][0]["reference"].as_str(),
                        Some("Encounter/enc-V88")
                    );
                }
            }

            let back_v2 = fhir_json_to_hl7_v2(json.as_bytes()).unwrap();
            let reparsed = parser2.parse(&back_v2).unwrap();
            assert_eq!(reparsed.get("MSH.9.1").as_deref(), Some("MDM"));
            assert_eq!(reparsed.get("TXA.12").as_deref(), Some("DOC88"));
            assert_eq!(reparsed.get("PID.5.1").as_deref(), Some("CHEN"));
        }
    }

    #[test]
    fn handles_long_control_id_and_multibyte_utf8_mdm_safely() {
        let mut parser = Parser::new();
        let long_ctrl = "CTRL_".to_string() + &"X".repeat(80);
        let long_utf8 = "Patient résumé — 50 µg/dL ".repeat(20);
        let raw = format!(
            "MSH|^~\\&|T|H|E|H|20260101||MDM^T02|{long_ctrl}|P|2.5.1\r\
             PID|1||MRN1||MÜLLER^HANS||19800101|M\r\
             TXA|1|DS^Summary^L|TX|20260101\r\
             OBX|1|TX|NOTE^Note^L||{long_utf8}||||||F\r"
        );
        let msg = parser.parse(raw.as_bytes()).unwrap();
        for ver in [FhirVersion::R4, FhirVersion::R5] {
            let json = to_fhir_bundle_json(&msg, ver);
            let report = validate_fhir_json(json.as_bytes(), ver);
            assert!(report.valid, "long/utf8 {ver:?} invalid: {:?}", report.issues);
            let val: Value = serde_json::from_str(&json).unwrap();
            assert_valid_transaction_requests(&val);
            // Date-only MSH-7 `20260101` must become a valid instant
            assert_eq!(val["timestamp"].as_str(), Some("2026-01-01T00:00:00Z"));
        }
    }

    #[test]
    fn validator_negative_cases_r4_and_r5() {
        // 1. Malformed JSON
        assert!(!validate_fhir_json(b"{not json", FhirVersion::R4).valid);

        // 2. Invalid Observation status + missing code
        let bad_obs = br#"{"resourceType":"Observation","status":"bogus"}"#;
        let r = validate_fhir_json(bad_obs, FhirVersion::R4);
        assert!(!r.valid);
        assert!(r.issues.len() >= 2);

        // 3. Broken Bundle transaction request url "."
        let bad_bundle = br#"{"resourceType":"Bundle","type":"transaction","entry":[{"resource":{"resourceType":"Patient","id":"p1"},"request":{"method":"PUT","url":"."}}]}"#;
        let r = validate_fhir_json(bad_bundle, FhirVersion::R4);
        assert!(!r.valid);

        // 4. R4 Encounter rejected under R5 (class is object, uses `period` & `finished`)
        let r4_enc = br#"{"resourceType":"Encounter","id":"e1","status":"finished","class":{"code":"AMB"},"period":{"start":"2026-01-01T00:00:00Z"}}"#;
        assert!(validate_fhir_json(r4_enc, FhirVersion::R4).valid);
        let r5_check = validate_fhir_json(r4_enc, FhirVersion::R5);
        assert!(!r5_check.valid);
        assert!(r5_check.issues.len() >= 3);

        // 5. R5 Encounter rejected under R4 (class is array, uses `actualPeriod` & `completed`)
        let r5_enc = br#"{"resourceType":"Encounter","id":"e1","status":"completed","class":[{"coding":[{"code":"AMB"}]}],"actualPeriod":{"start":"2026-01-01T00:00:00Z"}}"#;
        assert!(validate_fhir_json(r5_enc, FhirVersion::R5).valid);
        let r4_check = validate_fhir_json(r5_enc, FhirVersion::R4);
        assert!(!r4_check.valid);
        assert!(r4_check.issues.len() >= 3);

        // 6. R4 vs R5 ServiceRequest.code
        let r4_sr = br#"{"resourceType":"ServiceRequest","status":"active","intent":"order","subject":{"reference":"Patient/p1"},"code":{"coding":[{"code":"70553"}]}}"#;
        assert!(validate_fhir_json(r4_sr, FhirVersion::R4).valid);
        assert!(!validate_fhir_json(r4_sr, FhirVersion::R5).valid);

        let r5_sr = br#"{"resourceType":"ServiceRequest","status":"active","intent":"order","subject":{"reference":"Patient/p1"},"code":{"concept":{"coding":[{"code":"70553"}]}}}"#;
        assert!(validate_fhir_json(r5_sr, FhirVersion::R5).valid);
        assert!(!validate_fhir_json(r5_sr, FhirVersion::R4).valid);

        // 7. R5 Condition requires clinicalStatus
        let no_cs_cond = br#"{"resourceType":"Condition","subject":{"reference":"Patient/p1"}}"#;
        assert!(validate_fhir_json(no_cs_cond, FhirVersion::R4).valid);
        assert!(!validate_fhir_json(no_cs_cond, FhirVersion::R5).valid);

        // 8. R4 vs R5 DocumentReference.context
        let r4_doc = br#"{"resourceType":"DocumentReference","status":"current","context":{"encounter":[{"reference":"Encounter/e1"}]},"content":[{"attachment":{"contentType":"text/plain"}}]}"#;
        assert!(validate_fhir_json(r4_doc, FhirVersion::R4).valid);
        assert!(!validate_fhir_json(r4_doc, FhirVersion::R5).valid);

        // 9. Observation.valueAttachment is R5-only
        let r5_att_obs = br#"{"resourceType":"Observation","status":"final","code":{"text":"PDF"},"valueAttachment":{"contentType":"application/pdf","data":"JVBERi0xLjQ="}}"#;
        assert!(validate_fhir_json(r5_att_obs, FhirVersion::R5).valid);
        assert!(!validate_fhir_json(r5_att_obs, FhirVersion::R4).valid);

        // 10. Invalid date-only Bundle.timestamp (must be instant)
        let bad_ts = br#"{"resourceType":"Bundle","type":"transaction","timestamp":"2026-01-01"}"#;
        assert!(!validate_fhir_json(bad_ts, FhirVersion::R4).valid);

        // 11. Transaction Bundle without `request` still passes (corpus compatibility),
        //     while malformed `request` fails.
        let no_req_bundle = br#"{"resourceType":"Bundle","id":"b1","type":"transaction","timestamp":"2026-03-01T12:00:00Z","entry":[{"fullUrl":"urn:uuid:Patient-p1","resource":{"resourceType":"Patient","id":"p1","gender":"female","birthDate":"1985-04-12"}}]}"#;
        assert!(validate_fhir_json(no_req_bundle, FhirVersion::R4).valid);
    }

    #[test]
    fn multi_obr_oru_links_observations_to_their_own_diagnostic_report() {
        let raw = concat!(
            "MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260301101500||ORU^R01|MULTI1|P|2.5.1\r",
            "PID|1||MRN55^^^HOSP^MR||DOE^JANE||19880101|F\r",
            "OBR|1|PL1|FL1|58410-2^CBC^LN|||20260301100000||||||||||||||||||F\r",
            "OBX|1|NM|6690-2^WBC^LN||7.2|10*3/uL|||||F\r",
            "OBX|2|NM|718-7^Hemoglobin^LN||13.8|g/dL|||||F\r",
            "OBR|2|PL2|FL2|24323-8^CMP^LN|||20260301100500||||||||||||||||||F\r",
            "OBX|1|NM|2345-7^Glucose^LN||92|mg/dL|||||F\r",
        )
        .as_bytes();
        let mut parser = Parser::new();
        let msg = parser.parse(raw).unwrap();
        let json = to_fhir_bundle_json(&msg, FhirVersion::R4);
        assert!(validate_fhir_json(json.as_bytes(), FhirVersion::R4).valid);
        let val: Value = serde_json::from_str(&json).unwrap();
        let drs: Vec<&Value> = val["entry"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["resource"]["resourceType"] == "DiagnosticReport")
            .map(|e| &e["resource"])
            .collect();
        assert_eq!(drs.len(), 2);
        let dr1_refs: Vec<&str> = drs[0]["result"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["reference"].as_str().unwrap())
            .collect();
        let dr2_refs: Vec<&str> = drs[1]["result"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["reference"].as_str().unwrap())
            .collect();
        assert_eq!(dr1_refs, vec!["Observation/obs-MULTI1-1", "Observation/obs-MULTI1-2"]);
        assert_eq!(dr2_refs, vec!["Observation/obs-MULTI1-3"]);
    }

    #[test]
    fn batch_ndjson_emits_valid_resources_for_all_families() {
        let msgs: &[&[u8]] = &[
            SAMPLE_ADT_A01,
            SAMPLE_ORU,
            SAMPLE_ORM_O01,
            SAMPLE_SIU_S12,
            SAMPLE_MDM_T02,
        ];
        for ver in [FhirVersion::R4, FhirVersion::R5] {
            let ndjson = batch_v2_to_fhir_ndjson(msgs, ver);
            let text = std::str::from_utf8(&ndjson).unwrap();
            let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
            assert!(lines.len() >= 15, "expected >= 15 NDJSON resources, got {}", lines.len());
            for line in lines {
                let rep = validate_fhir_json(line.as_bytes(), ver);
                assert!(rep.valid, "NDJSON {ver:?} line invalid: {:?}\n{line}", rep.issues);
            }
        }
    }
}
