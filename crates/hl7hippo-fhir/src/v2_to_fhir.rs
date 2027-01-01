//! High-speed direct HL7 v2 tape → FHIR R4/R5 JSON & Bulk NDJSON emitter.
//!
//! Writes strict FHIR R4 (4.0.1) / R5 (5.0.0) JSON directly into a reusable `Vec<u8>` buffer
//! without building intermediate `serde_json::Value` DOM trees or per-resource `String` IDs.

use std::borrow::Cow;

use hl7hippo_core::message::write_json_str;
use hl7hippo_core::{Field, Message, Segment};

use crate::common::{
    FhirVersion, hl7_datetime_to_fhir_buf, hl7_datetime_to_fhir_instant_buf,
    map_allergy_category_v2_to_fhir, map_allergy_criticality_v2_to_fhir,
    map_appointment_status_v2_to_fhir, map_coding_system, map_doc_completion_v2_to_fhir,
    map_doc_status_v2_to_fhir, map_encounter_status_v2_to_fhir, map_gender_v2_to_fhir,
    map_obr_status_v2_to_fhir, map_obx_status_v2_to_fhir, map_order_status_v2_to_fhir,
    map_patient_class_v2_to_fhir,
};

/// Stack-allocated FHIR `id` (`[A-Za-z0-9\-.]{1,64}`) with zero heap allocation.
#[derive(Clone, Copy)]
struct IdBuf {
    buf: [u8; 64],
    len: u8,
}

impl IdBuf {
    #[inline]
    fn from_sanitized(raw: &str) -> Self {
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        for b in raw.bytes() {
            if len >= 64 {
                break;
            }
            buf[len] = if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
                b
            } else {
                b'-'
            };
            len += 1;
        }
        if len == 0 {
            buf[..4].copy_from_slice(b"id-1");
            len = 4;
        }
        Self {
            buf,
            len: len as u8,
        }
    }

    /// Build `<prefix>-<sanitized_base>` or `<prefix>-<sanitized_base>-<index>`, guaranteed `<= 64` bytes.
    #[inline]
    fn make(prefix: &str, base: &str, index: Option<usize>) -> Self {
        let mut suffix_buf = [0u8; 20];
        let suffix = index.map(|i| crate::common::fmt_usize(i, &mut suffix_buf));
        let suffix_total = suffix.map_or(0, |s| 1 + s.len());
        let prefix_bytes = prefix.as_bytes();
        let max_base = 64usize
            .saturating_sub(prefix_bytes.len() + 1 + suffix_total)
            .max(1);

        let mut buf = [0u8; 64];
        let mut len = 0usize;

        let p_take = prefix_bytes.len().min(64);
        buf[..p_take].copy_from_slice(&prefix_bytes[..p_take]);
        len += p_take;

        if len < 64 {
            buf[len] = b'-';
            len += 1;
        }

        let base_start = len;
        for b in base.bytes() {
            if len - base_start >= max_base || len + suffix_total >= 64 {
                break;
            }
            buf[len] = if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
                b
            } else {
                b'-'
            };
            len += 1;
        }
        if len == base_start && len < 64 {
            buf[len] = b'1';
            len += 1;
        }

        if let Some(s) = suffix {
            if len + 1 + s.len() <= 64 {
                buf[len] = b'-';
                len += 1;
                buf[len..len + s.len()].copy_from_slice(s.as_bytes());
                len += s.len();
            }
        }

        Self {
            buf,
            len: len as u8,
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        // SAFETY: only ASCII `[A-Za-z0-9\-.]` bytes are stored.
        unsafe { std::str::from_utf8_unchecked(&self.buf[..self.len as usize]) }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// Convert an HL7 v2 `Message` directly into a FHIR R4/R5 `Bundle` JSON string.
pub fn to_fhir_bundle_json(msg: &Message<'_, '_>, version: FhirVersion) -> String {
    let mut buf = Vec::with_capacity(msg.raw_bytes().len() * 3 + 512);
    write_fhir_bundle_json(msg, version, &mut buf);
    // SAFETY: only valid UTF-8 is written.
    unsafe { String::from_utf8_unchecked(buf) }
}

/// Write a FHIR R4/R5 `Bundle` JSON directly into a reusable `out` byte buffer.
pub fn write_fhir_bundle_json(msg: &Message<'_, '_>, version: FhirVersion, out: &mut Vec<u8>) {
    let ctrl_raw = msg.control_id();
    let ctrl_id = IdBuf::from_sanitized(ctrl_raw.as_deref().unwrap_or("msg-1"));
    let msg_type = msg.message_type().unwrap_or(Cow::Borrowed(""));
    let trigger = msg.trigger_event().unwrap_or(Cow::Borrowed(""));
    let bundle_ts = msg
        .segment_at(0)
        .and_then(|s| s.field(7))
        .and_then(|f| f.value())
        .and_then(|t| hl7_datetime_to_fhir_instant_buf(&t));

    out.extend_from_slice(b"{\"resourceType\":\"Bundle\",\"id\":");
    write_json_str(out, ctrl_id.as_str());
    out.extend_from_slice(b",\"meta\":{\"tag\":[{\"system\":\"http://hl7.org/fhir/v2\",\"code\":");
    write_v2_tag_code(out, &msg_type, &trigger);
    out.extend_from_slice(b"},{\"system\":\"urn:hl7hippo:fhir-version\",\"code\":");
    write_json_str(out, version.as_str());
    out.extend_from_slice(b"}]},\"type\":\"transaction\"");
    if let Some(ref ts) = bundle_ts {
        out.extend_from_slice(b",\"timestamp\":");
        write_json_str(out, ts.as_str());
    }
    out.extend_from_slice(b",\"entry\":[");

    let mut entry_count = 0usize;

    // 1. Patient from PID
    let patient_id = msg.segment("PID").map(|pid| {
        let pid_id = extract_patient_id(&pid, ctrl_id.as_str());
        begin_entry(out, &mut entry_count, "Patient", pid_id.as_str());
        write_patient(&pid, pid_id.as_str(), out);
        end_entry(out, "Patient", pid_id.as_str());
        pid_id
    });
    let patient_id_str = patient_id.as_ref().map(IdBuf::as_str);

    // 2. Encounter from PV1 (+ optional Practitioner from PV1-7)
    let encounter_id = msg.segment("PV1").map(|pv1| {
        let enc_id = extract_encounter_id(&pv1, ctrl_id.as_str());
        let prac_field = pv1.field(7).filter(|f| has_practitioner_data(f));
        let prac_id = prac_field.map(|_| IdBuf::make("prac", ctrl_id.as_str(), None));

        begin_entry(out, &mut entry_count, "Encounter", enc_id.as_str());
        write_encounter(
            &pv1,
            &trigger,
            enc_id.as_str(),
            patient_id_str,
            prac_id.as_ref().map(IdBuf::as_str),
            version,
            out,
        );
        end_entry(out, "Encounter", enc_id.as_str());

        if let (Some(doc_field), Some(pid)) = (prac_field, prac_id) {
            begin_entry(out, &mut entry_count, "Practitioner", pid.as_str());
            write_practitioner(&doc_field, pid.as_str(), out);
            end_entry(out, "Practitioner", pid.as_str());
        }
        enc_id
    });
    let encounter_id_str = encounter_id.as_ref().map(IdBuf::as_str);

    // 3. Allergies (AL1) -> AllergyIntolerance
    for (idx, al1) in msg.segments_by_id("AL1").enumerate() {
        let al_id = IdBuf::make("allergy", ctrl_id.as_str(), Some(idx + 1));
        begin_entry(out, &mut entry_count, "AllergyIntolerance", al_id.as_str());
        write_allergy(&al1, al_id.as_str(), patient_id_str, version, out);
        end_entry(out, "AllergyIntolerance", al_id.as_str());
    }

    // 4. Diagnoses (DG1) -> Condition
    for (idx, dg1) in msg.segments_by_id("DG1").enumerate() {
        let cond_id = IdBuf::make("cond", ctrl_id.as_str(), Some(idx + 1));
        begin_entry(out, &mut entry_count, "Condition", cond_id.as_str());
        write_condition(&dg1, cond_id.as_str(), patient_id_str, encounter_id_str, out);
        end_entry(out, "Condition", cond_id.as_str());
    }

    // 5. Observations (OBX) -> Observation, tracking 1-based OBX ranges per preceding OBR.
    // Inline stack storage for up to 8 OBR panels (0 heap allocations in the 99.9% case).
    let mut inline_obr = [(0usize, 0usize); 8];
    let mut inline_obr_len = 0usize;
    let mut spill_obr: Vec<(usize, usize)> = Vec::new();
    let mut obs_count = 0usize;
    let mut current_obr_idx: Option<usize> = None;

    for seg in msg.segments() {
        match seg.id() {
            "OBR" => {
                let entry = (obs_count + 1, obs_count + 1);
                if spill_obr.is_empty() && inline_obr_len < 8 {
                    inline_obr[inline_obr_len] = entry;
                    current_obr_idx = Some(inline_obr_len);
                    inline_obr_len += 1;
                } else {
                    if spill_obr.is_empty() {
                        spill_obr.extend_from_slice(&inline_obr[..inline_obr_len]);
                    }
                    current_obr_idx = Some(spill_obr.len());
                    spill_obr.push(entry);
                }
            }
            "OBX" => {
                obs_count += 1;
                let obs_id = IdBuf::make("obs", ctrl_id.as_str(), Some(obs_count));
                begin_entry(out, &mut entry_count, "Observation", obs_id.as_str());
                write_observation(
                    &seg,
                    obs_id.as_str(),
                    patient_id_str,
                    encounter_id_str,
                    version,
                    out,
                );
                end_entry(out, "Observation", obs_id.as_str());
                if let Some(oi) = current_obr_idx {
                    if spill_obr.is_empty() {
                        inline_obr[oi].1 = obs_count + 1;
                    } else {
                        spill_obr[oi].1 = obs_count + 1;
                    }
                }
            }
            _ => {}
        }
    }
    let obr_obs_ranges: &[(usize, usize)] = if spill_obr.is_empty() {
        &inline_obr[..inline_obr_len]
    } else {
        &spill_obr
    };

    // 6. Orders / Results depending on message type (ORM/OMG -> ServiceRequest, ORU -> DiagnosticReport)
    let is_order_msg =
        msg_type.eq_ignore_ascii_case("ORM") || msg_type.eq_ignore_ascii_case("OMG");
    if is_order_msg {
        let mut sr_count = 0usize;
        let mut last_orc: Option<Segment<'_, '_>> = None;
        let mut orc_consumed = true;

        for seg in msg.segments() {
            match seg.id() {
                "ORC" => {
                    if let Some(prev_orc) = last_orc.take() {
                        if !orc_consumed {
                            sr_count += 1;
                            let sr_id = IdBuf::make("sr", ctrl_id.as_str(), Some(sr_count));
                            begin_entry(out, &mut entry_count, "ServiceRequest", sr_id.as_str());
                            write_service_request(
                                Some(&prev_orc),
                                None,
                                sr_id.as_str(),
                                patient_id_str,
                                encounter_id_str,
                                version,
                                out,
                            );
                            end_entry(out, "ServiceRequest", sr_id.as_str());
                        }
                    }
                    last_orc = Some(seg);
                    orc_consumed = false;
                }
                "OBR" => {
                    sr_count += 1;
                    let sr_id = IdBuf::make("sr", ctrl_id.as_str(), Some(sr_count));
                    begin_entry(out, &mut entry_count, "ServiceRequest", sr_id.as_str());
                    write_service_request(
                        last_orc.as_ref(),
                        Some(&seg),
                        sr_id.as_str(),
                        patient_id_str,
                        encounter_id_str,
                        version,
                        out,
                    );
                    end_entry(out, "ServiceRequest", sr_id.as_str());
                    orc_consumed = true;
                }
                _ => {}
            }
        }
        if let Some(prev_orc) = last_orc {
            if !orc_consumed {
                sr_count += 1;
                let sr_id = IdBuf::make("sr", ctrl_id.as_str(), Some(sr_count));
                begin_entry(out, &mut entry_count, "ServiceRequest", sr_id.as_str());
                write_service_request(
                    Some(&prev_orc),
                    None,
                    sr_id.as_str(),
                    patient_id_str,
                    encounter_id_str,
                    version,
                    out,
                );
                end_entry(out, "ServiceRequest", sr_id.as_str());
            }
        }
    } else {
        for (idx, obr) in msg.segments_by_id("OBR").enumerate() {
            let dr_id = IdBuf::make("dr", ctrl_id.as_str(), Some(idx + 1));
            let range = obr_obs_ranges
                .get(idx)
                .copied()
                .unwrap_or((1, obs_count + 1));
            begin_entry(out, &mut entry_count, "DiagnosticReport", dr_id.as_str());
            write_diagnostic_report(
                &obr,
                dr_id.as_str(),
                ctrl_id.as_str(),
                patient_id_str,
                encounter_id_str,
                range,
                out,
            );
            end_entry(out, "DiagnosticReport", dr_id.as_str());
        }
    }

    // 7. Scheduling (SCH -> Appointment)
    for (idx, sch) in msg.segments_by_id("SCH").enumerate() {
        let appt_id = IdBuf::make("appt", ctrl_id.as_str(), Some(idx + 1));
        begin_entry(out, &mut entry_count, "Appointment", appt_id.as_str());
        write_appointment(
            &sch,
            &trigger,
            appt_id.as_str(),
            patient_id_str,
            version,
            out,
        );
        end_entry(out, "Appointment", appt_id.as_str());
    }

    // 8. Medical Documents (TXA -> DocumentReference)
    for (idx, txa) in msg.segments_by_id("TXA").enumerate() {
        let doc_id = IdBuf::make("doc", ctrl_id.as_str(), Some(idx + 1));
        begin_entry(out, &mut entry_count, "DocumentReference", doc_id.as_str());
        write_document_reference(
            &txa,
            msg,
            doc_id.as_str(),
            patient_id_str,
            encounter_id_str,
            version,
            out,
        );
        end_entry(out, "DocumentReference", doc_id.as_str());
    }

    out.extend_from_slice(b"]}");
}

/// Write Bulk FHIR NDJSON (one resource JSON object per line) for all resources extracted from `msg`.
pub fn write_fhir_ndjson(msg: &Message<'_, '_>, version: FhirVersion, out: &mut Vec<u8>) {
    let ctrl_raw = msg.control_id();
    let ctrl_id = IdBuf::from_sanitized(ctrl_raw.as_deref().unwrap_or("msg-1"));
    let msg_type = msg.message_type().unwrap_or(Cow::Borrowed(""));
    let trigger = msg.trigger_event().unwrap_or(Cow::Borrowed(""));

    let patient_id = msg.segment("PID").map(|pid| {
        let id = extract_patient_id(&pid, ctrl_id.as_str());
        write_patient(&pid, id.as_str(), out);
        out.push(b'\n');
        id
    });
    let patient_id_str = patient_id.as_ref().map(IdBuf::as_str);

    let encounter_id = msg.segment("PV1").map(|pv1| {
        let id = extract_encounter_id(&pv1, ctrl_id.as_str());
        let prac_field = pv1.field(7).filter(|f| has_practitioner_data(f));
        let prac_id = prac_field.map(|_| IdBuf::make("prac", ctrl_id.as_str(), None));
        write_encounter(
            &pv1,
            &trigger,
            id.as_str(),
            patient_id_str,
            prac_id.as_ref().map(IdBuf::as_str),
            version,
            out,
        );
        out.push(b'\n');
        if let (Some(doc_field), Some(pid)) = (prac_field, prac_id) {
            write_practitioner(&doc_field, pid.as_str(), out);
            out.push(b'\n');
        }
        id
    });
    let encounter_id_str = encounter_id.as_ref().map(IdBuf::as_str);

    for (idx, al1) in msg.segments_by_id("AL1").enumerate() {
        let id = IdBuf::make("allergy", ctrl_id.as_str(), Some(idx + 1));
        write_allergy(&al1, id.as_str(), patient_id_str, version, out);
        out.push(b'\n');
    }

    for (idx, dg1) in msg.segments_by_id("DG1").enumerate() {
        let id = IdBuf::make("cond", ctrl_id.as_str(), Some(idx + 1));
        write_condition(&dg1, id.as_str(), patient_id_str, encounter_id_str, out);
        out.push(b'\n');
    }

    let mut obr_obs_ranges: Vec<(usize, usize)> = Vec::new();
    let mut obs_count = 0usize;
    let mut current_obr_idx: Option<usize> = None;

    for seg in msg.segments() {
        match seg.id() {
            "OBR" => {
                obr_obs_ranges.push((obs_count + 1, obs_count + 1));
                current_obr_idx = Some(obr_obs_ranges.len() - 1);
            }
            "OBX" => {
                obs_count += 1;
                let id = IdBuf::make("obs", ctrl_id.as_str(), Some(obs_count));
                write_observation(
                    &seg,
                    id.as_str(),
                    patient_id_str,
                    encounter_id_str,
                    version,
                    out,
                );
                out.push(b'\n');
                if let Some(oi) = current_obr_idx {
                    obr_obs_ranges[oi].1 = obs_count + 1;
                }
            }
            _ => {}
        }
    }

    if msg_type.eq_ignore_ascii_case("ORM") || msg_type.eq_ignore_ascii_case("OMG") {
        let orc = msg.segment("ORC");
        let mut emitted = false;
        for (idx, obr) in msg.segments_by_id("OBR").enumerate() {
            let id = IdBuf::make("sr", ctrl_id.as_str(), Some(idx + 1));
            write_service_request(
                orc.as_ref(),
                Some(&obr),
                id.as_str(),
                patient_id_str,
                encounter_id_str,
                version,
                out,
            );
            out.push(b'\n');
            emitted = true;
        }
        if !emitted {
            if let Some(orc_seg) = orc {
                let id = IdBuf::make("sr", ctrl_id.as_str(), Some(1));
                write_service_request(
                    Some(&orc_seg),
                    None,
                    id.as_str(),
                    patient_id_str,
                    encounter_id_str,
                    version,
                    out,
                );
                out.push(b'\n');
            }
        }
    } else {
        for (idx, obr) in msg.segments_by_id("OBR").enumerate() {
            let id = IdBuf::make("dr", ctrl_id.as_str(), Some(idx + 1));
            let range = obr_obs_ranges
                .get(idx)
                .copied()
                .unwrap_or((1, obs_count + 1));
            write_diagnostic_report(
                &obr,
                id.as_str(),
                ctrl_id.as_str(),
                patient_id_str,
                encounter_id_str,
                range,
                out,
            );
            out.push(b'\n');
        }
    }

    for (idx, sch) in msg.segments_by_id("SCH").enumerate() {
        let id = IdBuf::make("appt", ctrl_id.as_str(), Some(idx + 1));
        write_appointment(&sch, &trigger, id.as_str(), patient_id_str, version, out);
        out.push(b'\n');
    }

    for (idx, txa) in msg.segments_by_id("TXA").enumerate() {
        let id = IdBuf::make("doc", ctrl_id.as_str(), Some(idx + 1));
        write_document_reference(
            &txa,
            msg,
            id.as_str(),
            patient_id_str,
            encounter_id_str,
            version,
            out,
        );
        out.push(b'\n');
    }
}

#[inline]
fn write_v2_tag_code(out: &mut Vec<u8>, msg_type: &str, trigger: &str) {
    if msg_type.is_empty() && trigger.is_empty() {
        out.extend_from_slice(b"\"V2\"");
        return;
    }
    let mut buf = [0u8; 32];
    let mut len = 0usize;
    let mt = msg_type.as_bytes();
    let n1 = mt.len().min(buf.len());
    buf[..n1].copy_from_slice(&mt[..n1]);
    len += n1;
    if !trigger.is_empty() && len < buf.len() {
        buf[len] = b'^';
        len += 1;
        let tr = trigger.as_bytes();
        let n2 = tr.len().min(buf.len() - len);
        buf[len..len + n2].copy_from_slice(&tr[..n2]);
        len += n2;
    }
    if let Ok(s) = std::str::from_utf8(&buf[..len]) {
        write_json_str(out, s);
    } else {
        out.extend_from_slice(b"\"V2\"");
    }
}

#[inline]
fn begin_entry(out: &mut Vec<u8>, count: &mut usize, resource_type: &str, id: &str) {
    if *count > 0 {
        out.push(b',');
    }
    *count += 1;
    out.extend_from_slice(b"{\"fullUrl\":\"urn:uuid:");
    out.extend_from_slice(resource_type.as_bytes());
    out.push(b'-');
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(b"\",\"resource\":");
}

#[inline]
fn end_entry(out: &mut Vec<u8>, resource_type: &str, id: &str) {
    out.extend_from_slice(b",\"request\":{\"method\":\"PUT\",\"url\":\"");
    out.extend_from_slice(resource_type.as_bytes());
    out.push(b'/');
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(b"\"}}");
}

#[inline]
fn extract_patient_id(pid: &Segment<'_, '_>, ctrl_id: &str) -> IdBuf {
    if let Some(mrn) = pid
        .field(3)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
    {
        if !mrn.trim().is_empty() {
            return IdBuf::make("pat", &mrn, None);
        }
    }
    IdBuf::make("pat", ctrl_id, None)
}

#[inline]
fn extract_encounter_id(pv1: &Segment<'_, '_>, ctrl_id: &str) -> IdBuf {
    if let Some(visit) = pv1
        .field(19)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
    {
        if !visit.trim().is_empty() {
            return IdBuf::make("enc", &visit, None);
        }
    }
    IdBuf::make("enc", ctrl_id, None)
}

#[inline]
fn has_practitioner_data(field: &Field<'_>) -> bool {
    if field.is_empty() {
        return false;
    }
    let has_c1 = field
        .component(1)
        .and_then(|c| c.value())
        .is_some_and(|v| !v.trim().is_empty());
    let has_c2 = field
        .component(2)
        .and_then(|c| c.value())
        .is_some_and(|v| !v.trim().is_empty());
    let has_c3 = field
        .component(3)
        .and_then(|c| c.value())
        .is_some_and(|v| !v.trim().is_empty());
    has_c1 || has_c2 || has_c3
}

#[inline]
fn write_patient_ref(out: &mut Vec<u8>, field_name: &[u8], patient_id: Option<&str>) {
    out.push(b',');
    out.extend_from_slice(field_name);
    if let Some(pid) = patient_id {
        out.extend_from_slice(b":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"}");
    } else {
        out.extend_from_slice(b":{\"display\":\"Unknown Patient\"}");
    }
}

fn write_assigning_authority_system(comp: &hl7hippo_core::Component<'_>, out: &mut Vec<u8>) {
    let sub1 = comp
        .subcomponent(1)
        .and_then(|s| s.value())
        .unwrap_or(Cow::Borrowed(""));
    let sub2 = comp
        .subcomponent(2)
        .and_then(|s| s.value())
        .unwrap_or(Cow::Borrowed(""));
    let sub3 = comp
        .subcomponent(3)
        .and_then(|s| s.value())
        .unwrap_or(Cow::Borrowed(""));

    let chosen = if !sub2.trim().is_empty()
        && (sub3.eq_ignore_ascii_case("ISO")
            || sub2.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    {
        sub2.trim()
    } else if !sub1.trim().is_empty() {
        sub1.trim()
    } else {
        return;
    };

    out.extend_from_slice(b",\"system\":\"urn:oid:");
    for b in chosen.bytes() {
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' {
            out.push(b);
        } else {
            out.push(b'-');
        }
    }
    out.push(b'"');
}

fn write_patient(pid: &Segment<'_, '_>, id: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"resourceType\":\"Patient\",\"id\":");
    write_json_str(out, id);

    // Identifiers from PID-3 repetitions (never emit empty array)
    if let Some(f3) = pid.field(3) {
        if !f3.is_empty() {
            let mut n = 0usize;
            for rep in f3.repetitions() {
                let val = rep
                    .component(1)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                if val.trim().is_empty() {
                    continue;
                }
                if n == 0 {
                    out.extend_from_slice(b",\"identifier\":[");
                } else {
                    out.push(b',');
                }
                n += 1;
                let id_type = rep
                    .component(5)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                out.extend_from_slice(b"{\"value\":");
                write_json_str(out, &val);
                if let Some(auth_comp) = rep.component(4) {
                    if !auth_comp.raw_bytes().is_empty() {
                        write_assigning_authority_system(&auth_comp, out);
                    }
                }
                if !id_type.trim().is_empty() {
                    out.extend_from_slice(b",\"type\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/v2-0203\",\"code\":");
                    write_json_str(out, id_type.trim());
                    out.extend_from_slice(b"}]}");
                }
                out.push(b'}');
            }
            if n > 0 {
                out.push(b']');
            }
        }
    }

    // Name from PID-5
    if let Some(f5) = pid.field(5) {
        if !f5.is_empty() {
            let family = f5
                .component(1)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let given = f5
                .component(2)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let middle = f5
                .component(3)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let suffix = f5
                .component(4)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let prefix = f5
                .component(5)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));

            if !family.trim().is_empty()
                || !given.trim().is_empty()
                || !middle.trim().is_empty()
                || !prefix.trim().is_empty()
                || !suffix.trim().is_empty()
            {
                out.extend_from_slice(b",\"name\":[{\"use\":\"official\"");
                if !family.trim().is_empty() {
                    out.extend_from_slice(b",\"family\":");
                    write_json_str(out, &family);
                }
                if !given.trim().is_empty() || !middle.trim().is_empty() {
                    out.extend_from_slice(b",\"given\":[");
                    let mut g = 0;
                    if !given.trim().is_empty() {
                        write_json_str(out, &given);
                        g += 1;
                    }
                    if !middle.trim().is_empty() {
                        if g > 0 {
                            out.push(b',');
                        }
                        write_json_str(out, &middle);
                    }
                    out.push(b']');
                }
                if !prefix.trim().is_empty() {
                    out.extend_from_slice(b",\"prefix\":[");
                    write_json_str(out, &prefix);
                    out.push(b']');
                }
                if !suffix.trim().is_empty() {
                    out.extend_from_slice(b",\"suffix\":[");
                    write_json_str(out, &suffix);
                    out.push(b']');
                }
                out.extend_from_slice(b"}]");
            }
        }
    }

    // Gender from PID-8
    if let Some(sex) = pid.field(8).and_then(|f| f.value()) {
        if !sex.trim().is_empty() {
            out.extend_from_slice(b",\"gender\":");
            write_json_str(out, map_gender_v2_to_fhir(&sex));
        }
    }

    // BirthDate from PID-7
    if let Some(dob) = pid
        .field(7)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, true))
    {
        out.extend_from_slice(b",\"birthDate\":");
        write_json_str(out, dob.as_str());
    }

    // Telecom from PID-13
    if let Some(f13) = pid.field(13) {
        let phone = f13
            .component(1)
            .and_then(|c| c.value())
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                f13.component(12)
                    .and_then(|c| c.value())
                    .filter(|v| !v.trim().is_empty())
            });
        if let Some(p) = phone {
            out.extend_from_slice(b",\"telecom\":[{\"system\":\"phone\",\"value\":");
            write_json_str(out, &p);
            out.extend_from_slice(b"}]");
        }
    }

    // Address from PID-11
    if let Some(f11) = pid.field(11) {
        if !f11.is_empty() {
            let line1 = f11
                .component(1)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let line2 = f11
                .component(2)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let city = f11
                .component(3)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let state = f11
                .component(4)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let zip = f11
                .component(5)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));
            let country = f11
                .component(6)
                .and_then(|c| c.value())
                .unwrap_or(Cow::Borrowed(""));

            if !line1.trim().is_empty()
                || !line2.trim().is_empty()
                || !city.trim().is_empty()
                || !state.trim().is_empty()
                || !zip.trim().is_empty()
                || !country.trim().is_empty()
            {
                out.extend_from_slice(b",\"address\":[{\"use\":\"home\"");
                if !line1.trim().is_empty() || !line2.trim().is_empty() {
                    out.extend_from_slice(b",\"line\":[");
                    let mut l = 0;
                    if !line1.trim().is_empty() {
                        write_json_str(out, &line1);
                        l += 1;
                    }
                    if !line2.trim().is_empty() {
                        if l > 0 {
                            out.push(b',');
                        }
                        write_json_str(out, &line2);
                    }
                    out.push(b']');
                }
                if !city.trim().is_empty() {
                    out.extend_from_slice(b",\"city\":");
                    write_json_str(out, &city);
                }
                if !state.trim().is_empty() {
                    out.extend_from_slice(b",\"state\":");
                    write_json_str(out, &state);
                }
                if !zip.trim().is_empty() {
                    out.extend_from_slice(b",\"postalCode\":");
                    write_json_str(out, &zip);
                }
                if !country.trim().is_empty() {
                    out.extend_from_slice(b",\"country\":");
                    write_json_str(out, &country);
                }
                out.extend_from_slice(b"}]");
            }
        }
    }

    out.push(b'}');
}

fn write_encounter(
    pv1: &Segment<'_, '_>,
    trigger: &str,
    id: &str,
    patient_id: Option<&str>,
    practitioner_id: Option<&str>,
    version: FhirVersion,
    out: &mut Vec<u8>,
) {
    let class_raw = pv1
        .field(2)
        .and_then(|f| f.value())
        .unwrap_or(Cow::Borrowed("O"));
    let (class_code, class_display) = map_patient_class_v2_to_fhir(&class_raw);

    let start = pv1
        .field(44)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false));
    let end = pv1
        .field(45)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false));
    let status = map_encounter_status_v2_to_fhir(trigger, end.is_some(), version);

    out.extend_from_slice(b"{\"resourceType\":\"Encounter\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);

    // R4 vs R5 schema difference for `Encounter.class`
    match version {
        FhirVersion::R4 => {
            out.extend_from_slice(
                b",\"class\":{\"system\":\"http://terminology.hl7.org/CodeSystem/v3-ActCode\",\"code\":",
            );
            write_json_str(out, class_code);
            out.extend_from_slice(b",\"display\":");
            write_json_str(out, class_display);
            out.push(b'}');
        }
        FhirVersion::R5 => {
            out.extend_from_slice(
                b",\"class\":[{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/v3-ActCode\",\"code\":",
            );
            write_json_str(out, class_code);
            out.extend_from_slice(b",\"display\":");
            write_json_str(out, class_display);
            out.extend_from_slice(b"}]}]");
        }
    }

    if let Some(visit) = pv1
        .field(19)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
    {
        if !visit.trim().is_empty() {
            out.extend_from_slice(b",\"identifier\":[{\"value\":");
            write_json_str(out, &visit);
            out.extend_from_slice(b"}]");
        }
    }

    if let Some(pid) = patient_id {
        out.extend_from_slice(b",\"subject\":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"}");
    }

    // Attending Practitioner participant (R4 `individual` vs R5 `actor`)
    if let Some(prac_id) = practitioner_id {
        match version {
            FhirVersion::R4 => {
                out.extend_from_slice(
                    b",\"participant\":[{\"individual\":{\"reference\":\"Practitioner/",
                );
            }
            FhirVersion::R5 => {
                out.extend_from_slice(
                    b",\"participant\":[{\"actor\":{\"reference\":\"Practitioner/",
                );
            }
        }
        out.extend_from_slice(prac_id.as_bytes());
        out.extend_from_slice(b"\"}}]");
    }

    // Period (R4 `period` vs R5 `actualPeriod`)
    if start.is_some() || end.is_some() {
        match version {
            FhirVersion::R4 => out.extend_from_slice(b",\"period\":{"),
            FhirVersion::R5 => out.extend_from_slice(b",\"actualPeriod\":{"),
        }
        let mut p = 0;
        if let Some(ref s) = start {
            out.extend_from_slice(b"\"start\":");
            write_json_str(out, s.as_str());
            p += 1;
        }
        if let Some(ref e) = end {
            if p > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"end\":");
            write_json_str(out, e.as_str());
        }
        out.push(b'}');
    }

    out.push(b'}');
}

fn write_practitioner(field: &Field<'_>, id: &str, out: &mut Vec<u8>) {
    let npi = field
        .component(1)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let family = field
        .component(2)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let given = field
        .component(3)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let middle = field
        .component(4)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let suffix = field
        .component(5)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let prefix = field
        .component(6)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));

    out.extend_from_slice(b"{\"resourceType\":\"Practitioner\",\"id\":");
    write_json_str(out, id);
    if !npi.trim().is_empty() {
        out.extend_from_slice(b",\"identifier\":[{\"value\":");
        write_json_str(out, &npi);
        out.extend_from_slice(b"}]");
    }
    if !family.trim().is_empty()
        || !given.trim().is_empty()
        || !middle.trim().is_empty()
        || !prefix.trim().is_empty()
        || !suffix.trim().is_empty()
    {
        out.extend_from_slice(b",\"name\":[{");
        let mut n = 0;
        if !family.trim().is_empty() {
            out.extend_from_slice(b"\"family\":");
            write_json_str(out, &family);
            n += 1;
        }
        if !given.trim().is_empty() || !middle.trim().is_empty() {
            if n > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"given\":[");
            let mut g = 0;
            if !given.trim().is_empty() {
                write_json_str(out, &given);
                g += 1;
            }
            if !middle.trim().is_empty() {
                if g > 0 {
                    out.push(b',');
                }
                write_json_str(out, &middle);
            }
            out.push(b']');
            n += 1;
        }
        if !prefix.trim().is_empty() {
            if n > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"prefix\":[");
            write_json_str(out, &prefix);
            out.push(b']');
            n += 1;
        }
        if !suffix.trim().is_empty() {
            if n > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"suffix\":[");
            write_json_str(out, &suffix);
            out.push(b']');
        }
        out.extend_from_slice(b"}]");
    }
    out.push(b'}');
}

fn write_allergy(
    al1: &Segment<'_, '_>,
    id: &str,
    patient_id: Option<&str>,
    version: FhirVersion,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(b"{\"resourceType\":\"AllergyIntolerance\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(
        b",\"clinicalStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical\",\"code\":\"active\"}]}",
    );
    if let Some(cat) = al1
        .field(2)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
        .and_then(|v| map_allergy_category_v2_to_fhir(&v))
    {
        out.extend_from_slice(b",\"category\":[");
        write_json_str(out, cat);
        out.push(b']');
    }
    if let Some(crit) = al1
        .field(4)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
        .and_then(|v| map_allergy_criticality_v2_to_fhir(&v))
    {
        out.extend_from_slice(b",\"criticality\":");
        write_json_str(out, crit);
    }
    if let Some(f3) = al1.field(3) {
        if !f3.is_empty() {
            out.extend_from_slice(b",\"code\":");
            write_codeable_concept_from_field(&f3, out);
        }
    }
    write_patient_ref(out, b"\"patient\"", patient_id);

    if let Some(reaction) = al1.field(5).and_then(|f| f.value()) {
        if !reaction.trim().is_empty() {
            match version {
                FhirVersion::R4 => {
                    out.extend_from_slice(b",\"reaction\":[{\"manifestation\":[{\"text\":");
                    write_json_str(out, &reaction);
                    out.extend_from_slice(b"}]}]");
                }
                FhirVersion::R5 => {
                    out.extend_from_slice(
                        b",\"reaction\":[{\"manifestation\":[{\"concept\":{\"text\":",
                    );
                    write_json_str(out, &reaction);
                    out.extend_from_slice(b"}}]}]");
                }
            }
        }
    }

    out.push(b'}');
}

fn write_condition(
    dg1: &Segment<'_, '_>,
    id: &str,
    patient_id: Option<&str>,
    encounter_id: Option<&str>,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(b"{\"resourceType\":\"Condition\",\"id\":");
    write_json_str(out, id);
    // Required in FHIR R5 (`Condition.clinicalStatus` 1..1) and R4 invariant `con-3`.
    out.extend_from_slice(
        b",\"clinicalStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/condition-clinical\",\"code\":\"active\"}]}",
    );
    if let Some(f3) = dg1.field(3) {
        if !f3.is_empty() {
            out.extend_from_slice(b",\"code\":");
            write_codeable_concept_from_field(&f3, out);
        }
    }
    write_patient_ref(out, b"\"subject\"", patient_id);
    if let Some(eid) = encounter_id {
        out.extend_from_slice(b",\"encounter\":{\"reference\":\"Encounter/");
        out.extend_from_slice(eid.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    if let Some(dt) = dg1
        .field(5)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false))
    {
        out.extend_from_slice(b",\"recordedDate\":");
        write_json_str(out, dt.as_str());
    }
    out.push(b'}');
}

#[inline]
fn is_valid_base64_str(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut non_ws = 0usize;
    for b in trimmed.bytes() {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            non_ws += 1;
        } else if !b.is_ascii_whitespace() {
            return false;
        }
    }
    non_ws > 0 && non_ws.is_multiple_of(4)
}

fn write_mime_type(type_str: &str, subtype_str: &str, out: &mut Vec<u8>) {
    let t = type_str.trim();
    let st = subtype_str.trim();
    if t.is_empty() && st.is_empty() {
        out.extend_from_slice(b"application/octet-stream");
        return;
    }
    if !t.is_empty() {
        for b in t.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    } else {
        out.extend_from_slice(b"application");
    }
    out.push(b'/');
    if !st.is_empty() {
        for b in st.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    } else {
        out.extend_from_slice(b"octet-stream");
    }
}

fn write_observation(
    obx: &Segment<'_, '_>,
    id: &str,
    patient_id: Option<&str>,
    encounter_id: Option<&str>,
    version: FhirVersion,
    out: &mut Vec<u8>,
) {
    let val_type = obx
        .field(2)
        .and_then(|f| f.value())
        .unwrap_or(Cow::Borrowed("ST"));
    let status = map_obx_status_v2_to_fhir(
        obx.field(11)
            .and_then(|f| f.value())
            .as_deref()
            .unwrap_or("F"),
    );

    out.extend_from_slice(b"{\"resourceType\":\"Observation\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);

    out.extend_from_slice(b",\"code\":");
    if let Some(f3) = obx.field(3) {
        write_codeable_concept_from_field(&f3, out);
    } else {
        out.extend_from_slice(b"{\"text\":\"unknown\"}");
    }

    if let Some(pid) = patient_id {
        out.extend_from_slice(b",\"subject\":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    if let Some(eid) = encounter_id {
        out.extend_from_slice(b",\"encounter\":{\"reference\":\"Encounter/");
        out.extend_from_slice(eid.as_bytes());
        out.extend_from_slice(b"\"}");
    }

    if let Some(dt) = obx
        .field(14)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false))
    {
        out.extend_from_slice(b",\"effectiveDateTime\":");
        write_json_str(out, dt.as_str());
    }

    // Value based on OBX-2 datatype (NM, CWE/CE, DT/DTM/TS, ED, TX/ST)
    if let Some(f5) = obx.field(5) {
        if !f5.is_empty() {
            if val_type.eq_ignore_ascii_case("NM") {
                let v = f5.value().unwrap_or(Cow::Borrowed(""));
                if let Ok(num) = v.trim().parse::<f64>() {
                    if num.is_finite() {
                        let unit = obx
                            .field(6)
                            .and_then(|f| f.component(1))
                            .and_then(|c| c.value())
                            .unwrap_or(Cow::Borrowed(""));
                        out.extend_from_slice(b",\"valueQuantity\":{\"value\":");
                        let mut ryu_buf = ryu::Buffer::new();
                        out.extend_from_slice(ryu_buf.format(num).as_bytes());
                        if !unit.trim().is_empty() {
                            out.extend_from_slice(b",\"unit\":");
                            write_json_str(out, &unit);
                            out.extend_from_slice(
                                b",\"system\":\"http://unitsofmeasure.org\",\"code\":",
                            );
                            write_json_str(out, &unit);
                        }
                        out.push(b'}');
                    } else if !v.trim().is_empty() {
                        out.extend_from_slice(b",\"valueString\":");
                        write_json_str(out, &v);
                    }
                } else if !v.trim().is_empty() {
                    out.extend_from_slice(b",\"valueString\":");
                    write_json_str(out, &v);
                }
            } else if val_type.eq_ignore_ascii_case("CWE") || val_type.eq_ignore_ascii_case("CE") {
                out.extend_from_slice(b",\"valueCodeableConcept\":");
                write_codeable_concept_from_field(&f5, out);
            } else if val_type.eq_ignore_ascii_case("DT")
                || val_type.eq_ignore_ascii_case("DTM")
                || val_type.eq_ignore_ascii_case("TS")
            {
                let v = f5.value().unwrap_or(Cow::Borrowed(""));
                if let Some(fdt) = hl7_datetime_to_fhir_buf(&v, false) {
                    out.extend_from_slice(b",\"valueDateTime\":");
                    write_json_str(out, fdt.as_str());
                } else if !v.trim().is_empty() {
                    out.extend_from_slice(b",\"valueString\":");
                    write_json_str(out, &v);
                }
            } else if val_type.eq_ignore_ascii_case("ED") {
                // HL7 v2 ED: SourceApp^TypeOfData^DataSubtype^Encoding^Data
                let ed_type = f5
                    .component(2)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_sub = f5
                    .component(3)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_enc = f5
                    .component(4)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_data = f5
                    .component(5)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));

                if version == FhirVersion::R5
                    && ed_enc.trim().eq_ignore_ascii_case("Base64")
                    && is_valid_base64_str(&ed_data)
                {
                    // FHIR R5 natively supports Observation.valueAttachment
                    out.extend_from_slice(b",\"valueAttachment\":{\"contentType\":\"");
                    write_mime_type(&ed_type, &ed_sub, out);
                    out.extend_from_slice(b"\",\"data\":");
                    write_json_str(out, ed_data.trim());
                    out.push(b'}');
                } else if ed_enc.trim().eq_ignore_ascii_case("Base64") && !ed_data.trim().is_empty()
                {
                    // FHIR R4 Observation has no valueAttachment; preserve MIME + base64 as data URI string
                    out.extend_from_slice(b",\"valueString\":\"data:");
                    write_mime_type(&ed_type, &ed_sub, out);
                    out.extend_from_slice(b";base64,");
                    for b in ed_data.trim().bytes() {
                        if b == b'"' || b == b'\\' {
                            out.push(b'\\');
                        }
                        if !b.is_ascii_control() {
                            out.push(b);
                        }
                    }
                    out.push(b'"');
                } else {
                    let v = f5.value().unwrap_or(Cow::Borrowed(""));
                    if !v.trim().is_empty() {
                        out.extend_from_slice(b",\"valueString\":");
                        write_json_str(out, &v);
                    }
                }
            } else {
                // TX, ST, FT, NM fallback, etc.
                let v = f5.value().unwrap_or(Cow::Borrowed(""));
                if !v.trim().is_empty() {
                    out.extend_from_slice(b",\"valueString\":");
                    write_json_str(out, &v);
                }
            }
        }
    }

    // Reference range (OBX-7)
    if let Some(rr) = obx.field(7).and_then(|f| f.value()) {
        if !rr.trim().is_empty() {
            out.extend_from_slice(b",\"referenceRange\":[{\"text\":");
            write_json_str(out, &rr);
            out.extend_from_slice(b"}]");
        }
    }

    // Abnormal flag (OBX-8)
    if let Some(flag) = obx
        .field(8)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
    {
        if !flag.trim().is_empty() {
            out.extend_from_slice(
                b",\"interpretation\":[{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation\",\"code\":",
            );
            write_json_str(out, flag.trim());
            out.extend_from_slice(b"}]}]");
        }
    }

    out.push(b'}');
}

fn write_diagnostic_report(
    obr: &Segment<'_, '_>,
    id: &str,
    ctrl_id: &str,
    patient_id: Option<&str>,
    encounter_id: Option<&str>,
    obs_range: (usize, usize),
    out: &mut Vec<u8>,
) {
    let status = map_obr_status_v2_to_fhir(
        obr.field(25)
            .and_then(|f| f.value())
            .as_deref()
            .unwrap_or("F"),
    );

    out.extend_from_slice(b"{\"resourceType\":\"DiagnosticReport\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);

    out.extend_from_slice(b",\"code\":");
    if let Some(f4) = obr.field(4) {
        if !f4.is_empty() {
            write_codeable_concept_from_field(&f4, out);
        } else {
            out.extend_from_slice(b"{\"text\":\"report\"}");
        }
    } else {
        out.extend_from_slice(b"{\"text\":\"report\"}");
    }

    if let Some(pid) = patient_id {
        out.extend_from_slice(b",\"subject\":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    if let Some(eid) = encounter_id {
        out.extend_from_slice(b",\"encounter\":{\"reference\":\"Encounter/");
        out.extend_from_slice(eid.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    if let Some(dt) = obr
        .field(7)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false))
    {
        out.extend_from_slice(b",\"effectiveDateTime\":");
        write_json_str(out, dt.as_str());
    }
    if obs_range.0 < obs_range.1 {
        out.extend_from_slice(b",\"result\":[");
        for (i, obs_idx) in (obs_range.0..obs_range.1).enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let obs_id = IdBuf::make("obs", ctrl_id, Some(obs_idx));
            out.extend_from_slice(b"{\"reference\":\"Observation/");
            out.extend_from_slice(obs_id.as_bytes());
            out.extend_from_slice(b"\"}");
        }
        out.push(b']');
    }

    out.push(b'}');
}

fn write_service_request(
    orc: Option<&Segment<'_, '_>>,
    obr: Option<&Segment<'_, '_>>,
    id: &str,
    patient_id: Option<&str>,
    encounter_id: Option<&str>,
    version: FhirVersion,
    out: &mut Vec<u8>,
) {
    let orc1 = orc
        .and_then(|s| s.field(1))
        .and_then(|f| f.value())
        .unwrap_or(Cow::Borrowed("NW"));
    let orc5 = orc
        .and_then(|s| s.field(5))
        .and_then(|f| f.value())
        .unwrap_or(Cow::Borrowed(""));
    let status = map_order_status_v2_to_fhir(&orc1, &orc5);

    out.extend_from_slice(b"{\"resourceType\":\"ServiceRequest\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);
    out.extend_from_slice(b",\"intent\":\"order\"");

    if let Some(placer) = orc
        .and_then(|s| s.field(2))
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            obr.and_then(|s| s.field(2))
                .and_then(|f| f.component(1))
                .and_then(|c| c.value())
                .filter(|v| !v.trim().is_empty())
        })
    {
        out.extend_from_slice(b",\"identifier\":[{\"value\":");
        write_json_str(out, &placer);
        out.extend_from_slice(b"}]");
    }

    if let Some(f4) = obr.and_then(|s| s.field(4)).filter(|f| !f.is_empty()) {
        match version {
            FhirVersion::R4 => {
                out.extend_from_slice(b",\"code\":");
                write_codeable_concept_from_field(&f4, out);
            }
            FhirVersion::R5 => {
                out.extend_from_slice(b",\"code\":{\"concept\":");
                write_codeable_concept_from_field(&f4, out);
                out.push(b'}');
            }
        }
    }

    write_patient_ref(out, b"\"subject\"", patient_id);
    if let Some(eid) = encounter_id {
        out.extend_from_slice(b",\"encounter\":{\"reference\":\"Encounter/");
        out.extend_from_slice(eid.as_bytes());
        out.extend_from_slice(b"\"}");
    }

    let authored = orc
        .and_then(|s| s.field(9))
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_buf(&d, false))
        .or_else(|| {
            obr.and_then(|s| s.field(7))
                .and_then(|f| f.value())
                .and_then(|d| hl7_datetime_to_fhir_buf(&d, false))
        });
    if let Some(dt) = authored {
        out.extend_from_slice(b",\"authoredOn\":");
        write_json_str(out, dt.as_str());
    }

    out.push(b'}');
}

fn write_appointment(
    sch: &Segment<'_, '_>,
    trigger: &str,
    id: &str,
    patient_id: Option<&str>,
    _version: FhirVersion,
    out: &mut Vec<u8>,
) {
    let sch25 = sch
        .field(25)
        .and_then(|f| f.value())
        .unwrap_or(Cow::Borrowed(""));
    let status = map_appointment_status_v2_to_fhir(trigger, &sch25);

    out.extend_from_slice(b"{\"resourceType\":\"Appointment\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);

    if let Some(appt_num) = sch
        .field(1)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
        .filter(|v| !v.trim().is_empty())
    {
        out.extend_from_slice(b",\"identifier\":[{\"value\":");
        write_json_str(out, &appt_num);
        out.extend_from_slice(b"}]");
    }

    if let Some(desc) = sch
        .field(7)
        .and_then(|f| {
            f.component(2)
                .and_then(|c| c.value())
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    f.component(1)
                        .and_then(|c| c.value())
                        .filter(|v| !v.trim().is_empty())
                })
        })
    {
        out.extend_from_slice(b",\"description\":");
        write_json_str(out, &desc);
    }

    // SCH-11 timing quantity: component 4 = start, component 5 = end (FHIR `instant`)
    if let Some(f11) = sch.field(11) {
        if let Some(start) = f11
            .component(4)
            .and_then(|c| c.value())
            .and_then(|d| hl7_datetime_to_fhir_instant_buf(&d))
        {
            out.extend_from_slice(b",\"start\":");
            write_json_str(out, start.as_str());
        }
        if let Some(end) = f11
            .component(5)
            .and_then(|c| c.value())
            .and_then(|d| hl7_datetime_to_fhir_instant_buf(&d))
        {
            out.extend_from_slice(b",\"end\":");
            write_json_str(out, end.as_str());
        }
    }

    out.extend_from_slice(b",\"participant\":[");
    if let Some(pid) = patient_id {
        out.extend_from_slice(b"{\"actor\":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"},\"status\":\"accepted\"}");
    } else {
        out.extend_from_slice(b"{\"status\":\"accepted\"}");
    }
    out.push(b']');
    out.push(b'}');
}

fn write_document_reference(
    txa: &Segment<'_, '_>,
    msg: &Message<'_, '_>,
    id: &str,
    patient_id: Option<&str>,
    encounter_id: Option<&str>,
    version: FhirVersion,
    out: &mut Vec<u8>,
) {
    let status = map_doc_status_v2_to_fhir(
        txa.field(19)
            .and_then(|f| f.value())
            .as_deref()
            .unwrap_or(""),
    );

    out.extend_from_slice(b"{\"resourceType\":\"DocumentReference\",\"id\":");
    write_json_str(out, id);
    out.extend_from_slice(b",\"status\":");
    write_json_str(out, status);

    if let Some(doc_status) = txa
        .field(17)
        .and_then(|f| f.value())
        .and_then(|v| map_doc_completion_v2_to_fhir(&v))
    {
        out.extend_from_slice(b",\"docStatus\":");
        write_json_str(out, doc_status);
    }

    if let Some(doc_num) = txa
        .field(12)
        .and_then(|f| f.component(1))
        .and_then(|c| c.value())
        .filter(|v| !v.trim().is_empty())
    {
        out.extend_from_slice(b",\"identifier\":[{\"value\":");
        write_json_str(out, &doc_num);
        out.extend_from_slice(b"}]");
    }

    if let Some(f2) = txa.field(2) {
        if !f2.is_empty() {
            out.extend_from_slice(b",\"type\":");
            write_codeable_concept_from_field(&f2, out);
        }
    }
    if let Some(pid) = patient_id {
        out.extend_from_slice(b",\"subject\":{\"reference\":\"Patient/");
        out.extend_from_slice(pid.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    // R4 `context: { encounter: [Reference] }` vs R5 `context: [Reference]`
    if let Some(eid) = encounter_id {
        match version {
            FhirVersion::R4 => {
                out.extend_from_slice(b",\"context\":{\"encounter\":[{\"reference\":\"Encounter/");
                out.extend_from_slice(eid.as_bytes());
                out.extend_from_slice(b"\"}]}");
            }
            FhirVersion::R5 => {
                out.extend_from_slice(b",\"context\":[{\"reference\":\"Encounter/");
                out.extend_from_slice(eid.as_bytes());
                out.extend_from_slice(b"\"}]");
            }
        }
    }
    if let Some(dt) = txa
        .field(4)
        .and_then(|f| f.value())
        .and_then(|d| hl7_datetime_to_fhir_instant_buf(&d))
    {
        out.extend_from_slice(b",\"date\":");
        write_json_str(out, dt.as_str());
    }

    // Attach first OBX document payload (supports ED base64 attachment as well as TX/ST text)
    if let Some(obx) = msg.segment("OBX") {
        let obx_type = obx
            .field(2)
            .and_then(|f| f.value())
            .unwrap_or(Cow::Borrowed(""));
        if obx_type.eq_ignore_ascii_case("ED") {
            if let Some(f5) = obx.field(5) {
                let ed_type = f5
                    .component(2)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_sub = f5
                    .component(3)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_enc = f5
                    .component(4)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                let ed_data = f5
                    .component(5)
                    .and_then(|c| c.value())
                    .unwrap_or(Cow::Borrowed(""));
                if ed_enc.trim().eq_ignore_ascii_case("Base64") && is_valid_base64_str(&ed_data) {
                    out.extend_from_slice(b",\"content\":[{\"attachment\":{\"contentType\":\"");
                    write_mime_type(&ed_type, &ed_sub, out);
                    out.extend_from_slice(b"\",\"data\":");
                    write_json_str(out, ed_data.trim());
                    out.extend_from_slice(b"}}]}");
                    return;
                }
            }
        }

        out.extend_from_slice(b",\"content\":[{\"attachment\":{\"contentType\":\"text/plain\"");
        if let Some(obx_text) = obx.field(5).and_then(|f| f.value()) {
            let trimmed = obx_text.trim();
            if !trimmed.is_empty() {
                let snippet = truncate_utf8_safe(trimmed, 256);
                out.extend_from_slice(b",\"title\":");
                write_json_str(out, snippet);
            }
        }
        out.extend_from_slice(b"}}]}");
    } else {
        out.extend_from_slice(b",\"content\":[{\"attachment\":{\"contentType\":\"text/plain\"}}]}");
    }
}

#[inline]
fn truncate_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn write_codeable_concept_from_field(field: &Field<'_>, out: &mut Vec<u8>) {
    let code = field
        .component(1)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let display = field
        .component(2)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));
    let sys_raw = field
        .component(3)
        .and_then(|c| c.value())
        .unwrap_or(Cow::Borrowed(""));

    let code_t = code.trim();
    let disp_t = display.trim();
    let sys_t = sys_raw.trim();

    out.push(b'{');
    let mut has_any = false;
    if !code_t.is_empty() || !disp_t.is_empty() {
        out.extend_from_slice(b"\"coding\":[{");
        let mut c = 0;
        if !sys_t.is_empty() {
            out.extend_from_slice(b"\"system\":");
            write_json_str(out, map_coding_system(sys_t));
            c += 1;
        }
        if !code_t.is_empty() {
            if c > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"code\":");
            write_json_str(out, code_t);
            c += 1;
        }
        if !disp_t.is_empty() {
            if c > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\"display\":");
            write_json_str(out, disp_t);
        }
        out.extend_from_slice(b"}]");
        has_any = true;
    }
    if !disp_t.is_empty() {
        if has_any {
            out.push(b',');
        }
        out.extend_from_slice(b"\"text\":");
        write_json_str(out, disp_t);
    } else if !has_any {
        out.extend_from_slice(b"\"text\":\"unknown\"");
    }
    out.push(b'}');
}
