#!/usr/bin/env python3
"""Deterministic HL7 v2 & FHIR R4 benchmark corpus generator for cross-language evaluation."""

from __future__ import annotations

import base64
import json
import os
import random
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"

LAST_NAMES = ["DOE", "SMITH", "JOHNSON", "WILLIAMS", "BROWN", "JONES", "GARCIA", "MILLER", "DAVIS", "PATEL"]
FIRST_NAMES = ["JANE", "JOHN", "ALICE", "ROBERT", "MARIA", "DAVID", "SARAH", "JAMES", "PRIYA", "MICHAEL"]
GENDERS = ["F", "M", "O", "U"]
CITIES = [("BOSTON", "MA", "02115"), ("AUSTIN", "TX", "78701"), ("CHICAGO", "IL", "60611"), ("SEATTLE", "WA", "98101")]
LABS = [
    ("2345-7", "Glucose", "mg/dL", "70-99", 72, 185),
    ("2160-0", "Creatinine", "mg/dL", "0.6-1.2", 0.7, 2.4),
    ("2951-2", "Sodium", "mmol/L", "136-145", 132, 149),
    ("2823-3", "Potassium", "mmol/L", "3.5-5.1", 3.2, 5.8),
    ("718-7", "Hemoglobin", "g/dL", "12.0-16.0", 9.5, 17.2),
    ("6690-2", "WBC", "10*3/uL", "4.5-11.0", 3.1, 18.4),
    ("777-3", "Platelets", "10*3/uL", "150-400", 110, 480),
    ("4548-4", "Hemoglobin A1c", "%", "4.0-5.6", 4.8, 9.4),
]
MODALITIES = [
    ("71046", "CT Chest w/o Contrast", "CPT4"),
    ("70553", "MRI Brain w/ & w/o Contrast", "CPT4"),
    ("74177", "CT Abdomen & Pelvis w/ Contrast", "CPT4"),
    ("71045", "XR Chest 1 View", "CPT4"),
]


def make_adt(rng: random.Random, idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[(idx * 3) % len(FIRST_NAMES)]
    sex = GENDERS[idx % len(GENDERS)]
    city, st, z = CITIES[idx % len(CITIES)]
    mrn = f"MRN{100000 + idx}"
    visit = f"V{900000 + idx}"
    year = 1945 + (idx % 75)
    month = 1 + (idx % 12)
    day = 1 + (idx % 28)
    ts = f"202601{(1 + idx % 28):02d}{(idx % 24):02d}{(idx % 60):02d}00"
    trigger = "A01" if idx % 2 == 0 else "A08"
    msg = (
        f"MSH|^~\\&|HIS_APP|METRO_HOSP|EHR_CORE|METRO_HOSP|{ts}||ADT^{trigger}^ADT_{trigger}|ADT{idx:07d}|P|2.5.1\r"
        f"EVN|{trigger}|{ts}\r"
        f"PID|1||{mrn}^^^METRO^MR~SSN{idx:06d}^^^SSA^SS||{ln}^{fn}^M||{year}{month:02d}{day:02d}|{sex}|||{100 + idx % 900} MAIN ST^APT {idx % 50}^{city}^{st}^{z}^USA||(617)555-{idx % 10000:04d}\r"
        f"PV1|1|I|ICU^{100 + idx % 50}^A^METRO||||123456^ATTENDING^DOC^^^MD||||||||||||{visit}|||||||||||||||||||||||||{ts}\r"
        f"AL1|1|DA|7980^Penicillin^RXNORM|SV|Rash\r"
        f"DG1|1|I10|I10^Essential hypertension^I10||{ts}|A\r"
    )
    return msg.encode("ascii")


def make_medium_oru(rng: random.Random, idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[(idx * 5) % len(FIRST_NAMES)]
    sex = GENDERS[idx % 2]
    mrn = f"MRN{200000 + idx}"
    visit = f"V{800000 + idx}"
    ts = f"202602{(1 + idx % 28):02d}{(idx % 24):02d}{(idx % 60):02d}15"
    segs = [
        f"MSH|^~\\&|LAB_LIS|METRO_LAB|EHR_CORE|METRO_HOSP|{ts}||ORU^R01^ORU_R01|ORU{idx:07d}|P|2.5.1",
        f"PID|1||{mrn}^^^METRO^MR||{ln}^{fn}^A||19{50 + idx % 50:02d}0{(1 + idx % 9)}15|{sex}|||456 OAK AVE^^AUSTIN^TX^78701^USA||512-555-{idx % 10000:04d}",
        f"PV1|1|O|OPD^12^B^METRO||||554433^ORDERING^PHYSICIAN^^^MD||||||||||||{visit}",
        f"ORC|RE|PL{idx:06d}|FL{idx:06d}||CM||||{ts}",
        f"OBR|1|PL{idx:06d}|FL{idx:06d}|24323-8^Comprehensive metabolic panel^LN|||{ts}||||||||||||||||||F",
    ]
    for oi in range(12):
        code, name, unit, ref, lo, hi = LABS[oi % len(LABS)]
        val = round(lo + (hi - lo) * ((idx + oi * 7) % 100) / 100.0, 2)
        flag = "H" if val > (lo + hi) * 0.65 else "N"
        segs.append(
            f"OBX|{oi + 1}|NM|{code}^{name}^LN||{val}|{unit}|{ref}|{flag}|||F|||{ts}"
        )
    segs.append(
        f"OBX|13|ST|NOTE^Lab Comment^L||Specimen verified \\F\\ no hemolysis \\.br\\ Reviewed by automated analyzer"
    )
    return ("\r".join(segs) + "\r").encode("ascii")


def make_large_oru(rng: random.Random, idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[(idx * 7) % len(FIRST_NAMES)]
    mrn = f"MRN{300000 + idx}"
    visit = f"V{700000 + idx}"
    ts = f"202603{(1 + idx % 28):02d}120000"
    cpt, proc_name, sys = MODALITIES[idx % len(MODALITIES)]
    segs = [
        f"MSH|^~\\&|PACS_RIS|RAD_CENTER|EHR_CORE|METRO_HOSP|{ts}||ORU^R01^ORU_R01|LRG{idx:07d}|P|2.5.1",
        f"PID|1||{mrn}^^^METRO^MR||{ln}^{fn}^K||19720814|M|||789 PINE RD^^SEATTLE^WA^98101^USA||206-555-{idx % 10000:04d}",
        f"PV1|1|O|RAD^CT2^1^METRO||||778899^RADIOLOGIST^CHIEF^^^MD||||||||||||{visit}",
        f"ORC|RE|ACC{idx:06d}|RAD{idx:06d}||CM||||{ts}",
        f"OBR|1|ACC{idx:06d}|RAD{idx:06d}|{cpt}^{proc_name}^{sys}|||{ts}||||||||||||||||||F",
    ]
    for oi in range(110):
        segs.append(
            f"OBX|{oi + 1}|TX|18748-4^Diagnostic imaging study^LN|{oi + 1}|"
            f"FINDINGS SECTION {oi + 1}: No acute cardiopulmonary abnormality identified. "
            f"Lungs are clear without focal consolidation, pleural effusion, or pneumothorax. "
            f"Cardiomediastinal silhouette is within normal limits. Impression \\F\\ normal study \\.br\\ "
            f"Signed electronically by attending radiologist.||||||F|||{ts}"
        )
    # Add an ~64 KB base64-encoded PDF attachment in final OBX-5
    raw_pdf_stub = (f"%PDF-1.7 Radiology Report #{idx} for {mrn} {ln}, {fn}. " * 900).encode("ascii")
    b64_payload = base64.b64encode(raw_pdf_stub).decode("ascii")
    segs.append(f"OBX|111|ED|PDF^Embedded Report^L||RIS^Application^PDF^Base64^{b64_payload}||||||F|||{ts}")
    return ("\r".join(segs) + "\r").encode("ascii")


def make_orm(idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[idx % len(FIRST_NAMES)]
    cpt, proc_name, sys = MODALITIES[idx % len(MODALITIES)]
    ts = f"202604{(1 + idx % 28):02d}093000"
    return (
        f"MSH|^~\\&|EHR_ORD|METRO_HOSP|RIS_APP|RAD_DEPT|{ts}||ORM^O01|ORM{idx:07d}|P|2.5.1\r"
        f"PID|1||MRN{400000 + idx}^^^METRO^MR||{ln}^{fn}||19811103|F\r"
        f"PV1|1|O|CLINIC^3^A|||||||||||||||V{600000 + idx}\r"
        f"ORC|NW|ORD{idx:06d}|FIL{idx:06d}||SC||||{ts}\r"
        f"OBR|1|ORD{idx:06d}|FIL{idx:06d}|{cpt}^{proc_name}^{sys}|||{ts}\r"
    ).encode("ascii")


def make_siu(idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[(idx + 2) % len(FIRST_NAMES)]
    ts = f"202605{(1 + idx % 28):02d}100000"
    end_ts = f"202605{(1 + idx % 28):02d}103000"
    return (
        f"MSH|^~\\&|SCHED|METRO_HOSP|RIS_APP|RAD_DEPT|{ts}||SIU^S12|SIU{idx:07d}|P|2.5.1\r"
        f"SCH|APT{idx:06d}||||||^MRI Brain Appointment||||^^^{ts}^{end_ts}||||||||||||||BOOKED\r"
        f"PID|1||MRN{500000 + idx}^^^METRO^MR||{ln}^{fn}||19920420|M\r"
    ).encode("ascii")


def make_mdm(idx: int) -> bytes:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[(idx + 4) % len(FIRST_NAMES)]
    ts = f"202606{(1 + idx % 28):02d}154500"
    return (
        f"MSH|^~\\&|TRANS|METRO_HOSP|EHR_CORE|METRO_HOSP|{ts}||MDM^T02|MDM{idx:07d}|P|2.5.1\r"
        f"PID|1||MRN{600000 + idx}^^^METRO^MR||{ln}^{fn}||19680912|F\r"
        f"PV1|1|I|MED^402^1|||||||||||||||V{500000 + idx}\r"
        f"TXA|1|DS^Discharge Summary^L|TX|{ts}||||||||DOC{idx:06d}\r"
        f"OBX|1|TX|18842-5^Discharge summary^LN||Patient discharged home in stable condition.||||||F\r"
    ).encode("ascii")


def make_fhir_r4_bundle(idx: int) -> str:
    ln = LAST_NAMES[idx % len(LAST_NAMES)]
    fn = FIRST_NAMES[idx % len(FIRST_NAMES)]
    bundle = {
        "resourceType": "Bundle",
        "id": f"bundle-{idx}",
        "type": "transaction",
        "timestamp": "2026-03-01T12:00:00Z",
        "entry": [
            {
                "fullUrl": f"urn:uuid:Patient-pat-{idx}",
                "resource": {
                    "resourceType": "Patient",
                    "id": f"pat-{idx}",
                    "identifier": [{"system": "urn:oid:METRO", "value": f"MRN{idx}"}],
                    "name": [{"use": "official", "family": ln, "given": [fn]}],
                    "gender": "female" if idx % 2 == 0 else "male",
                    "birthDate": "1985-04-12",
                },
            },
            {
                "fullUrl": f"urn:uuid:Encounter-enc-{idx}",
                "resource": {
                    "resourceType": "Encounter",
                    "id": f"enc-{idx}",
                    "status": "in-progress",
                    "class": {
                        "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                        "code": "AMB",
                        "display": "ambulatory",
                    },
                    "subject": {"reference": f"Patient/pat-{idx}"},
                },
            },
        ],
    }
    for oi in range(5):
        code, name, unit, _, lo, hi = LABS[oi]
        bundle["entry"].append(
            {
                "fullUrl": f"urn:uuid:Observation-obs-{idx}-{oi}",
                "resource": {
                    "resourceType": "Observation",
                    "id": f"obs-{idx}-{oi}",
                    "status": "final",
                    "code": {"coding": [{"system": "http://loinc.org", "code": code, "display": name}]},
                    "subject": {"reference": f"Patient/pat-{idx}"},
                    "valueQuantity": {"value": round(lo + oi * 1.5, 2), "unit": unit},
                },
            }
        )
    return json.dumps(bundle, separators=(",", ":"))


def generate_all() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)

    print("Generating deterministic HL7 v2 & FHIR R4 benchmark corpus...")

    small_adt = b"\n".join(make_adt(rng, i) for i in range(10_000))
    (DATA_DIR / "small_adt.hl7").write_bytes(small_adt)

    medium_oru = b"\n".join(make_medium_oru(rng, i) for i in range(5_000))
    (DATA_DIR / "medium_oru.hl7").write_bytes(medium_oru)

    large_oru = b"\n".join(make_large_oru(rng, i) for i in range(200))
    (DATA_DIR / "large_oru.hl7").write_bytes(large_oru)

    # 100,000 mixed messages for HPC Arrow/Parquet/FHIR batch benchmarks
    batch_parts = []
    for i in range(100_000):
        k = i % 10
        if k < 4:
            batch_parts.append(make_adt(rng, i))
        elif k < 7:
            batch_parts.append(make_medium_oru(rng, i))
        elif k == 7:
            batch_parts.append(make_orm(i))
        elif k == 8:
            batch_parts.append(make_siu(i))
        else:
            batch_parts.append(make_mdm(i))
    (DATA_DIR / "batch_100k.hl7").write_bytes(b"\n".join(batch_parts))

    fhir_lines = "\n".join(make_fhir_r4_bundle(i) for i in range(5_000)) + "\n"
    (DATA_DIR / "fhir_r4_bundles.ndjson").write_text(fhir_lines, encoding="utf-8")

    # Summary
    for f in sorted(DATA_DIR.iterdir()):
        sz_mb = f.stat().st_size / (1024 * 1024)
        print(f"  {f.name:28s} {sz_mb:7.2f} MiB")


if __name__ == "__main__":
    generate_all()
