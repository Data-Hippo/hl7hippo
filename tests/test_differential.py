"""Differential correctness & official FHIR R4/R5 validation test suite.

Cross-verifies `hl7hippo` against:
  - `python-hl7`
  - `hl7apy`
  - `hl7parser`
  - `hl7conv2`
  - `fhir.resources` (official Pydantic FHIR R4B & FHIR R5 validators)
"""

from __future__ import annotations

import json
import pytest

import hl7hippo

try:
    import hl7 as python_hl7
except ImportError:
    python_hl7 = None

try:
    from hl7apy.parser import parse_message as hl7apy_parse
except ImportError:
    hl7apy_parse = None

try:
    from hl7parser import HL7Message as hl7parser_msg
except ImportError:
    hl7parser_msg = None

try:
    import hl7conv2
except ImportError:
    hl7conv2 = None

try:
    from fhir.resources.R4B.bundle import Bundle as FhirR4Bundle
    from fhir.resources.bundle import Bundle as FhirR5Bundle
except ImportError:
    FhirR4Bundle = None
    FhirR5Bundle = None


EDGE_CASES = [
    # 1. Standard ADT^A01 with repetitions, components, subcomponents, AL1, DG1
    (
        "standard_adt_a01",
        "MSH|^~\\&|SEND_APP|SEND_FAC|RECV_APP|RECV_FAC|20260101120000||ADT^A01^ADT_A01|CTRL1|P|2.5.1\r"
        "EVN|A01|20260101120000\r"
        "PID|1||12345^^^METRO&1.2.3&ISO^MR~99999^^^SSA^SS||DOE^JOHN^M^JR^DR||19800101|M|||100 MAIN ST^APT 2^BOSTON^MA^02115^USA||(617)555-0100\r"
        "PV1|1|I|ICU^201^A||||111^SMITH^ALICE^^^MD||||||||||||V12345|||||||||||||||||||||||||20260101113000\r"
        "AL1|1|DA|7980^Penicillin^RXNORM|SV|Rash\r"
        "DG1|1|I10|I10^Essential hypertension^I10||20260101120000|A\r",
        {
            "MSH.3": "SEND_APP",
            "MSH.9.1": "ADT",
            "MSH.9.2": "A01",
            "MSH.10": "CTRL1",
            "MSH.12": "2.5.1",
            "PID.3(0).1": "12345",
            "PID.3(0).4.2": "1.2.3",
            "PID.3(1).1": "99999",
            "PID.5.1": "DOE",
            "PID.5.2": "JOHN",
            "PID.7": "19800101",
            "PID.8": "M",
            "PV1.19": "V12345",
            "AL1.3.1": "7980",
            "DG1.3.1": "I10",
        },
    ),
    # 2. Trailing delimiters & empty intermediate fields
    (
        "trailing_and_empty_fields",
        "MSH|^~\\&|A|B|C|D|20260101120000||ORU^R01|CTRL2|P|2.5\r"
        "PID|1|||||||||||\r"
        "OBX|1|NM|GLU^Glucose^LN||98.6|mg/dL||N|||F|\r",
        {
            "MSH.10": "CTRL2",
            "PID.1": "1",
            "PID.5": "",
            "OBX[0].3.1": "GLU",
            "OBX[0].3.2": "Glucose",
            "OBX[0].5": "98.6",
            "OBX[0].11": "F",
        },
    ),
    # 3. Z-segments and multiple OBX
    (
        "z_segments_multi_obx",
        "MSH|^~\\&|RIS|FAC1|EHR|FAC2|20260202083000||ORU^R01|CTRL3|P|2.3\r"
        "PID|1||P555||KIM^MIN||19950505|F\r"
        "OBX|1|NM|HR||72|bpm\r"
        "OBX|2|NM|BP||120/80|mmHg\r"
        "ZDS|1.2.840.113619.2.55^100^Application^DICOM\r"
        "ZPI|CUSTOM1^VAL1~CUSTOM2^VAL2\r",
        {
            "MSH.10": "CTRL3",
            "PID.5.1": "KIM",
            "OBX[0].5": "72",
            "OBX[1].5": "120/80",
            "ZDS.1.1": "1.2.840.113619.2.55",
            "ZDS.1.4": "DICOM",
            "ZPI.1(1).2": "VAL2",
        },
    ),
    # 4. HL7 escape sequences (\F\, \S\, \T\, \R\, \E\, \.br\)
    (
        "escape_sequences",
        "MSH|^~\\&|LAB|FAC|EHR|FAC|20260303090000||ORU^R01|CTRL4|P|2.5.1\r"
        "PID|1||P777||O\\S\\CONNOR^SEAN\r"
        "OBX|1|ST|NOTE||A\\F\\B\\S\\C\\R\\D\\T\\E\\E\\F\\.br\\Line2\r",
        {
            "MSH.10": "CTRL4",
            "PID.5.1": "O^CONNOR",
            "PID.5.2": "SEAN",
            "OBX[0].5": "A|B^C~D&E\\F\nLine2",
        },
    ),
    # 5. Custom delimiters (MSH-1 = '#', MSH-2 = '@!\\*')
    (
        "custom_delimiters",
        "MSH#@!\\*#APP1#FAC1#APP2#FAC2#20260404100000##ADT@A08#CTRL5#P#2.7\r"
        "PID#1##MRN99##LOPEZ@CARLOS\r",
        {
            "MSH.1": "#",
            "MSH.2": "@!\\*",
            "MSH.9.1": "ADT",
            "MSH.9.2": "A08",
            "MSH.10": "CTRL5",
            "PID.3.1": "MRN99",
            "PID.5.1": "LOPEZ",
            "PID.5.2": "CARLOS",
        },
    ),
    # 6. CRLF and LF line endings + MLLP wrapper
    (
        "crlf_and_mllp",
        "\x0bMSH|^~\\&|A|B|C|D|20260505110000||ADT^A04|CTRL6|P|2.5.1\r\n"
        "PID|1||MRN6||SINGH^RAJ\n"
        "PV1|1|E|ER^1^1\r\n\x1c\r",
        {
            "MSH.9.2": "A04",
            "MSH.10": "CTRL6",
            "PID.5.1": "SINGH",
            "PID.5.2": "RAJ",
            "PV1.2": "E",
        },
    ),
    # 7. ORU^R01 with all 6 OBX datatypes (NM, ST, CWE, TX, DT, ED)
    (
        "oru_all_obx_types",
        "MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260301101500||ORU^R01|ORU999|P|2.5.1\r"
        "PID|1||MRN42^^^HOSP^MR||SMITH^ALICE^K||19900512|F|||456 OAK AVE^^AUSTIN^TX^78701^USA||512-555-0199\r"
        "PV1|1|O|CLINIC^1^1||||998877^JONES^DAVID^^^MD||||||||||||VIS100\r"
        "OBR|1|PL100|FL200|24323-8^Comprehensive metabolic panel^LN|||20260301100000||||||||||||||||||F\r"
        "OBX|1|NM|2345-7^Glucose^LN||95|mg/dL|70-99|N|||F|||20260301100500\r"
        "OBX|2|ST|NOTE^Comment^L||Fasting sample||||||F\r"
        "OBX|3|CWE|29463-7^Finding^LN||260385009^Negative^SCT||||||F\r"
        "OBX|4|TX|18748-4^Narrative^LN||No acute abnormality||||||F\r"
        "OBX|5|DT|DATE^Collection Date^L||20260301||||||F\r"
        "OBX|6|ED|PDF^Report^L||LIS^application^pdf^Base64^JVBERi0xLjQ=||||||F\r",
        {
            "MSH.9.1": "ORU",
            "MSH.10": "ORU999",
            "OBR.4.1": "24323-8",
            "OBX[0].5": "95",
            "OBX[2].5.1": "260385009",
            "OBX[4].5": "20260301",
            "OBX[5].5.5": "JVBERi0xLjQ=",
        },
    ),
    # 8. ORM^O01 order message
    (
        "orm_o01",
        "MSH|^~\\&|EHR|HOSP|RIS|RAD|20260401093000||ORM^O01|ORM42|P|2.5.1\r"
        "PID|1||MRN42^^^HOSP^MR||PATEL^PRIYA||19890211|F\r"
        "PV1|1|O|OPD^1^A||||||||||||||||V42\r"
        "ORC|NW|PL42|FL42||SC||||20260401093000\r"
        "OBR|1|PL42|FL42|70553^MRI Brain^CPT4|||20260401093000\r",
        {
            "MSH.9.1": "ORM",
            "MSH.9.2": "O01",
            "ORC.2": "PL42",
            "OBR.4.1": "70553",
            "PV1.19": "V42",
        },
    ),
    # 9. OMG^O19 general clinical order (cancelled)
    (
        "omg_o19",
        "MSH|^~\\&|EHR|HOSP|RIS|RAD|20260402140000||OMG^O19|OMG19|P|2.5.1\r"
        "PID|1||MRN19^^^HOSP^MR||KIM^MIN||19950505|F\r"
        "PV1|1|I|WARD^4^2||||||||||||||||V19\r"
        "ORC|CA|PL19|FL19||CA||||20260402140000\r"
        "OBR|1|PL19|FL19|71046^CT Chest^CPT4|||20260402140000\r",
        {
            "MSH.9.1": "OMG",
            "MSH.9.2": "O19",
            "ORC.1": "CA",
            "OBR.4.1": "71046",
        },
    ),
    # 10. SIU^S12 scheduling message
    (
        "siu_s12",
        "MSH|^~\\&|SCHED|HOSP|RIS|RAD|20260501100000||SIU^S12|SIU77|P|2.5.1\r"
        "SCH|APT77||||||^MRI Brain Appointment||||^^^20260501100000^20260501103000||||||||||||||BOOKED\r"
        "PID|1||MRN77^^^HOSP^MR||GARCIA^MARIA||19910704|F\r",
        {
            "MSH.9.1": "SIU",
            "MSH.9.2": "S12",
            "SCH.1": "APT77",
            "SCH.7.2": "MRI Brain Appointment",
            "PID.5.1": "GARCIA",
        },
    ),
    # 11. MDM^T02 medical document management
    (
        "mdm_t02",
        "MSH|^~\\&|TRANS|HOSP|EHR|HOSP|20260601154500||MDM^T02|MDM88|P|2.5.1\r"
        "PID|1||MRN88^^^HOSP^MR||CHEN^WEI||19750322|M\r"
        "PV1|1|I|MED^301^1||||||||||||||||V88\r"
        "TXA|1|DS^Discharge Summary^L|TX|20260601154500||||||||DOC88|||||AU||AV\r"
        "OBX|1|TX|18842-5^Discharge summary^LN||Discharged in stable condition.||||||F\r",
        {
            "MSH.9.1": "MDM",
            "MSH.9.2": "T02",
            "TXA.2.1": "DS",
            "TXA.12": "DOC88",
            "OBX[0].5": "Discharged in stable condition.",
        },
    ),
]

FHIR_FAMILY_CORPUS = [
    (
        "adt_a01",
        EDGE_CASES[0][1],
        {"Patient", "Encounter", "Practitioner", "AllergyIntolerance", "Condition"},
    ),
    (
        "adt_a03",
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260118100000||ADT^A03|ADT003|P|2.5.1\r"
        "PID|1||MRN300^^^HOSP^MR||BROWN^JAMES||19700202|M\r"
        "PV1|1|I|MED^10^1||||991122^LEE^ANNA||||||||||||V300|||||||||||||||||||||||||20260115080000|20260118094500\r",
        {"Patient", "Encounter", "Practitioner"},
    ),
    (
        "adt_a04",
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260119090000||ADT^A04|ADT004|P|2.5.1\r"
        "PID|1||MRN400^^^HOSP^MR||SINGH^RAJ||19921111|M\r"
        "PV1|1|E|ER^1^1||||||||||||||||V400\r",
        {"Patient", "Encounter"},
    ),
    (
        "adt_a08",
        "MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260120113000||ADT^A08|ADT008|P|2.5.1\r"
        "PID|1||MRN800^^^HOSP^MR||LOPEZ^CARLOS||19850615|O\r"
        "PV1|1|O|CLINIC^2^A||||||||||||||||V800\r",
        {"Patient", "Encounter"},
    ),
    (
        "oru_r01_all_types",
        EDGE_CASES[6][1],
        {"Patient", "Encounter", "Practitioner", "DiagnosticReport", "Observation"},
    ),
    (
        "orm_o01",
        EDGE_CASES[7][1],
        {"Patient", "Encounter", "ServiceRequest"},
    ),
    (
        "omg_o19",
        EDGE_CASES[8][1],
        {"Patient", "Encounter", "ServiceRequest"},
    ),
    (
        "siu_s12",
        EDGE_CASES[9][1],
        {"Patient", "Appointment"},
    ),
    (
        "siu_s15",
        "MSH|^~\\&|SCHED|HOSP|RIS|RAD|20260502110000||SIU^S15|SIU15|P|2.5.1\r"
        "SCH|APT15||||||^Cancelled Follow-up||||^^^20260502110000^20260502113000\r"
        "PID|1||MRN15^^^HOSP^MR||DAVIS^SARAH||19830909|F\r",
        {"Patient", "Appointment"},
    ),
    (
        "mdm_t02_tx",
        EDGE_CASES[10][1],
        {"Patient", "Encounter", "DocumentReference", "Observation"},
    ),
    (
        "mdm_t02_ed",
        "MSH|^~\\&|TRANS|HOSP|EHR|HOSP|20260602120000||MDM^T02|MDM89|P|2.5.1\r"
        "PID|1||MRN89^^^HOSP^MR||WILLIAMS^SARAH||19800405|F\r"
        "PV1|1|O|CLINIC^2^1||||||||||||||||V89\r"
        "TXA|1|HP^History and Physical^L|ED|20260602120000||||||||DOC89|||||AU||AV\r"
        "OBX|1|ED|11488-4^Consult note^LN||DOC^application^pdf^Base64^JVBERi0xLjQ=||||||F\r",
        {"Patient", "Encounter", "DocumentReference", "Observation"},
    ),
]

STANDARD_DELIM_CASES = [
    c for c in EDGE_CASES if c[0] not in ("custom_delimiters", "crlf_and_mllp", "escape_sequences")
]
NON_MLLP_CASES = [c for c in EDGE_CASES if c[0] != "crlf_and_mllp"]


@pytest.mark.parametrize("name,raw,expected", EDGE_CASES)
def test_hl7hippo_edge_cases(name: str, raw: str, expected: dict[str, str]):
    msg = hl7hippo.parse(raw)
    for path, val in expected.items():
        assert msg.get(path) == val, f"[{name}] mismatch at {path}: got {msg.get(path)!r}, expected {val!r}"


@pytest.mark.skipif(python_hl7 is None, reason="python-hl7 not installed")
@pytest.mark.parametrize("name,raw,_", NON_MLLP_CASES)
def test_differential_against_python_hl7(name: str, raw: str, _):
    """Verify exact structural & field parity against python-hl7 across all non-MLLP cases."""
    ours = hl7hippo.parse(raw)
    theirs = python_hl7.parse(raw)

    assert ours.segment_count == len(theirs), f"[{name}] segment count mismatch"
    assert ours["MSH.3"] == str(theirs.segment("MSH")[3])
    assert ours["MSH.10"] == str(theirs.segment("MSH")[10])
    assert ours["MSH.9.1"] == str(theirs.segment("MSH")[9][0][0])
    assert ours["MSH.9.2"] == str(theirs.segment("MSH")[9][0][1])

    pid_ours_5 = ours.get("PID.5") or ""
    if pid_ours_5:
        pid5_theirs = theirs.segment("PID")[5]
        # Guard empty/nested repetition indexing in python-hl7
        fam_raw = str(pid5_theirs[0][0]) if len(pid5_theirs) > 0 and len(pid5_theirs[0]) > 0 else ""
        fam_theirs = theirs.unescape(fam_raw) if name == "escape_sequences" else fam_raw
        assert ours["PID.5.1"] == fam_theirs, f"[{name}] PID.5.1 mismatch"

    if ours.get("PID.3(1).1"):
        assert ours["PID.3(0).1"] == str(theirs.segment("PID")[3][0][0])
        assert ours["PID.3(1).1"] == str(theirs.segment("PID")[3][1][0])

    if ours.get("OBX[0].5") and name != "escape_sequences":
        assert ours["OBX[0].5"] == str(theirs.segment("OBX")[5])


@pytest.mark.skipif(hl7apy_parse is None, reason="hl7apy not installed")
@pytest.mark.parametrize("name,raw,_", [c for c in NON_MLLP_CASES if c[0] != "escape_sequences"])
def test_differential_against_hl7apy(name: str, raw: str, _):
    """Verify exact field parity against HL7apy across ADT/ORU/ORM/OMG/SIU/MDM/Z-segments/custom delimiters."""
    ours = hl7hippo.parse(raw)
    theirs = hl7apy_parse(raw, find_groups=False)

    assert ours["MSH.3"] == theirs.msh.msh_3.value
    assert ours["MSH.10"] == theirs.msh.msh_10.value
    assert ours["MSH.9.1"] == theirs.msh.msh_9.msh_9_1.value
    assert ours["MSH.9.2"] == theirs.msh.msh_9.msh_9_2.value
    assert ours["PID.1"] == theirs.pid.pid_1.value
    if ours.get("PID.5.1"):
        assert ours["PID.5.1"] == theirs.pid.pid_5.pid_5_1.value
        assert ours["PID.5.2"] == theirs.pid.pid_5.pid_5_2.value
    if ours.get("OBR.4.1"):
        assert ours["OBR.4.1"] == theirs.obr.obr_4.obr_4_1.value
    if ours.get("SCH.1"):
        assert ours["SCH.1"] == theirs.sch.sch_1.value
    if ours.get("TXA.12"):
        assert ours["TXA.12"] == theirs.txa.txa_12.value


@pytest.mark.skipif(hl7parser_msg is None, reason="hl7parser not installed")
@pytest.mark.parametrize("name,raw,_", STANDARD_DELIM_CASES)
def test_differential_against_hl7parser(name: str, raw: str, _):
    """Verify header & structural parity against hl7parser across all standard-delimiter families."""
    ours = hl7hippo.parse(raw)
    theirs = hl7parser_msg(raw)

    assert ours["MSH.10"] == str(theirs.header.message_control_id)
    assert ours["MSH.3"] == str(theirs.header.sending_application)
    assert ours["MSH.4"] == str(theirs.header.sending_facility)
    assert ours["MSH.9.1"] == str(theirs.header.message_type[0])
    assert ours["MSH.9.2"] == str(theirs.header.message_type[1])


@pytest.mark.skipif(hl7conv2 is None, reason="hl7conv2 not installed")
@pytest.mark.parametrize("name,raw,_", STANDARD_DELIM_CASES)
def test_differential_against_hl7conv2(name: str, raw: str, _):
    """Verify segment & field parity against hl7conv2 across ADT/ORU/ORM/OMG/SIU/MDM/Z-segments."""
    ours = hl7hippo.parse(raw)
    theirs_segs = [s for s in hl7conv2.Hl7Json(raw).hl7_json if s.get("segment_name")]

    assert ours.segment_ids() == [s["segment_name"] for s in theirs_segs], f"[{name}] segment order mismatch"

    msh = theirs_segs[0]
    # Note: hl7conv2 numbers MSH fields shifted by -1 (field '2' == MSH-3, '8.1' == MSH-9.1, '9' == MSH-10)
    assert ours["MSH.3"] == msh["2"]
    assert ours["MSH.9.1"] == msh["8.1"]
    assert ours["MSH.9.2"] == msh["8.2"]
    assert ours["MSH.10"] == msh["9"]

    by_name: dict[str, list[dict[str, str]]] = {}
    for seg in theirs_segs:
        by_name.setdefault(seg["segment_name"], []).append(seg)

    if "PID" in by_name:
        pid = by_name["PID"][0]
        assert ours["PID.1"] == pid.get("1", "")
        if ours.get("PID.5.1"):
            assert ours["PID.5.1"] == pid.get("5.1", "")
            assert ours["PID.5.2"] == pid.get("5.2", "")
        if ours.get("PID.7"):
            assert ours["PID.7"] == pid.get("7", "")
        if ours.get("PID.8"):
            assert ours["PID.8"] == pid.get("8", "")

    if "OBX" in by_name:
        for idx, obx in enumerate(by_name["OBX"]):
            assert ours[f"OBX[{idx}].2"] == obx.get("2", "")
            assert ours[f"OBX[{idx}].5"] == obx.get("5", "")

    if "ZDS" in by_name:
        zds = by_name["ZDS"][0]
        assert ours["ZDS.1.1"] == zds["1.1"]
        assert ours["ZDS.1.4"] == zds["1.4"]


@pytest.mark.skipif(FhirR4Bundle is None, reason="fhir.resources not installed")
@pytest.mark.parametrize("name,raw,expected_types", FHIR_FAMILY_CORPUS)
def test_fhir_r4_strict_pydantic_validation(name: str, raw: str, expected_types: set[str]):
    """Prove hl7hippo.to_fhir_json(..., 'R4') passes strict official fhir.resources Pydantic validation."""
    fhir_json = hl7hippo.to_fhir_json(raw, version="R4")

    # 1. Built-in Rust validator
    report = hl7hippo.validate_fhir(fhir_json, version="R4")
    assert report["valid"], f"[{name}] hl7hippo R4 validator issues: {report['issues']}"

    # 2. Official Pydantic fhir.resources R4B Bundle validator
    bundle = FhirR4Bundle.model_validate_json(fhir_json)
    assert bundle.type == "transaction"
    assert bundle.entry is not None and len(bundle.entry) > 0

    # 3. Verify resource coverage and proper PUT <ResourceType>/<id> transaction request URLs
    parsed = json.loads(fhir_json)
    found_types: set[str] = set()
    for entry in parsed["entry"]:
        res = entry["resource"]
        rt = res["resourceType"]
        rid = res["id"]
        found_types.add(rt)
        assert entry["request"] == {"method": "PUT", "url": f"{rt}/{rid}"}, (
            f"[{name}] invalid transaction request: {entry['request']}"
        )
    assert expected_types.issubset(found_types), f"[{name}] missing {expected_types - found_types}"


@pytest.mark.skipif(FhirR5Bundle is None, reason="fhir.resources not installed")
@pytest.mark.parametrize("name,raw,expected_types", FHIR_FAMILY_CORPUS)
def test_fhir_r5_strict_pydantic_validation(name: str, raw: str, expected_types: set[str]):
    """Prove hl7hippo.to_fhir_json(..., 'R5') passes strict official fhir.resources R5 (5.0.0) validation."""
    fhir_json = hl7hippo.to_fhir_json(raw, version="R5")

    # 1. Built-in Rust validator
    report = hl7hippo.validate_fhir(fhir_json, version="R5")
    assert report["valid"], f"[{name}] hl7hippo R5 validator issues: {report['issues']}"

    # 2. Official Pydantic fhir.resources R5 (5.0.0) Bundle validator
    bundle = FhirR5Bundle.model_validate_json(fhir_json)
    assert bundle.type == "transaction"
    assert bundle.entry is not None and len(bundle.entry) > 0

    # 3. Verify R5-specific schema structures & proper transaction request URLs
    parsed = json.loads(fhir_json)
    found_types: set[str] = set()
    for entry in parsed["entry"]:
        res = entry["resource"]
        rt = res["resourceType"]
        rid = res["id"]
        found_types.add(rt)
        assert entry["request"] == {"method": "PUT", "url": f"{rt}/{rid}"}
        if rt == "Encounter":
            assert isinstance(res["class"], list)
            assert "period" not in res
        elif rt == "ServiceRequest" and "code" in res:
            assert "concept" in res["code"]
        elif rt == "DocumentReference" and "context" in res:
            assert isinstance(res["context"], list)
        elif rt == "Condition":
            assert "clinicalStatus" in res
    assert expected_types.issubset(found_types), f"[{name}] missing {expected_types - found_types}"


@pytest.mark.skipif(FhirR4Bundle is None or FhirR5Bundle is None, reason="fhir.resources not installed")
def test_fhir_r4_vs_r5_cross_version_rejection():
    """Verify both hl7hippo and fhir.resources catch R4-vs-R5 schema mismatches."""
    for name in ("adt_a01", "orm_o01", "mdm_t02_tx"):
        raw = next(r for n, r, _ in FHIR_FAMILY_CORPUS if n == name)
        r4_json = hl7hippo.to_fhir_json(raw, version="R4")
        r5_json = hl7hippo.to_fhir_json(raw, version="R5")

        assert not hl7hippo.validate_fhir(r4_json, version="R5")["valid"], f"[{name}] R4 should fail R5"
        assert not hl7hippo.validate_fhir(r5_json, version="R4")["valid"], f"[{name}] R5 should fail R4"

        with pytest.raises(Exception):
            FhirR5Bundle.model_validate_json(r4_json)
        with pytest.raises(Exception):
            FhirR4Bundle.model_validate_json(r5_json)


@pytest.mark.parametrize("name,raw,_", FHIR_FAMILY_CORPUS)
def test_fhir_roundtrip_all_families(name: str, raw: str, _):
    """Verify HL7 v2 -> FHIR (R4 & R5) -> HL7 v2 round-trip fidelity across all 5 message families."""
    orig = hl7hippo.parse(raw)
    for ver in ("R4", "R5"):
        fhir_json = hl7hippo.to_fhir_json(raw, version=ver)
        v2_back = hl7hippo.fhir_to_hl7(fhir_json)
        reparsed = hl7hippo.parse(v2_back)
        assert reparsed["PID.5.1"] == orig["PID.5.1"], f"[{name} {ver}] PID.5.1 round-trip mismatch"
        assert reparsed["PID.7"] == orig["PID.7"], f"[{name} {ver}] PID.7 round-trip mismatch"
        assert reparsed["PID.8"] == orig["PID.8"], f"[{name} {ver}] PID.8 round-trip mismatch"
