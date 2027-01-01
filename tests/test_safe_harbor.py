"""HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification tests for hl7hippo."""

import pytest
import hl7hippo

RESTRICTED_ZIP3S = [
    "036", "059", "063", "102", "203", "556", "692", "790", "821",
    "823", "830", "831", "878", "879", "884", "890", "893",
]

SAMPLE_CLINICAL = (
    "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r"
    "EVN|A01|20260115143022|||OP99^CLERK^SAM|20260115140000\r"
    "PID|1||MRN12345^^^METRO^MR||DOE^JANE^M^JR||19840719|F||2106-3^White^CDCREC|"
    "123 MAIN ST^APT 4B^BOSTON^MA^02115-1234^USA|SUFFOLK|(617)555-0100|||||ACC777|123-45-6789\r"
    "NK1|1|DOE^JOHN|SPO|456 OAK AVE^^CHARLESTOWN^NH^03603^USA|(603)555-1212|||||||||||19300515\r"
    "PV1|1|I|ICU^201^A^METRO||||111^ATTEND^DR||||||||||||V987654|||||||||||||||||||||||||202601100800|202601151200\r"
    "OBR|1|PL1|FL1|24323-8^CMP^LN||202601150910|202601150915|||||||||ORD1^DOC|(617)555-3333\r"
    "OBX|1|NM|2345-7^Glucose^LN|1|95|mg/dL|70-99|N|||F|||202601150950||OBS1^TECH\r"
    "OBX|2|ST|NOTE^Clinical Note^L|1|Patient Jane Doe lives at 123 Main St||||||F\r"
    "NTE|1|L|Call Jane at 617-555-0100\r"
    "DG1|1|I10|E11.9^Type 2 diabetes^I10||202601151000|||||||||||DIAG1^DOC\r"
    "GT1|1|G999|DOE^JOHN||99 ELM ST^^BUFFALO^NY^10280|(716)555-0001||19350101||||999-88-7777\r"
)


def test_safe_harbor_method_and_top_level_parity():
    msg = hl7hippo.parse(SAMPLE_CLINICAL)
    via_method = msg.safe_harbor()
    via_func = hl7hippo.safe_harbor(SAMPLE_CLINICAL)
    via_audit, audit = hl7hippo.safe_harbor_with_audit(SAMPLE_CLINICAL)

    assert via_method == via_func == via_audit
    assert isinstance(via_method, bytes)

    red = hl7hippo.parse(via_method)
    # Clinical & structural fields preserved
    assert red["MSH.1"] == "|"
    assert red["MSH.2"] == "^~\\&"
    assert red["MSH.9.1"] == "ADT"
    assert red["MSH.10"] == "MSG00001"
    assert red["MSH.12"] == "2.5.1"
    assert red["PID.8"] == "F"
    assert red["PID.10.1"] == "2106-3"
    assert red["PV1.2"] == "I"
    assert red["OBX[0].2"] == "NM"
    assert red["OBX[0].3.1"] == "2345-7"
    assert red["OBX[0].5"] == "95"
    assert red["OBX[0].6"] == "mg/dL"
    assert red["DG1.3.1"] == "E11.9"

    # Dates generalized & ages > 89 suppressed
    assert red["MSH.7"] == "2026"
    assert red["PID.7"] == "1984"
    assert red["NK1.16"] == ""  # 1930 -> age 96 > 89 suppressed
    assert red["GT1.8"] == ""  # 1935 -> age 91 > 89 suppressed

    # ZIP3 generalized & restricted ZIP3s zeroed
    assert red["PID.11"] == "^^^^021"
    assert red["NK1.4"] == "^^^^000"  # 036 restricted
    assert red["GT1.5"] == "^^^^000"  # 102 restricted

    # Direct PHI redacted
    assert red["PID.3"] == "[REDACTED]"
    assert red["PID.5"] == "[REDACTED]"
    assert red["PID.19"] == "[REDACTED]"
    assert red["NTE.3"] == "[REDACTED]"
    assert red["GT1.12"] == "[REDACTED]"

    # Audit dictionary verification
    assert audit["ages_over_89_suppressed"] == 2
    assert audit["zips_generalized"] == 3
    assert audit["restricted_zips_zeroed"] == 2
    assert audit["fields_pseudonymized"] == 0
    assert audit["fields_redacted"] > 10
    assert audit["dates_generalized"] >= 6
    assert audit["fields_preserved"] > 20


def test_safe_harbor_idempotence_and_non_interference():
    once = hl7hippo.safe_harbor(SAMPLE_CLINICAL)
    twice = hl7hippo.safe_harbor(once)
    assert once == twice

    m1 = (
        "MSH|^~\\&|A|B|C|D|202601151000||ADT^A01|C1|P|2.5.1\r"
        "PID|1||MRN_ONE||ALICE^SMITH||19820304|F|||10 FIRST ST^^BOSTON^MA^02115||(617)555-0001|||||A1|111-11-1111\r"
        "OBX|1|NM|GLU||100|mg/dL\r"
    )
    m2 = (
        "MSH|^~\\&|A|B|C|D|202611302359||ADT^A01|C1|P|2.5.1\r"
        "PID|1||MRN_TWO_LONG||ZACHARY^ZIMMER||19821225|F|||999 BROADWAY^APT 5^CAMBRIDGE^MA^02139||(999)555-9999|||||A999|999-99-9999\r"
        "OBX|1|NM|GLU||100|mg/dL\r"
    )
    assert hl7hippo.safe_harbor(m1) == hl7hippo.safe_harbor(m2)


def test_all_17_restricted_zip3_zeroed():
    for z3 in RESTRICTED_ZIP3S:
        raw = (
            "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\r"
            f"PID|1||MRN1||DOE^JANE||19800101|F|||1 ST^^TOWN^ST^{z3}99^USA\r"
        )
        out, audit = hl7hippo.safe_harbor_with_audit(raw)
        red = hl7hippo.parse(out)
        assert red["PID.11"] == "^^^^000", f"Restricted ZIP3 {z3} was not zeroed!"
        assert audit["restricted_zips_zeroed"] == 1


def test_age_89_vs_90_boundary():
    raw_89 = (
        "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\r"
        "PID|1||MRN1||DOE^JANE||19370615|F\r"
    )
    raw_90 = (
        "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\r"
        "PID|1||MRN1||DOE^JANE||19360615|F\r"
    )
    out89, a89 = hl7hippo.safe_harbor_with_audit(raw_89, reference_year=2026)
    out90, a90 = hl7hippo.safe_harbor_with_audit(raw_90, reference_year=2026)
    assert hl7hippo.parse(out89)["PID.7"] == "1937"
    assert a89["ages_over_89_suppressed"] == 0
    assert hl7hippo.parse(out90)["PID.7"] == ""
    assert a90["ages_over_89_suppressed"] == 1


def test_pseudonymization_and_optional_flags():
    key = b"0123456789abcdef"
    adt = (
        "MSH|^~\\&|HIS|HOSP|RIS|RAD|20260115||ADT^A01|C1|P|2.5.1\r"
        "PID|1||MRN777||DOE^JANE||19850101|F||||||||||ACC42\r"
    )
    oru = (
        "MSH|^~\\&|LAB|HOSP|EHR|HOSP|20260116||ORU^R01|C2|P|2.5.1\r"
        "PID|1||MRN777||DOE^JANE||19850101|F||||||||||ACC42\r"
        "OBX|1|ST|NOTE||Jane Doe narrative\r"
        "NTE|1|L|Free text comment\r"
    )
    p_adt = hl7hippo.parse(hl7hippo.safe_harbor(adt, pseudonym_key=key))
    p_oru = hl7hippo.parse(
        hl7hippo.safe_harbor(
            oru,
            pseudonym_key=key,
            redact_obx_narrative=True,
            redact_nte=False,
        )
    )
    assert p_adt["PID.3"].startswith("P_") and len(p_adt["PID.3"]) == 18
    assert p_adt["PID.3"] == p_oru["PID.3"]
    assert p_adt["PID.18"] == p_oru["PID.18"]
    assert p_adt["MSH.10"] != p_oru["MSH.10"]
    assert p_oru["OBX.5"] == "[REDACTED]"
    assert p_oru["NTE.3"] == "Free text comment"

    with pytest.raises(ValueError, match="16 bytes"):
        hl7hippo.safe_harbor(adt, pseudonym_key=b"too-short")


def test_batch_safe_harbor_parallel():
    batch = (SAMPLE_CLINICAL.encode() * 100)
    out, audit = hl7hippo.batch_safe_harbor(batch, replacement="")
    msgs = hl7hippo.split_messages(out)
    assert len(msgs) == 100
    assert audit["ages_over_89_suppressed"] == 200
    assert audit["zips_generalized"] == 300
    assert audit["restricted_zips_zeroed"] == 200
    assert b"123-45-6789" not in out
    assert b"MRN12345" not in out
    assert b"02115" not in out
    assert b"^^^^021" in out
    assert b"^^^^000" in out
