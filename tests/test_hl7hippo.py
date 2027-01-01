"""Comprehensive Python unit & integration tests for hl7hippo."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import duckdb
import polars as pl
import pyarrow as pa
import pytest

import hl7hippo

SAMPLE_ADT = (
    "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r"
    "EVN|A01|20260115143022\r"
    "PID|1||MRN12345^^^METRO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR||19840719|F|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||(617)555-0100\r"
    "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654\r"
    "AL1|1|DA|7980^Penicillin^RXNORM|SV|Rash\r"
    "DG1|1|I10|I10^Essential hypertension^I10||20260115143022|A\r"
    "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r"
    "OBX|2|ST|NOTE^Clinical Note^L||Patient reports \\F\\mild\\F\\ pain \\.br\\Line 2 \\T\\ more\r"
)

SAMPLE_ORM = (
    "MSH|^~\\&|EHR|HOSP|RIS|RAD|20260401093000||ORM^O01|ORM42|P|2.5.1\r"
    "PID|1||MRN42^^^HOSP^MR||PATEL^PRIYA||19890211|F\r"
    "PV1|1|O|OPD^1^A|||||||||||||||V42\r"
    "ORC|NW|PL42|FL42||SC||||20260401093000\r"
    "OBR|1|PL42|FL42|70553^MRI Brain^CPT4|||20260401093000\r"
)

SAMPLE_SIU = (
    "MSH|^~\\&|SCHED|HOSP|RIS|RAD|20260501100000||SIU^S12|SIU77|P|2.5.1\r"
    "SCH|APT77||||||^MRI Brain Appointment||||^^^20260501100000^20260501103000||||||||||||||BOOKED\r"
    "PID|1||MRN77^^^HOSP^MR||GARCIA^MARIA||19910704|F\r"
)

SAMPLE_MDM = (
    "MSH|^~\\&|TRANS|HOSP|EHR|HOSP|20260601154500||MDM^T02|MDM88|P|2.5.1\r"
    "PID|1||MRN88^^^HOSP^MR||CHEN^WEI||19750322|M\r"
    "PV1|1|I|MED^301^1|||||||||||||||V88\r"
    "TXA|1|DS^Discharge Summary^L|TX|20260601154500||||||||DOC88\r"
    "OBX|1|TX|18842-5^Discharge summary^LN||Discharged in stable condition.||||||F\r"
)


def test_parse_and_query_paths():
    msg = hl7hippo.parse(SAMPLE_ADT)
    assert msg.segment_count == 8
    assert msg.message_type == "ADT"
    assert msg.trigger_event == "A01"
    assert msg.control_id == "MSG00001"
    assert msg.version == "2.5.1"
    assert msg["MSH.1"] == "|"
    assert msg["MSH.2"] == "^~\\&"
    assert msg["PID.3(0).1"] == "MRN12345"
    assert msg["PID.3(1).1"] == "SSN999"
    assert msg["PID.5.1"] == "DOE"
    assert msg["PID.5.2"] == "JANE"
    assert msg["PV1.19"] == "V987654"
    assert msg["OBX[0].5"] == "168"
    assert msg["OBX[1].5"] == "Patient reports |mild| pain \nLine 2 & more"
    assert msg.get("ZZZ.1") is None
    assert hl7hippo.simd_backend() in {
        "aarch64-neon-64B",
        "x86_64-avx512bw-64B",
        "x86_64-avx2-64B",
        "x86_64-sse2-64B",
        "scalar-64B",
    }


def test_header_router_and_mllp():
    hdr = hl7hippo.parse_header(SAMPLE_ADT)
    assert hdr.message_type == "ADT"
    assert hdr.trigger_event == "A01"
    assert hdr.control_id == "MSG00001"

    router = hl7hippo.HeaderRouter(default_destination="default")
    router.add_rule("adt-ingest", message_type="ADT", sending_app="HIS_APP")
    router.add_rule("orders", message_type="ORM")
    assert router.route(SAMPLE_ADT) == "adt-ingest"
    assert router.route(SAMPLE_ORM) == "orders"
    assert router.route(SAMPLE_SIU) == "default"

    framed = hl7hippo.mllp_frame(SAMPLE_ADT) + hl7hippo.mllp_frame(SAMPLE_ORM)
    dec = hl7hippo.MllpDecoder()
    out = []
    for i in range(0, len(framed), 19):
        out.extend(dec.feed(framed[i : i + 19]))
    assert len(out) == 2
    assert hl7hippo.parse(out[0]).control_id == "MSG00001"
    assert hl7hippo.parse(out[1]).control_id == "ORM42"


def test_fhir_r4_r5_bidirectional_and_validation():
    for sample, expected_rt in [
        (SAMPLE_ADT, "AllergyIntolerance"),
        (SAMPLE_ORM, "ServiceRequest"),
        (SAMPLE_SIU, "Appointment"),
        (SAMPLE_MDM, "DocumentReference"),
    ]:
        for ver in ("R4", "R5"):
            fhir_json = hl7hippo.to_fhir_json(sample, version=ver)
            report = hl7hippo.validate_fhir(fhir_json, version=ver)
            assert report["valid"], f"FHIR {ver} issues: {report['issues']}"
            parsed = json.loads(fhir_json)
            types = {e["resource"]["resourceType"] for e in parsed["entry"]}
            assert "Patient" in types
            assert expected_rt in types

            # Reverse FHIR -> HL7 v2
            v2_back = hl7hippo.fhir_to_hl7(fhir_json)
            m_back = hl7hippo.parse(v2_back)
            m_orig = hl7hippo.parse(sample)
            assert m_back["PID.5.1"] == m_orig["PID.5.1"]
            assert m_back["PID.7"] == m_orig["PID.7"]

    # Validator catches invalid FHIR
    bad = hl7hippo.validate_fhir('{"resourceType":"Observation","status":"invalid"}', version="R4")
    assert not bad["valid"]
    assert len(bad["issues"]) >= 2


def test_arrow_polars_duckdb_parquet_zero_copy():
    payload = "\n".join([SAMPLE_ADT, SAMPLE_ORM, SAMPLE_SIU, SAMPLE_MDM]).encode("utf-8")
    batch = hl7hippo.extract_arrow(
        payload,
        paths=["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "OBX[0].5"],
        columns=["msg_type", "control_id", "mrn", "last_name", "obx_val"],
    )
    assert batch.num_rows == 4
    assert batch.num_columns == 5

    # Zero-copy PyArrow via __arrow_c_array__ & __arrow_c_stream__
    pa_batch = pa.record_batch(batch)
    assert pa_batch.num_rows == 4
    assert pa_batch.column("last_name").to_pylist() == ["DOE", "PATEL", "GARCIA", "CHEN"]
    pa_tbl = pa.table(batch)
    assert pa_tbl.shape == (4, 5)

    # Zero-copy Polars DataFrame via __arrow_c_stream__
    df = pl.DataFrame(batch)
    assert df.shape == (4, 5)
    assert df["msg_type"].to_list() == ["ADT", "ORM", "SIU", "MDM"]

    # DuckDB SQL over the Arrow table
    tbl = pa.Table.from_batches([pa_batch])
    res = duckdb.sql("SELECT control_id, last_name FROM tbl WHERE msg_type = 'ADT'").fetchall()
    assert res == [("MSG00001", "DOE")]

    # Direct file -> mmap -> Parquet
    with tempfile.TemporaryDirectory() as td:
        hl7_file = Path(td) / "in.hl7"
        pq_file = Path(td) / "out.parquet"
        hl7_file.write_bytes(payload)
        n = hl7hippo.file_to_parquet(
            str(hl7_file),
            str(pq_file),
            paths=["MSH.10", "PID.5.1"],
            columns=["control_id", "last_name"],
        )
        assert n == 4
        df_pq = pl.read_parquet(pq_file)
        assert df_pq["control_id"].to_list() == ["MSG00001", "ORM42", "SIU77", "MDM88"]


def test_ack_and_phi_redaction():
    msg = hl7hippo.parse(SAMPLE_ADT)
    ack = hl7hippo.parse(msg.ack("AA", "Processed cleanly"))
    assert ack["MSH.9.1"] == "ACK"
    assert ack["MSA.1"] == "AA"
    assert ack["MSA.2"] == "MSG00001"
    assert ack["MSA.3"] == "Processed cleanly"

    redacted = hl7hippo.parse(msg.redact([("PID", 5), ("PID", 7)], replacement="***"))
    assert redacted["PID.5"] == "***"
    assert redacted["PID.7"] == "***"
    assert redacted["OBX[0].5"] == "168"


def test_reusable_parser_and_zero_copy_bytes():
    raw_bytes = SAMPLE_ADT.encode("utf-8")
    p = hl7hippo.Parser()
    msg = p.parse(raw_bytes)
    assert msg.segment_count == 8
    assert msg["PID.5.1"] == "DOE"
    assert msg.raw_bytes() == raw_bytes.rstrip(b"\r")
    assert p.count_segments(raw_bytes) == 8
    vals = p.extract(raw_bytes, ["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "PV1.19", "OBX[0].5"])
    assert vals == ["ADT", "MSG00001", "MRN12345", "DOE", "V987654", "168"]
    fhir = p.to_fhir_json(raw_bytes, "R4")
    assert hl7hippo.validate_fhir(fhir, "R4")["valid"]
