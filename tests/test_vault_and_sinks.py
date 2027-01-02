"""Tests for Post-Quantum Vault Tokenization and Multi-Format Lakehouse/Database Sinks."""

import json
from pathlib import Path

import duckdb
import pyarrow.parquet as pq
import pytest

import hl7hippo

MSG_1 = (
    b"MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260415103000||ORU^R01|123|P|2.5.1\r"
    b"PID|1||847291^^^HOSP^MR||SMITH^JOHN||19850412|M|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||407-555-1234|||||ACCT100|123-45-6789\r"
    b"PV1|1|O|RAD^01||||1234^JONES^ALICE||||||||||||V9001\r"
    b"OBR|1|ORD1|ACC1|CT^CT HEAD\r"
    b"OBX|1|NM|RVU||1.5\r"
    b"NTE|1|L|Call John Smith at 407-555-1234\r"
)

MSG_2 = (
    b"MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260416110000||ORU^R01|124|P|2.5.1\r"
    b"PID|1||382901^^^HOSP^MR||DOE^JANE||19740321|F|||99 OAK RD^^DENVER^CO^80202^USA||303-555-9999|||||ACCT200|987-65-4321\r"
    b"PV1|1|O|RAD^02||||5678^ADAMS^BOB||||||||||||V9002\r"
    b"OBR|1|ORD2|ACC2|MRI^BRAIN MRI\r"
    b"OBX|1|NM|RVU||2.2\r"
)

MSG_3 = (
    b"MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260417090000||ORU^R01|125|P|2.5.1\r"
    b"PID|1||847291^^^HOSP^MR||SMITH^JOHN||19850412|M|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||407-555-1234|||||ACCT300|123-45-6789\r"
    b"PV1|1|O|RAD^03||||1234^JONES^ALICE||||||||||||V9003\r"
    b"OBR|1|ORD3|ACC3|XR^CHEST XR\r"
    b"OBX|1|NM|RVU||0.4\r"
)


def test_pq_vault_tokenize_detokenize_and_tenant_isolation():
    vault = hl7hippo.TokenVault()
    kek = json.loads(vault.kek_public_key_json())
    vk = json.loads(vault.audit_verifying_key_json())
    assert "ML-KEM-1024" in kek["algorithm"]
    assert "X25519" in kek["algorithm"]
    assert "ML-DSA-65" in vk["algorithm"]
    assert "Ed25519" in vk["algorithm"]

    tok_bytes, info = hl7hippo.tokenize(MSG_1, vault, tenant_id="rad_east")
    tok_text = tok_bytes.decode("utf-8")

    # Zero raw PHI in tokenized wire output
    for phi in ("SMITH", "JOHN", "847291", "123-45-6789", "407-555-1234", "123 MAIN ST", "ACCT100", "V9001"):
        assert phi not in tok_text
    # Clinical fields & Safe Harbor generalizations preserved
    assert "CT^CT HEAD" in tok_text
    assert "|1.5" in tok_text
    assert "|1985|" in tok_text
    assert "^^^^021" in tok_text

    pat_tok_1 = info["entity_tokens"]["patient_token"]
    assert pat_tok_1.startswith("pat_")

    # Same patient in study 125 gets the EXACT same stable patient_token
    _, info3 = hl7hippo.tokenize(MSG_3, vault, tenant_id="rad_east")
    assert info3["entity_tokens"]["patient_token"] == pat_tok_1

    # Different tenant gets a completely distinct token & cannot detokenize tenant A's message
    _, info_west = hl7hippo.tokenize(MSG_1, vault, tenant_id="rad_west")
    assert info_west["entity_tokens"]["patient_token"] != pat_tok_1

    with pytest.raises(ValueError):
        hl7hippo.detokenize(tok_bytes, vault, tenant_id="rad_west", actor="eve", purpose="bad")

    # Authorized detokenize restores PHI and produces a PQ-signed receipt
    restored, receipt = hl7hippo.detokenize(
        tok_bytes,
        vault,
        tenant_id="rad_east",
        actor="dr.jane@rad-east.org",
        purpose="critical_result_callback",
    )
    restored_text = restored.decode("utf-8")
    assert "SMITH^JOHN" in restored_text
    assert "847291^^^HOSP^MR" in restored_text
    assert "19850412" in restored_text
    assert "123-45-6789" in restored_text
    assert "ACCT100" in restored_text
    assert "V9001" in restored_text
    assert vault.verify_receipt(receipt) is True

    # Tampered receipt fails ML-DSA-65 + Ed25519 verification
    tampered = dict(receipt)
    tampered["actor"] = "mallory@evil.org"
    assert vault.verify_receipt(tampered) is False


def test_split_sink_to_json_ndjson_parquet_delta_iceberg_and_postgres_ddl(tmp_path: Path):
    vault = hl7hippo.TokenVault()
    analytical, vault_batch, audit = hl7hippo.extract_tokenized(
        [MSG_1, MSG_2, MSG_3],
        vault,
        tenant_id="rad_east",
        paths=["MSH.10", "OBR.4.1", "OBX[0].5"],
        columns=["study_id", "modality", "rvu"],
    )

    assert analytical.num_rows == 3
    assert vault_batch.num_rows >= 4
    assert audit["messages_processed"] == 3

    # Verify longitudinal patient_token join key (study 123 & 125 share John Smith's token)
    py_analytical = analytical.to_pydict()
    assert py_analytical["patient_token"][0] == py_analytical["patient_token"][2]
    assert py_analytical["patient_token"][0] != py_analytical["patient_token"][1]
    assert py_analytical["modality"] == ["CT", "MRI", "XR"]
    assert py_analytical["rvu"] == ["1.5", "2.2", "0.4"]

    # 1. JSON & NDJSON sinks
    json_path = tmp_path / "studies.json"
    ndjson_path = tmp_path / "studies.ndjson"
    analytical.to_json(str(json_path))
    analytical.to_ndjson(str(ndjson_path))
    parsed_json = json.loads(json_path.read_text())
    assert len(parsed_json) == 3
    assert parsed_json[0]["modality"] == "CT"
    assert len(ndjson_path.read_text().splitlines()) == 3

    # 2. Parquet sink (analytical + encrypted vault replica)
    pq_path = tmp_path / "studies.parquet"
    vault_pq = tmp_path / "vault.parquet"
    analytical.to_parquet(str(pq_path))
    vault_batch.to_parquet(str(vault_pq))
    assert pq.read_table(pq_path).num_rows == 3
    assert pq.read_table(vault_pq).num_rows == vault_batch.num_rows

    # 3. Delta Lake sink (create + append) — verify transaction log & Parquet readability
    delta_dir = tmp_path / "silver_studies_delta"
    c0 = analytical.to_delta(str(delta_dir), mode="overwrite")
    assert c0["version"] == 0
    assert (delta_dir / "_delta_log" / "00000000000000000000.json").exists()
    c1 = analytical.to_delta(str(delta_dir), mode="append")
    assert c1["version"] == 1
    assert (delta_dir / "_delta_log" / "00000000000000000001.json").exists()

    # Read Parquet data files via DuckDB to confirm valid Zstd Parquet + schema
    con = duckdb.connect()
    rows = con.execute(f"SELECT study_id, modality, rvu FROM read_parquet('{delta_dir}/*.parquet')").fetchall()
    assert len(rows) == 6

    # 4. Apache Iceberg v2 sink (create + append) — verify v2 metadata, Avro OCF manifests & field_ids
    ice_dir = tmp_path / "silver_studies_iceberg"
    ic0 = analytical.to_iceberg(str(ice_dir), mode="overwrite")
    assert ic0["metadata_version"] == 1
    ic1 = analytical.to_iceberg(str(ice_dir), mode="append")
    assert ic1["metadata_version"] == 2
    meta = json.loads((ice_dir / "metadata" / "v2.metadata.json").read_text())
    assert meta["format-version"] == 2
    assert len(meta["snapshots"]) == 2
    assert meta["schemas"][0]["fields"][0]["id"] == 1
    # Verify manifest Avro OCF magic header ("Obj\x01")
    manifest_list_path = Path(meta["snapshots"][-1]["manifest-list"])
    assert manifest_list_path.read_bytes()[:4] == b"Obj\x01"

    # 5. PostgreSQL DDL & governed re-identification view DDL
    tbl_ddl = analytical.postgres_ddl("silver.studies")
    assert 'CREATE TABLE IF NOT EXISTS "silver"."studies"' in tbl_ddl
    vault_ddl = hl7hippo.TokenVault.postgres_ddl("vault")
    assert "ENABLE ROW LEVEL SECURITY" in vault_ddl
    assert "ml_dsa_65_sig_hex" in vault_ddl
    view_ddl = hl7hippo.TokenVault.governed_view_ddl(
        "restricted", "identifiable_studies", "silver", "studies", "vault", "patient_token"
    )
    assert 'CREATE OR REPLACE VIEW "restricted"."identifiable_studies"' in view_ddl
    assert 'v.token_id = a."patient_token"' in view_ddl
