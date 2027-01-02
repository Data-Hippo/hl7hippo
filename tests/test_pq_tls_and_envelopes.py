"""Tests for Post-Quantum End-to-End Envelopes, ReplayWindow, and PQ-TLS 1.3 config bindings."""

import json
import pytest
import hl7hippo

SAMPLE_HL7 = (
    b"MSH|^~\\&|RIS|HOSP|EHR|HOSP|20270102103000||ORU^R01|MSG9001|P|2.5.1\r"
    b"PID|1||847291^^^HOSP^MR||SMITH^JOHN^A||19850412|M|||123 MAIN ST^^BOSTON^MA^02115\r"
    b"OBX|1|NM|RVU||1.5|RVU|||N|||F\r"
)


def test_pq_endpoint_envelope_encrypt_then_sign_and_replay_window():
    sender = hl7hippo.PqEndpoint()
    recipient = hl7hippo.PqEndpoint()
    intruder = hl7hippo.PqEndpoint()

    recip_pk = recipient.kem_public_key_json()
    sender_vk = sender.verifying_key_json()
    assert "ML-KEM-1024" in recip_pk
    assert "ML-DSA-65" in sender_vk

    env_json = sender.seal(
        tenant_id="tenant_hospital_a",
        sender_id="ris-gateway-1",
        recipient_id="vault-ingestor-1",
        seq_no=1,
        recipient_kem_public_key_json=recip_pk,
        payload=SAMPLE_HL7,
        content_type="application/hl7-v2",
        timestamp_epoch_ms=1767225600000,
    )
    assert "SMITH" not in env_json
    assert "847291" not in env_json
    parsed = json.loads(env_json)
    assert "ML-KEM-1024" in parsed["algorithm"]
    assert "ML-DSA-65" in parsed["algorithm"]

    window = hl7hippo.ReplayWindow()
    plaintext = recipient.open(
        env_json,
        expected_tenant_id="tenant_hospital_a",
        expected_sender_id="ris-gateway-1",
        expected_recipient_id="vault-ingestor-1",
        sender_verifying_key_json=sender_vk,
        replay_window=window,
    )
    assert plaintext == SAMPLE_HL7
    assert window.highest_seq == 1

    # Replay MUST fail closed
    with pytest.raises(ValueError, match="replay"):
        recipient.open(
            env_json,
            expected_tenant_id="tenant_hospital_a",
            expected_sender_id="ris-gateway-1",
            expected_recipient_id="vault-ingestor-1",
            sender_verifying_key_json=sender_vk,
            replay_window=window,
        )

    # Reflection attack (swapped sender/recipient) MUST fail closed
    with pytest.raises(ValueError, match="mismatch"):
        recipient.open(
            env_json,
            expected_tenant_id="tenant_hospital_a",
            expected_sender_id="vault-ingestor-1",
            expected_recipient_id="ris-gateway-1",
            sender_verifying_key_json=sender_vk,
        )

    # Intruder decryption MUST fail closed
    with pytest.raises(ValueError):
        intruder.open(
            env_json,
            expected_tenant_id="tenant_hospital_a",
            expected_sender_id="ris-gateway-1",
            expected_recipient_id="vault-ingestor-1",
            sender_verifying_key_json=sender_vk,
        )

    # Tampered ciphertext fails ML-DSA-65 + Ed25519 signature verification
    tampered = dict(parsed)
    tampered["ciphertext_hex"] = "ff" + tampered["ciphertext_hex"][2:]
    with pytest.raises(ValueError, match="signature"):
        recipient.open(
            json.dumps(tampered),
            expected_tenant_id="tenant_hospital_a",
            expected_sender_id="ris-gateway-1",
            expected_recipient_id="vault-ingestor-1",
            sender_verifying_key_json=sender_vk,
        )


def test_replay_window_bounds():
    w = hl7hippo.ReplayWindow()
    with pytest.raises(ValueError):
        w.check_and_record(0)
    w.check_and_record(10)
    assert w.highest_seq == 10
    w.check_and_record(5)
    with pytest.raises(ValueError):
        w.check_and_record(5)
    w.check_and_record(100)
    assert w.highest_seq == 100
    with pytest.raises(ValueError):
        w.check_and_record(10)  # outside 64-message sliding window


def test_pq_tls_config_validation():
    # Invalid security profile rejected
    with pytest.raises(ValueError, match="unsupported security profile"):
        hl7hippo.PqTlsClientConfig(b"not-a-cert", profile="tls12_legacy")

    # Invalid PEM rejected cleanly
    with pytest.raises(ValueError):
        hl7hippo.PqTlsClientConfig(b"not-a-cert", profile="cnsa2_strict")
