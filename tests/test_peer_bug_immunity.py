"""Executable Peer Bug Immunity Test Suite for `hl7hippo` (Python bindings).

Verifies `hl7hippo` cleanly handles every empirically reproduced crash, panic,
DoS, silent data corruption, and spec violation across all 10 audited peer HL7
v2 libraries (Rust, Python, Go, Node.js, Java), plus all 8 `hl7hippo` hardening
items.
"""

from __future__ import annotations

import json
import pytest

import hl7hippo


def test_parse_header_and_parse_windows1252_legacy_bytes():
    """Windows-1252 / Latin-1 bytes decode cleanly in BOTH `parse()` and `parse_header()`."""
    win1252 = (
        b"MSH|^~\\&|H\xd4PITAL|FAC|R\xc9CV|RFAC|20250101||ADT^A01^ADT_A01|1|P|2.5\r"
        b"PID|1||123||O\x92CONNOR^JOS\xe9\r"
        b"OBX|1|ST|NOTE||Cost 100\x80 and \x93OK\x94\r"
    )
    msg = hl7hippo.parse(win1252)
    assert msg.get("MSH.3") == "HÔPITAL"
    assert msg.get("MSH.5") == "RÉCV"
    assert msg.get("PID.5.1") == "O’CONNOR"
    assert msg.get("PID.5.2") == "JOSé"
    assert msg.get("OBX.5") == "Cost 100€ and “OK”"

    hdr = hl7hippo.parse_header(win1252)
    assert hdr.sending_app == "HÔPITAL"
    assert hdr.receiving_app == "RÉCV"
    assert hdr.message_type == "ADT"
    assert hdr.trigger_event == "A01"

    # Strict mode rejects non-UTF-8 cleanly with ValueError
    with pytest.raises(ValueError, match="UTF-8"):
        hl7hippo.parse(win1252, strict=True)


def test_mshx_segment_no_prefix_collision():
    """4-char `MSHX` must not collide with `MSH` or gain a spurious `|` field 1."""
    raw = (
        "MSH|^~\\&|A|B|C|D|20240101||ADT^A01|1|P|2.5.1\r"
        "MSHX|foo|bar\r"
        "PID|1||123||Doe^John\r"
    )
    msg = hl7hippo.parse(raw)
    assert msg.segment_ids() == ["MSH", "MSHX", "PID"]
    assert msg.segment_fields("MSHX") == ["foo", "bar"]
    assert len(msg.segments("MSH")) == 1
    assert len(msg.segments("MSHX")) == 1
    assert msg.segments("MSHX") == [["foo", "bar"]]
    assert msg.get("MSHX.1") == "foo"
    assert msg.get("MSHX-1") == "foo"
    assert msg.get("MSHX.2") == "bar"
    assert msg.get("MSH.1") == "|"
    assert msg.get("PID.5.1") == "Doe"

    parsed_json = json.loads(msg.to_json())
    mshx_json = [s for s in parsed_json["segments"] if s["id"] == "MSHX"][0]
    assert mshx_json["fields"] == ["foo", "bar"]

    # split_messages must not split a message at MSHX|
    assert len(hl7hippo.split_messages(raw)) == 1


def test_escape_no_desync_sp_dos_cap_and_hex_win1252():
    r"""Odd literal backslashes never desync escapes; `\.sp5000000\` capped; `\XE9\` Win-1252."""
    msg = hl7hippo.parse(
        "MSH|^~\\&|A|B|C|D|2026||ORU^R01|1|P|2.5\r"
        "OBX|1|ST|P1||C:\\Users\\Alice\\file.txt \\E\\F\\\r"
        "OBX|2|ST|P2||5\\10 and \\F\\ pipe\r"
        "OBX|3|ST|P3||a\\b^c\\F\\d\r"
        "OBX|4|ST|P4||\\.sp5000000\\\r"
        "OBX|5|ST|P5||caf\\XE9\\ caf\\XC3A9\\ \\X0D0A\\ \\.brXYZ\\ \\Z123\\ \\L\\\r"
        "OBX|6|ST|P6||a\\F\\b\\S\\c\\R\\d\\T\\e\\E\\f\r"
    )
    assert msg.get("OBX[0].5") == "C:\\Users\\Alice\\file.txt \\F\\"
    assert msg.get("OBX[1].5") == "5\\10 and | pipe"
    assert msg.get("OBX[2].5") == "a\\b^c|d"
    assert msg.get("OBX[2].5.2") == "c|d"

    # DoS protection: 12-byte \.sp5000000\ capped at 64 newlines (not 5,000,000!)
    sp_val = msg.get("OBX[3].5")
    assert sp_val is not None
    assert len(sp_val) == 64
    assert sp_val == "\n" * 64

    # Hex Windows-1252 + UTF-8 + unknown escapes + \L\ without truncation char preserved verbatim
    assert msg.get("OBX[4].5") == "café café \r\n \\.brXYZ\\ \\Z123\\ \\L\\"

    # Unescape-after-split: \S\ does not create a fake 2nd component
    assert msg.get("OBX[5].5") == "a|b^c~d&e\\f"
    assert msg.get("OBX[5].5.1") == "a|b^c~d&e\\f"
    assert msg.get("OBX[5].5.2") is None


def test_crlf_bare_lf_mixed_z_segments_and_trailing_spaces():
    """CRLF, bare LF, mixed endings, Z-segments, fieldless NTE, and trailing clinical spaces."""
    crlf_z = (
        "MSH|^~\\&|APP|FAC|RAPP|RFAC|20250101||ADT^A01^ADT_A01|1|P|2.5\r\n"
        "\r\n"
        "PID|1|   |12345||DOE^JOHN\r\n"
        "NTE\r"
        "PV1|1|I|WARD^101\n"
        "ZPD|1|CUSTOM^DATA|EXTRA\r\n"
        "Z01|2|ALPHANUM\r\n"
    )
    msg = hl7hippo.parse(crlf_z)
    assert msg.segment_ids() == ["MSH", "PID", "NTE", "PV1", "ZPD", "Z01"]
    assert msg.get("PID.2") == "   "
    assert msg.get("PID.5.1") == "DOE"
    assert msg.get("PV1.3.1") == "WARD"
    assert msg.get("ZPD.2.2") == "DATA"
    assert msg.get("Z01.2") == "ALPHANUM"

    # Trailing clinical spaces preserved identically across parse() and split_messages()
    sp_msg = "MSH|^~\\&|S|F|R|RF|2026||ORU^R01|1|P|2.5\rOBX|1|ST|NOTE||Trailing space   \r"
    assert hl7hippo.parse(sp_msg).get("OBX.5") == "Trailing space   "
    chunks = hl7hippo.split_messages(sp_msg)
    assert len(chunks) == 1
    assert hl7hippo.parse(chunks[0]).get("OBX.5") == "Trailing space   "


def test_v27_truncation_bom_mllp_and_custom_delimiters():
    """v2.7 `#`, UTF-8 BOM, MLLP framing, concatenated MLLP, and custom regex-meta delimiters."""
    v27 = (
        "\ufeff"
        "MSH|^~\\&#|SEND_APP|SEND_FAC|RECV_APP|RECV_FAC|20260101||ORU^R01|CTRL27|P|2.7\r"
        "OBX|1|ST|NOTE||TRUNC\\L\\CHAR\r"
    )
    msg = hl7hippo.parse(v27)
    assert msg.get("MSH.2") == "^~\\&#"
    assert msg.get("MSH.3") == "SEND_APP"
    assert msg.get("MSH.10") == "CTRL27"
    assert msg.get("MSH.12") == "2.7"
    assert msg.get("OBX.5") == "TRUNC#CHAR"

    # Short v2.7 MSH (< 12 fields)
    short_v27 = hl7hippo.parse("MSH|^~\\&#|APP|FAC\rPID|1||123\r")
    assert short_v27.get("MSH.2") == "^~\\&#"
    assert short_v27.get("PID.3") == "123"

    # Concatenated MLLP frames split cleanly (no merging)
    mllp_two = (
        b"\x0bMSH|^~\\&|S1|F1|R1|RF1|2026||ADT^A01|MSG1|P|2.5\rPID|1||P1\x1c\r"
        b"\x0bMSH|^~\\&|S2|F2|R2|RF2|2026||ADT^A08|MSG2|P|2.5\rPID|1||P2\x1c\r"
    )
    frames = hl7hippo.split_messages(mllp_two)
    assert len(frames) == 2
    assert [hl7hippo.parse(f).control_id for f in frames] == ["MSG1", "MSG2"]

    # Custom regex-metacharacter delimiters & custom escape char
    custom = "MSH.$?*([.APP.FAC.RAPP.RFAC.2026..ADT$A01.C1.P.2.5\rPID.1..123..Smith*F*Jr$Literal\\F\\Raw\r"
    cm = hl7hippo.parse(custom, strict=True)
    assert cm.get("MSH.10") == "C1"
    assert cm.get("PID.5.1") == "Smith.Jr"
    assert cm.get("PID.5.2") == "Literal\\F\\Raw"


def test_strict_and_lenient_delimiter_rejection_and_hostile_inputs():
    """Rejects non-ASCII, NUL, control delimiters always; rejects duplicate/alnum in strict=True."""
    for bad in [
        "MSH|^é~&|SEND\rPID|1||éfoo\r",
        "MSH|€^~\\&|SEND\rPID|1||€foo\r",
        "MSH§^~\\&§APP§FAC\rPID§1§§123\r",
        b"MSH\x00^~\\&\x00APP\rPID\x001\r",
        b"MSH\x01^~\\&\x01APP\rPID\x011\r",
        "",
        "MSH",
        "MSH|",
        "MSH|^~",
        "PID|1||123\r",
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><ADT_A01/>',
    ]:
        with pytest.raises(ValueError):
            hl7hippo.parse(bad)
        with pytest.raises(ValueError):
            hl7hippo.parse(bad, strict=True)

    for strict_bad in [
        "MSH|^^^^|APP|FAC|RAPP|RFAC|20250101||ADT^A01|1|P|2.5\rPID|1||123\r",
        "MSH|1234|APP|FAC\rPID|1||123\r",
        "MSH|^~\\&A|APP|FAC\rPID|1||123\r",
        "MSH|^~\\&^|APP|FAC\rPID|1||123\r",
    ]:
        with pytest.raises(ValueError):
            hl7hippo.parse(strict_bad, strict=True)

    # Path / prototype / dirty-date / query overflow resilience
    msg = hl7hippo.parse(
        "MSH|^~\\&|A|B|C|D|202501011200-0330||constructor^toString|1|P|2.9\r"
        "PID|1||123||DOE^JOHN||20250230\r"
        "__proto__|1|safe\r"
    )
    assert msg.message_type == "constructor"
    assert msg.trigger_event == "toString"
    assert msg.get("MSH.7") == "202501011200-0330"
    assert msg.get("PID.7") == "20250230"
    assert msg.get("PID.99999999999999999999999999") is None
    assert msg.get("PID.abc") is None
    assert msg.get("PID.") is None
    assert msg.get("PID.1][0") is None
    assert msg.get("PID.0") == "PID"
    assert msg.get("__proto__.2") == "safe"
