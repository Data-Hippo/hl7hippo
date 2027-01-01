//! Executable Peer Bug Immunity Suite for `hl7hippo-core`.
//!
//! Verifies immunity against every crash, panic, security/DoS vulnerability,
//! silent data corruption, and spec bug found across 10 peer HL7 v2 libraries
//! (Rust: `hl7-parser`, `hl7kit`, `hl7v2-rs`; Python: `python-hl7`, `hl7apy`,
//! `hl7parser`, `hl7conv2`; Go: `esequiel378/hl7`; Node.js: `redox-hl7-v2`;
//! Java: `HAPI HL7v2`), plus all 8 `hl7hippo` hardening items.

use hl7hippo_core::escape::MAX_SP_REPEAT;
use hl7hippo_core::{
    AckCode, Delimiters, FieldPath, MessageBuilder, ParseError, ParseMode, Parser, escape_hl7,
    generate_ack, parse_header, split_messages, unescape_hl7,
};

#[test]
fn rejects_multibyte_utf8_and_control_delimiters_never_panics() {
    let mut lenient = Parser::with_mode(ParseMode::Lenient);
    let mut strict = Parser::with_mode(ParseMode::Strict);

    // Multi-byte UTF-8 continuation byte in MSH-2 (`MSH|^é~&|...` and `MSH|€^~\&|...`)
    let utf8_msh2 = "MSH|^é~&|SEND\rPID|1||éfoo\r".as_bytes();
    assert_eq!(lenient.parse(utf8_msh2).unwrap_err(), ParseError::InvalidDelimiters);
    assert_eq!(strict.parse(utf8_msh2).unwrap_err(), ParseError::InvalidDelimiters);
    assert_eq!(parse_header(utf8_msh2).unwrap_err(), ParseError::InvalidDelimiters);

    let euro_msh2 = "MSH|€^~\\&|SEND\rPID|1||€foo\r".as_bytes();
    assert_eq!(lenient.parse(euro_msh2).unwrap_err(), ParseError::InvalidDelimiters);
    assert_eq!(strict.parse(euro_msh2).unwrap_err(), ParseError::InvalidDelimiters);

    // Multi-byte UTF-8 MSH-1 (`MSH§^~\&§...`) would split '§' (0xC2 0xA7)
    let section_msh1 = "MSH§^~\\&§APP§FAC§RAPP§RFAC§20250101§§ADT^A01§1§P§2.5\rPID§1§§123\r".as_bytes();
    assert_eq!(lenient.parse(section_msh1).unwrap_err(), ParseError::InvalidDelimiters);
    assert_eq!(strict.parse(section_msh1).unwrap_err(), ParseError::InvalidDelimiters);

    // NUL, C0 control, and whitespace delimiters rejected in BOTH Lenient and Strict
    for bad in [
        b"MSH\x00^~\\&\x00SEND\rPID\x001\r".as_slice(),
        b"MSH\x01^~\\&\x01SEND\rPID\x011\r".as_slice(),
        b"MSH ^~\\& SEND\rPID 1\r".as_slice(),
        b"MSH|^~\\&\x00|SEND\rPID|1\r".as_slice(),
        b"MSH|^~\\& |SEND\rPID|1\r".as_slice(),
    ] {
        assert_eq!(lenient.parse(bad).unwrap_err(), ParseError::InvalidDelimiters);
        assert_eq!(strict.parse(bad).unwrap_err(), ParseError::InvalidDelimiters);
    }

    // Defense-in-depth: even if `Delimiters` is constructed manually with non-ASCII escape or NUL field,
    // `unescape_hl7` and `escape_hl7` never panic or corrupt UTF-8!
    let hostile_esc = Delimiters {
        escape: 0xA9,
        ..Delimiters::STANDARD
    };
    assert_eq!(unescape_hl7("éfoo", &hostile_esc), "éfoo");
    let hostile_euro = Delimiters {
        escape: 0xAC,
        ..Delimiters::STANDARD
    };
    assert_eq!(unescape_hl7("a€b", &hostile_euro), "a€b");

    let nul_field = Delimiters {
        field: 0,
        ..Delimiters::STANDARD
    };
    assert_eq!(escape_hl7("café^bar", &nul_field), "café\\S\\bar");
    assert_eq!(escape_hl7("50€", &nul_field), "50€");
}

#[test]
fn strict_mode_rejects_duplicate_and_alphanumeric_delimiters() {
    let mut strict = Parser::with_mode(ParseMode::Strict);
    for bad in [
        b"MSH|^^^^|APP|FAC\rPID|1||123\r".as_slice(),
        b"MSH|1234|APP|FAC\rPID|1||123\r".as_slice(),
        b"MSH|^~\\&A|APP|FAC\rPID|1||123\r".as_slice(),
        b"MSH|^~\\&^|APP|FAC\rPID|1||123\r".as_slice(),
        b"MSH||~\\&|APP|FAC\rPID|1||123\r".as_slice(),
        b"MSH^bad^SEND\rPID^1^A^B\r".as_slice(),
    ] {
        assert_eq!(
            strict.parse(bad).unwrap_err(),
            ParseError::InvalidDelimiters,
            "strict mode must reject {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn v27_truncation_char_no_field_shift_and_escape_semantics() {
    let v27 = b"MSH|^~\\&#|SEND_APP|SEND_FAC|RECV_APP|RECV_FAC|20260101||ORU^R01|CTRL27|P|2.7\rOBX|1|ST|NOTE||Trunc \\L\\ char\r";
    let mut strict = Parser::with_mode(ParseMode::Strict);
    let msg = strict.parse(v27).unwrap();
    assert_eq!(msg.delimiters().truncation, Some(b'#'));
    assert_eq!(msg.get("MSH.2").as_deref(), Some("^~\\&#"));
    assert_eq!(msg.get("MSH.3").as_deref(), Some("SEND_APP"));
    assert_eq!(msg.get("MSH.9").as_deref(), Some("ORU^R01"));
    assert_eq!(msg.get("MSH.10").as_deref(), Some("CTRL27"));
    assert_eq!(msg.get("MSH.12").as_deref(), Some("2.7"));
    assert_eq!(msg.get("OBX.5").as_deref(), Some("Trunc # char"));

    // ACK preserves trigger event (`ACK^R01`, not `ACK^ORU`) and v2.7 `#`
    let ack_bytes = generate_ack(&msg, AckCode::AA, Some("OK"));
    let ack = strict.parse(&ack_bytes).unwrap();
    assert_eq!(ack.get("MSH.9").as_deref(), Some("ACK^R01"));
    assert_eq!(ack.get("MSH.10").as_deref(), Some("CTRL27-ACK"));
    assert_eq!(ack.get("MSH.2").as_deref(), Some("^~\\&#"));

    // Short MSH (<12 fields) with 5-char MSH-2 (crashes hl7apy with IndexError)
    let short_v27 = b"MSH|^~\\&#|APP|FAC\rPID|1||123\r";
    let sm = strict.parse(short_v27).unwrap();
    assert_eq!(sm.get("MSH.2").as_deref(), Some("^~\\&#"));
    assert_eq!(sm.get("PID.3").as_deref(), Some("123"));

    // Version 2.10 and 2.5.1 with 5-char MSH-2 (rejected by hl7apy lexicographic check / HAPI encode)
    let v210 = b"MSH|^~\\&#|A|B|C|D|2026||ADT^A01|1|P|2.10\rPID|1||123\r";
    assert_eq!(strict.parse(v210).unwrap().version().as_deref(), Some("2.10"));

    // `\L\` preserved verbatim when `delims.truncation == None`
    assert_eq!(unescape_hl7("a\\L\\b", &Delimiters::STANDARD), "a\\L\\b");
}

#[test]
fn escape_no_desync_on_odd_literal_backslash_sp_dos_cap_and_win1252_hex() {
    let d = Delimiters::STANDARD;

    // Odd literal backslashes MUST NOT desync subsequent real escapes!
    assert_eq!(
        unescape_hl7("C:\\Users\\Alice\\file.txt \\E\\F\\", &d),
        "C:\\Users\\Alice\\file.txt \\F\\"
    );
    assert_eq!(
        unescape_hl7("5\\10 and \\F\\ pipe", &d),
        "5\\10 and | pipe"
    );
    assert_eq!(
        unescape_hl7("C:\\temp\\.br\\next", &d),
        "C:\\temp\nnext"
    );
    assert_eq!(unescape_hl7("a\\b^c\\F\\d", &d), "a\\b^c|d");

    // Field-level and component-level consistency for `a\b^c\F\d`
    let mut parser = Parser::new();
    let msg = parser
        .parse(b"MSH|^~\\&|A|B|C|D|2026||ORU^R01|1|P|2.5\rOBX|1|ST|X||a\\b^c\\F\\d\r")
        .unwrap();
    assert_eq!(msg.get("OBX.5").as_deref(), Some("a\\b^c|d"));
    assert_eq!(msg.get("OBX.5.1").as_deref(), Some("a\\b"));
    assert_eq!(msg.get("OBX.5.2").as_deref(), Some("c|d"));

    // Unterminated, unknown, malformed hex/formatting escapes preserved verbatim (zero data loss)
    assert_eq!(unescape_hl7("foo\\bar", &d), "foo\\bar");
    assert_eq!(unescape_hl7("a\\E\\F\\b", &d), "a\\F\\b");
    assert_eq!(unescape_hl7("A\\Z123\\B", &d), "A\\Z123\\B");
    assert_eq!(unescape_hl7("A\\.brXYZ\\B", &d), "A\\.brXYZ\\B");
    assert_eq!(unescape_hl7("\\X0D0\\ \\X0DZZ\\", &d), "\\X0D0\\ \\X0DZZ\\");

    // `\.sp5000000\` DoS cap (prevents python-hl7 416,666x amplification)
    let sp = unescape_hl7("\\.sp5000000\\", &d);
    assert_eq!(sp.len(), MAX_SP_REPEAT);
    assert!(sp.len() <= 1024);
    assert!(sp.bytes().all(|b| b == b'\n'));

    // Hex escapes: UTF-8 (\XC3A9\) AND Windows-1252 (\XE9\, \X92\, \X80\)
    assert_eq!(unescape_hl7("caf\\XC3A9\\", &d), "café");
    assert_eq!(unescape_hl7("caf\\XE9\\", &d), "café");
    assert_eq!(unescape_hl7("O\\X92\\Brien 50\\X80\\", &d), "O’Brien 50€");
    assert_eq!(unescape_hl7("line1\\X0D0A\\line2", &d), "line1\r\nline2");

    // Unescape-after-split: `\S\` does NOT split into fake components (hl7conv2 bug)
    let esc_msg = parser
        .parse(b"MSH|^~\\&|A|B|C|D|2026||ORU^R01|1|P|2.5\rOBX|1|ST|ID||a\\F\\b\\S\\c\\R\\d\\T\\e\\E\\f\r")
        .unwrap();
    assert_eq!(esc_msg.get("OBX.5").as_deref(), Some("a|b^c~d&e\\f"));
    assert_eq!(esc_msg.get("OBX.5.1").as_deref(), Some("a|b^c~d&e\\f"));
    assert_eq!(esc_msg.get("OBX.5.2"), None);

    // Custom escape char (`!`) decodes `!F!` and does NOT corrupt literal `\F\` (redox-hl7-v2 bug)
    let custom_esc = parser
        .parse(b"MSH|^~!&|A|B|C|D|2026||ADT^A01|1|P|2.5\rPID|1||123||Smith!F!Jr^Literal\\F\\Backslash\r")
        .unwrap();
    assert_eq!(custom_esc.get("PID.5.1").as_deref(), Some("Smith|Jr"));
    assert_eq!(
        custom_esc.get("PID.5.2").as_deref(),
        Some("Literal\\F\\Backslash")
    );

    // Roundtrip via MessageBuilder preserves raw bytes with zero double-escaping (hl7v2-rs / hl7apy bug)
    let raw_fmt = b"MSH|^~\\&|S|F|R|RF|2026||ORU^R01|1|P|2.5\rOBX|1|ST|N||\\H\\bold\\N\\ and \\X0D0A\\\r";
    let parsed_fmt = parser.parse(raw_fmt).unwrap();
    let rt = MessageBuilder::from_message(&parsed_fmt).to_hl7_bytes();
    assert_eq!(rt.as_slice(), raw_fmt);
}

#[test]
fn segment_id_mshx_no_3byte_prefix_collision() {
    let raw = b"MSH|^~\\&|A|B|C|D|20240101||ADT^A01|1|P|2.5.1\rMSHX|foo|bar\rPID|1||123||Doe^John\r";
    let mut parser = Parser::new();
    let msg = parser.parse(raw).unwrap();

    // `MSHX` does NOT get a spurious "|" prepended as field 1!
    let mshx = msg.segment("MSHX").unwrap();
    assert_eq!(mshx.id(), "MSHX");
    assert_eq!(mshx.field_count(), 3); // field 0 = "MSHX", field 1 = "foo", field 2 = "bar"
    assert_eq!(mshx.field(1).unwrap().raw_bytes(), b"foo");
    assert_eq!(mshx.field(2).unwrap().raw_bytes(), b"bar");

    // `segments_by_id("MSH")` MUST NOT include `MSHX`, and vice versa
    assert_eq!(msg.segments_by_id("MSH").count(), 1);
    assert_eq!(msg.segments_by_id("MSHX").count(), 1);

    // Path queries `MSHX.1` / `MSHX-1` work accurately and never return MSH fields
    assert_eq!(msg.get("MSHX.1").as_deref(), Some("foo"));
    assert_eq!(msg.get("MSHX-1").as_deref(), Some("foo"));
    assert_eq!(msg.get("MSHX.2").as_deref(), Some("bar"));
    assert_eq!(msg.get("MSH.1").as_deref(), Some("|"));
    assert_eq!(msg.get("PID.5.1").as_deref(), Some("Doe"));

    // JSON output matches exact fields without spurious "|"
    let json = msg.to_json_string();
    assert!(json.contains("{\"id\":\"MSHX\",\"fields\":[\"foo\",\"bar\"]}"));

    // `split_messages` must NOT tear a single message in half at `MSHX|` (go-hl7 bug)
    let chunks = split_messages(raw);
    assert_eq!(chunks.len(), 1);
}

#[test]
fn line_endings_fieldless_z_segments_bom_mllp_and_trailing_clinical_spaces() {
    let mut parser = Parser::new();

    // Trailing clinical spaces preserved in BOTH direct `parse` AND `split_messages`
    let trailing_sp =
        b"MSH|^~\\&|S|F|R|RF|2026||ORU^R01|1|P|2.5\rOBX|1|ST|NOTE||Trailing space   \r";
    assert_eq!(
        parser.parse(trailing_sp).unwrap().get("OBX.5").as_deref(),
        Some("Trailing space   ")
    );
    let split_sp = split_messages(trailing_sp);
    assert_eq!(split_sp.len(), 1);
    assert_eq!(
        parser.parse(split_sp[0]).unwrap().get("OBX.5").as_deref(),
        Some("Trailing space   ")
    );

    // CRLF, bare LF, mixed line endings, double \r\r, fieldless NTE, Z-segments, BOM
    let mut complex = vec![0xEF, 0xBB, 0xBF];
    complex.extend_from_slice(
        concat!(
            "MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5\r\n",
            "\r\r",
            "NTE\r",
            "PID|1|   |123||Madonna\n",
            "ZPD|1|CUSTOM^DATA\r\n",
            "Z01|2|ALPHANUM\r",
        )
        .as_bytes(),
    );
    let msg = parser.parse(&complex).unwrap();
    let ids: Vec<&str> = msg.segments().map(|s| s.id()).collect();
    assert_eq!(ids, vec!["MSH", "NTE", "PID", "ZPD", "Z01"]);
    assert_eq!(msg.get("PID.2").as_deref(), Some("   "));
    assert_eq!(msg.get("PID.5").as_deref(), Some("Madonna"));
    assert_eq!(msg.get("PID.5.1").as_deref(), Some("Madonna"));
    assert_eq!(msg.get("ZPD.2.2").as_deref(), Some("DATA"));
    assert_eq!(msg.get("Z01.2").as_deref(), Some("ALPHANUM"));

    // Concatenated MLLP stream cleanly splits into 2 independent messages (hl7kit / python-hl7 / hl7v2-rs bug)
    let mllp_two = concat!(
        "\x0bMSH|^~\\&|S1|F1|R1|RF1|2026||ADT^A01|M1|P|2.5\rPID|1||P1\x1c\r",
        "\x0bMSH|^~\\&|S2|F2|R2|RF2|2026||ADT^A08|M2|P|2.5\rPID|1||P2\x1c\r",
    )
    .as_bytes();
    let frames = split_messages(mllp_two);
    assert_eq!(frames.len(), 2);
    assert_eq!(parser.parse(frames[0]).unwrap().control_id().as_deref(), Some("M1"));
    assert_eq!(parser.parse(frames[1]).unwrap().control_id().as_deref(), Some("M2"));
}

#[test]
fn query_path_edge_cases_composite_fields_win1252_and_stress() {
    let mut parser = Parser::new();
    let std_msg =
        b"MSH|^~\\&|SEND|FAC|RECV|RFAC|202501011200-0330||ADT^A01|CTRL1|P|2.5\rPID|1||MRN||DOE^JOHN\r";
    let msg = parser.parse(std_msg).unwrap();

    // Composite field queries preserve all components (hl7v2-rs truncates to component 1)
    assert_eq!(msg.get("PID.5").as_deref(), Some("DOE^JOHN"));
    assert_eq!(msg.get("MSH.9").as_deref(), Some("ADT^A01"));
    assert_eq!(msg.get("MSH.7").as_deref(), Some("202501011200-0330"));

    // Path overflow, invalid indices, reversed brackets never panic (hl7-parser todo!(), hl7conv2 PanicException)
    assert!(FieldPath::parse("PID.99999999999999999999999999").is_err());
    assert!(FieldPath::parse("PID.abc").is_err());
    assert!(FieldPath::parse("PID.").is_err());
    assert!(FieldPath::parse("PID.5.0").is_err());
    assert!(FieldPath::parse("PID.1][0").is_err());
    assert_eq!(msg.get("PID.0").as_deref(), Some("PID"));
    assert_eq!(msg.get("PID.99999999999999999999999999"), None);
    assert_eq!(msg.get("PID.abc"), None);

    // Malformed / XML / XXE inputs cleanly return Err without panicking
    for bad in [
        b"".as_slice(),
        b"MSH".as_slice(),
        b"MSH|".as_slice(),
        b"MSH|^~".as_slice(),
        b"PID|1||123\r".as_slice(),
        b"<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><ADT_A01/>".as_slice(),
    ] {
        assert!(parser.parse(bad).is_err());
        assert!(parse_header(bad).is_err());
    }

    // Windows-1252 bytes in both header and body
    let win1252 = b"MSH|^~\\&|H\xd4PITAL|FAC|R\xc9CV|RFAC|20250101||ADT^A01|1|P|2.5\rPID|1||123||O\x92CONNOR^JOS\xe9\rOBX|1|ST|N||100\x80\r";
    let wmsg = parser.parse(win1252).unwrap();
    assert_eq!(wmsg.get("MSH.3").as_deref(), Some("HÔPITAL"));
    assert_eq!(wmsg.get("MSH.5").as_deref(), Some("RÉCV"));
    assert_eq!(wmsg.get("PID.5.1").as_deref(), Some("O’CONNOR"));
    assert_eq!(wmsg.get("PID.5.2").as_deref(), Some("JOSé"));
    assert_eq!(wmsg.get("OBX.5").as_deref(), Some("100€"));
    let whdr = parse_header(win1252).unwrap();
    assert_eq!(hl7hippo_core::decode_bytes(whdr.sending_app).as_ref(), "HÔPITAL");
    assert_eq!(hl7hippo_core::decode_bytes(whdr.receiving_app).as_ref(), "RÉCV");

    // 100k pipes & 100k carets pathological stress
    let mut pipes = b"MSH|^~\\&|A|B\rOBX".to_vec();
    pipes.extend(std::iter::repeat_n(b'|', 100_000));
    let pm = parser.parse(&pipes).unwrap();
    assert_eq!(pm.segment("OBX").unwrap().field_count(), 100_001);

    let mut carets = b"MSH|^~\\&|A|B\rOBX|".to_vec();
    carets.extend(std::iter::repeat_n(b'^', 100_000));
    let cm = parser.parse(&carets).unwrap();
    assert_eq!(cm.segment("OBX").unwrap().field(1).unwrap().raw_bytes().len(), 100_000);
}
