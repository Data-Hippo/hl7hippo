//! `hl7hippo-core`: SIMD-accelerated, zero-allocation HL7 v2.x parser and engine.

#![cfg_attr(feature = "pure-safe", forbid(unsafe_code))]

pub mod batch;
pub mod builder;
pub mod delimiters;
pub mod escape;
pub mod message;
pub mod path;
pub mod safe_harbor;
pub mod simd;
pub mod tape;

#[cfg(kani)]
mod kani_proofs;

pub use batch::{extract_columns, split_messages};
#[cfg(feature = "mmap")]
pub use batch::MmapArchive;
pub use builder::{AckCode, MessageBuilder, SegmentBuilder, generate_ack};
pub use delimiters::{Delimiters, ParseError, ParseMode};
pub use escape::{escape as escape_hl7, unescape as unescape_hl7};
pub use message::{
    Component, Field, Header, Message, OwnedMessage, Repetition, Segment, SubComponent,
    decode_bytes, parse, parse_header,
};
pub use path::FieldPath;
#[cfg(feature = "parallel")]
pub use safe_harbor::batch_redact_safe_harbor;
pub use safe_harbor::{
    HipaaCategory, PhiAction, SafeHarborAudit, SafeHarborConfig, Zip3Result, classify_hipaa_field,
    generalize_hl7_date, generalize_hl7_zip3, is_restricted_hipaa_zip3, pseudonymize_bytes,
    redact_safe_harbor, redact_safe_harbor_into,
};
pub use simd::simd_backend_name;
pub use tape::{FieldSpan, Parser, SegmentEntry, Tape};

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ADT: &[u8] = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r",
        "EVN|A01|20260115143022\r",
        "PID|1||MRN12345^^^METRO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR||19840719|F|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||(617)555-0100\r",
        "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654\r",
        "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r",
        "OBX|2|ST|NOTE^Clinical Note^L||Patient reports \\F\\mild\\F\\ pain \\.br\\Line 2 & \\T\\ more\r",
    )
    .as_bytes();

    #[test]
    fn parses_msh_and_fields_accurately() {
        let mut parser = Parser::new();
        let msg = parser.parse(SAMPLE_ADT).unwrap();

        assert_eq!(msg.segment_count(), 6);
        assert_eq!(msg.get("MSH.1").as_deref(), Some("|"));
        assert_eq!(msg.get("MSH.2").as_deref(), Some("^~\\&"));
        assert_eq!(msg.get("MSH.3").as_deref(), Some("HIS_APP"));
        assert_eq!(msg.get("MSH.9.1").as_deref(), Some("ADT"));
        assert_eq!(msg.get("MSH.9.2").as_deref(), Some("A01"));
        assert_eq!(msg.get("MSH.9.3").as_deref(), Some("ADT_A01"));
        assert_eq!(msg.get("MSH.10").as_deref(), Some("MSG00001"));
        assert_eq!(msg.get("MSH.12").as_deref(), Some("2.5.1"));

        assert_eq!(msg.get("PID.3(0).1").as_deref(), Some("MRN12345"));
        assert_eq!(msg.get("PID.3(1).1").as_deref(), Some("SSN999"));
        assert_eq!(msg.get("PID.5.1").as_deref(), Some("DOE"));
        assert_eq!(msg.get("PID.5.2").as_deref(), Some("JANE"));
        assert_eq!(msg.get("PID.7").as_deref(), Some("19840719"));
        assert_eq!(msg.get("PID.8").as_deref(), Some("F"));
        assert_eq!(msg.get("PV1.19").as_deref(), Some("V987654"));

        assert_eq!(msg.get("OBX[0].3.1").as_deref(), Some("8302-2"));
        assert_eq!(msg.get("OBX[0].5").as_deref(), Some("168"));
        assert_eq!(
            msg.get("OBX[1].5").as_deref(),
            Some("Patient reports |mild| pain \nLine 2 & & more")
        );
    }

    #[test]
    fn header_only_fast_path_matches_full_parse() {
        let hdr = parse_header(SAMPLE_ADT).unwrap();
        assert_eq!(hdr.sending_app_str(), "HIS_APP");
        assert_eq!(hdr.sending_facility_str(), "METRO_HOSP");
        assert_eq!(hdr.message_type_str(), "ADT");
        assert_eq!(hdr.trigger_event_str(), "A01");
        assert_eq!(hdr.control_id_str(), "MSG00001");
        assert_eq!(hdr.version_str(), "2.5.1");
    }

    #[test]
    fn custom_delimiters_and_ack_roundtrip() {
        let custom = b"MSH#@^\\&#APP1#FAC1#APP2#FAC2#20260101##ORU@R01#C42#P#2.7\rPID#1##P99##DOE@ALICE\r";
        let mut parser = Parser::new();
        let msg = parser.parse(custom).unwrap();
        assert_eq!(msg.delimiters().field, b'#');
        assert_eq!(msg.delimiters().component, b'@');
        assert_eq!(msg.get("PID.5.2").as_deref(), Some("ALICE"));

        let ack = generate_ack(&msg, AckCode::AA, Some("Accepted"));
        let ack_msg = parser.parse(&ack).unwrap();
        assert_eq!(ack_msg.get("MSH.9.1").as_deref(), Some("ACK"));
        assert_eq!(ack_msg.get("MSA.1").as_deref(), Some("AA"));
        assert_eq!(ack_msg.get("MSA.2").as_deref(), Some("C42"));
    }

    #[test]
    fn handles_crlf_mllp_and_multi_message_split() {
        let mut stream = Vec::new();
        for _ in 0..5 {
            stream.push(0x0B);
            stream.extend_from_slice(SAMPLE_ADT);
            stream.push(0x1C);
            stream.push(0x0D);
        }
        let msgs = split_messages(&stream);
        assert_eq!(msgs.len(), 5);

        let mut parser = Parser::new();
        for m in msgs {
            let parsed = parser.parse(m).unwrap();
            assert_eq!(parsed.control_id().as_deref(), Some("MSG00001"));
        }
    }

    #[test]
    fn builder_mutation_and_redaction() {
        let mut parser = Parser::new();
        let msg = parser.parse(SAMPLE_ADT).unwrap();
        let mut builder = MessageBuilder::from_message(&msg);
        builder.redact_field("PID", 5, "REDACTED^PATIENT");
        builder.redact_field("PID", 7, "19000101");
        let bytes = builder.to_hl7_bytes();
        let reparsed = parser.parse(&bytes).unwrap();
        assert_eq!(reparsed.get("PID.5.1").as_deref(), Some("REDACTED"));
        assert_eq!(reparsed.get("PID.7").as_deref(), Some("19000101"));
        assert_eq!(reparsed.get("OBX[0].5").as_deref(), Some("168"));
    }

    #[test]
    fn non_utf8_legacy_windows1252_and_iso8859_lenient_vs_strict() {
        // Windows-1252 bytes: 0xE9 = 'é', 0xFC = 'ü', 0xF1 = 'ñ', 0x80 = '€'
        let mut msg_bytes: Vec<u8> = Vec::new();
        msg_bytes.extend_from_slice(
            b"MSH|^~\\&|HIS|HOSP|RIS|RAD|20260115||ADT^A01|LEG01|P|2.5\rPID|1||MRN1||M",
        );
        msg_bytes.push(0xFC); // ü
        msg_bytes.extend_from_slice(b"ller^Jos");
        msg_bytes.push(0xE9); // é
        msg_bytes.extend_from_slice(b"||19800101|M\rOBX|1|ST|NOTE||Cost: 50");
        msg_bytes.push(0x80); // € (Windows-1252)
        msg_bytes.extend_from_slice(b" Ni");
        msg_bytes.push(0xF1); // ñ
        msg_bytes.extend_from_slice(b"o\r");

        // Lenient mode: parses cleanly and decodes lazily as Windows-1252.
        let mut lenient = Parser::with_mode(ParseMode::Lenient);
        let parsed = lenient.parse(&msg_bytes).unwrap();
        assert_eq!(parsed.get("PID.5.1").as_deref(), Some("Müller"));
        assert_eq!(parsed.get("PID.5.2").as_deref(), Some("José"));
        assert_eq!(parsed.get("OBX.5").as_deref(), Some("Cost: 50€ Niño"));

        // Strict mode: rejects non-UTF-8 with exact invalid byte offset.
        let mut strict = Parser::with_mode(ParseMode::Strict);
        let err = strict.parse(&msg_bytes).unwrap_err();
        let expected_offset = msg_bytes.iter().position(|&b| b == 0xFC).unwrap();
        assert_eq!(
            err,
            ParseError::InvalidUtf8 {
                offset: expected_offset
            }
        );
    }

    #[test]
    fn custom_delimiters_and_hl7_v27_truncation_char() {
        // HL7 v2.7+ 5-char MSH-2 with `#` truncation delimiter
        let v27 = b"MSH|^~\\&#|APP1|FAC1|APP2|FAC2|20260101||ORU^R01^ORU_R01|V27ID|P|2.7\rOBX|1|ST|CODE||Trunc \\L\\ marker and \\F\\ pipe\r";
        let mut parser = Parser::with_mode(ParseMode::Strict);
        let msg = parser.parse(v27).unwrap();
        assert_eq!(msg.delimiters().truncation, Some(b'#'));
        assert_eq!(msg.get("MSH.1").as_deref(), Some("|"));
        assert_eq!(msg.get("MSH.2").as_deref(), Some("^~\\&#"));
        assert_eq!(msg.get("MSH.2.2"), None);
        assert_eq!(msg.get("MSH.12").as_deref(), Some("2.7"));
        assert_eq!(msg.get("OBX.5").as_deref(), Some("Trunc # marker and | pipe"));

        // Round-trip escape/unescape preserves `#` via `\L\`
        let escaped = escape_hl7("a#b|c^d~e\\f&g", &msg.delimiters());
        assert_eq!(escaped.as_ref(), "a\\L\\b\\F\\c\\S\\d\\R\\e\\E\\f\\T\\g");
        assert_eq!(
            unescape_hl7(&escaped, &msg.delimiters()).as_ref(),
            "a#b|c^d~e\\f&g"
        );

        // ACK preserves 5-char MSH-2
        let ack = generate_ack(&msg, AckCode::AA, Some("OK#1"));
        let ack_parsed = parser.parse(&ack).unwrap();
        assert_eq!(ack_parsed.delimiters().truncation, Some(b'#'));
        assert_eq!(ack_parsed.get("MSA.3").as_deref(), Some("OK#1"));

        // Fully custom delimiters: field='!', comp='@', rep='$', esc='%', sub='*', trunc='#'
        let exotic = b"MSH!@$%*#!SEND!FAC!RECV!RFAC!20260101!!ADT@A08!EX1!P!2.8\rPID!1!!ID1$ID2@SUB1*SUB2!!LAST%S%NAME@FIRST\rOBX!1!ST!N!!%F%%S%%T%%R%%E%%L%%.br%%.sp2%%X0D0A%\r";
        let ex_msg = parser.parse(exotic).unwrap();
        assert_eq!(ex_msg.delimiters().field, b'!');
        assert_eq!(ex_msg.delimiters().component, b'@');
        assert_eq!(ex_msg.delimiters().repetition, b'$');
        assert_eq!(ex_msg.delimiters().escape, b'%');
        assert_eq!(ex_msg.delimiters().subcomponent, b'*');
        assert_eq!(ex_msg.delimiters().truncation, Some(b'#'));
        assert_eq!(ex_msg.get("PID.3(0).1").as_deref(), Some("ID1"));
        assert_eq!(ex_msg.get("PID.3(1).2.2").as_deref(), Some("SUB2"));
        assert_eq!(ex_msg.get("PID.5.1").as_deref(), Some("LAST@NAME"));
        assert_eq!(ex_msg.get("OBX.5").as_deref(), Some("!@*$%#\n\n\n\r\n"));

        // Strict mode rejects >5-char MSH-2
        let bad_msh2 = b"MSH|^~\\&#EXTRA|APP\r";
        assert_eq!(
            parser.parse(bad_msh2).unwrap_err(),
            ParseError::InvalidDelimiters
        );
    }

    #[test]
    fn all_escape_sequences_and_cross_chunk_escapes() {
        let mut delims = Delimiters::STANDARD;
        delims.truncation = Some(b'#');

        assert_eq!(unescape_hl7("plain text", &delims), "plain text");
        assert_eq!(
            unescape_hl7(
                "\\F\\|\\S\\|\\T\\|\\R\\|\\E\\|\\L\\|\\.br\\|\\.sp2\\|\\.sp 3\\|\\X0D0A\\|\\H\\hi\\N\\",
                &delims
            ),
            "||^|&|~|\\|#|\n|\n\n|\n\n\n|\r\n|hi"
        );
        // Hex longer than 32 bytes (exercises heap fallback)
        let long_hex = format!("\\X{}\\", "41".repeat(40));
        assert_eq!(unescape_hl7(&long_hex, &delims), "A".repeat(40));

        // Unknown, malformed hex, unclosed trailing escape preserved verbatim
        assert_eq!(unescape_hl7("\\Z99\\ \\XZZ\\ \\.spBAD\\ tail\\", &delims), "\\Z99\\ \\XZZ\\ \\.spBAD\\ tail\\");

        // Escape sequence crossing 64-byte SIMD chunk boundary:
        // Place `\F\` around bytes 62..65 and close the field in chunk 2.
        let mut msg = b"MSH|^~\\&|A|B|C|D|20260101||ORU^R01|ESC64|P|2.5\rOBX|1|ST|N||".to_vec();
        let pad_len = 63 - (msg.len() % 64);
        msg.extend(std::iter::repeat_n(b'a', pad_len));
        msg.extend_from_slice(b"\\F\\"); // '\' at byte 63, 'F' at 64, '\' at 65
        msg.extend(std::iter::repeat_n(b'b', 70));
        msg.extend_from_slice(b"|END\r");

        let mut parser = Parser::new();
        let parsed = parser.parse(&msg).unwrap();
        let val = parsed.get("OBX.5").unwrap();
        assert_eq!(val.len(), pad_len + 1 + 70);
        assert_eq!(&val[pad_len..pad_len + 1], "|");
        assert_eq!(parsed.get("OBX.6").as_deref(), Some("END"));
    }

    #[test]
    fn empty_fields_trailing_pipes_fieldless_segments_z_segments_and_line_endings() {
        // Test \r, \n, \r\n, blank lines, fieldless segment, trailing pipes, Z-segment, UTF-8 BOM
        let mut raw = vec![0xEF, 0xBB, 0xBF]; // UTF-8 BOM
        raw.extend_from_slice(
            concat!(
                "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|EDGE1|P|2.5\r\n",
                "\r\n",
                "PID||||||\n",
                "NTE\r",
                "ZDS|1|custom^comp&sub~rep2|||\r\n",
                "ZEX",
            )
            .as_bytes(),
        );

        let mut parser = Parser::new();
        let msg = parser.parse(&raw).unwrap();
        assert_eq!(msg.segment_count(), 5);
        assert_eq!(msg.segment_at(0).unwrap().id(), "MSH");
        assert_eq!(msg.segment_at(1).unwrap().id(), "PID");
        assert_eq!(msg.segment_at(2).unwrap().id(), "NTE");
        assert_eq!(msg.segment_at(3).unwrap().id(), "ZDS");
        assert_eq!(msg.segment_at(4).unwrap().id(), "ZEX");

        // PID|||||| has 6 pipes => field 0 ("PID") + 6 empty fields (1..=6)
        let pid = msg.segment("PID").unwrap();
        assert_eq!(pid.field_count(), 7);
        for fi in 1..=6 {
            assert_eq!(pid.field(fi).unwrap().raw_bytes(), b"");
        }
        assert!(pid.field(7).is_none());

        // Fieldless segments NTE and ZEX have field_count == 1 (only field 0 = ID)
        let nte = msg.segment("NTE").unwrap();
        assert_eq!(nte.field_count(), 1);
        assert_eq!(nte.fields().count(), 0);
        let zex = msg.segment("ZEX").unwrap();
        assert_eq!(zex.field_count(), 1);

        // Z-segment queries
        assert_eq!(msg.get("ZDS.1").as_deref(), Some("1"));
        assert_eq!(msg.get("ZDS.2(0).2.2").as_deref(), Some("sub"));
        assert_eq!(msg.get("ZDS.2(1)").as_deref(), Some("rep2"));
        assert_eq!(msg.get("ZDS.5").as_deref(), Some(""));

        // Header parser also strips BOM cleanly
        let hdr = parse_header(&raw).unwrap();
        assert_eq!(hdr.control_id_str(), "EDGE1");

        // `\r` at exact byte 63 and `\n` at byte 64 (chunk boundary CRLF)
        let mut crlf_boundary = b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|BND|P|2.5|".to_vec();
        while crlf_boundary.len() < 72 {
            // base starts at 9 (after MSH-2|), so byte 72 = 9 + 63 is bit 63 of chunk 0!
            crlf_boundary.push(b'X');
        }
        crlf_boundary.extend_from_slice(b"\r\nPID|1||MRN_BOUNDARY\r");
        let parsed_bnd = parser.parse(&crlf_boundary).unwrap();
        assert_eq!(parsed_bnd.segment_count(), 2);
        assert_eq!(parsed_bnd.get("PID.3").as_deref(), Some("MRN_BOUNDARY"));

        // Strict mode rejects invalid segment IDs (2-char, 4-char, lowercase)
        let mut strict = Parser::with_mode(ParseMode::Strict);
        assert!(matches!(
            strict.parse(b"MSH|^~\\&|A\rAB|1\r"),
            Err(ParseError::InvalidSegmentId { .. })
        ));
        assert!(matches!(
            strict.parse(b"MSH|^~\\&|A\rABCD|1\r"),
            Err(ParseError::InvalidSegmentId { .. })
        ));
        assert!(matches!(
            strict.parse(b"MSH|^~\\&|A\rpid|1\r"),
            Err(ParseError::InvalidSegmentId { .. })
        ));

        // Lenient mode allows 2-char segment ID and matches it cleanly
        let lenient_short = parser.parse(b"MSH|^~\\&|A\rAB|hello\r").unwrap();
        assert_eq!(
            lenient_short.segment("AB").unwrap().field(1).unwrap().raw_bytes(),
            b"hello"
        );
    }

    #[test]
    fn fhs_bhs_bts_fts_batch_envelopes_and_multi_batch_split() {
        let mut batch = vec![0xEF, 0xBB, 0xBF]; // UTF-8 BOM + multi-batch envelope
        batch.extend_from_slice(
            concat!(
                "FHS|^~\\&|SEND|FAC|RECV|RFAC|20260101\r",
                "BHS|^~\\&|SEND|FAC|RECV|RFAC|20260101\r",
                "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5\r",
                "PID|1||P1\r",
                "MSH|^~\\&|A|B|C|D|20260101||ADT^A08|M2|P|2.5\r",
                "PID|1||P2\r",
                "BTS|2\r",
                "BHS|^~\\&|SEND|FAC|RECV|RFAC|20260102\r",
                "MSH|^~\\&|A|B|C|D|20260102||ORU^R01|M3|P|2.5\r",
                "PID|1||P3\r",
                "OBX|1|NM|GLU||99\r",
                "BTS|1\r",
                "FTS|2\r",
            )
            .as_bytes(),
        );

        let msgs = split_messages(&batch);
        assert_eq!(msgs.len(), 3);

        let mut parser = Parser::new();
        let m1 = parser.parse(msgs[0]).unwrap();
        assert_eq!(m1.control_id().as_deref(), Some("M1"));
        assert_eq!(m1.segment_count(), 2);

        let m2 = parser.parse(msgs[1]).unwrap();
        assert_eq!(m2.control_id().as_deref(), Some("M2"));
        assert_eq!(m2.segment_count(), 2);
        assert!(m2.segment("BTS").is_none());
        assert!(m2.segment("BHS").is_none());

        let m3 = parser.parse(msgs[2]).unwrap();
        assert_eq!(m3.control_id().as_deref(), Some("M3"));
        assert_eq!(m3.segment_count(), 3);
        assert_eq!(m3.get("OBX.5").as_deref(), Some("99"));
        assert!(m3.segment("BTS").is_none());
        assert!(m3.segment("FTS").is_none());

        // Direct parse of raw FHS/BHS envelope keeps FHS-1/FHS-2/BHS-1/BHS-2 verbatim
        let env_parsed = parser.parse(&batch).unwrap();
        assert_eq!(env_parsed.segment("FHS").unwrap().field(1).unwrap().raw_bytes(), b"|");
        assert_eq!(env_parsed.segment("FHS").unwrap().field(2).unwrap().raw_bytes(), b"^~\\&");
        assert_eq!(env_parsed.segment("BHS").unwrap().field(1).unwrap().raw_bytes(), b"|");
        assert_eq!(env_parsed.segment("BHS").unwrap().field(2).unwrap().raw_bytes(), b"^~\\&");
    }

    #[test]
    fn large_over_100kb_segment_spanning_thousands_of_simd_chunks() {
        // Build a ~150 KiB OBX ED payload (>2,300 64-byte SIMD chunks) with an escape near offset 120,000.
        let mut raw = Vec::with_capacity(160 * 1024);
        raw.extend_from_slice(
            b"MSH|^~\\&|PACS|RAD|EHR|HOSP|20260115||ORU^R01|BIG001|P|2.5.1\rPID|1||MRN_BIG\rOBX|1|ED|PDF^Report^L||",
        );
        let prefix_len = 120_003usize;
        let suffix_len = 30_007usize;
        raw.extend(std::iter::repeat_n(b'A', prefix_len));
        raw.extend_from_slice(b"\\F\\"); // embedded escaped pipe deep inside 150KB payload
        raw.extend(std::iter::repeat_n(b'Z', suffix_len));
        raw.extend_from_slice(b"||||||F\rOBX|2|NM|8302-2||175|cm\r");

        assert!(raw.len() > 150_000);

        let mut parser = Parser::new();
        let msg = parser.parse(&raw).unwrap();
        assert_eq!(msg.segment_count(), 4);
        assert_eq!(msg.control_id().as_deref(), Some("BIG001"));

        let obx1 = msg.segment_nth("OBX", 0).unwrap();
        let f5 = obx1.field(5).unwrap();
        assert!(f5.has_escape());
        assert_eq!(f5.raw_bytes().len(), prefix_len + 3 + suffix_len);
        let decoded = f5.value().unwrap();
        assert_eq!(decoded.len(), prefix_len + 1 + suffix_len);
        assert_eq!(&decoded[prefix_len..prefix_len + 1], "|");
        assert_eq!(obx1.field(11).unwrap().raw_bytes(), b"F");

        assert_eq!(msg.get("OBX[1].5").as_deref(), Some("175"));
        assert_eq!(msg.get("OBX[1].6").as_deref(), Some("cm"));
    }

    #[test]
    fn json_serialization_escapes_control_chars_quotes_and_long_strings() {
        let mut out = Vec::new();
        message::write_json_str(&mut out, "0123456789abcdef\"quoted\"\\slash\n\t\x01end");
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "\"0123456789abcdef\\\"quoted\\\"\\\\slash\\n\\t\\u0001end\""
        );

        let mut parser = Parser::new();
        let msg = parser.parse(SAMPLE_ADT).unwrap();
        let json = msg.to_json_string();
        assert!(json.contains("\"delimiters\":\"|^~\\\\&\""));
        assert!(json.contains("\"id\":\"PID\""));
    }

    #[test]
    fn simd_scan_64_matches_scalar_reference_at_every_bit_position() {
        for target_bit in 0..64 {
            let mut buf = [b'x'; 64];
            buf[target_bit] = b'|';
            let m = simd::scan_64_slice(&buf, b'|', b'\\');
            assert_eq!(m.sep, 1u64 << target_bit);
            assert_eq!(m.term, 0);
            assert_eq!(m.esc, 0);

            buf[target_bit] = b'\r';
            let m = simd::scan_64_slice(&buf, b'|', b'\\');
            assert_eq!(m.sep, 0);
            assert_eq!(m.term, 1u64 << target_bit);
            assert_eq!(m.esc, 0);

            buf[target_bit] = b'\n';
            let m = simd::scan_64_slice(&buf, b'|', b'\\');
            assert_eq!(m.sep, 0);
            assert_eq!(m.term, 1u64 << target_bit);
            assert_eq!(m.esc, 0);

            buf[target_bit] = b'\\';
            let m = simd::scan_64_slice(&buf, b'|', b'\\');
            assert_eq!(m.sep, 0);
            assert_eq!(m.term, 0);
            assert_eq!(m.esc, 1u64 << target_bit);
        }
    }

    #[test]
    fn field_path_validation_rejects_malformed_specs() {
        for bad in ["", "AB", "AB.1", "PID", "PID.5.0", "PID.5.1.0", "PID.5.1.2.3", "PID[x].1"] {
            assert!(FieldPath::parse(bad).is_err(), "expected error for path {bad:?}");
        }
        let ok = FieldPath::parse("OBX[2]-5(1)-2-3").unwrap();
        assert_eq!(ok.seg_occurrence, 2);
        assert_eq!(ok.field, 5);
        assert_eq!(ok.repetition, Some(1));
        assert_eq!(ok.component, Some(2));
        assert_eq!(ok.subcomponent, Some(3));
    }
}
