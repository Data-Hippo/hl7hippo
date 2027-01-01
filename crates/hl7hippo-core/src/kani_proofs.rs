//! AWS Kani bounded model-checking formal proofs for `hl7hippo-core`.
//!
//! Run with:
//! ```bash
//! cargo kani -p hl7hippo-core
//! ```
//!
//! Each harness uses symbolic inputs (`kani::any()`) to exhaustively prove
//! memory safety, absence of panics/UB, and structural invariants across all
//! inputs within the verified bound.

use crate::batch::split_messages;
use crate::delimiters::{Delimiters, ParseMode};
use crate::escape;
use crate::message::{Message, decode_bytes, parse_header, utf8_validate};
use crate::path::FieldPath;
use crate::safe_harbor::{
    PhiAction, Zip3Result, classify_hipaa_field, generalize_hl7_date, generalize_hl7_zip3,
    is_restricted_hipaa_zip3,
};
use crate::simd::{find_byte, find_byte2, rfind_byte2};
use crate::tape::{FieldSpan, LEN_MASK, Tape, index_into_tape};

/// Allocation-free, `core::fmt::Debug`-free byte-slice equality assertion for CBMC speed.
#[inline(always)]
fn assert_bytes_eq(a: &[u8], b: &[u8]) {
    assert!(a.len() == b.len());
    let mut i = 0usize;
    while i < a.len() {
        assert!(a[i] == b[i]);
        i += 1;
    }
}

/// 1. Proves `FieldSpan` 32-bit length + 2-bit flag packing is completely lossless
/// with zero bit collision across the entire `u32` domain.
#[kani::proof]
fn proof_field_span_bitpacking_bijective() {
    let start: u32 = kani::any();
    let len: u32 = kani::any();
    kani::assume(len <= LEN_MASK);
    let has_escape: bool = kani::any();
    let verbatim: bool = kani::any();

    let span = FieldSpan::new(start, len, has_escape, verbatim);
    assert!(span.start == start);
    assert!(span.len() == len as usize);
    assert!(span.is_empty() == (len == 0));
    assert!(span.has_escape() == has_escape);
    assert!(span.is_verbatim() == verbatim);
    assert!(span.end() == start as usize + len as usize);
}

/// 2. Proves `Delimiters::detect` never panics or reads out-of-bounds for any
/// arbitrary byte sequence up to 12 bytes, and enforces all structural postconditions.
#[kani::proof]
#[kani::unwind(6)]
fn proof_delimiters_detect_sound() {
    let buf: [u8; 12] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 12);
    let slice = &buf[..len];

    if let Ok((delims, msh2_end)) = Delimiters::detect(slice) {
        assert!(len >= 8);
        assert!(msh2_end >= 8 && msh2_end <= len && msh2_end <= 9);
        assert!(
            (slice[0] == b'M' && slice[1] == b'S' && slice[2] == b'H')
                || (slice[0] == b'F' && slice[1] == b'H' && slice[2] == b'S')
                || (slice[0] == b'B' && slice[1] == b'H' && slice[2] == b'S')
        );
        assert!(Delimiters::is_valid_delimiter_byte(delims.field));
        assert!(Delimiters::is_valid_delimiter_byte(delims.component));
        assert!(Delimiters::is_valid_delimiter_byte(delims.repetition));
        assert!(Delimiters::is_valid_delimiter_byte(delims.escape));
        assert!(Delimiters::is_valid_delimiter_byte(delims.subcomponent));
        if let Some(t) = delims.truncation {
            assert!(Delimiters::is_valid_delimiter_byte(t));
        }
        assert!(delims.field == slice[3]);
        assert!(delims.component == slice[4]);
        assert!(delims.repetition == slice[5]);
        assert!(delims.escape == slice[6]);
        assert!(delims.subcomponent == slice[7]);
    }
}

/// 3. Proves our pure-Rust Windows-1252 / UTF-8 `decode_bytes` never panics
/// and always produces valid UTF-8 on every possible 1-byte and 2-byte input
/// (exhaustively covering all 256 ASCII/CP1252 bytes and all 65,536 byte pairs).
#[kani::proof]
#[kani::unwind(6)]
fn proof_decode_bytes_cp1252_sound() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();

    let b1_arr = [b0];
    let c1 = decode_bytes(&b1_arr);
    assert!(utf8_validate(c1.as_bytes()).is_ok());
    assert!(c1.len() <= 3);

    let b2_arr = [b0, b1];
    let c2 = decode_bytes(&b2_arr);
    assert!(utf8_validate(c2.as_bytes()).is_ok());
    assert!(c2.len() <= 6);
}

/// 4. Proves our zero-dependency `find_byte`, `find_byte2`, and `rfind_byte2`
/// are 100% equivalent to `Iterator::position` / `rposition` for all inputs up to 16 bytes.
#[kani::proof]
#[kani::unwind(18)]
fn proof_byte_search_matches_spec() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);
    let n1: u8 = kani::any();
    let n2: u8 = kani::any();
    let slice = &buf[..len];

    assert!(find_byte(n1, slice) == slice.iter().position(|&b| b == n1));
    assert!(find_byte2(n1, n2, slice) == slice.iter().position(|&b| b == n1 || b == n2));
    assert!(rfind_byte2(n1, n2, slice) == slice.iter().rposition(|&b| b == n1 || b == n2));
}

/// 5. Proves `index_into_tape` (and `TapeWriter` raw-pointer writes) never trigger UB,
/// never panic, and maintain full structural span bounds on all inputs up to 10 bytes.
#[kani::proof]
#[kani::unwind(13)]
fn proof_tape_indexer_memory_safe_and_bounded() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let strict: bool = kani::any();
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };

    let mut tape = Tape::with_capacity(8, 32);
    if index_into_tape(&buf[..len], mode, &mut tape).is_ok() {
        assert!(tape.trim_start <= tape.trim_end);
        assert!(tape.trim_end <= len);
        let trimmed_len = tape.trim_end - tape.trim_start;
        assert!(!tape.segments.is_empty());

        for seg in &tape.segments {
            assert!(seg.start <= seg.end);
            assert!((seg.end as usize) <= trimmed_len);
            assert!(seg.field_count >= 1);
            let f_end = seg.first_field as usize + seg.field_count as usize;
            assert!(f_end <= tape.fields.len());
        }

        for f in &tape.fields {
            assert!(f.end() <= trimmed_len);
        }

        // First segment is always MSH/FHS/BHS; field 1 (MSH-1) & field 2 (MSH-2) are verbatim.
        let s0 = tape.segments[0];
        if s0.field_count >= 2 {
            assert!(tape.fields[s0.first_field as usize + 1].is_verbatim());
        }
        if s0.field_count >= 3 {
            assert!(tape.fields[s0.first_field as usize + 2].is_verbatim());
        }
    }
}

/// 6. Proves `parse_header` never panics and always returns slices strictly within `input`.
#[kani::proof]
#[kani::unwind(13)]
fn proof_parse_header_bounded() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let slice = &buf[..len];

    if let Ok(hdr) = parse_header(slice) {
        let base = slice.as_ptr() as usize;
        let end = base + len;
        for field in [
            hdr.sending_app,
            hdr.sending_facility,
            hdr.receiving_app,
            hdr.receiving_facility,
            hdr.timestamp,
            hdr.security,
            hdr.message_type,
            hdr.trigger_event,
            hdr.message_structure,
            hdr.control_id,
            hdr.processing_id,
            hdr.version,
        ] {
            let p = field.as_ptr() as usize;
            if !field.is_empty() {
                assert!(p >= base && p + field.len() <= end);
            }
        }
    }
}

/// 7. Proves `FieldPath::parse` never panics and rejects 0-based component/subcomponent indices.
#[kani::proof]
#[kani::unwind(9)]
fn proof_field_path_parse_safe() {
    let buf: [u8; 7] = kani::any();
    let mut i = 0usize;
    while i < 7 {
        kani::assume(buf[i] < 0x80);
        i += 1;
    }
    let s = utf8_validate(&buf).unwrap();
    if let Ok(path) = FieldPath::parse(s) {
        assert!(path.component != Some(0));
        assert!(path.subcomponent != Some(0));
        assert!(path.seg_id_bytes().len() >= 3);
    }
}

/// 8. Proves `escape` followed by `unescape` is the exact identity on arbitrary ASCII strings
/// under standard HL7 delimiters (`|^~\&`) when no bare `\r` is present.
#[kani::proof]
#[kani::unwind(8)]
fn proof_escape_unescape_roundtrip() {
    let delims = Delimiters::STANDARD;

    // Exhaustive 1-byte ASCII roundtrip including `\n` (`\.br\`) and all delimiters.
    let b0: u8 = kani::any();
    kani::assume(b0 < 0x80 && b0 != b'\r');
    let s1_arr = [b0];
    let s1 = utf8_validate(&s1_arr).unwrap();
    let esc1 = escape::escape(s1, &delims);
    let rt1 = escape::unescape(&esc1, &delims);
    assert_bytes_eq(rt1.as_bytes(), &s1_arr);

    // Exhaustive 2-byte ASCII delimiter-pair roundtrip (max escaped length 6, e.g. `\F\\E\`).
    let pair: [u8; 2] = kani::any();
    kani::assume(pair[0] < 0x80 && pair[0] != b'\r' && pair[0] != b'\n');
    kani::assume(pair[1] < 0x80 && pair[1] != b'\r' && pair[1] != b'\n');
    let s2 = utf8_validate(&pair).unwrap();
    let esc2 = escape::escape(s2, &delims);
    let rt2 = escape::unescape(&esc2, &delims);
    assert_bytes_eq(rt2.as_bytes(), &pair);
}

/// 9. Proves `split_messages` never panics and every emitted slice is non-empty and in-bounds.
#[kani::proof]
#[kani::unwind(8)]
fn proof_split_messages_in_bounds() {
    let buf: [u8; 6] = kani::any();
    let slice = &buf[..];
    let base = slice.as_ptr() as usize;
    let end = base + 6;

    let msgs = split_messages(slice);
    for m in msgs {
        assert!(!m.is_empty());
        let p = m.as_ptr() as usize;
        assert!(p >= base && p + m.len() <= end);
    }
}

/// 10. Proves `Delimiters::detect` / `detect_with_mode` ALWAYS yields printable ASCII `0x21..=0x7E`,
/// rejects non-ASCII/NUL/control bytes, and in `Strict` mode guarantees pairwise distinct
/// non-alphanumeric delimiters across all 5 (or 6 with v2.7 truncation) slots.
#[kani::proof]
#[kani::unwind(8)]
fn proof_delimiters_ascii_and_strict_distinct() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let strict: bool = kani::any();
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    let slice = &buf[..len];

    match Delimiters::detect_with_mode(slice, mode) {
        Ok((delims, _)) => {
            let arr = [
                delims.field,
                delims.component,
                delims.repetition,
                delims.escape,
                delims.subcomponent,
                delims.truncation.unwrap_or(0),
            ];
            let count = if delims.truncation.is_some() { 6 } else { 5 };
            for i in 0..count {
                assert!(arr[i] >= 0x21 && arr[i] <= 0x7E);
                assert!((arr[i] & 0x80) == 0);
                if strict {
                    assert!(!arr[i].is_ascii_alphanumeric());
                    for j in (i + 1)..count {
                        assert!(arr[i] != arr[j]);
                    }
                }
            }
        }
        Err(_) => {
            // Confirm non-ASCII or control MSH-1 is always rejected.
            if len >= 8 && (slice[3] < 0x21 || slice[3] > 0x7E) {
                assert!(Delimiters::detect(slice).is_err());
            }
        }
    }
}

/// 11. Proves `escape::unescape` NEVER panics on arbitrary valid UTF-8 (even with
/// arbitrary/non-ASCII `Delimiters`), handles odd literal `\` before `\F\` without
/// desyncing, and bounds output length against `\.sp...\` amplification DoS.
#[kani::proof]
#[kani::unwind(7)]
fn proof_unescape_utf8_safe_and_bounded_sp() {
    // Part A: Arbitrary 3-byte valid UTF-8 + arbitrary Delimiters (including escape >= 0x80 or 0).
    let buf: [u8; 3] = kani::any();
    let delims = Delimiters {
        field: kani::any(),
        component: kani::any(),
        repetition: kani::any(),
        escape: kani::any(),
        subcomponent: kani::any(),
        truncation: if kani::any() { Some(kani::any()) } else { None },
    };
    if let Ok(s) = utf8_validate(&buf) {
        kani::assume(s.len() == 3);
        let out = escape::unescape(s, &delims);
        assert!(out.len() <= escape::MAX_SP_REPEAT);
    }

    // Part B: Odd literal `\` followed by any lowercase byte before `\F\` never desyncs.
    let mid: u8 = kani::any();
    kani::assume(mid >= b'a' && mid <= b'z');
    let no_desync_bytes = [b'\\', mid, b'\\', b'F', b'\\'];
    let no_desync = utf8_validate(&no_desync_bytes).unwrap();
    kani::assume(no_desync.len() == 5);
    let decoded = escape::unescape(no_desync, &Delimiters::STANDARD);
    let expected = [b'\\', mid, b'|'];
    assert_bytes_eq(decoded.as_bytes(), &expected[..]);

    // Part C: `\.sp99\` memory-amplification DoS (99 > 64) is strictly capped at MAX_SP_REPEAT.
    let sp_dos = escape::unescape("\\.sp99\\", &Delimiters::STANDARD);
    assert!(sp_dos.len() == escape::MAX_SP_REPEAT);
}

/// 12. Proves `escape::escape` never corrupts multi-byte UTF-8 even if a delimiter is `0`
/// or collides with a UTF-8 continuation byte.
#[kani::proof]
#[kani::unwind(6)]
fn proof_escape_preserves_non_ascii() {
    let esc_byte: u8 = kani::any();
    kani::assume(esc_byte < 0x80);
    let delims = Delimiters {
        field: kani::any(),
        component: kani::any(),
        repetition: kani::any(),
        escape: esc_byte,
        subcomponent: kani::any(),
        truncation: if kani::any() { Some(kani::any()) } else { None },
    };

    // Every valid 2-byte UTF-8 scalar (U+0080..=U+07FF: e.g. 'é', 'ü', 'ñ', '§').
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume((0xC2..=0xDF).contains(&b0));
    kani::assume((0x80..=0xBF).contains(&b1));
    let bytes = [b0, b1];
    let s = utf8_validate(&bytes).unwrap();
    let out = escape::escape(s, &delims);
    assert_bytes_eq(out.as_bytes(), &bytes);

    // Explicitly verify 3-byte UTF-8 '€' when field delimiter is 0.
    let nul_delims = Delimiters {
        field: 0,
        ..Delimiters::STANDARD
    };
    let euro_out = escape::escape("€", &nul_delims);
    assert_bytes_eq(euro_out.as_bytes(), "€".as_bytes());
}

/// 13. Proves 4-byte `MSH<X>` never collides with `MSH` in segment lookup or
/// MSH-1/MSH-2 verbatim handling across all uppercase 4th characters `A..=Z`.
#[kani::proof]
#[kani::unwind(18)]
fn proof_segment_id_no_prefix_collision() {
    let x: u8 = kani::any();
    kani::assume((b'A'..=b'Z').contains(&x));
    let raw = [
        b'M', b'S', b'H', b'|', b'^', b'~', b'\\', b'&', b'\r', b'M', b'S', b'H', x, b'|', b'a',
    ];
    let mut tape = Tape::with_capacity(8, 32);
    assert!(index_into_tape(&raw, ParseMode::Lenient, &mut tape).is_ok());
    assert!(tape.segments.len() == 2);
    kani::assume(tape.segments.len() == 2);

    let msg = Message::from_raw_and_tape(&raw, &tape);
    // MSH has 3 fields: "MSH", "|", "^~\&"
    let msh = msg.segment("MSH").unwrap();
    assert!(msh.field_count() == 3);
    assert_bytes_eq(msh.field(1).unwrap().raw_bytes(), b"|");
    assert_bytes_eq(msh.field(2).unwrap().raw_bytes(), b"^~\\&");

    // MSH<X> has 2 fields: "MSH<X>", "a" (NO spurious "|" prepended as field 1)
    let seg4_bytes = [b'M', b'S', b'H', x];
    let seg4_str = utf8_validate(&seg4_bytes).unwrap();
    let mshx = msg.segment(seg4_str).unwrap();
    assert!(mshx.field_count() == 2);
    assert_bytes_eq(mshx.field(1).unwrap().raw_bytes(), b"a");
}

/// 14. Proves `is_restricted_hipaa_zip3` matches the exact 17 federal restricted
/// low-population 3-digit ZIP codes under 45 CFR § 164.514(b)(2)(i)(B) and that
/// `generalize_hl7_zip3` NEVER emits a restricted ZIP3 as `Zip3Result::Safe`.
#[kani::proof]
#[kani::unwind(11)]
fn proof_safe_harbor_zip3_restricted_exact() {
    let z: [u8; 3] = kani::any();
    let expected = z == *b"036"
        || z == *b"059"
        || z == *b"063"
        || z == *b"102"
        || z == *b"203"
        || z == *b"556"
        || z == *b"692"
        || z == *b"790"
        || z == *b"821"
        || z == *b"823"
        || z == *b"830"
        || z == *b"831"
        || z == *b"878"
        || z == *b"879"
        || z == *b"884"
        || z == *b"890"
        || z == *b"893";
    assert_eq!(is_restricted_hipaa_zip3(z), expected);

    // For any 5-digit postal code in component 5 of an XAD field (`^^^^<z0><z1><z2><d3><d4>`),
    // restricted prefixes are ALWAYS zeroed and Safe results are NEVER restricted.
    let d3: u8 = kani::any();
    let d4: u8 = kani::any();
    let xad = [b'^', b'^', b'^', b'^', z[0], z[1], z[2], d3, d4];
    match generalize_hl7_zip3(&xad, b'^', b'~') {
        Zip3Result::Safe(out_z) => {
            assert!(out_z == z);
            assert!(out_z[0].is_ascii_digit() && out_z[1].is_ascii_digit() && out_z[2].is_ascii_digit());
            assert!(!is_restricted_hipaa_zip3(out_z));
        }
        Zip3Result::RestrictedZeroed => {
            assert!(expected);
        }
        Zip3Result::Missing => {
            assert!(!(z[0].is_ascii_digit() && z[1].is_ascii_digit() && z[2].is_ascii_digit()));
        }
    }
}

/// 15. Proves `generalize_hl7_date` NEVER leaks month/day/time/timezone bytes and
/// ALWAYS suppresses birth dates where age > 89 (`reference_year - birth_year > 89`).
#[kani::proof]
fn proof_safe_harbor_date_year_only_and_age89() {
    let b1: [u8; 14] = kani::any();
    let mut b2: [u8; 14] = kani::any();
    let len1: usize = kani::any();
    let len2: usize = kani::any();
    kani::assume(len1 <= 14);
    kani::assume(len2 <= 14);

    let ref_year: u16 = kani::any();
    let is_birth: bool = kani::any();
    let suppress_89: bool = kani::any();

    let res = generalize_hl7_date(&b1[..len1], ref_year, is_birth, suppress_89);
    if let Some(y) = res {
        assert!(len1 >= 4);
        assert!(y == [b1[0], b1[1], b1[2], b1[3]]);
        assert!(
            y[0].is_ascii_digit()
                && y[1].is_ascii_digit()
                && y[2].is_ascii_digit()
                && y[3].is_ascii_digit()
        );
        let year = ((y[0] - b'0') as i32) * 1000
            + ((y[1] - b'0') as i32) * 100
            + ((y[2] - b'0') as i32) * 10
            + ((y[3] - b'0') as i32);
        if is_birth && suppress_89 {
            assert!((ref_year as i32) - year <= 89);
        }
    } else if len1 >= 4
        && b1[0].is_ascii_digit()
        && b1[1].is_ascii_digit()
        && b1[2].is_ascii_digit()
        && b1[3].is_ascii_digit()
    {
        let year = ((b1[0] - b'0') as i32) * 1000
            + ((b1[1] - b'0') as i32) * 100
            + ((b1[2] - b'0') as i32) * 10
            + ((b1[3] - b'0') as i32);
        assert!(is_birth && suppress_89 && (ref_year as i32) - year > 89);
    }

    // Non-interference on trailing month/day/time/tz bytes:
    if len1 >= 4 && len2 >= 4 {
        b2[0] = b1[0];
        b2[1] = b1[1];
        b2[2] = b1[2];
        b2[3] = b1[3];
        assert_eq!(
            generalize_hl7_date(&b1[..len1], ref_year, is_birth, suppress_89),
            generalize_hl7_date(&b2[..len2], ref_year, is_birth, suppress_89)
        );
    }
}

/// 16. Proves `classify_hipaa_field` is total (zero panics on any 3-byte segment ID and
/// any field index), ALWAYS preserves clinical non-PHI fields (`MSH-1/2/9/11/12`, `PID-8`,
/// `OBX-2/3/6/7/8`, `DG1-3`), and ALWAYS redacts direct PHI (`PID-5/19`, `NK1-2`, `GT1-12`).
#[kani::proof]
fn proof_safe_harbor_classify_total_and_clinical_safe() {
    let seg: [u8; 3] = kani::any();
    let field: usize = kani::any();
    let _ = classify_hipaa_field(&seg, field);

    // Non-3-byte segment IDs never match standard HIPAA rules (e.g. MSHX).
    let seg4: [u8; 4] = kani::any();
    assert_eq!(classify_hipaa_field(&seg4, field).1, PhiAction::Keep);

    // Clinical & structural non-PHI fields are ALWAYS Keep:
    assert_eq!(classify_hipaa_field(b"MSH", 1).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"MSH", 2).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"MSH", 9).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"MSH", 11).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"MSH", 12).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"PID", 8).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"OBX", 2).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"OBX", 3).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"OBX", 6).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"OBX", 7).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"OBX", 8).1, PhiAction::Keep);
    assert_eq!(classify_hipaa_field(b"DG1", 3).1, PhiAction::Keep);

    // Direct PHI identifiers are ALWAYS Redact:
    assert_eq!(classify_hipaa_field(b"PID", 5).1, PhiAction::Redact);
    assert_eq!(classify_hipaa_field(b"PID", 19).1, PhiAction::Redact);
    assert_eq!(classify_hipaa_field(b"NK1", 2).1, PhiAction::Redact);
    assert_eq!(classify_hipaa_field(b"GT1", 12).1, PhiAction::Redact);
}
