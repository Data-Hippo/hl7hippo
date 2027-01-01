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
use crate::message::{Message, decode_bytes, parse_header};
use crate::path::FieldPath;
use crate::simd::{find_byte, find_byte2, rfind_byte2};
use crate::tape::{FieldSpan, LEN_MASK, Tape, index_into_tape};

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
    assert_eq!(span.start, start);
    assert_eq!(span.len(), len as usize);
    assert_eq!(span.is_empty(), len == 0);
    assert_eq!(span.has_escape(), has_escape);
    assert_eq!(span.is_verbatim(), verbatim);
    assert_eq!(span.end(), start as usize + len as usize);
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
            &slice[0..3] == b"MSH" || &slice[0..3] == b"FHS" || &slice[0..3] == b"BHS"
        );
        assert!(Delimiters::is_valid_delimiter_byte(delims.field));
        assert!(Delimiters::is_valid_delimiter_byte(delims.component));
        assert!(Delimiters::is_valid_delimiter_byte(delims.repetition));
        assert!(Delimiters::is_valid_delimiter_byte(delims.escape));
        assert!(Delimiters::is_valid_delimiter_byte(delims.subcomponent));
        if let Some(t) = delims.truncation {
            assert!(Delimiters::is_valid_delimiter_byte(t));
        }
        assert_eq!(delims.field, slice[3]);
        assert_eq!(delims.component, slice[4]);
        assert_eq!(delims.repetition, slice[5]);
        assert_eq!(delims.escape, slice[6]);
        assert_eq!(delims.subcomponent, slice[7]);
    }
}

/// 3. Proves our pure-Rust Windows-1252 / UTF-8 `decode_bytes` never panics
/// and always produces valid UTF-8 on every possible 6-byte input.
#[kani::proof]
#[kani::unwind(8)]
fn proof_decode_bytes_cp1252_sound() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    let cow = decode_bytes(&buf[..len]);
    assert!(std::str::from_utf8(cow.as_bytes()).is_ok());
    assert!(cow.len() <= len * 3);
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

    assert_eq!(find_byte(n1, slice), slice.iter().position(|&b| b == n1));
    assert_eq!(
        find_byte2(n1, n2, slice),
        slice.iter().position(|&b| b == n1 || b == n2)
    );
    assert_eq!(
        rfind_byte2(n1, n2, slice),
        slice.iter().rposition(|&b| b == n1 || b == n2)
    );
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
#[kani::unwind(15)]
fn proof_parse_header_bounded() {
    let buf: [u8; 12] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 12);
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
#[kani::unwind(10)]
fn proof_field_path_parse_safe() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    if let Ok(s) = std::str::from_utf8(&buf[..len]) {
        if let Ok(path) = FieldPath::parse(s) {
            assert!(path.component != Some(0));
            assert!(path.subcomponent != Some(0));
            assert!(path.seg_id_bytes().len() >= 3);
        }
    }
}

/// 8. Proves `escape` followed by `unescape` is the exact identity on arbitrary ASCII strings
/// under standard HL7 delimiters (`|^~\&`) when no bare `\r` is present.
#[kani::proof]
#[kani::unwind(15)]
fn proof_escape_unescape_roundtrip() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    for i in 0..len {
        kani::assume(buf[i] < 0x80 && buf[i] != b'\r');
    }
    let s = std::str::from_utf8(&buf[..len]).unwrap();
    let delims = Delimiters::STANDARD;
    let escaped = escape::escape(s, &delims);
    let roundtripped = escape::unescape(&escaped, &delims);
    assert_eq!(roundtripped.as_ref(), s);
}

/// 9. Proves `split_messages` never panics and every emitted slice is non-empty and in-bounds.
#[kani::proof]
#[kani::unwind(12)]
fn proof_split_messages_in_bounds() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    let slice = &buf[..len];
    let base = slice.as_ptr() as usize;
    let end = base + len;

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
#[kani::unwind(12)]
fn proof_unescape_utf8_safe_and_bounded_sp() {
    // Part A: Arbitrary valid UTF-8 + arbitrary Delimiters (including escape >= 0x80 or 0).
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);
    let delims = Delimiters {
        field: kani::any(),
        component: kani::any(),
        repetition: kani::any(),
        escape: kani::any(),
        subcomponent: kani::any(),
        truncation: if kani::any() { Some(kani::any()) } else { None },
    };
    if let Ok(s) = std::str::from_utf8(&buf[..len]) {
        let out = escape::unescape(s, &delims);
        assert!(out.len() <= escape::MAX_SP_REPEAT.max(len * 2));
    }

    // Part B: Odd literal `\` followed by any lowercase byte before `\F\` never desyncs.
    let mid: u8 = kani::any();
    kani::assume(mid >= b'a' && mid <= b'z');
    let no_desync_bytes = [b'\\', mid, b'\\', b'F', b'\\'];
    let no_desync = std::str::from_utf8(&no_desync_bytes).unwrap();
    let decoded = escape::unescape(no_desync, &Delimiters::STANDARD);
    let expected = [b'\\', mid, b'|'];
    assert_eq!(decoded.as_bytes(), &expected[..]);

    // Part C: `\.sp999\` memory-amplification DoS is strictly capped at MAX_SP_REPEAT.
    let sp_dos = escape::unescape("\\.sp999\\", &Delimiters::STANDARD);
    assert_eq!(sp_dos.len(), escape::MAX_SP_REPEAT);
}

/// 12. Proves `escape::escape` never corrupts multi-byte UTF-8 even if a delimiter is `0`
/// or collides with a UTF-8 continuation byte.
#[kani::proof]
#[kani::unwind(8)]
fn proof_escape_preserves_non_ascii() {
    let delims = Delimiters {
        field: kani::any(),
        component: kani::any(),
        repetition: kani::any(),
        escape: kani::any(),
        subcomponent: kani::any(),
        truncation: if kani::any() { Some(kani::any()) } else { None },
    };

    // Every valid 2-byte UTF-8 scalar (U+0080..=U+07FF: e.g. 'é', 'ü', 'ñ', '§').
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume((0xC2..=0xDF).contains(&b0));
    kani::assume((0x80..=0xBF).contains(&b1));
    let bytes = [b0, b1];
    let s = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(escape::escape(s, &delims).as_ref(), s);

    // Explicitly verify 3-byte UTF-8 '€' when field delimiter is 0.
    let nul_delims = Delimiters {
        field: 0,
        ..Delimiters::STANDARD
    };
    assert_eq!(escape::escape("€", &nul_delims).as_ref(), "€");
}

/// 13. Proves 4-byte `MSH<X>` never collides with `MSH` in segment lookup or
/// MSH-1/MSH-2 verbatim handling across all uppercase 4th characters `A..=Z`.
#[kani::proof]
#[kani::unwind(10)]
fn proof_segment_id_no_prefix_collision() {
    let x: u8 = kani::any();
    kani::assume((b'A'..=b'Z').contains(&x));
    let raw = [
        b'M', b'S', b'H', b'|', b'^', b'~', b'\\', b'&', b'\r', b'M', b'S', b'H', x, b'|', b'a',
    ];
    let mut tape = Tape::with_capacity(4, 16);
    assert!(index_into_tape(&raw, ParseMode::Lenient, &mut tape).is_ok());
    assert_eq!(tape.segments.len(), 2);
    kani::assume(tape.segments.len() == 2);

    let msg = Message::from_raw_and_tape(&raw, &tape);
    // MSH has 3 fields: "MSH", "|", "^~\&"
    let msh = msg.segment("MSH").unwrap();
    assert_eq!(msh.field_count(), 3);
    assert_eq!(msh.field(1).unwrap().raw_bytes(), b"|");
    assert_eq!(msh.field(2).unwrap().raw_bytes(), b"^~\\&");

    // MSH<X> has 2 fields: "MSH<X>", "a" (NO spurious "|" prepended as field 1)
    let seg4_bytes = [b'M', b'S', b'H', x];
    let seg4_str = std::str::from_utf8(&seg4_bytes).unwrap();
    let mshx = msg.segment(seg4_str).unwrap();
    assert_eq!(mshx.field_count(), 2);
    assert_eq!(mshx.field(1).unwrap().raw_bytes(), b"a");

    // Exact lookup isolation: segments_by_id("MSH") never returns MSH<X> and vice versa.
    assert_eq!(msg.segments_by_id("MSH").count(), 1);
    assert_eq!(msg.segments_by_id(seg4_str).count(), 1);

    // Path query for MSH<X>.1 returns "a".
    let path_bytes = [b'M', b'S', b'H', x, b'.', b'1'];
    let path_str = std::str::from_utf8(&path_bytes).unwrap();
    let path = FieldPath::parse(path_str).unwrap();
    assert_eq!(msg.query_path_raw_bytes(&path), Some(&b"a"[..]));
}
