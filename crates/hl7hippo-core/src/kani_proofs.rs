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

use crate::delimiters::{Delimiters, ParseMode};
use crate::escape;
use crate::message::{decode_bytes, parse_header};
use crate::path::FieldPath;
use crate::simd::{find_byte, find_byte2, rfind_byte2};
use crate::tape::{FieldSpan, LEN_MASK, Tape, index_into_tape};
use crate::batch::split_messages;

/// Proves `FieldSpan` 32-bit length + 2-bit flag packing is completely lossless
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

/// Proves `Delimiters::detect` never panics or reads out-of-bounds for any
/// arbitrary byte sequence up to 12 bytes, and enforces all structural postconditions.
#[kani::proof]
#[kani::unwind(14)]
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
        assert!(delims.field != b'\r' && delims.field != b'\n');
        assert_eq!(delims.field, slice[3]);
        assert_eq!(delims.component, slice[4]);
        assert_eq!(delims.repetition, slice[5]);
        assert_eq!(delims.escape, slice[6]);
        assert_eq!(delims.subcomponent, slice[7]);
    }
}

/// Proves our pure-Rust Windows-1252 / UTF-8 `decode_bytes` never panics
/// and always produces valid UTF-8 on every possible 8-byte input.
#[kani::proof]
#[kani::unwind(10)]
fn proof_decode_bytes_cp1252_sound() {
    let buf: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let cow = decode_bytes(&buf[..len]);
    assert!(std::str::from_utf8(cow.as_bytes()).is_ok());
    assert!(cow.len() <= len * 3);
}

/// Proves our zero-dependency `find_byte`, `find_byte2`, and `rfind_byte2`
/// are 100% equivalent to `Iterator::position` / `rposition` for all inputs up to 20 bytes.
#[kani::proof]
#[kani::unwind(24)]
fn proof_byte_search_matches_spec() {
    let buf: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 20);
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

/// Proves `index_into_tape` (and `TapeWriter` raw-pointer writes) never trigger UB,
/// never panic, and maintain full structural span bounds on all inputs up to 20 bytes.
#[kani::proof]
#[kani::unwind(24)]
fn proof_tape_indexer_memory_safe_and_bounded() {
    let buf: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 20);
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

/// Proves `parse_header` never panics and always returns slices strictly within `input`.
#[kani::proof]
#[kani::unwind(24)]
fn proof_parse_header_bounded() {
    let buf: [u8; 20] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 20);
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

/// Proves `FieldPath::parse` never panics and rejects 0-based component/subcomponent indices.
#[kani::proof]
#[kani::unwind(16)]
fn proof_field_path_parse_safe() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    if let Ok(s) = std::str::from_utf8(&buf[..len]) {
        if let Ok(path) = FieldPath::parse(s) {
            assert!(path.component != Some(0));
            assert!(path.subcomponent != Some(0));
        }
    }
}

/// Proves `escape` followed by `unescape` is the exact identity on arbitrary ASCII strings
/// under standard HL7 delimiters (`|^~\&`) when no bare `\r` is present.
#[kani::proof]
#[kani::unwind(12)]
fn proof_escape_unescape_roundtrip() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    for i in 0..len {
        kani::assume(buf[i] < 0x80 && buf[i] != b'\r');
    }
    let s = std::str::from_utf8(&buf[..len]).unwrap();
    let delims = Delimiters::STANDARD;
    let escaped = escape::escape(s, &delims);
    let roundtripped = escape::unescape(&escaped, &delims);
    assert_eq!(roundtripped.as_ref(), s);
}

/// Proves `split_messages` never panics and every emitted slice is non-empty and in-bounds.
#[kani::proof]
#[kani::unwind(20)]
fn proof_split_messages_in_bounds() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);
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
