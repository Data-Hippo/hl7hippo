//! `hl7hippo-ffi`: C99, CGo, Node.js FFI, and direct JNI bindings for `hl7hippo-core`.
//!
//! Safety preconditions for all exported C-ABI and JNI entry points are documented
//! in `include/hl7hippo.h` and `src/jni.rs`.
#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::c_char;
use std::ptr;
use std::slice;

use hl7hippo_core::tape::index_into_tape;
use hl7hippo_core::{
    Delimiters, FieldPath, FieldSpan, Message, ParseError, ParseMode, SafeHarborConfig,
    SegmentEntry, Tape, escape, parse_header, redact_safe_harbor_into, simd_backend_name,
};

pub mod jni;

// ============================================================================
// Error Codes & Constants (must match include/hl7hippo.h)
// ============================================================================

pub const HL7_OK: i32 = 0;
pub const HL7_ERR_NULL_PTR: i32 = -1;
pub const HL7_ERR_EMPTY_INPUT: i32 = -2;
pub const HL7_ERR_TOO_SHORT: i32 = -3;
pub const HL7_ERR_MISSING_MSH: i32 = -4;
pub const HL7_ERR_INVALID_DELIMITERS: i32 = -5;
pub const HL7_ERR_INVALID_SEGMENT_ID: i32 = -6;
pub const HL7_ERR_INVALID_UTF8: i32 = -7;
pub const HL7_ERR_MESSAGE_TOO_LARGE: i32 = -8;
pub const HL7_ERR_INVALID_PATH: i32 = -9;
pub const HL7_ERR_NOT_FOUND: i32 = -10;
pub const HL7_ERR_OUT_OF_RANGE: i32 = -11;

pub const HL7_MODE_LENIENT: i32 = 0;
pub const HL7_MODE_STRICT: i32 = 1;

pub const HL7_FIELD_HAS_REP: u32 = 1 << 0;
pub const HL7_FIELD_HAS_COMP: u32 = 1 << 1;
pub const HL7_FIELD_HAS_SUB: u32 = 1 << 2;
pub const HL7_FIELD_HAS_ESC: u32 = 1 << 3;
pub const HL7_FIELD_VERBATIM: u32 = 1 << 4;

pub const HL7_HEADER_FLAG_HAS_TRUNC: u8 = 1 << 0;

pub const FLAT_TAPE_HEADER_BYTES: usize = 24;
pub const FLAT_TAPE_HEADER_WORDS: usize = 6;
pub const FLAT_SEGMENT_BYTES: usize = 24;
pub const FLAT_SEGMENT_WORDS: usize = 6;
pub const FLAT_FIELD_BYTES: usize = 12;
pub const FLAT_FIELD_WORDS: usize = 3;

// ============================================================================
// Thread-local reusable arenas for stateless single-call FFI & JNI functions
// ============================================================================

thread_local! {
    pub(crate) static TLS_PARSER: RefCell<Tape> = RefCell::new(Tape::with_capacity(64, 512));
    pub(crate) static TLS_JSON_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
    pub(crate) static TLS_SAFE_HARBOR_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
}

// ============================================================================
// C-ABI Data Structs
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hl7Span {
    pub start: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hl7Header {
    pub delimiters: [u8; 6],
    pub delim_len: u8,
    pub flags: u8,
    pub sending_app: Hl7Span,
    pub sending_facility: Hl7Span,
    pub receiving_app: Hl7Span,
    pub receiving_facility: Hl7Span,
    pub timestamp: Hl7Span,
    pub security: Hl7Span,
    pub message_type: Hl7Span,
    pub trigger_event: Hl7Span,
    pub message_structure: Hl7Span,
    pub control_id: Hl7Span,
    pub processing_id: Hl7Span,
    pub version: Hl7Span,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hl7FlatTapeHeader {
    pub seg_count: u32,
    pub field_count: u32,
    pub delimiters: [u8; 6],
    pub delim_len: u8,
    pub flags: u8,
    pub trim_start: u32,
    pub trim_end: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hl7FlatSegment {
    pub id_u32: u32,
    pub start: u32,
    pub end: u32,
    pub id_len: u32,
    pub first_field: u32,
    pub field_count: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hl7FlatField {
    pub start: u32,
    pub len: u32,
    pub flags: u32,
}

const _: () = {
    assert!(std::mem::size_of::<Hl7FlatTapeHeader>() == FLAT_TAPE_HEADER_BYTES);
    assert!(std::mem::align_of::<Hl7FlatTapeHeader>() == 4);
    assert!(std::mem::size_of::<Hl7FlatSegment>() == FLAT_SEGMENT_BYTES);
    assert!(std::mem::align_of::<Hl7FlatSegment>() == 4);
    assert!(std::mem::size_of::<Hl7FlatField>() == FLAT_FIELD_BYTES);
    assert!(std::mem::align_of::<Hl7FlatField>() == 4);
};

// ============================================================================
// Opaque Handles
// ============================================================================

/// Reusable SIMD parser handle with an embedded borrowed `Hl7Message` slot so
/// `hl7_parse` performs ZERO heap allocations in steady state.
pub struct Hl7Parser {
    mode: ParseMode,
    last_error: i32,
    tape: Box<Tape>,
    borrowed_msg: Box<Hl7Message>,
}

enum MessageStorage {
    Borrowed {
        input_ptr: *const u8,
        trim_start: usize,
        trim_end: usize,
        tape_ptr: *const Tape,
    },
    Owned {
        raw: Vec<u8>,
        tape: Tape,
        orig_trim_start: usize,
    },
}

pub struct Hl7Message {
    is_owned_box: bool,
    storage: MessageStorage,
}

pub struct Hl7FieldPath {
    inner: FieldPath,
}

#[inline(always)]
pub(crate) fn borrow_core_message<'a, 't>(trimmed: &'a [u8], tape: &'t Tape) -> TapeView<'a, 't> {
    TapeView { raw: trimmed, tape }
}

pub(crate) struct TapeView<'a, 't> {
    raw: &'a [u8],
    tape: &'t Tape,
}

impl<'a, 't> TapeView<'a, 't> {
    #[inline(always)]
    pub(crate) fn segment_by_id_bytes(
        &self,
        id_bytes: &[u8],
        target: u32,
        occurrence: usize,
    ) -> Option<&'t SegmentEntry> {
        let mut rem = occurrence;
        for entry in &self.tape.segments {
            if entry.id_u32 == target {
                let f0 = self.tape.fields[entry.first_field as usize];
                if &self.raw[f0.start as usize..f0.end()] == id_bytes {
                    if rem == 0 {
                        return Some(entry);
                    }
                    rem -= 1;
                }
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn field_span(&self, seg: &SegmentEntry, field_idx: usize) -> Option<FieldSpan> {
        if field_idx >= seg.field_count as usize {
            return None;
        }
        Some(self.tape.fields[seg.first_field as usize + field_idx])
    }

    #[inline]
    pub(crate) fn query_path(&self, path: &FieldPath) -> Option<std::borrow::Cow<'a, str>> {
        let seg = self.segment_by_id_bytes(
            path.seg_id_bytes(),
            path.seg_id_u32,
            path.seg_occurrence,
        )?;
        let span = self.field_span(seg, path.field)?;
        let raw = &self.raw[span.start as usize..span.end()];

        if span.is_verbatim() {
            if path.repetition.is_some_and(|r| r > 0)
                || path.component.is_some_and(|c| c > 1)
                || path.subcomponent.is_some_and(|s| s > 1)
            {
                return None;
            }
            return Some(decode_bytes(raw));
        }

        let bytes = slice_field_by_path(raw, path, self.tape.delimiters)?;
        Some(decode_and_maybe_unescape(
            bytes,
            span.has_escape(),
            &self.tape.delimiters,
        ))
    }

    #[inline]
    pub(crate) fn get(&self, path_spec: &str) -> Option<std::borrow::Cow<'a, str>> {
        let path = FieldPath::parse(path_spec).ok()?;
        self.query_path(&path)
    }

    /// Write canonical HL7 JSON matching `hl7hippo_core::Message::write_json` byte-for-byte.
    pub(crate) fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        out.extend_from_slice(b"\"delimiters\":");
        let (enc, enc_len) = self.tape.delimiters.encoding_chars_buf();
        let mut delim_buf = [0u8; 6];
        delim_buf[0] = self.tape.delimiters.field;
        delim_buf[1..1 + enc_len].copy_from_slice(&enc[..enc_len]);
        hl7hippo_core::message::write_json_str(
            out,
            std::str::from_utf8(&delim_buf[..1 + enc_len]).unwrap_or("|^~\\&"),
        );
        out.extend_from_slice(b",\"segments\":[");
        for (si, seg) in self.tape.segments.iter().enumerate() {
            if si > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"id\":");
            let f0 = self.tape.fields[seg.first_field as usize];
            let id_bytes = &self.raw[f0.start as usize..f0.end()];
            let id_str = std::str::from_utf8(id_bytes).unwrap_or("");
            hl7hippo_core::message::write_json_str(out, id_str);
            out.extend_from_slice(b",\"fields\":[");
            for fi in 1..seg.field_count as usize {
                if fi > 1 {
                    out.push(b',');
                }
                let span = self.tape.fields[seg.first_field as usize + fi];
                let fraw = &self.raw[span.start as usize..span.end()];
                let val = if span.is_verbatim() {
                    decode_bytes(fraw)
                } else {
                    decode_and_maybe_unescape(fraw, span.has_escape(), &self.tape.delimiters)
                };
                hl7hippo_core::message::write_json_str(out, &val);
            }
            out.extend_from_slice(b"]}");
        }
        out.extend_from_slice(b"]}");
    }
}

/// Compute per-field structural bitflags (`HAS_REP | HAS_COMP | HAS_SUB | HAS_ESC | VERBATIM`)
/// using SIMD NEON for >=16-byte fields and branchless byte scan for short fields.
#[inline(always)]
pub(crate) fn compute_field_flags(bytes: &[u8], span: FieldSpan, delims: Delimiters) -> u32 {
    if span.is_verbatim() {
        return HL7_FIELD_VERBATIM;
    }
    let len = bytes.len();
    if len == 0 {
        return 0;
    }
    let mut flags = if span.has_escape() {
        HL7_FIELD_HAS_ESC
    } else {
        0
    };
    let rep = delims.repetition;
    let comp = delims.component;
    let sub = delims.subcomponent;

    let mut i = 0usize;

    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        use std::arch::aarch64::*;
        unsafe {
            let ptr = bytes.as_ptr();
            let v_rep = vdupq_n_u8(rep);
            let v_comp = vdupq_n_u8(comp);
            let v_sub = vdupq_n_u8(sub);
            let mut acc_rep = vdupq_n_u8(0);
            let mut acc_comp = vdupq_n_u8(0);
            let mut acc_sub = vdupq_n_u8(0);
            while i + 16 <= len {
                let v = vld1q_u8(ptr.add(i));
                acc_rep = vorrq_u8(acc_rep, vceqq_u8(v, v_rep));
                acc_comp = vorrq_u8(acc_comp, vceqq_u8(v, v_comp));
                acc_sub = vorrq_u8(acc_sub, vceqq_u8(v, v_sub));
                i += 16;
            }
            if vmaxvq_u32(vreinterpretq_u32_u8(acc_rep)) != 0 {
                flags |= HL7_FIELD_HAS_REP;
            }
            if vmaxvq_u32(vreinterpretq_u32_u8(acc_comp)) != 0 {
                flags |= HL7_FIELD_HAS_COMP;
            }
            if vmaxvq_u32(vreinterpretq_u32_u8(acc_sub)) != 0 {
                flags |= HL7_FIELD_HAS_SUB;
            }
        }
    }

    // Branchless tail / short-field scan (zero mispredictions on short HL7 fields).
    while i < len {
        let b = unsafe { *bytes.get_unchecked(i) };
        flags |= ((b == rep) as u32)
            | (((b == comp) as u32) << 1)
            | (((b == sub) as u32) << 2);
        i += 1;
    }

    flags
}

#[inline(always)]
pub(crate) fn decode_bytes<'a>(bytes: &'a [u8]) -> std::borrow::Cow<'a, str> {
    if bytes.is_ascii() {
        return std::borrow::Cow::Borrowed(unsafe { std::str::from_utf8_unchecked(bytes) });
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => {
            let mut s = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                s.push(cp1252_byte_to_char(b));
            }
            std::borrow::Cow::Owned(s)
        }
    }
}

#[inline]
fn cp1252_byte_to_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => b as char,
    }
}

#[inline(always)]
fn decode_and_maybe_unescape<'a>(
    bytes: &'a [u8],
    has_escape: bool,
    delims: &Delimiters,
) -> std::borrow::Cow<'a, str> {
    let s = decode_bytes(bytes);
    if !has_escape {
        return s;
    }
    match s {
        std::borrow::Cow::Borrowed(b) => escape::unescape(b, delims),
        std::borrow::Cow::Owned(o) => {
            std::borrow::Cow::Owned(escape::unescape(&o, delims).into_owned())
        }
    }
}

#[inline(always)]
fn first_split(bytes: &[u8], delim: u8) -> &[u8] {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == delim {
            return &bytes[..i];
        }
        i += 1;
    }
    bytes
}

#[inline(always)]
fn first_split2(bytes: &[u8], d1: u8, d2: u8) -> &[u8] {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == d1 || b == d2 {
            return &bytes[..i];
        }
        i += 1;
    }
    bytes
}

#[inline(always)]
fn nth_split(mut bytes: &[u8], delim: u8, n: usize) -> Option<&[u8]> {
    for _ in 0..n {
        let mut found = None;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == delim {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let pos = found?;
        bytes = &bytes[pos + 1..];
    }
    Some(first_split(bytes, delim))
}

#[inline(always)]
fn slice_field_by_path<'a>(
    mut bytes: &'a [u8],
    path: &FieldPath,
    delims: Delimiters,
) -> Option<&'a [u8]> {
    if let Some(rep_idx) = path.repetition {
        bytes = nth_split(bytes, delims.repetition, rep_idx)?;
        if let Some(comp_1) = path.component {
            bytes = nth_split(bytes, delims.component, comp_1 - 1)?;
        }
    } else if let Some(comp_1) = path.component {
        if comp_1 == 1 {
            bytes = first_split2(bytes, delims.component, delims.repetition);
        } else {
            bytes = first_split(bytes, delims.repetition);
            bytes = nth_split(bytes, delims.component, comp_1 - 1)?;
        }
    }
    if let Some(sub_1) = path.subcomponent {
        bytes = nth_split(bytes, delims.subcomponent, sub_1 - 1)?;
    }
    Some(bytes)
}

impl Hl7Message {
    #[inline(always)]
    pub(crate) unsafe fn parts(&self) -> (&[u8], &Tape, usize) {
        match &self.storage {
            MessageStorage::Borrowed {
                input_ptr,
                trim_start,
                trim_end,
                tape_ptr,
            } => {
                let raw = unsafe {
                    slice::from_raw_parts(input_ptr.add(*trim_start), *trim_end - *trim_start)
                };
                let tape = unsafe { &**tape_ptr };
                (raw, tape, *trim_start)
            }
            MessageStorage::Owned {
                raw,
                tape,
                orig_trim_start,
            } => (raw.as_slice(), tape, *orig_trim_start),
        }
    }

    #[inline(always)]
    pub(crate) unsafe fn as_core_message(&self) -> TapeView<'_, '_> {
        let (raw, tape, _) = unsafe { self.parts() };
        TapeView { raw, tape }
    }

    #[inline(always)]
    pub(crate) unsafe fn as_hl7_message(&self) -> Message<'_, '_> {
        match &self.storage {
            MessageStorage::Borrowed {
                input_ptr,
                trim_end,
                tape_ptr,
                ..
            } => {
                let raw_full = unsafe { slice::from_raw_parts(*input_ptr, *trim_end) };
                let tape = unsafe { &**tape_ptr };
                Message::from_raw_and_tape(raw_full, tape)
            }
            MessageStorage::Owned { raw, tape, .. } => {
                Message::from_raw_and_tape(raw.as_slice(), tape)
            }
        }
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

#[inline]
pub(crate) fn error_code(err: ParseError) -> i32 {
    match err {
        ParseError::EmptyInput => HL7_ERR_EMPTY_INPUT,
        ParseError::TooShort => HL7_ERR_TOO_SHORT,
        ParseError::MissingMshHeader => HL7_ERR_MISSING_MSH,
        ParseError::InvalidDelimiters => HL7_ERR_INVALID_DELIMITERS,
        ParseError::InvalidSegmentId { .. } => HL7_ERR_INVALID_SEGMENT_ID,
        ParseError::InvalidUtf8 { .. } => HL7_ERR_INVALID_UTF8,
        ParseError::MessageTooLarge { .. } => HL7_ERR_MESSAGE_TOO_LARGE,
        ParseError::InvalidPath(_) => HL7_ERR_INVALID_PATH,
    }
}

#[inline]
pub(crate) fn delims_from_slice(bytes: &[u8]) -> Delimiters {
    if bytes.len() < 5 {
        return Delimiters::STANDARD;
    }
    Delimiters {
        field: bytes[0],
        component: bytes[1],
        repetition: bytes[2],
        escape: bytes[3],
        subcomponent: bytes[4],
        truncation: if bytes.len() >= 6 && bytes[5] != 0 {
            Some(bytes[5])
        } else {
            None
        },
    }
}

#[inline(always)]
pub(crate) fn pack_delimiters(d: Delimiters) -> ([u8; 6], u8, u8) {
    let trunc = d.truncation.unwrap_or(0);
    let (len, flags) = if d.truncation.is_some() {
        (6u8, HL7_HEADER_FLAG_HAS_TRUNC)
    } else {
        (5u8, 0u8)
    };
    (
        [d.field, d.component, d.repetition, d.escape, d.subcomponent, trunc],
        len,
        flags,
    )
}

#[inline(always)]
unsafe fn copy_bytes_to_out(src: &[u8], out_buf: *mut u8, out_cap: usize) -> i64 {
    let needed = src.len();
    if !out_buf.is_null() && needed <= out_cap && needed > 0 {
        unsafe { ptr::copy_nonoverlapping(src.as_ptr(), out_buf, needed) };
    }
    needed as i64
}

/// Compute exact byte size of the flat binary tape for `tape`.
#[inline(always)]
pub(crate) fn flat_tape_byte_len(tape: &Tape) -> usize {
    FLAT_TAPE_HEADER_BYTES
        + tape.segments.len() * FLAT_SEGMENT_BYTES
        + tape.fields.len() * FLAT_FIELD_BYTES
}

/// Serialize `tape` + `trimmed` into the flat binary tape layout (`out_buf`), computing
/// per-field `HAS_REP|HAS_COMP|HAS_SUB|HAS_ESC|VERBATIM` bitflags and adjusting all
/// offsets by `trim_start` so every span directly slices the caller's original input buffer.
#[inline]
pub(crate) unsafe fn write_flat_tape_from_parts(
    trimmed: &[u8],
    tape: &Tape,
    trim_start: usize,
    trim_end: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    let seg_count = tape.segments.len();
    let field_count = tape.fields.len();
    let total = flat_tape_byte_len(tape);

    if out_buf.is_null() || out_cap < total {
        return total as i64;
    }

    let (delimiters, delim_len, hdr_flags) = pack_delimiters(tape.delimiters);
    let hdr = Hl7FlatTapeHeader {
        seg_count: seg_count as u32,
        field_count: field_count as u32,
        delimiters,
        delim_len,
        flags: hdr_flags,
        trim_start: trim_start as u32,
        trim_end: trim_end as u32,
    };

    let delta = trim_start as u32;
    let delims = tape.delimiters;

    unsafe {
        ptr::copy_nonoverlapping(
            &hdr as *const Hl7FlatTapeHeader as *const u8,
            out_buf,
            FLAT_TAPE_HEADER_BYTES,
        );

        let mut seg_dst = out_buf.add(FLAT_TAPE_HEADER_BYTES) as *mut Hl7FlatSegment;
        for &s in &tape.segments {
            let f0 = *tape.fields.get_unchecked(s.first_field as usize);
            let flat_seg = Hl7FlatSegment {
                id_u32: s.id_u32,
                start: s.start + delta,
                end: s.end + delta,
                id_len: f0.len() as u32,
                first_field: s.first_field,
                field_count: s.field_count,
            };
            ptr::write_unaligned(seg_dst, flat_seg);
            seg_dst = seg_dst.add(1);
        }

        let mut field_dst =
            out_buf.add(FLAT_TAPE_HEADER_BYTES + seg_count * FLAT_SEGMENT_BYTES)
                as *mut Hl7FlatField;
        for &f in &tape.fields {
            let flen = f.len();
            let fstart = f.start as usize;
            let fbytes = trimmed.get_unchecked(fstart..fstart + flen);
            let flags = compute_field_flags(fbytes, f, delims);
            let flat_field = Hl7FlatField {
                start: f.start + delta,
                len: flen as u32,
                flags,
            };
            ptr::write_unaligned(field_dst, flat_field);
            field_dst = field_dst.add(1);
        }
    }

    total as i64
}

// ============================================================================
// Parser Lifecycle
// ============================================================================

fn new_parser_with_mode(mode: ParseMode) -> *mut Hl7Parser {
    let tape = Box::new(Tape::with_capacity(64, 512));
    let tape_ptr = tape.as_ref() as *const Tape;
    let borrowed_msg = Box::new(Hl7Message {
        is_owned_box: false,
        storage: MessageStorage::Borrowed {
            input_ptr: ptr::null(),
            trim_start: 0,
            trim_end: 0,
            tape_ptr,
        },
    });
    Box::into_raw(Box::new(Hl7Parser {
        mode,
        last_error: HL7_OK,
        tape,
        borrowed_msg,
    }))
}

#[no_mangle]
pub extern "C" fn hl7_parser_new() -> *mut Hl7Parser {
    new_parser_with_mode(ParseMode::Lenient)
}

#[no_mangle]
pub extern "C" fn hl7_parser_new_strict() -> *mut Hl7Parser {
    new_parser_with_mode(ParseMode::Strict)
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parser_set_mode(parser: *mut Hl7Parser, mode: i32) -> i32 {
    if parser.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let p = unsafe { &mut *parser };
    p.mode = if mode == HL7_MODE_STRICT {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    HL7_OK
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parser_last_error(parser: *const Hl7Parser) -> i32 {
    if parser.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    unsafe { (*parser).last_error }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parser_free(parser: *mut Hl7Parser) {
    if !parser.is_null() {
        unsafe { drop(Box::from_raw(parser)) };
    }
}

// ============================================================================
// Message Parsing
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_parse(
    parser: *mut Hl7Parser,
    input_ptr: *const u8,
    input_len: usize,
) -> *mut Hl7Message {
    if parser.is_null() {
        return ptr::null_mut();
    }
    let p = unsafe { &mut *parser };
    if input_ptr.is_null() {
        p.last_error = HL7_ERR_NULL_PTR;
        return ptr::null_mut();
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    match index_into_tape(input, p.mode, &mut p.tape) {
        Ok(()) => {
            p.last_error = HL7_OK;
            let tape_ptr = p.tape.as_ref() as *const Tape;
            p.borrowed_msg.storage = MessageStorage::Borrowed {
                input_ptr,
                trim_start: p.tape.trim_start,
                trim_end: p.tape.trim_end,
                tape_ptr,
            };
            p.borrowed_msg.as_mut() as *mut Hl7Message
        }
        Err(e) => {
            p.last_error = error_code(e);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parse_owned(
    input_ptr: *const u8,
    input_len: usize,
) -> *mut Hl7Message {
    if input_ptr.is_null() {
        return ptr::null_mut();
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    let res = TLS_PARSER.with(|cell| {
        let mut tape = cell.borrow_mut();
        index_into_tape(input, ParseMode::Lenient, &mut tape)?;
        let orig_trim_start = tape.trim_start;
        let raw = input[tape.trim_start..tape.trim_end].to_vec();
        let mut owned_tape = tape.clone();
        owned_tape.trim_start = 0;
        owned_tape.trim_end = raw.len();
        Ok::<_, ParseError>((raw, owned_tape, orig_trim_start))
    });
    match res {
        Ok((raw, tape, orig_trim_start)) => Box::into_raw(Box::new(Hl7Message {
            is_owned_box: true,
            storage: MessageStorage::Owned {
                raw,
                tape,
                orig_trim_start,
            },
        })),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parser_parse_owned(
    parser: *mut Hl7Parser,
    input_ptr: *const u8,
    input_len: usize,
) -> *mut Hl7Message {
    if parser.is_null() {
        return ptr::null_mut();
    }
    let p = unsafe { &mut *parser };
    if input_ptr.is_null() {
        p.last_error = HL7_ERR_NULL_PTR;
        return ptr::null_mut();
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    match index_into_tape(input, p.mode, &mut p.tape) {
        Ok(()) => {
            p.last_error = HL7_OK;
            let orig_trim_start = p.tape.trim_start;
            let raw = input[p.tape.trim_start..p.tape.trim_end].to_vec();
            let mut owned_tape = (*p.tape).clone();
            owned_tape.trim_start = 0;
            owned_tape.trim_end = raw.len();
            Box::into_raw(Box::new(Hl7Message {
                is_owned_box: true,
                storage: MessageStorage::Owned {
                    raw,
                    tape: owned_tape,
                    orig_trim_start,
                },
            }))
        }
        Err(e) => {
            p.last_error = error_code(e);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_free(msg: *mut Hl7Message) {
    if !msg.is_null() && unsafe { (*msg).is_owned_box } {
        unsafe { drop(Box::from_raw(msg)) };
    }
}

// ============================================================================
// Single-Call Flat Binary Tape Dump
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_parse_to_flat_tape(
    input_ptr: *const u8,
    input_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if input_ptr.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    TLS_PARSER.with(|cell| {
        let mut tape = cell.borrow_mut();
        if let Err(e) = index_into_tape(input, ParseMode::Lenient, &mut tape) {
            return error_code(e) as i64;
        }
        let trimmed = &input[tape.trim_start..tape.trim_end];
        unsafe {
            write_flat_tape_from_parts(
                trimmed,
                &tape,
                tape.trim_start,
                tape.trim_end,
                out_buf,
                out_cap,
            )
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parse_to_flat_tape_u32(
    input_ptr: *const u8,
    input_len: usize,
    out_u32_buf: *mut u32,
    out_u32_cap: usize,
) -> i64 {
    let ret = unsafe {
        hl7_parse_to_flat_tape(
            input_ptr,
            input_len,
            out_u32_buf as *mut u8,
            out_u32_cap.saturating_mul(4),
        )
    };
    if ret < 0 { ret } else { ret / 4 }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parser_parse_to_flat_tape(
    parser: *mut Hl7Parser,
    input_ptr: *const u8,
    input_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if parser.is_null() || input_ptr.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let p = unsafe { &mut *parser };
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    match index_into_tape(input, p.mode, &mut p.tape) {
        Ok(()) => {
            p.last_error = HL7_OK;
            let trimmed = &input[p.tape.trim_start..p.tape.trim_end];
            unsafe {
                write_flat_tape_from_parts(
                    trimmed,
                    &p.tape,
                    p.tape.trim_start,
                    p.tape.trim_end,
                    out_buf,
                    out_cap,
                )
            }
        }
        Err(e) => {
            let code = error_code(e);
            p.last_error = code;
            code as i64
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_export_flat(
    msg: *const Hl7Message,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let (raw, tape, trim_start) = unsafe { (*msg).parts() };
    let trim_end = trim_start + raw.len();
    unsafe { write_flat_tape_from_parts(raw, tape, trim_start, trim_end, out_buf, out_cap) }
}

// ============================================================================
// Zero-Copy Tape & Message Inspection
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_message_segment_count(msg: *const Hl7Message) -> usize {
    if msg.is_null() {
        return 0;
    }
    let (_, tape, _) = unsafe { (*msg).parts() };
    tape.segments.len()
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_field_count_total(msg: *const Hl7Message) -> usize {
    if msg.is_null() {
        return 0;
    }
    let (_, tape, _) = unsafe { (*msg).parts() };
    tape.fields.len()
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_delimiters(
    msg: *const Hl7Message,
    out_delims_6: *mut u8,
) -> i32 {
    if msg.is_null() || out_delims_6.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (_, tape, _) = unsafe { (*msg).parts() };
    let (buf, len, _) = pack_delimiters(tape.delimiters);
    unsafe { ptr::copy_nonoverlapping(buf.as_ptr(), out_delims_6, 6) };
    len as i32
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_segment_id(
    msg: *const Hl7Message,
    seg_idx: usize,
    out_buf_4: *mut c_char,
) -> i32 {
    if msg.is_null() || out_buf_4.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (raw, tape, _) = unsafe { (*msg).parts() };
    let Some(seg) = tape.segments.get(seg_idx) else {
        return HL7_ERR_OUT_OF_RANGE;
    };
    let f0 = tape.fields[seg.first_field as usize];
    let id = &raw[f0.start as usize..f0.end()];
    let copy_len = id.len().min(3);
    unsafe {
        ptr::copy_nonoverlapping(id.as_ptr(), out_buf_4 as *mut u8, copy_len);
        *out_buf_4.add(copy_len) = 0;
    }
    copy_len as i32
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_segment_span(
    msg: *const Hl7Message,
    seg_idx: usize,
    out_start: *mut u32,
    out_len: *mut u32,
) -> i32 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (_, tape, trim_start) = unsafe { (*msg).parts() };
    let Some(seg) = tape.segments.get(seg_idx) else {
        return HL7_ERR_OUT_OF_RANGE;
    };
    if !out_start.is_null() {
        unsafe { *out_start = seg.start + trim_start as u32 };
    }
    if !out_len.is_null() {
        unsafe { *out_len = seg.end - seg.start };
    }
    HL7_OK
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_segment_field_count(
    msg: *const Hl7Message,
    seg_idx: usize,
) -> i32 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (_, tape, _) = unsafe { (*msg).parts() };
    let Some(seg) = tape.segments.get(seg_idx) else {
        return HL7_ERR_OUT_OF_RANGE;
    };
    seg.field_count as i32
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_find_segment(
    msg: *const Hl7Message,
    seg_id_ptr: *const c_char,
    seg_id_len: usize,
    occurrence: usize,
) -> i32 {
    if msg.is_null() || seg_id_ptr.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (raw, tape, _) = unsafe { (*msg).parts() };
    let id_slice = unsafe { slice::from_raw_parts(seg_id_ptr as *const u8, seg_id_len) };
    let target = SegmentEntry::pack_id_slice(id_slice);
    let mut rem = occurrence;
    for (idx, seg) in tape.segments.iter().enumerate() {
        if seg.id_u32 == target {
            let f0 = tape.fields[seg.first_field as usize];
            if &raw[f0.start as usize..f0.end()] == id_slice {
                if rem == 0 {
                    return idx as i32;
                }
                rem -= 1;
            }
        }
    }
    HL7_ERR_NOT_FOUND
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_field_span(
    msg: *const Hl7Message,
    seg_idx: usize,
    field_idx: usize,
    out_start: *mut u32,
    out_len: *mut u32,
    out_flags: *mut u32,
) -> i32 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (raw, tape, trim_start) = unsafe { (*msg).parts() };
    let Some(seg) = tape.segments.get(seg_idx) else {
        return HL7_ERR_OUT_OF_RANGE;
    };
    if field_idx >= seg.field_count as usize {
        return HL7_ERR_OUT_OF_RANGE;
    }
    let span = tape.fields[seg.first_field as usize + field_idx];
    if !out_start.is_null() {
        unsafe { *out_start = span.start + trim_start as u32 };
    }
    if !out_len.is_null() {
        unsafe { *out_len = span.len() as u32 };
    }
    if !out_flags.is_null() {
        let fbytes = &raw[span.start as usize..span.end()];
        unsafe { *out_flags = compute_field_flags(fbytes, span, tape.delimiters) };
    }
    HL7_OK
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_field_ptr(
    msg: *const Hl7Message,
    seg_idx: usize,
    field_idx: usize,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
    out_flags: *mut u32,
) -> i32 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (raw, tape, _) = unsafe { (*msg).parts() };
    let Some(seg) = tape.segments.get(seg_idx) else {
        return HL7_ERR_OUT_OF_RANGE;
    };
    if field_idx >= seg.field_count as usize {
        return HL7_ERR_OUT_OF_RANGE;
    }
    let span = tape.fields[seg.first_field as usize + field_idx];
    let slice = &raw[span.start as usize..span.end()];
    if !out_ptr.is_null() {
        unsafe { *out_ptr = slice.as_ptr() };
    }
    if !out_len.is_null() {
        unsafe { *out_len = slice.len() };
    }
    if !out_flags.is_null() {
        unsafe { *out_flags = compute_field_flags(slice, span, tape.delimiters) };
    }
    HL7_OK
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_raw_bytes(
    msg: *const Hl7Message,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> i32 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let (raw, _, _) = unsafe { (*msg).parts() };
    if !out_ptr.is_null() {
        unsafe { *out_ptr = raw.as_ptr() };
    }
    if !out_len.is_null() {
        unsafe { *out_len = raw.len() };
    }
    HL7_OK
}

// ============================================================================
// Path Queries
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_message_get_path(
    msg: *const Hl7Message,
    path_ptr: *const c_char,
    path_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if msg.is_null() || path_ptr.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let path_bytes = unsafe { slice::from_raw_parts(path_ptr as *const u8, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_bytes) else {
        return HL7_ERR_INVALID_PATH as i64;
    };
    let Ok(path) = FieldPath::parse(path_str) else {
        return HL7_ERR_INVALID_PATH as i64;
    };
    let view = unsafe { (*msg).as_core_message() };
    match view.query_path(&path) {
        Some(val) => unsafe { copy_bytes_to_out(val.as_bytes(), out_buf, out_cap) },
        None => HL7_ERR_NOT_FOUND as i64,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_path_compile(
    path_ptr: *const c_char,
    path_len: usize,
) -> *mut Hl7FieldPath {
    if path_ptr.is_null() {
        return ptr::null_mut();
    }
    let path_bytes = unsafe { slice::from_raw_parts(path_ptr as *const u8, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_bytes) else {
        return ptr::null_mut();
    };
    match FieldPath::parse(path_str) {
        Ok(inner) => Box::into_raw(Box::new(Hl7FieldPath { inner })),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_path_free(path: *mut Hl7FieldPath) {
    if !path.is_null() {
        unsafe { drop(Box::from_raw(path)) };
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_message_get_compiled_path(
    msg: *const Hl7Message,
    path: *const Hl7FieldPath,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if msg.is_null() || path.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let view = unsafe { (*msg).as_core_message() };
    match view.query_path(&unsafe { &*path }.inner) {
        Some(val) => unsafe { copy_bytes_to_out(val.as_bytes(), out_buf, out_cap) },
        None => HL7_ERR_NOT_FOUND as i64,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_get_path_bytes(
    input_ptr: *const u8,
    input_len: usize,
    path_ptr: *const c_char,
    path_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if input_ptr.is_null() || path_ptr.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let path_bytes = unsafe { slice::from_raw_parts(path_ptr as *const u8, path_len) };
    let Ok(path_str) = std::str::from_utf8(path_bytes) else {
        return HL7_ERR_INVALID_PATH as i64;
    };
    let Ok(path) = FieldPath::parse(path_str) else {
        return HL7_ERR_INVALID_PATH as i64;
    };
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    TLS_PARSER.with(|cell| {
        let mut tape = cell.borrow_mut();
        if let Err(e) = index_into_tape(input, ParseMode::Lenient, &mut tape) {
            return error_code(e) as i64;
        }
        let trimmed = &input[tape.trim_start..tape.trim_end];
        let view = TapeView {
            raw: trimmed,
            tape: &tape,
        };
        match view.query_path(&path) {
            Some(val) => unsafe { copy_bytes_to_out(val.as_bytes(), out_buf, out_cap) },
            None => HL7_ERR_NOT_FOUND as i64,
        }
    })
}

// ============================================================================
// Fast Canonical JSON Serialization
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_message_to_json(
    msg: *const Hl7Message,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let view = unsafe { (*msg).as_core_message() };
    TLS_JSON_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        view.write_json(&mut buf);
        unsafe { copy_bytes_to_out(&buf, out_buf, out_cap) }
    })
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parse_to_json(
    input_ptr: *const u8,
    input_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if input_ptr.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    TLS_PARSER.with(|pcell| {
        let mut tape = pcell.borrow_mut();
        if let Err(e) = index_into_tape(input, ParseMode::Lenient, &mut tape) {
            return error_code(e) as i64;
        }
        let trimmed = &input[tape.trim_start..tape.trim_end];
        let view = TapeView {
            raw: trimmed,
            tape: &tape,
        };
        TLS_JSON_BUF.with(|bcell| {
            let mut buf = bcell.borrow_mut();
            buf.clear();
            view.write_json(&mut buf);
            unsafe { copy_bytes_to_out(&buf, out_buf, out_cap) }
        })
    })
}

// ============================================================================
// HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_message_redact_safe_harbor(
    msg: *const Hl7Message,
    reference_year: u16,
    replacement_ptr: *const u8,
    replacement_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if msg.is_null() {
        return HL7_ERR_NULL_PTR as i64;
    }
    if replacement_ptr.is_null() && replacement_len > 0 {
        return HL7_ERR_NULL_PTR as i64;
    }
    let mut cfg = SafeHarborConfig::default();
    if reference_year != 0 {
        cfg.reference_year = reference_year;
    }
    if !replacement_ptr.is_null() {
        let repl_slice = if replacement_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(replacement_ptr, replacement_len) }
        };
        cfg.replacement = String::from_utf8_lossy(repl_slice).into_owned();
    }
    let core_msg = unsafe { (*msg).as_hl7_message() };
    TLS_SAFE_HARBOR_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let _ = redact_safe_harbor_into(&core_msg, &cfg, &mut buf);
        unsafe { copy_bytes_to_out(&buf, out_buf, out_cap) }
    })
}

// ============================================================================
// Sub-100ns Header-Only Routing
// ============================================================================

#[inline(always)]
fn to_span(base: usize, slice: &[u8]) -> Hl7Span {
    if slice.is_empty() {
        Hl7Span { start: 0, len: 0 }
    } else {
        Hl7Span {
            start: (slice.as_ptr() as usize - base) as u32,
            len: slice.len() as u32,
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_parse_header_fast(
    input_ptr: *const u8,
    input_len: usize,
    out_header: *mut Hl7Header,
) -> i32 {
    if input_ptr.is_null() || out_header.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let input = unsafe { slice::from_raw_parts(input_ptr, input_len) };
    let hdr = match parse_header(input) {
        Ok(h) => h,
        Err(e) => return error_code(e),
    };
    let base = input_ptr as usize;
    let (delimiters, delim_len, flags) = pack_delimiters(hdr.delimiters);
    unsafe {
        *out_header = Hl7Header {
            delimiters,
            delim_len,
            flags,
            sending_app: to_span(base, hdr.sending_app),
            sending_facility: to_span(base, hdr.sending_facility),
            receiving_app: to_span(base, hdr.receiving_app),
            receiving_facility: to_span(base, hdr.receiving_facility),
            timestamp: to_span(base, hdr.timestamp),
            security: to_span(base, hdr.security),
            message_type: to_span(base, hdr.message_type),
            trigger_event: to_span(base, hdr.trigger_event),
            message_structure: to_span(base, hdr.message_structure),
            control_id: to_span(base, hdr.control_id),
            processing_id: to_span(base, hdr.processing_id),
            version: to_span(base, hdr.version),
        };
    }
    HL7_OK
}

// ============================================================================
// Escape / Unescape Helpers
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn hl7_unescape(
    input_ptr: *const u8,
    input_len: usize,
    delims: *const u8,
    delim_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if input_ptr.is_null() && input_len > 0 {
        return HL7_ERR_NULL_PTR as i64;
    }
    let input = if input_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(input_ptr, input_len) }
    };
    let d = if delims.is_null() || delim_len == 0 {
        Delimiters::STANDARD
    } else {
        delims_from_slice(unsafe { slice::from_raw_parts(delims, delim_len) })
    };
    let text = decode_bytes(input);
    let unescaped = escape::unescape(&text, &d);
    unsafe { copy_bytes_to_out(unescaped.as_bytes(), out_buf, out_cap) }
}

#[no_mangle]
pub unsafe extern "C" fn hl7_escape(
    input_ptr: *const u8,
    input_len: usize,
    delims: *const u8,
    delim_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if input_ptr.is_null() && input_len > 0 {
        return HL7_ERR_NULL_PTR as i64;
    }
    let input = if input_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(input_ptr, input_len) }
    };
    let d = if delims.is_null() || delim_len == 0 {
        Delimiters::STANDARD
    } else {
        delims_from_slice(unsafe { slice::from_raw_parts(delims, delim_len) })
    };
    let text = decode_bytes(input);
    let escaped = escape::escape(&text, &d);
    unsafe { copy_bytes_to_out(escaped.as_bytes(), out_buf, out_cap) }
}

// ============================================================================
// Diagnostics & Version Info
// ============================================================================

#[no_mangle]
pub extern "C" fn hl7_simd_backend() -> *const c_char {
    match simd_backend_name() {
        "aarch64-neon-64B" => c"aarch64-neon-64B".as_ptr(),
        "x86_64-avx512bw-64B" => c"x86_64-avx512bw-64B".as_ptr(),
        "x86_64-avx2-64B" => c"x86_64-avx2-64B".as_ptr(),
        "x86_64-sse2-64B" => c"x86_64-sse2-64B".as_ptr(),
        "pure-safe-swar-64B" => c"pure-safe-swar-64B".as_ptr(),
        _ => c"scalar-64B".as_ptr(),
    }
}

#[no_mangle]
pub extern "C" fn hl7_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn hl7_error_message(code: i32) -> *const c_char {
    match code {
        HL7_OK => c"ok".as_ptr(),
        HL7_ERR_NULL_PTR => c"null pointer argument".as_ptr(),
        HL7_ERR_EMPTY_INPUT => c"empty HL7 input".as_ptr(),
        HL7_ERR_TOO_SHORT => c"HL7 input too short to contain MSH header".as_ptr(),
        HL7_ERR_MISSING_MSH => c"HL7 message must start with MSH (or FHS/BHS)".as_ptr(),
        HL7_ERR_INVALID_DELIMITERS => c"invalid or incomplete MSH-1/MSH-2 delimiters".as_ptr(),
        HL7_ERR_INVALID_SEGMENT_ID => c"invalid 3-character segment ID".as_ptr(),
        HL7_ERR_INVALID_UTF8 => c"invalid UTF-8 in strict mode".as_ptr(),
        HL7_ERR_MESSAGE_TOO_LARGE => c"HL7 message exceeds 1 GiB tape limit".as_ptr(),
        HL7_ERR_INVALID_PATH => c"invalid HL7 field path".as_ptr(),
        HL7_ERR_NOT_FOUND => c"requested segment or field not found".as_ptr(),
        HL7_ERR_OUT_OF_RANGE => c"segment or field index out of range".as_ptr(),
        _ => c"unknown HL7 error code".as_ptr(),
    }
}

// ============================================================================
// Unit Tests (C-ABI, Flat Tape Layout + Per-Field Flags, Header, JSON, Escape)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    const SAMPLE_ADT: &[u8] = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r",
        "EVN|A01|20260115143022\r",
        "PID|1||MRN12345^^^METRO&ISO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR||19840719|F|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||(617)555-0100\r",
        "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654\r",
        "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r",
        "OBX|2|ST|NOTE^Clinical Note^L||Patient reports \\F\\mild\\F\\ pain \\.br\\Line 2 & \\T\\ more\r",
    )
    .as_bytes();

    #[test]
    fn c_abi_parser_borrowed_and_owned_inspection() {
        unsafe {
            let parser = hl7_parser_new();
            assert!(!parser.is_null());

            let msg = hl7_parse(parser, SAMPLE_ADT.as_ptr(), SAMPLE_ADT.len());
            assert!(!msg.is_null());
            assert_eq!(hl7_parser_last_error(parser), HL7_OK);
            assert_eq!(hl7_message_segment_count(msg), 6);

            let mut delims = [0u8; 6];
            let dlen = hl7_message_delimiters(msg, delims.as_mut_ptr());
            assert_eq!(dlen, 5);
            assert_eq!(&delims[..5], b"|^~\\&");

            let mut id_buf = [0 as c_char; 4];
            assert_eq!(hl7_message_segment_id(msg, 2, id_buf.as_mut_ptr()), 3);
            assert_eq!(CStr::from_ptr(id_buf.as_ptr()).to_str().unwrap(), "PID");

            assert_eq!(hl7_message_find_segment(msg, c"OBX".as_ptr(), 3, 0), 4);
            assert_eq!(hl7_message_find_segment(msg, c"OBX".as_ptr(), 3, 1), 5);
            assert_eq!(
                hl7_message_find_segment(msg, c"OBX".as_ptr(), 3, 2),
                HL7_ERR_NOT_FOUND
            );

            // PID-3 has REP + COMP + SUB, no ESC
            let mut start = 0u32;
            let mut len = 0u32;
            let mut flags = 0u32;
            assert_eq!(
                hl7_message_field_span(msg, 2, 3, &mut start, &mut len, &mut flags),
                HL7_OK
            );
            assert_eq!(
                flags,
                HL7_FIELD_HAS_REP | HL7_FIELD_HAS_COMP | HL7_FIELD_HAS_SUB
            );

            // PID-5 ("DOE^JANE^M^JR") has only COMP
            assert_eq!(
                hl7_message_field_span(msg, 2, 5, &mut start, &mut len, &mut flags),
                HL7_OK
            );
            assert_eq!(
                &SAMPLE_ADT[start as usize..(start + len) as usize],
                b"DOE^JANE^M^JR"
            );
            assert_eq!(flags, HL7_FIELD_HAS_COMP);

            // PID-7 ("19840719") is pure scalar: flags == 0
            assert_eq!(
                hl7_message_field_span(msg, 2, 7, &mut start, &mut len, &mut flags),
                HL7_OK
            );
            assert_eq!(&SAMPLE_ADT[start as usize..(start + len) as usize], b"19840719");
            assert_eq!(flags, 0);

            // OBX[1].5 has ESC and SUB (`&`)
            assert_eq!(
                hl7_message_field_span(msg, 5, 5, &mut start, &mut len, &mut flags),
                HL7_OK
            );
            assert_eq!(flags, HL7_FIELD_HAS_ESC | HL7_FIELD_HAS_SUB);

            // MSH-2 has VERBATIM only (no split/unescape)
            assert_eq!(
                hl7_message_field_span(msg, 0, 2, &mut start, &mut len, &mut flags),
                HL7_OK
            );
            assert_eq!(&SAMPLE_ADT[start as usize..(start + len) as usize], b"^~\\&");
            assert_eq!(flags, HL7_FIELD_VERBATIM);

            // Direct zero-copy pointer
            let mut fptr: *const u8 = ptr::null();
            let mut flen = 0usize;
            assert_eq!(
                hl7_message_field_ptr(msg, 0, 10, &mut fptr, &mut flen, &mut flags),
                HL7_OK
            );
            assert_eq!(slice::from_raw_parts(fptr, flen), b"MSG00001");
            assert_eq!(flags, 0);

            // Path queries including unescape + buffer sizing
            let mut out = [0u8; 256];
            let p1 = b"PID.5.1";
            let n = hl7_message_get_path(
                msg,
                p1.as_ptr() as *const c_char,
                p1.len(),
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(n, 3);
            assert_eq!(&out[..3], b"DOE");

            let p2 = b"OBX[1].5";
            let needed = hl7_message_get_path(
                msg,
                p2.as_ptr() as *const c_char,
                p2.len(),
                ptr::null_mut(),
                0,
            );
            assert!(needed > 10);
            let written = hl7_message_get_path(
                msg,
                p2.as_ptr() as *const c_char,
                p2.len(),
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(written, needed);
            assert_eq!(
                std::str::from_utf8(&out[..written as usize]).unwrap(),
                "Patient reports |mild| pain \nLine 2 & & more"
            );

            // Compiled path query
            let cp = hl7_path_compile(c"PID.3(1).1".as_ptr(), 10);
            assert!(!cp.is_null());
            let cn = hl7_message_get_compiled_path(msg, cp, out.as_mut_ptr(), out.len());
            assert_eq!(&out[..cn as usize], b"SSN999");
            hl7_path_free(cp);

            hl7_message_free(msg);

            let owned = hl7_parse_owned(SAMPLE_ADT.as_ptr(), SAMPLE_ADT.len());
            assert!(!owned.is_null());
            hl7_parser_free(parser);

            assert_eq!(hl7_message_segment_count(owned), 6);
            let n2 = hl7_message_get_path(
                owned,
                c"MSH.10".as_ptr(),
                6,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(&out[..n2 as usize], b"MSG00001");
            hl7_message_free(owned);
        }
    }

    #[test]
    fn flat_tape_binary_layout_flags_and_mllp_offset_adjustment() {
        unsafe {
            let needed_words = hl7_parse_to_flat_tape_u32(
                SAMPLE_ADT.as_ptr(),
                SAMPLE_ADT.len(),
                ptr::null_mut(),
                0,
            );
            assert!(needed_words > FLAT_TAPE_HEADER_WORDS as i64);

            let mut u32_buf = vec![0u32; needed_words as usize];
            let written_words = hl7_parse_to_flat_tape_u32(
                SAMPLE_ADT.as_ptr(),
                SAMPLE_ADT.len(),
                u32_buf.as_mut_ptr(),
                u32_buf.len(),
            );
            assert_eq!(written_words, needed_words);

            let hdr = ptr::read_unaligned(u32_buf.as_ptr() as *const Hl7FlatTapeHeader);
            assert_eq!(hdr.seg_count, 6);
            assert_eq!(hdr.delim_len, 5);
            assert_eq!(hdr.flags, 0);
            assert_eq!(&hdr.delimiters[..5], b"|^~\\&");
            assert_eq!(hdr.trim_start, 0);
            assert_eq!(
                written_words as usize,
                FLAT_TAPE_HEADER_WORDS
                    + hdr.seg_count as usize * FLAT_SEGMENT_WORDS
                    + hdr.field_count as usize * FLAT_FIELD_WORDS
            );

            let segs = slice::from_raw_parts(
                (u32_buf.as_ptr() as *const u8).add(FLAT_TAPE_HEADER_BYTES)
                    as *const Hl7FlatSegment,
                hdr.seg_count as usize,
            );
            let fields = slice::from_raw_parts(
                (u32_buf.as_ptr() as *const u8)
                    .add(FLAT_TAPE_HEADER_BYTES + hdr.seg_count as usize * FLAT_SEGMENT_BYTES)
                    as *const Hl7FlatField,
                hdr.field_count as usize,
            );

            // Check PID segment (index 2)
            assert_eq!(segs[2].id_u32, SegmentEntry::pack_id(*b"PID"));
            assert_eq!(segs[2].id_len, 3);
            assert_eq!(
                &SAMPLE_ADT[segs[2].start as usize..(segs[2].start + segs[2].id_len) as usize],
                b"PID"
            );

            // PID-3 has REP|COMP|SUB
            let pid3 = fields[segs[2].first_field as usize + 3];
            assert_eq!(
                pid3.flags,
                HL7_FIELD_HAS_REP | HL7_FIELD_HAS_COMP | HL7_FIELD_HAS_SUB
            );

            // PID-5 ("DOE^JANE^M^JR") has HAS_COMP
            let pid5 = fields[segs[2].first_field as usize + 5];
            assert_eq!(
                &SAMPLE_ADT[pid5.start as usize..(pid5.start + pid5.len) as usize],
                b"DOE^JANE^M^JR"
            );
            assert_eq!(pid5.flags, HL7_FIELD_HAS_COMP);

            // PID-8 ("F") has flags == 0
            let pid8 = fields[segs[2].first_field as usize + 8];
            assert_eq!(&SAMPLE_ADT[pid8.start as usize..(pid8.start + pid8.len) as usize], b"F");
            assert_eq!(pid8.flags, 0);

            // MLLP + UTF-8 BOM wrapped message (trim_start == 4)
            let mut framed = vec![0x0Bu8, 0xEF, 0xBB, 0xBF];
            framed.extend_from_slice(SAMPLE_ADT);
            framed.extend_from_slice(&[0x1C, 0x0D]);

            let mut u32_buf2 = vec![0u32; needed_words as usize];
            let w2 = hl7_parse_to_flat_tape_u32(
                framed.as_ptr(),
                framed.len(),
                u32_buf2.as_mut_ptr(),
                u32_buf2.len(),
            );
            assert_eq!(w2, needed_words);
            let hdr2 = ptr::read_unaligned(u32_buf2.as_ptr() as *const Hl7FlatTapeHeader);
            assert_eq!(hdr2.trim_start, 4);
            let segs2 = slice::from_raw_parts(
                (u32_buf2.as_ptr() as *const u8).add(FLAT_TAPE_HEADER_BYTES)
                    as *const Hl7FlatSegment,
                hdr2.seg_count as usize,
            );
            let fields2 = slice::from_raw_parts(
                (u32_buf2.as_ptr() as *const u8)
                    .add(FLAT_TAPE_HEADER_BYTES + hdr2.seg_count as usize * FLAT_SEGMENT_BYTES)
                    as *const Hl7FlatField,
                hdr2.field_count as usize,
            );
            let pid5_framed = fields2[segs2[2].first_field as usize + 5];
            assert_eq!(
                &framed[pid5_framed.start as usize..(pid5_framed.start + pid5_framed.len) as usize],
                b"DOE^JANE^M^JR"
            );
            assert_eq!(
                &framed[segs2[1].start as usize..segs2[1].end as usize],
                b"EVN|A01|20260115143022"
            );
        }
    }

    #[test]
    fn fast_header_json_escape_and_strict_mode() {
        unsafe {
            let mut hdr = Hl7Header::default();
            assert_eq!(
                hl7_parse_header_fast(SAMPLE_ADT.as_ptr(), SAMPLE_ADT.len(), &mut hdr),
                HL7_OK
            );
            let span_str = |sp: Hl7Span| {
                std::str::from_utf8(
                    &SAMPLE_ADT[sp.start as usize..(sp.start + sp.len) as usize],
                )
                .unwrap()
            };
            assert_eq!(span_str(hdr.sending_app), "HIS_APP");
            assert_eq!(span_str(hdr.message_type), "ADT");
            assert_eq!(span_str(hdr.trigger_event), "A01");
            assert_eq!(span_str(hdr.control_id), "MSG00001");
            assert_eq!(span_str(hdr.version), "2.5.1");

            // Canonical JSON matches hl7hippo-core byte-for-byte
            let core_json = hl7hippo_core::parse(SAMPLE_ADT)
                .unwrap()
                .as_message()
                .to_json_string();
            let mut json_buf = vec![0u8; core_json.len() + 64];
            let jlen = hl7_parse_to_json(
                SAMPLE_ADT.as_ptr(),
                SAMPLE_ADT.len(),
                json_buf.as_mut_ptr(),
                json_buf.len(),
            );
            assert_eq!(jlen as usize, core_json.len());
            assert_eq!(
                std::str::from_utf8(&json_buf[..jlen as usize]).unwrap(),
                core_json
            );

            // Escape / Unescape roundtrip
            let plain = b"a|b^c~d\\e&f\nline2";
            let mut esc_buf = [0u8; 128];
            let elen = hl7_escape(
                plain.as_ptr(),
                plain.len(),
                ptr::null(),
                0,
                esc_buf.as_mut_ptr(),
                esc_buf.len(),
            );
            assert_eq!(
                &esc_buf[..elen as usize],
                b"a\\F\\b\\S\\c\\R\\d\\E\\e\\T\\f\\.br\\line2"
            );

            let mut unesc_buf = [0u8; 128];
            let ulen = hl7_unescape(
                esc_buf.as_ptr(),
                elen as usize,
                ptr::null(),
                0,
                unesc_buf.as_mut_ptr(),
                unesc_buf.len(),
            );
            assert_eq!(&unesc_buf[..ulen as usize], plain);

            // Strict mode rejects invalid segment ID
            let strict = hl7_parser_new_strict();
            let bad = b"MSH|^~\\&|A\rpid|1\r";
            assert!(hl7_parse(strict, bad.as_ptr(), bad.len()).is_null());
            assert_eq!(hl7_parser_last_error(strict), HL7_ERR_INVALID_SEGMENT_ID);
            hl7_parser_free(strict);

            let backend = CStr::from_ptr(hl7_simd_backend()).to_str().unwrap();
            assert_eq!(backend, simd_backend_name());
            assert_eq!(
                CStr::from_ptr(hl7_version()).to_str().unwrap(),
                env!("CARGO_PKG_VERSION")
            );
        }
    }

    #[test]
    fn c_abi_safe_harbor_buffer_sizing_borrowed_and_owned() {
        unsafe {
            assert_eq!(
                hl7_message_redact_safe_harbor(ptr::null(), 2026, ptr::null(), 0, ptr::null_mut(), 0),
                HL7_ERR_NULL_PTR as i64
            );

            // Wrap SAMPLE_ADT in MLLP + BOM to verify trim_start handling on borrowed messages.
            let mut framed = vec![0x0Bu8, 0xEF, 0xBB, 0xBF];
            framed.extend_from_slice(SAMPLE_ADT);
            framed.extend_from_slice(&[0x1C, 0x0D]);

            let parser = hl7_parser_new();
            let borrowed = hl7_parse(parser, framed.as_ptr(), framed.len());
            assert!(!borrowed.is_null());

            // 1. Buffer size query (out_buf = NULL, out_cap = 0) with default replacement
            let needed = hl7_message_redact_safe_harbor(
                borrowed,
                2026,
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
            );
            assert!(needed > 100);

            // 2. Actual write with exact buffer capacity
            let mut out = vec![0u8; needed as usize];
            let written = hl7_message_redact_safe_harbor(
                borrowed,
                2026,
                ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
            );
            assert_eq!(written, needed);
            let out_str = std::str::from_utf8(&out).unwrap();
            assert!(out_str.contains("[REDACTED]"));
            assert!(out_str.contains("^^^^021"));
            assert!(out_str.contains("|1984|F|"));
            assert!(!out_str.contains("MRN12345"));
            assert!(!out_str.contains("DOE^JANE"));
            assert!(!out_str.contains("02115"));
            assert!(!out_str.contains("555-0100"));

            // 3. Owned message with explicit empty replacement ""
            let owned = hl7_parse_owned(SAMPLE_ADT.as_ptr(), SAMPLE_ADT.len());
            assert!(!owned.is_null());
            let empty = b"";
            let needed_empty = hl7_message_redact_safe_harbor(
                owned,
                2026,
                empty.as_ptr(),
                0,
                ptr::null_mut(),
                0,
            );
            let mut out_empty = vec![0u8; needed_empty as usize];
            let w_empty = hl7_message_redact_safe_harbor(
                owned,
                2026,
                empty.as_ptr(),
                0,
                out_empty.as_mut_ptr(),
                out_empty.len(),
            );
            assert_eq!(w_empty, needed_empty);
            let s_empty = std::str::from_utf8(&out_empty).unwrap();
            assert!(!s_empty.contains("[REDACTED]"));
            assert!(!s_empty.contains("DOE^JANE"));
            assert!(s_empty.contains("^^^^021"));

            hl7_message_free(owned);
            hl7_parser_free(parser);
        }
    }
}
