use crate::delimiters::{Delimiters, ParseError, ParseMode};
use crate::simd;

/// Bit 31 of `FieldSpan::len_and_flags`: field contains at least one escape character.
pub const FLAG_HAS_ESCAPE: u32 = 1 << 31;
/// Bit 30 of `FieldSpan::len_and_flags`: field must be read verbatim (e.g., `MSH-1`, `MSH-2`).
pub const FLAG_VERBATIM: u32 = 1 << 30;
/// Mask for the 30-bit byte length (up to 1 GiB per field).
pub const LEN_MASK: u32 = 0x3FFF_FFFF;

/// Maximum supported message length (1 GiB).
pub const MAX_MESSAGE_LEN: usize = 1 << 30;

/// Compact 8-byte descriptor of a single HL7 field slice inside the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct FieldSpan {
    pub start: u32,
    pub len_and_flags: u32,
}

impl FieldSpan {
    #[inline(always)]
    pub const fn new(start: u32, len: u32, has_escape: bool, verbatim: bool) -> Self {
        let mut flags = len & LEN_MASK;
        if has_escape {
            flags |= FLAG_HAS_ESCAPE;
        }
        if verbatim {
            flags |= FLAG_VERBATIM;
        }
        Self {
            start,
            len_and_flags: flags,
        }
    }

    #[inline(always)]
    pub const fn len(self) -> usize {
        (self.len_and_flags & LEN_MASK) as usize
    }

    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        (self.len_and_flags & LEN_MASK) == 0
    }

    #[inline(always)]
    pub const fn end(self) -> usize {
        self.start as usize + self.len()
    }

    #[inline(always)]
    pub const fn has_escape(self) -> bool {
        (self.len_and_flags & FLAG_HAS_ESCAPE) != 0
    }

    #[inline(always)]
    pub const fn is_verbatim(self) -> bool {
        (self.len_and_flags & FLAG_VERBATIM) != 0
    }
}

/// Compact 20-byte descriptor of a single HL7 segment inside the tape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SegmentEntry {
    /// First 3 bytes of segment name packed into little-endian `u32` (byte 3 = 0) for O(1) compare.
    pub id_u32: u32,
    /// Byte start offset in the trimmed message slice.
    pub start: u32,
    /// Byte end offset (exclusive, before `\r`/`\n`) in the trimmed message slice.
    pub end: u32,
    /// Index of field 0 (the segment name) inside `Tape::fields`.
    pub first_field: u32,
    /// Number of fields in this segment (including field 0 = segment name).
    pub field_count: u32,
}

impl SegmentEntry {
    #[inline(always)]
    pub const fn pack_id(b: [u8; 3]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], 0])
    }

    #[inline(always)]
    pub fn pack_id_slice(s: &[u8]) -> u32 {
        if s.len() >= 3 {
            Self::pack_id([s[0], s[1], s[2]])
        } else {
            let mut buf = [0u8; 4];
            buf[..s.len()].copy_from_slice(s);
            u32::from_le_bytes(buf)
        }
    }
}

/// Flat, cache-friendly, reusable structural tape for an HL7 v2 message.
#[derive(Debug, Clone)]
pub struct Tape {
    pub delimiters: Delimiters,
    pub segments: Vec<SegmentEntry>,
    pub fields: Vec<FieldSpan>,
    /// Start offset into the original caller buffer (after trimming MLLP/BOM/leading whitespace).
    pub trim_start: usize,
    /// End offset into the original caller buffer.
    pub trim_end: usize,
}

impl Default for Tape {
    fn default() -> Self {
        Self::with_capacity(32, 256)
    }
}

impl Tape {
    /// Allocate a tape with initial segment & field capacities.
    pub fn with_capacity(seg_cap: usize, field_cap: usize) -> Self {
        Self {
            delimiters: Delimiters::STANDARD,
            segments: Vec::with_capacity(seg_cap),
            fields: Vec::with_capacity(field_cap),
            trim_start: 0,
            trim_end: 0,
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.segments.clear();
        self.fields.clear();
    }
}

/// Reusable, zero-allocation (after warmup) SIMD HL7 v2 parser.
#[derive(Debug, Clone)]
pub struct Parser {
    mode: ParseMode,
    tape: Tape,
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    /// Create a parser in `ParseMode::Lenient` (default).
    pub fn new() -> Self {
        Self {
            mode: ParseMode::Lenient,
            tape: Tape::default(),
        }
    }

    /// Create a parser with an explicit `ParseMode`.
    pub fn with_mode(mode: ParseMode) -> Self {
        Self {
            mode,
            tape: Tape::default(),
        }
    }

    /// Create a parser with pre-sized reusable arena capacities.
    pub fn with_capacity(mode: ParseMode, seg_cap: usize, field_cap: usize) -> Self {
        Self {
            mode,
            tape: Tape::with_capacity(seg_cap, field_cap),
        }
    }

    #[inline]
    pub fn mode(&self) -> ParseMode {
        self.mode
    }

    #[inline]
    pub fn set_mode(&mut self, mode: ParseMode) {
        self.mode = mode;
    }

    /// Borrow the underlying tape from the last parse.
    #[inline]
    pub fn tape(&self) -> &Tape {
        &self.tape
    }

    /// Parse `input` into the internal reusable tape with zero heap allocations in steady state.
    #[inline]
    pub fn parse<'a>(&mut self, input: &'a [u8]) -> Result<crate::message::Message<'a, '_>, ParseError> {
        index_into_tape(input, self.mode, &mut self.tape)?;
        let trimmed = &input[self.tape.trim_start..self.tape.trim_end];
        Ok(crate::message::Message::from_parts(trimmed, &self.tape))
    }

    /// Parse `input` and return an owned `OwnedMessage` (clones the raw bytes + compact tape).
    pub fn parse_owned(&mut self, input: &[u8]) -> Result<crate::message::OwnedMessage, ParseError> {
        index_into_tape(input, self.mode, &mut self.tape)?;
        let trimmed = input[self.tape.trim_start..self.tape.trim_end].to_vec();
        let mut tape = self.tape.clone();
        tape.trim_start = 0;
        tape.trim_end = trimmed.len();
        Ok(crate::message::OwnedMessage::from_parts(trimmed, tape))
    }
}

const ID_MSH: u32 = SegmentEntry::pack_id(*b"MSH");
const ID_FHS: u32 = SegmentEntry::pack_id(*b"FHS");
const ID_BHS: u32 = SegmentEntry::pack_id(*b"BHS");

#[cfg(all(not(feature = "pure-safe"), not(kani)))]
mod writer_impl {
    use super::{FieldSpan, FLAG_HAS_ESCAPE, SegmentEntry, Tape};

    /// Raw-pointer writer over `Tape::fields` and `Tape::segments` that eliminates per-push
    /// capacity checks inside the tight SIMD bit-extraction loop while guaranteeing length
    /// synchronization on drop (including early `Err` returns).
    pub(super) struct TapeWriter<'a> {
        tape: &'a mut Tape,
        f_ptr: *mut FieldSpan,
        f_len: usize,
        f_cap: usize,
        s_ptr: *mut SegmentEntry,
        s_len: usize,
        s_cap: usize,
    }

    impl<'a> TapeWriter<'a> {
        #[inline(always)]
        pub(super) fn new(tape: &'a mut Tape) -> Self {
            let f_ptr = tape.fields.as_mut_ptr();
            let f_len = tape.fields.len();
            let f_cap = tape.fields.capacity();
            let s_ptr = tape.segments.as_mut_ptr();
            let s_len = tape.segments.len();
            let s_cap = tape.segments.capacity();
            Self {
                tape,
                f_ptr,
                f_len,
                f_cap,
                s_ptr,
                s_len,
                s_cap,
            }
        }

        #[inline(always)]
        pub(super) fn field_len(&self) -> usize {
            self.f_len
        }

        #[inline(always)]
        pub(super) fn field_span_len(&self, idx: usize) -> usize {
            // SAFETY: caller passes `seg_first_field < self.f_len`.
            unsafe { (*self.f_ptr.add(idx)).len() }
        }

        #[cold]
        #[inline(never)]
        fn grow_fields(&mut self, additional: usize) {
            // SAFETY: `0..self.f_len` are initialized `FieldSpan`s.
            unsafe {
                self.tape.fields.set_len(self.f_len);
            }
            self.tape.fields.reserve(additional);
            self.f_ptr = self.tape.fields.as_mut_ptr();
            self.f_cap = self.tape.fields.capacity();
        }

        #[cold]
        #[inline(never)]
        fn grow_segments(&mut self, additional: usize) {
            // SAFETY: `0..self.s_len` are initialized `SegmentEntry`s.
            unsafe {
                self.tape.segments.set_len(self.s_len);
            }
            self.tape.segments.reserve(additional);
            self.s_ptr = self.tape.segments.as_mut_ptr();
            self.s_cap = self.tape.segments.capacity();
        }

        #[inline(always)]
        pub(super) fn push_field_fast(&mut self, span: FieldSpan) {
            // SAFETY: caller ensured capacity via `ensure_fields_for_mask`.
            unsafe {
                self.f_ptr.add(self.f_len).write(span);
            }
            self.f_len += 1;
        }

        #[inline(always)]
        pub(super) fn push_field(&mut self, span: FieldSpan) {
            if self.f_len == self.f_cap {
                self.grow_fields(64);
            }
            self.push_field_fast(span);
        }

        #[inline(always)]
        pub(super) fn push_segment(&mut self, entry: SegmentEntry) {
            if self.s_len == self.s_cap {
                self.grow_segments(32);
            }
            // SAFETY: capacity was just ensured.
            unsafe {
                self.s_ptr.add(self.s_len).write(entry);
            }
            self.s_len += 1;
        }

        #[inline(always)]
        pub(super) fn ensure_fields_for_mask(&mut self, mask: u64) {
            if self.f_cap - self.f_len < 65 {
                let need = mask.count_ones() as usize + 1;
                if need > self.f_cap - self.f_len {
                    self.grow_fields(need.max(128));
                }
            }
        }

        #[inline(always)]
        pub(super) fn drain_seps_branchless(
            &mut self,
            mut seps: u64,
            base: usize,
            field_start: &mut usize,
            field_has_esc: &mut bool,
        ) {
            let mut fstart = *field_start;
            let f_ptr = self.f_ptr;
            let mut f_len = self.f_len;
            if *field_has_esc && seps != 0 {
                let bit = seps.trailing_zeros();
                seps &= seps - 1;
                let pos = base + bit as usize;
                let flen = (pos - fstart) as u32;
                unsafe {
                    f_ptr.add(f_len).write(FieldSpan {
                        start: fstart as u32,
                        len_and_flags: flen | FLAG_HAS_ESCAPE,
                    });
                }
                f_len += 1;
                fstart = pos + 1;
                *field_has_esc = false;
            }
            while seps != 0 {
                let b0 = seps.trailing_zeros();
                seps &= seps - 1;
                let p0 = base + b0 as usize;
                let len0 = (p0 - fstart) as u32;
                unsafe {
                    f_ptr.add(f_len).write(FieldSpan {
                        start: fstart as u32,
                        len_and_flags: len0,
                    });
                }
                fstart = p0 + 1;
                f_len += 1;
                if seps == 0 {
                    break;
                }
                let b1 = seps.trailing_zeros();
                seps &= seps - 1;
                let p1 = base + b1 as usize;
                let len1 = (p1 - fstart) as u32;
                unsafe {
                    f_ptr.add(f_len).write(FieldSpan {
                        start: fstart as u32,
                        len_and_flags: len1,
                    });
                }
                fstart = p1 + 1;
                f_len += 1;
            }
            self.f_len = f_len;
            *field_start = fstart;
        }
    }

    impl Drop for TapeWriter<'_> {
        #[inline(always)]
        fn drop(&mut self) {
            // SAFETY: `0..self.f_len` and `0..self.s_len` have all been initialized.
            unsafe {
                self.tape.fields.set_len(self.f_len);
                self.tape.segments.set_len(self.s_len);
            }
        }
    }

    #[inline(always)]
    pub(super) fn byte_at(input: &[u8], idx: usize) -> u8 {
        debug_assert!(idx < input.len());
        // SAFETY: caller verified `idx < input.len()`.
        unsafe { *input.as_ptr().add(idx) }
    }
}

#[cfg(all(feature = "pure-safe", not(kani)))]
mod writer_impl {
    use super::{FieldSpan, FLAG_HAS_ESCAPE, SegmentEntry, Tape};

    /// Pure-safe `TapeWriter` backed directly by `Vec::push` (zero `unsafe`).
    pub(super) struct TapeWriter<'a> {
        tape: &'a mut Tape,
    }

    impl<'a> TapeWriter<'a> {
        #[inline(always)]
        pub(super) fn new(tape: &'a mut Tape) -> Self {
            Self { tape }
        }

        #[inline(always)]
        pub(super) fn field_len(&self) -> usize {
            self.tape.fields.len()
        }

        #[inline(always)]
        pub(super) fn field_span_len(&self, idx: usize) -> usize {
            self.tape.fields[idx].len()
        }

        #[inline(always)]
        pub(super) fn push_field_fast(&mut self, span: FieldSpan) {
            self.tape.fields.push(span);
        }

        #[inline(always)]
        pub(super) fn push_field(&mut self, span: FieldSpan) {
            self.tape.fields.push(span);
        }

        #[inline(always)]
        pub(super) fn push_segment(&mut self, entry: SegmentEntry) {
            self.tape.segments.push(entry);
        }

        #[inline(always)]
        pub(super) fn ensure_fields_for_mask(&mut self, mask: u64) {
            let need = mask.count_ones() as usize + 1;
            if self.tape.fields.capacity() - self.tape.fields.len() < need {
                self.tape.fields.reserve(need.max(128));
            }
        }

        #[inline(always)]
        pub(super) fn drain_seps_branchless(
            &mut self,
            mut seps: u64,
            base: usize,
            field_start: &mut usize,
            field_has_esc: &mut bool,
        ) {
            let mut fstart = *field_start;
            if *field_has_esc && seps != 0 {
                let bit = seps.trailing_zeros();
                seps &= seps - 1;
                let pos = base + bit as usize;
                let flen = (pos - fstart) as u32;
                self.tape.fields.push(FieldSpan {
                    start: fstart as u32,
                    len_and_flags: flen | FLAG_HAS_ESCAPE,
                });
                fstart = pos + 1;
                *field_has_esc = false;
            }
            while seps != 0 {
                let bit = seps.trailing_zeros();
                seps &= seps - 1;
                let pos = base + bit as usize;
                let flen = (pos - fstart) as u32;
                self.tape.fields.push(FieldSpan {
                    start: fstart as u32,
                    len_and_flags: flen,
                });
                fstart = pos + 1;
            }
            *field_start = fstart;
        }
    }

    #[inline(always)]
    pub(super) fn byte_at(input: &[u8], idx: usize) -> u8 {
        input[idx]
    }
}

#[cfg(kani)]
mod writer_impl {
    use super::{FieldSpan, SegmentEntry, Tape};

    /// Fixed-capacity bounds-checked `TapeWriter` for Kani bounded model checking.
    /// Avoids `RawVec::grow_amortized` symbolic realloc blowups in CBMC while proving
    /// every write is strictly in-bounds and synchronized on drop.
    pub(super) struct TapeWriter<'a> {
        tape: &'a mut Tape,
        f_len: usize,
        s_len: usize,
    }

    impl<'a> TapeWriter<'a> {
        #[inline(always)]
        pub(super) fn new(tape: &'a mut Tape) -> Self {
            Self {
                tape,
                f_len: 0,
                s_len: 0,
            }
        }

        #[inline(always)]
        pub(super) fn field_len(&self) -> usize {
            self.f_len
        }

        #[inline(always)]
        pub(super) fn field_span_len(&self, idx: usize) -> usize {
            self.tape.fields[idx].len()
        }

        #[inline(always)]
        pub(super) fn push_field(&mut self, span: FieldSpan) {
            self.tape.fields[self.f_len] = span;
            self.f_len += 1;
        }

        #[inline(always)]
        pub(super) fn push_segment(&mut self, entry: SegmentEntry) {
            self.tape.segments[self.s_len] = entry;
            self.s_len += 1;
        }

        #[inline(always)]
        pub(super) fn ensure_fields_for_mask(&mut self, _mask: u64) {}
    }

    impl Drop for TapeWriter<'_> {
        #[inline(always)]
        fn drop(&mut self) {
            self.tape.fields.truncate(self.f_len);
            self.tape.segments.truncate(self.s_len);
        }
    }

    #[inline(always)]
    pub(super) fn byte_at(input: &[u8], idx: usize) -> u8 {
        input[idx]
    }
}

use writer_impl::{TapeWriter, byte_at};

#[inline(always)]
fn is_header_id(id: u32) -> bool {
    id == ID_MSH || id == ID_FHS || id == ID_BHS
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn start_segment_at(
    pos: usize,
    input: &[u8],
    field_sep: u8,
    mode: ParseMode,
    f_len: usize,
    seg_start: &mut usize,
    seg_first_field: &mut u32,
    seg_id_u32: &mut u32,
    header_special_left: &mut u8,
    field_start: &mut usize,
    field_has_esc: &mut bool,
) -> Result<(), ParseError> {
    let rem = &input[pos..];
    let id = if rem.len() >= 3 {
        if mode == ParseMode::Strict {
            let valid_chars = rem[0].is_ascii_uppercase()
                && rem[1].is_ascii_alphanumeric()
                && rem[2].is_ascii_alphanumeric();
            let valid_delim = rem.len() == 3
                || rem[3] == field_sep
                || rem[3] == b'\r'
                || rem[3] == b'\n';
            if !valid_chars || !valid_delim {
                return Err(ParseError::InvalidSegmentId { offset: pos });
            }
        }
        SegmentEntry::pack_id([rem[0], rem[1], rem[2]])
    } else {
        if mode == ParseMode::Strict {
            return Err(ParseError::InvalidSegmentId { offset: pos });
        }
        SegmentEntry::pack_id_slice(rem)
    };

    *seg_start = pos;
    *seg_first_field = f_len as u32;
    *seg_id_u32 = id;
    let is_exact_3 = rem.len() == 3
        || (rem.len() > 3
            && (rem[3] == field_sep || rem[3] == b'\r' || rem[3] == b'\n'));
    *header_special_left = if is_exact_3 && is_header_id(id) {
        2
    } else {
        0
    };
    *field_start = pos;
    *field_has_esc = false;
    Ok(())
}

#[cold]
#[inline(never)]
fn handle_header_sep(
    pos: usize,
    writer: &mut TapeWriter<'_>,
    header_special_left: &mut u8,
    field_start: &mut usize,
    field_has_esc: &mut bool,
) {
    if *header_special_left == 2 {
        // First `|` in MSH/FHS/BHS:
        // field 0 = "MSH" (`field_start..pos`), verbatim
        // field 1 = "|" (`pos..pos+1`), verbatim
        // Guarantee room for this extra push plus any remaining bits in the current 64B chunk.
        writer.ensure_fields_for_mask(u64::MAX);
        let f0_len = (pos - *field_start) as u32;
        writer.push_field(FieldSpan::new(*field_start as u32, f0_len, false, true));
        writer.push_field(FieldSpan::new(pos as u32, 1, false, true));
        *header_special_left = 1;
        *field_start = pos + 1;
        *field_has_esc = false;
    } else {
        // Second `|` in MSH/FHS/BHS closes MSH-2 (`^~\&`), which is verbatim (never unescaped).
        let f2_len = (pos - *field_start) as u32;
        writer.push_field(FieldSpan::new(*field_start as u32, f2_len, false, true));
        *header_special_left = 0;
        *field_start = pos + 1;
        *field_has_esc = false;
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn close_segment(
    pos: usize,
    writer: &mut TapeWriter<'_>,
    seg_start: usize,
    seg_first_field: u32,
    mut seg_id_u32: u32,
    header_special_left: u8,
    field_start: usize,
    field_has_esc: bool,
) {
    let verbatim = header_special_left != 0;
    let flen = (pos - field_start) as u32;
    writer.push_field(FieldSpan::new(
        field_start as u32,
        flen,
        if verbatim { false } else { field_has_esc },
        verbatim,
    ));
    let field_count = writer.field_len() as u32 - seg_first_field;
    // In Lenient mode, if field 0 was shorter than 3 bytes (e.g. `AB|1` or `|foo`),
    // mask out trailing bytes from `seg_id_u32` so `segment("AB")` matches accurately.
    let f0_len = writer.field_span_len(seg_first_field as usize);
    if f0_len < 3 {
        let shift = (f0_len * 8) as u32;
        seg_id_u32 &= (1u32 << shift) - 1;
    }
    writer.push_segment(SegmentEntry {
        id_u32: seg_id_u32,
        start: seg_start as u32,
        end: pos as u32,
        first_field: seg_first_field,
        field_count,
    });
}

/// Core SIMD Stage-1 indexer: populates `tape` from `raw_input`.
pub fn index_into_tape(
    raw_input: &[u8],
    mode: ParseMode,
    tape: &mut Tape,
) -> Result<(), ParseError> {
    if raw_input.is_empty() {
        return Err(ParseError::EmptyInput);
    }

    let (trim_start, trim_end) = trim_envelope(raw_input, mode);
    if trim_start >= trim_end {
        return Err(ParseError::EmptyInput);
    }
    let input = &raw_input[trim_start..trim_end];
    let len = input.len();
    if len >= MAX_MESSAGE_LEN {
        return Err(ParseError::MessageTooLarge { len });
    }

    if mode == ParseMode::Strict {
        if let Err(offset) = crate::message::utf8_validate(input) {
            return Err(ParseError::InvalidUtf8 { offset });
        }
    }

    let (delims, msh2_end) = Delimiters::detect_with_mode(input, mode)?;
    if mode == ParseMode::Strict
        && msh2_end < len
        && input[msh2_end] != delims.field
        && input[msh2_end] != b'\r'
        && input[msh2_end] != b'\n'
    {
        return Err(ParseError::InvalidDelimiters);
    }

    tape.clear();
    tape.delimiters = delims;
    tape.trim_start = trim_start;
    tape.trim_end = trim_end;

    #[cfg(not(kani))]
    {
        // Heuristic pre-reservation on cold tape (amortized 0 allocs on reuse).
        let est_fields = (len >> 3).max(16);
        if tape.fields.capacity() < est_fields {
            tape.fields.reserve(est_fields);
        }
        let est_segs = (len >> 6).max(8);
        if tape.segments.capacity() < est_segs {
            tape.segments.reserve(est_segs);
        }
    }
    #[cfg(kani)]
    {
        // Pre-fill fixed bounds-checked slots for CBMC without symbolic realloc paths.
        tape.fields = vec![FieldSpan::new(0, 0, false, false); 32];
        tape.segments = vec![
            SegmentEntry {
                id_u32: 0,
                start: 0,
                end: 0,
                first_field: 0,
                field_count: 0,
            };
            8
        ];
    }

    let field_sep = delims.field;
    let esc_char = delims.escape;

    let mut writer = TapeWriter::new(tape);

    // Scanner state: `in_segment` is always true while inside the active scan loop,
    // becoming false only when EOF is reached right after a segment terminator.
    let mut in_segment = true;
    let mut seg_start: usize = 0;
    let mut seg_first_field: u32 = 0;
    let mut seg_id_u32: u32 = 0;
    let mut header_special_left: u8 = 0;
    let mut field_start: usize = 0;
    let mut field_has_esc = false;

    // Start first segment at offset 0 (known to be MSH/FHS/BHS).
    // Fast-consume MSH-0 ("MSH"), MSH-1 ("|"), and MSH-2 ("^~\&" or "^~\&#") directly
    // so chunk 0 starts AFTER the escape char in MSH-2 and runs on the escape-free fast path!
    let mut base: usize;
    let first_id = SegmentEntry::pack_id([input[0], input[1], input[2]]);
    if msh2_end == len {
        // Minimal 8/9-byte header-only message (`MSH|^~\&` or `MSH|^~\&#`).
        writer.push_field(FieldSpan::new(0, 3, false, true));
        writer.push_field(FieldSpan::new(3, 1, false, true));
        writer.push_field(FieldSpan::new(4, (msh2_end - 4) as u32, false, true));
        writer.push_segment(SegmentEntry {
            id_u32: first_id,
            start: 0,
            end: len as u32,
            first_field: 0,
            field_count: 3,
        });
        return Ok(());
    } else if input[msh2_end] == field_sep {
        writer.push_field(FieldSpan::new(0, 3, false, true));
        writer.push_field(FieldSpan::new(3, 1, false, true));
        writer.push_field(FieldSpan::new(4, (msh2_end - 4) as u32, false, true));
        seg_start = 0;
        seg_first_field = 0;
        seg_id_u32 = first_id;
        header_special_left = 0;
        field_start = msh2_end + 1;
        field_has_esc = false;
        base = msh2_end + 1;
    } else if input[msh2_end] == b'\r' || input[msh2_end] == b'\n' {
        writer.push_field(FieldSpan::new(0, 3, false, true));
        writer.push_field(FieldSpan::new(3, 1, false, true));
        writer.push_field(FieldSpan::new(4, (msh2_end - 4) as u32, false, true));
        writer.push_segment(SegmentEntry {
            id_u32: first_id,
            start: 0,
            end: msh2_end as u32,
            first_field: 0,
            field_count: 3,
        });
        let mut p = msh2_end + 1;
        while p < len {
            let nb = byte_at(input, p);
            if nb == b'\r' || nb == b'\n' {
                p += 1;
            } else {
                break;
            }
        }
        if p >= len {
            return Ok(());
        }
        start_segment_at(
            p,
            input,
            field_sep,
            mode,
            writer.field_len(),
            &mut seg_start,
            &mut seg_first_field,
            &mut seg_id_u32,
            &mut header_special_left,
            &mut field_start,
            &mut field_has_esc,
        )?;
        base = p;
    } else {
        // Lenient fallback for non-standard >5-char MSH-2.
        start_segment_at(
            0,
            input,
            field_sep,
            mode,
            writer.field_len(),
            &mut seg_start,
            &mut seg_first_field,
            &mut seg_id_u32,
            &mut header_special_left,
            &mut field_start,
            &mut field_has_esc,
        )?;
        base = 0;
    }

    // Main 64-byte SIMD loop (64-byte bitmask math is verified by Lean 4 `bv_decide`;
    // skipped under Kani bounded model checking where symbolic inputs are < 64 bytes).
    #[cfg(not(kani))]
    while base + 64 <= len {
        let masks = simd::scan_64_slice(&input[base..], field_sep, esc_char);
        let mut sep_mask = masks.sep;
        let mut term_mask = masks.term;
        let esc_mask = masks.esc;

        let struct_mask = sep_mask | term_mask;
        if struct_mask == 0 {
            if esc_mask != 0 {
                field_has_esc = true;
                base += 64;
            } else {
                // Fast-skip long plain text / base64 payloads using 4-bit nibble LUT SIMD.
                base = simd::skip_plain_chunks_slice(input, base + 64, field_sep, esc_char);
            }
            continue;
        }

        writer.ensure_fields_for_mask(struct_mask);

        if esc_mask == 0 && header_special_left == 0 {
            // Ultra-fast branchless path (~99% of chunks in real-world HL7!).
            if term_mask == 0 {
                // Pure field separators in this 64B chunk — zero terminator checks!
                writer.drain_seps_branchless(sep_mask, base, &mut field_start, &mut field_has_esc);
                base += 64;
                continue;
            }

            let mut jumped = false;
            while term_mask != 0 {
                let tbit = term_mask.trailing_zeros();
                let before_mask = (1u64 << tbit) - 1;
                let seps_before = sep_mask & before_mask;
                sep_mask &= !before_mask;

                if seps_before != 0 {
                    if header_special_left == 0 {
                        writer.drain_seps_branchless(
                            seps_before,
                            base,
                            &mut field_start,
                            &mut field_has_esc,
                        );
                    } else {
                        let mut s = seps_before;
                        while s != 0 {
                            let bit = s.trailing_zeros();
                            s &= s - 1;
                            let pos = base + bit as usize;
                            if header_special_left == 0 {
                                let flen = (pos - field_start) as u32;
                                writer.push_field_fast(FieldSpan::new(
                                    field_start as u32,
                                    flen,
                                    field_has_esc,
                                    false,
                                ));
                                field_start = pos + 1;
                                field_has_esc = false;
                            } else {
                                handle_header_sep(
                                    pos,
                                    &mut writer,
                                    &mut header_special_left,
                                    &mut field_start,
                                    &mut field_has_esc,
                                );
                            }
                        }
                    }
                }

                let tpos = base + tbit as usize;
                close_segment(
                    tpos,
                    &mut writer,
                    seg_start,
                    seg_first_field,
                    seg_id_u32,
                    header_special_left,
                    field_start,
                    field_has_esc,
                );
                let mut p = tpos + 1;
                while p < len {
                    let nb = byte_at(input, p);
                    if nb == b'\r' || nb == b'\n' {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if p >= len {
                    in_segment = false;
                    base = len;
                    jumped = true;
                    break;
                }
                start_segment_at(
                    p,
                    input,
                    field_sep,
                    mode,
                    writer.field_len(),
                    &mut seg_start,
                    &mut seg_first_field,
                    &mut seg_id_u32,
                    &mut header_special_left,
                    &mut field_start,
                    &mut field_has_esc,
                )?;
                if p >= base + 64 {
                    base = p;
                    jumped = true;
                    break;
                }
                let keep_from = !0u64 << (p - base);
                term_mask &= keep_from;
                sep_mask &= keep_from;
            }

            if !jumped {
                if sep_mask != 0 {
                    if header_special_left == 0 {
                        writer.drain_seps_branchless(
                            sep_mask,
                            base,
                            &mut field_start,
                            &mut field_has_esc,
                        );
                    } else {
                        let mut s = sep_mask;
                        while s != 0 {
                            let bit = s.trailing_zeros();
                            s &= s - 1;
                            let pos = base + bit as usize;
                            if header_special_left == 0 {
                                let flen = (pos - field_start) as u32;
                                writer.push_field_fast(FieldSpan::new(
                                    field_start as u32,
                                    flen,
                                    field_has_esc,
                                    false,
                                ));
                                field_start = pos + 1;
                                field_has_esc = false;
                            } else {
                                handle_header_sep(
                                    pos,
                                    &mut writer,
                                    &mut header_special_left,
                                    &mut field_start,
                                    &mut field_has_esc,
                                );
                            }
                        }
                    }
                }
                base += 64;
            }
            continue;
        }

        // General path: chunk contains escape characters or header-segment special fields.
        let mut smask = struct_mask;
        let mut jumped = false;
        while smask != 0 {
            let bit = smask.trailing_zeros();
            smask &= smask - 1;
            let pos = base + bit as usize;

            if esc_mask != 0 {
                let start_bit = field_start.saturating_sub(base);
                if (bit as usize) > start_bit {
                    let span_mask = ((1u64 << bit) - 1) & (!0u64 << start_bit);
                    if (esc_mask & span_mask) != 0 {
                        field_has_esc = true;
                    }
                }
            }

            let is_term = ((term_mask >> bit) & 1) != 0;
            if !is_term {
                if header_special_left == 0 {
                    let flen = (pos - field_start) as u32;
                    writer.push_field_fast(FieldSpan::new(
                        field_start as u32,
                        flen,
                        field_has_esc,
                        false,
                    ));
                    field_start = pos + 1;
                    field_has_esc = false;
                } else {
                    handle_header_sep(
                        pos,
                        &mut writer,
                        &mut header_special_left,
                        &mut field_start,
                        &mut field_has_esc,
                    );
                }
            } else {
                close_segment(
                    pos,
                    &mut writer,
                    seg_start,
                    seg_first_field,
                    seg_id_u32,
                    header_special_left,
                    field_start,
                    field_has_esc,
                );
                let mut p = pos + 1;
                while p < len {
                    let nb = byte_at(input, p);
                    if nb == b'\r' || nb == b'\n' {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if p >= len {
                    in_segment = false;
                    base = len;
                    jumped = true;
                    break;
                }
                start_segment_at(
                    p,
                    input,
                    field_sep,
                    mode,
                    writer.field_len(),
                    &mut seg_start,
                    &mut seg_first_field,
                    &mut seg_id_u32,
                    &mut header_special_left,
                    &mut field_start,
                    &mut field_has_esc,
                )?;
                if p >= base + 64 {
                    base = p;
                    jumped = true;
                    break;
                } else if p > pos + 1 {
                    smask &= !0u64 << (p - base);
                }
            }
        }

        if !jumped {
            if esc_mask != 0 {
                let start_bit = field_start.saturating_sub(base);
                if start_bit < 64 && (esc_mask & (!0u64 << start_bit)) != 0 {
                    field_has_esc = true;
                }
            }
            base += 64;
        }
    }

    // Compact tail (< 64 bytes remaining): scalar loop avoids icache bloat in the main SIMD loop.
    if in_segment && base < len {
        let mut pos = base;
        while pos < len {
            let b = byte_at(input, pos);
            if b == field_sep {
                if header_special_left == 0 {
                    let flen = (pos - field_start) as u32;
                    writer.push_field(FieldSpan::new(
                        field_start as u32,
                        flen,
                        field_has_esc,
                        false,
                    ));
                    field_start = pos + 1;
                    field_has_esc = false;
                } else {
                    handle_header_sep(
                        pos,
                        &mut writer,
                        &mut header_special_left,
                        &mut field_start,
                        &mut field_has_esc,
                    );
                }
                pos += 1;
            } else if b == b'\r' || b == b'\n' {
                close_segment(
                    pos,
                    &mut writer,
                    seg_start,
                    seg_first_field,
                    seg_id_u32,
                    header_special_left,
                    field_start,
                    field_has_esc,
                );
                let mut p = pos + 1;
                while p < len {
                    let nb = byte_at(input, p);
                    if nb == b'\r' || nb == b'\n' {
                        p += 1;
                    } else {
                        break;
                    }
                }
                if p >= len {
                    in_segment = false;
                    break;
                }
                start_segment_at(
                    p,
                    input,
                    field_sep,
                    mode,
                    writer.field_len(),
                    &mut seg_start,
                    &mut seg_first_field,
                    &mut seg_id_u32,
                    &mut header_special_left,
                    &mut field_start,
                    &mut field_has_esc,
                )?;
                pos = p;
            } else {
                if b == esc_char {
                    field_has_esc = true;
                }
                pos += 1;
            }
        }
    }

    // Close final segment if not terminated by `\r`/`\n`.
    if in_segment {
        close_segment(
            len,
            &mut writer,
            seg_start,
            seg_first_field,
            seg_id_u32,
            header_special_left,
            field_start,
            field_has_esc,
        );
    }

    Ok(())
}

/// Strip UTF-8 BOM, MLLP envelope (`0x0B` ... `0x1C 0x0D`), and leading/trailing whitespace in lenient mode.
#[inline(always)]
fn trim_envelope(input: &[u8], mode: ParseMode) -> (usize, usize) {
    let mut start = 0usize;
    let mut end = input.len();

    if mode == ParseMode::Strict {
        return (start, end);
    }

    // UTF-8 BOM
    if end >= 3 && input[0] == 0xEF && input[1] == 0xBB && input[2] == 0xBF {
        start = 3;
    }

    // Leading MLLP VT (0x0B) and ASCII whitespace (single range check skips 99% of inputs)
    while start < end {
        let b = input[start];
        if b <= b' ' && (b == 0x0B || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n') {
            start += 1;
        } else {
            break;
        }
    }

    // UTF-8 BOM after MLLP start block (e.g. BOM-prefixed file transmitted over MLLP)
    if end - start >= 3
        && input[start] == 0xEF
        && input[start + 1] == 0xBB
        && input[start + 2] == 0xBF
    {
        start += 3;
    }

    // Trailing MLLP FS (0x1C) + CR (0x0D) and whitespace (single range check skips 99% of inputs)
    while end > start {
        let b = input[end - 1];
        if b <= 0x1C && (b == 0x1C || b == b'\r' || b == b'\n' || b == 0x00) {
            end -= 1;
        } else {
            break;
        }
    }

    (start, end)
}
