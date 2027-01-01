use std::borrow::Cow;

use crate::delimiters::{Delimiters, ParseError, ParseMode};
use crate::escape;
use crate::path::FieldPath;
use crate::tape::{FieldSpan, Parser, SegmentEntry, Tape};

/// UTF-8 validator delegating to `std::str::from_utf8` in production, and to an exact
/// RFC 3629 byte-by-byte validator under Kani (avoiding stdlib `align_to::<usize>()` SWAR
/// pointer casts that cause CBMC unwinding blowups).
#[inline(always)]
pub(crate) fn utf8_validate(bytes: &[u8]) -> Result<&str, usize> {
    #[cfg(not(all(kani, not(feature = "pure-safe"))))]
    {
        std::str::from_utf8(bytes).map_err(|e| e.valid_up_to())
    }
    #[cfg(all(kani, not(feature = "pure-safe")))]
    {
        let mut i = 0usize;
        let len = bytes.len();
        while i < len {
            let b0 = bytes[i];
            if b0 < 0x80 {
                i += 1;
            } else if (0xC2..=0xDF).contains(&b0) {
                if i + 1 >= len || (bytes[i + 1] & 0xC0) != 0x80 {
                    return Err(i);
                }
                i += 2;
            } else if (0xE0..=0xEF).contains(&b0) {
                if i + 2 >= len {
                    return Err(i);
                }
                let (b1, b2) = (bytes[i + 1], bytes[i + 2]);
                let valid_b1 = match b0 {
                    0xE0 => (0xA0..=0xBF).contains(&b1),
                    0xED => (0x80..=0x9F).contains(&b1),
                    _ => (0x80..=0xBF).contains(&b1),
                };
                if !valid_b1 || (b2 & 0xC0) != 0x80 {
                    return Err(i);
                }
                i += 3;
            } else if (0xF0..=0xF4).contains(&b0) {
                if i + 3 >= len {
                    return Err(i);
                }
                let (b1, b2, b3) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
                let valid_b1 = match b0 {
                    0xF0 => (0x90..=0xBF).contains(&b1),
                    0xF4 => (0x80..=0x8F).contains(&b1),
                    _ => (0x80..=0xBF).contains(&b1),
                };
                if !valid_b1 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                    return Err(i);
                }
                i += 4;
            } else {
                return Err(i);
            }
        }
        // SAFETY: exact RFC 3629 UTF-8 validity checked above.
        Ok(unsafe { std::str::from_utf8_unchecked(bytes) })
    }
}

/// Decode bytes to UTF-8 with inline ASCII/UTF-8 fast path and ISO-8859-1 / Windows-1252 fallback.
#[inline(always)]
pub fn decode_bytes<'a>(bytes: &'a [u8]) -> Cow<'a, str> {
    if let Ok(s) = utf8_validate(bytes) {
        return Cow::Borrowed(s);
    }
    decode_bytes_cp1252(bytes)
}

/// Windows-1252 (CP1252) code points for bytes `0x80..=0x9F`.
/// Bytes `0x00..=0x7F` and `0xA0..=0xFF` map 1:1 to Unicode code points.
const CP1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

#[cold]
#[inline(never)]
fn decode_bytes_cp1252<'a>(bytes: &'a [u8]) -> Cow<'a, str> {
    #[cfg(not(all(kani, not(feature = "pure-safe"))))]
    {
        let mut out = String::with_capacity(bytes.len() + (bytes.len() >> 2));
        for &b in bytes {
            if !(0x80..0xA0).contains(&b) {
                out.push(b as char);
            } else {
                out.push(CP1252_80_9F[(b - 0x80) as usize]);
            }
        }
        Cow::Owned(out)
    }
    #[cfg(all(kani, not(feature = "pure-safe")))]
    {
        // Fixed-capacity buffer avoids `RawVec::grow_amortized` symbolic realloc blowup in CBMC.
        let mut buf = Vec::from([0u8; 16]);
        let mut n = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b < 0x80 {
                buf[n] = b;
                n += 1;
            } else if b >= 0xA0 {
                buf[n] = 0xC0 | (b >> 6);
                buf[n + 1] = 0x80 | (b & 0x3F);
                n += 2;
            } else {
                let u = CP1252_80_9F[(b - 0x80) as usize] as u32;
                if u < 0x800 {
                    buf[n] = 0xC0 | ((u >> 6) as u8);
                    buf[n + 1] = 0x80 | ((u & 0x3F) as u8);
                    n += 2;
                } else {
                    buf[n] = 0xE0 | ((u >> 12) as u8);
                    buf[n + 1] = 0x80 | (((u >> 6) & 0x3F) as u8);
                    buf[n + 2] = 0x80 | ((u & 0x3F) as u8);
                    n += 3;
                }
            }
            i += 1;
        }
        buf.truncate(n);
        // SAFETY: every branch emits valid RFC 3629 UTF-8 bytes.
        Cow::Owned(unsafe { String::from_utf8_unchecked(buf) })
    }
}

#[inline(always)]
fn slice_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    #[cfg(not(kani))]
    {
        a == b
    }
    #[cfg(kani)]
    {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0usize;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Zero-copy borrowed view over a parsed HL7 v2 message.
#[derive(Debug, Clone, Copy)]
pub struct Message<'a, 't> {
    raw: &'a [u8],
    tape: &'t Tape,
}

impl<'a, 't> Message<'a, 't> {
    #[inline(always)]
    pub(crate) fn from_parts(raw: &'a [u8], tape: &'t Tape) -> Self {
        Self { raw, tape }
    }

    /// Construct a zero-copy `Message` view from an untrimmed backing buffer and a matching `Tape`.
    #[inline(always)]
    pub fn from_raw_and_tape(raw_full: &'a [u8], tape: &'t Tape) -> Self {
        let trimmed = &raw_full[tape.trim_start..tape.trim_end];
        Self { raw: trimmed, tape }
    }

    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[inline(always)]
    pub(crate) fn tape(&self) -> &'t Tape {
        self.tape
    }

    #[inline(always)]
    pub fn delimiters(&self) -> Delimiters {
        self.tape.delimiters
    }

    #[inline(always)]
    pub fn segment_count(&self) -> usize {
        self.tape.segments.len()
    }

    #[inline(always)]
    pub fn field_count_total(&self) -> usize {
        self.tape.fields.len()
    }

    /// Access segment by 0-based positional index.
    #[inline(always)]
    pub fn segment_at(&self, index: usize) -> Option<Segment<'a, 't>> {
        self.tape
            .segments
            .get(index)
            .map(|entry| Segment {
                raw: self.raw,
                tape: self.tape,
                entry,
            })
    }

    /// Iterate over all segments in message order.
    #[inline]
    pub fn segments(&self) -> impl ExactSizeIterator<Item = Segment<'a, 't>> + '_ {
        self.tape.segments.iter().map(move |entry| Segment {
            raw: self.raw,
            tape: self.tape,
            entry,
        })
    }

    #[inline(always)]
    fn seg_id_bytes(&self, entry: &SegmentEntry) -> &'a [u8] {
        let f0 = self.tape.fields[entry.first_field as usize];
        &self.raw[f0.start as usize..f0.end()]
    }

    /// Find the first segment matching an exact segment ID (e.g., `"PID"`, `"OBX"`, `"MSHX"`).
    #[inline]
    pub fn segment(&self, id: &str) -> Option<Segment<'a, 't>> {
        self.segment_nth(id, 0)
    }

    /// Find the `occurrence`-th (0-based) segment matching an exact segment ID.
    #[inline]
    pub fn segment_nth(&self, id: &str, occurrence: usize) -> Option<Segment<'a, 't>> {
        let id_bytes = id.as_bytes();
        let target = SegmentEntry::pack_id_slice(id_bytes);
        self.segment_by_id_bytes(id_bytes, target, occurrence)
    }

    /// Find the `occurrence`-th (0-based) segment matching exact `id_bytes` using packed `target`
    /// as an O(1) prefilter (prevents 3-byte prefix collisions such as `"MSH"` vs `"MSHX"`).
    #[inline(always)]
    pub fn segment_by_id_bytes(
        &self,
        id_bytes: &[u8],
        target: u32,
        occurrence: usize,
    ) -> Option<Segment<'a, 't>> {
        if occurrence == 0 {
            for entry in &self.tape.segments {
                if entry.id_u32 == target && slice_bytes_eq(self.seg_id_bytes(entry), id_bytes) {
                    return Some(Segment {
                        raw: self.raw,
                        tape: self.tape,
                        entry,
                    });
                }
            }
            return None;
        }
        let mut rem = occurrence;
        for entry in &self.tape.segments {
            if entry.id_u32 == target && slice_bytes_eq(self.seg_id_bytes(entry), id_bytes) {
                if rem == 0 {
                    return Some(Segment {
                        raw: self.raw,
                        tape: self.tape,
                        entry,
                    });
                }
                rem -= 1;
            }
        }
        None
    }

    #[inline(always)]
    pub fn segment_by_id_u32(&self, target: u32, occurrence: usize) -> Option<Segment<'a, 't>> {
        let expected_len = if (target >> 16) != 0 {
            3
        } else if (target >> 8) != 0 {
            2
        } else if target != 0 {
            1
        } else {
            0
        };
        if occurrence == 0 {
            for entry in &self.tape.segments {
                if entry.id_u32 == target
                    && self.tape.fields[entry.first_field as usize].len() == expected_len
                {
                    return Some(Segment {
                        raw: self.raw,
                        tape: self.tape,
                        entry,
                    });
                }
            }
            return None;
        }
        let mut rem = occurrence;
        for entry in &self.tape.segments {
            if entry.id_u32 == target
                && self.tape.fields[entry.first_field as usize].len() == expected_len
            {
                if rem == 0 {
                    return Some(Segment {
                        raw: self.raw,
                        tape: self.tape,
                        entry,
                    });
                }
                rem -= 1;
            }
        }
        None
    }

    /// Iterate over all segments matching an exact segment ID (e.g., all `"OBX"` segments).
    #[inline]
    pub fn segments_by_id<'s>(&'s self, id: &'s str) -> impl Iterator<Item = Segment<'a, 't>> + 's {
        let id_bytes = id.as_bytes();
        let target = SegmentEntry::pack_id_slice(id_bytes);
        self.tape
            .segments
            .iter()
            .filter(move |e| e.id_u32 == target && self.seg_id_bytes(e) == id_bytes)
            .map(move |entry| Segment {
                raw: self.raw,
                tape: self.tape,
                entry,
            })
    }

    /// Evaluate a pre-compiled `FieldPath` with zero allocations (returns raw unescaped value).
    #[inline]
    pub fn query_path(&self, path: &FieldPath) -> Option<Cow<'a, str>> {
        let seg = self.segment_by_id_bytes(
            path.seg_id_bytes(),
            path.seg_id_u32,
            path.seg_occurrence,
        )?;
        let field = seg.field(path.field)?;

        if field.is_verbatim() {
            if path.repetition.is_some_and(|r| r > 0)
                || path.component.is_some_and(|c| c > 1)
                || path.subcomponent.is_some_and(|s| s > 1)
            {
                return None;
            }
            return Some(field.raw_str());
        }

        let bytes = slice_field_by_path(field.raw_bytes(), path, self.tape.delimiters)?;
        Some(decode_and_maybe_unescape(
            bytes,
            field.has_escape(),
            &self.tape.delimiters,
        ))
    }

    /// Evaluate a raw byte slice for a pre-compiled `FieldPath` (zero-copy, skips unescaping).
    #[inline]
    pub fn query_path_raw_bytes(&self, path: &FieldPath) -> Option<&'a [u8]> {
        let seg = self.segment_by_id_bytes(
            path.seg_id_bytes(),
            path.seg_id_u32,
            path.seg_occurrence,
        )?;
        let field = seg.field(path.field)?;

        if field.is_verbatim() {
            if path.repetition.is_some_and(|r| r > 0)
                || path.component.is_some_and(|c| c > 1)
                || path.subcomponent.is_some_and(|s| s > 1)
            {
                return None;
            }
            return Some(field.raw_bytes());
        }

        slice_field_by_path(field.raw_bytes(), path, self.tape.delimiters)
    }

    /// Convenience path lookup from a string spec (e.g., `"PID.5.1"`, `"MSH.9.1"`, `"OBX[0].5"`).
    #[inline]
    pub fn get(&self, path_spec: &str) -> Option<Cow<'a, str>> {
        let path = FieldPath::parse(path_spec).ok()?;
        self.query_path(&path)
    }

    /// Convenience accessor for `MSH-9.1` (message type, e.g., `"ADT"`, `"ORU"`).
    #[inline]
    pub fn message_type(&self) -> Option<Cow<'a, str>> {
        self.segment_at(0)?.field(9)?.component(1)?.value()
    }

    /// Convenience accessor for `MSH-9.2` (trigger event, e.g., `"A01"`, `"R01"`).
    #[inline]
    pub fn trigger_event(&self) -> Option<Cow<'a, str>> {
        self.segment_at(0)?.field(9)?.component(2)?.value()
    }

    /// Convenience accessor for `MSH-10` (message control ID).
    #[inline]
    pub fn control_id(&self) -> Option<Cow<'a, str>> {
        self.segment_at(0)?.field(10)?.value()
    }

    /// Convenience accessor for `MSH-12` (HL7 version, e.g., `"2.5.1"`).
    #[inline]
    pub fn version(&self) -> Option<Cow<'a, str>> {
        self.segment_at(0)?.field(12)?.component(1)?.value()
    }

    /// Fast direct serialization to canonical HL7 JSON into a reusable byte buffer.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        out.push(b'{');
        out.extend_from_slice(b"\"delimiters\":");
        let (enc, enc_len) = self.tape.delimiters.encoding_chars_buf();
        let mut delim_buf = [0u8; 6];
        delim_buf[0] = self.tape.delimiters.field;
        delim_buf[1..1 + enc_len].copy_from_slice(&enc[..enc_len]);
        write_json_str(out, std::str::from_utf8(&delim_buf[..1 + enc_len]).unwrap_or("|^~\\&"));
        out.extend_from_slice(b",\"segments\":[");
        for (si, seg) in self.segments().enumerate() {
            if si > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"{\"id\":");
            write_json_str(out, seg.id());
            out.extend_from_slice(b",\"fields\":[");
            for fi in 1..seg.field_count() {
                if fi > 1 {
                    out.push(b',');
                }
                if let Some(f) = seg.field(fi) {
                    let v = f.value().unwrap_or(Cow::Borrowed(""));
                    write_json_str(out, &v);
                } else {
                    out.extend_from_slice(b"\"\"");
                }
            }
            out.extend_from_slice(b"]}");
        }
        out.extend_from_slice(b"]}");
    }

    /// Serialize message directly to a canonical HL7 JSON string.
    pub fn to_json_string(&self) -> String {
        let mut buf = Vec::with_capacity(self.raw.len() * 2);
        self.write_json(&mut buf);
        String::from_utf8(buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

/// Owned HL7 v2 message (self-contained raw buffer + compact tape).
#[derive(Debug, Clone)]
pub struct OwnedMessage {
    raw: Vec<u8>,
    tape: Tape,
}

impl OwnedMessage {
    #[inline]
    pub(crate) fn from_parts(raw: Vec<u8>, tape: Tape) -> Self {
        Self { raw, tape }
    }

    /// Parse bytes into an `OwnedMessage`.
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let mut parser = Parser::new();
        parser.parse_owned(input)
    }

    /// Parse bytes with an explicit `ParseMode`.
    pub fn parse_with_mode(input: &[u8], mode: ParseMode) -> Result<Self, ParseError> {
        let mut parser = Parser::with_mode(mode);
        parser.parse_owned(input)
    }

    /// Borrow as a zero-copy `Message`.
    #[inline(always)]
    pub fn as_message(&self) -> Message<'_, '_> {
        Message::from_parts(&self.raw, &self.tape)
    }

    #[inline(always)]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    #[inline(always)]
    pub fn delimiters(&self) -> Delimiters {
        self.tape.delimiters
    }
}

/// Zero-copy view of a single HL7 segment.
#[derive(Debug, Clone, Copy)]
pub struct Segment<'a, 't> {
    raw: &'a [u8],
    tape: &'t Tape,
    entry: &'t SegmentEntry,
}

impl<'a, 't> Segment<'a, 't> {
    #[inline(always)]
    pub fn id_bytes(&self) -> &'a [u8] {
        let f0 = self.tape.fields[self.entry.first_field as usize];
        &self.raw[f0.start as usize..f0.end()]
    }

    #[inline(always)]
    pub fn id(&self) -> &'a str {
        std::str::from_utf8(self.id_bytes()).unwrap_or("")
    }

    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        &self.raw[self.entry.start as usize..self.entry.end as usize]
    }

    /// Total number of field slots including field 0 (segment ID).
    #[inline(always)]
    pub fn field_count(&self) -> usize {
        self.entry.field_count as usize
    }

    /// Access field by HL7 1-based field index (0 = segment name, 1 = first field, e.g. `PID-1` or `MSH-1`).
    #[inline(always)]
    pub fn field(&self, index: usize) -> Option<Field<'a>> {
        if index >= self.entry.field_count as usize {
            return None;
        }
        let span = self.tape.fields[self.entry.first_field as usize + index];
        Some(Field {
            raw: &self.raw[span.start as usize..span.end()],
            span,
            delims: self.tape.delimiters,
        })
    }

    /// Iterate over all fields starting from field 1 (excluding segment name at field 0).
    #[inline]
    pub fn fields(&self) -> impl Iterator<Item = Field<'a>> + '_ {
        let start = self.entry.first_field as usize + 1;
        let end = self.entry.first_field as usize + self.entry.field_count as usize;
        let raw = self.raw;
        let delims = self.tape.delimiters;
        self.tape.fields[start..end].iter().map(move |&span| Field {
            raw: &raw[span.start as usize..span.end()],
            span,
            delims,
        })
    }
}

/// Zero-copy view of a single HL7 field.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    raw: &'a [u8],
    span: FieldSpan,
    delims: Delimiters,
}

impl<'a> Field<'a> {
    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    #[inline(always)]
    pub fn has_escape(&self) -> bool {
        self.span.has_escape()
    }

    #[inline(always)]
    pub fn is_verbatim(&self) -> bool {
        self.span.is_verbatim()
    }

    /// Raw string without unescaping (zero-copy for valid UTF-8).
    #[inline(always)]
    pub fn raw_str(&self) -> Cow<'a, str> {
        decode_bytes(self.raw)
    }

    /// Unescaped field value (zero-copy when no escape sequence is present).
    #[inline]
    pub fn value(&self) -> Option<Cow<'a, str>> {
        if self.is_verbatim() {
            return Some(self.raw_str());
        }
        Some(decode_and_maybe_unescape(
            self.raw,
            self.span.has_escape(),
            &self.delims,
        ))
    }

    /// Access 0-based repetition (e.g., `field.repetition(0)`).
    #[inline]
    pub fn repetition(&self, index: usize) -> Option<Repetition<'a>> {
        if self.is_verbatim() {
            return if index == 0 {
                Some(Repetition {
                    raw: self.raw,
                    has_escape: false,
                    verbatim: true,
                    delims: self.delims,
                })
            } else {
                None
            };
        }
        let slice = nth_split(self.raw, self.delims.repetition, index)?;
        Some(Repetition {
            raw: slice,
            has_escape: self.span.has_escape(),
            verbatim: false,
            delims: self.delims,
        })
    }

    /// Iterate over all repetitions (`~`-separated) of this field.
    #[inline]
    pub fn repetitions(&self) -> impl Iterator<Item = Repetition<'a>> {
        let verbatim = self.is_verbatim();
        let has_escape = self.span.has_escape();
        let delims = self.delims;
        SplitIter::new(self.raw, delims.repetition, verbatim).map(move |slice| Repetition {
            raw: slice,
            has_escape,
            verbatim,
            delims,
        })
    }

    /// Access 1-based component of the first repetition (e.g., `PID.5.1` → `field.component(1)`).
    #[inline]
    pub fn component(&self, index_1based: usize) -> Option<Component<'a>> {
        self.repetition(0)?.component(index_1based)
    }

    /// Iterate over all components of the first repetition.
    #[inline]
    pub fn components(&self) -> impl Iterator<Item = Component<'a>> {
        let first_rep = if self.is_verbatim() {
            self.raw
        } else {
            first_split(self.raw, self.delims.repetition)
        };
        let verbatim = self.is_verbatim();
        let has_escape = self.span.has_escape();
        let delims = self.delims;
        SplitIter::new(first_rep, delims.component, verbatim).map(move |slice| Component {
            raw: slice,
            has_escape,
            verbatim,
            delims,
        })
    }
}

/// Zero-copy view of a single repetition of a field.
#[derive(Debug, Clone, Copy)]
pub struct Repetition<'a> {
    raw: &'a [u8],
    has_escape: bool,
    verbatim: bool,
    delims: Delimiters,
}

impl<'a> Repetition<'a> {
    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[inline]
    pub fn value(&self) -> Option<Cow<'a, str>> {
        if self.verbatim {
            return Some(decode_bytes(self.raw));
        }
        Some(decode_and_maybe_unescape(
            self.raw,
            self.has_escape,
            &self.delims,
        ))
    }

    /// Access 1-based component (`1` = first component).
    #[inline]
    pub fn component(&self, index_1based: usize) -> Option<Component<'a>> {
        if index_1based == 0 {
            return None;
        }
        if self.verbatim {
            return if index_1based == 1 {
                Some(Component {
                    raw: self.raw,
                    has_escape: false,
                    verbatim: true,
                    delims: self.delims,
                })
            } else {
                None
            };
        }
        let slice = nth_split(self.raw, self.delims.component, index_1based - 1)?;
        Some(Component {
            raw: slice,
            has_escape: self.has_escape,
            verbatim: false,
            delims: self.delims,
        })
    }

    #[inline]
    pub fn components(&self) -> impl Iterator<Item = Component<'a>> {
        let verbatim = self.verbatim;
        let has_escape = self.has_escape;
        let delims = self.delims;
        SplitIter::new(self.raw, delims.component, verbatim).map(move |slice| Component {
            raw: slice,
            has_escape,
            verbatim,
            delims,
        })
    }
}

/// Zero-copy view of a single component (`^`-delimited).
#[derive(Debug, Clone, Copy)]
pub struct Component<'a> {
    raw: &'a [u8],
    has_escape: bool,
    verbatim: bool,
    delims: Delimiters,
}

impl<'a> Component<'a> {
    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[inline]
    pub fn value(&self) -> Option<Cow<'a, str>> {
        if self.verbatim {
            return Some(decode_bytes(self.raw));
        }
        Some(decode_and_maybe_unescape(
            self.raw,
            self.has_escape,
            &self.delims,
        ))
    }

    /// Access 1-based subcomponent (`&`-delimited).
    #[inline]
    pub fn subcomponent(&self, index_1based: usize) -> Option<SubComponent<'a>> {
        if index_1based == 0 {
            return None;
        }
        if self.verbatim {
            return if index_1based == 1 {
                Some(SubComponent {
                    raw: self.raw,
                    has_escape: false,
                    verbatim: true,
                    delims: self.delims,
                })
            } else {
                None
            };
        }
        let slice = nth_split(self.raw, self.delims.subcomponent, index_1based - 1)?;
        Some(SubComponent {
            raw: slice,
            has_escape: self.has_escape,
            verbatim: false,
            delims: self.delims,
        })
    }

    #[inline]
    pub fn subcomponents(&self) -> impl Iterator<Item = SubComponent<'a>> {
        let verbatim = self.verbatim;
        let has_escape = self.has_escape;
        let delims = self.delims;
        SplitIter::new(self.raw, delims.subcomponent, verbatim).map(move |slice| SubComponent {
            raw: slice,
            has_escape,
            verbatim,
            delims,
        })
    }
}

/// Zero-copy view of a single subcomponent (`&`-delimited).
#[derive(Debug, Clone, Copy)]
pub struct SubComponent<'a> {
    raw: &'a [u8],
    has_escape: bool,
    verbatim: bool,
    delims: Delimiters,
}

impl<'a> SubComponent<'a> {
    #[inline(always)]
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    #[inline]
    pub fn value(&self) -> Option<Cow<'a, str>> {
        if self.verbatim {
            return Some(decode_bytes(self.raw));
        }
        Some(decode_and_maybe_unescape(
            self.raw,
            self.has_escape,
            &self.delims,
        ))
    }
}

/// Sub-100ns zero-allocation header-only view for MLLP routing and filtering.
#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    pub delimiters: Delimiters,
    pub sending_app: &'a [u8],
    pub sending_facility: &'a [u8],
    pub receiving_app: &'a [u8],
    pub receiving_facility: &'a [u8],
    pub timestamp: &'a [u8],
    pub security: &'a [u8],
    pub message_type: &'a [u8],
    pub trigger_event: &'a [u8],
    pub message_structure: &'a [u8],
    pub control_id: &'a [u8],
    pub processing_id: &'a [u8],
    pub version: &'a [u8],
}

impl<'a> Header<'a> {
    #[inline]
    pub fn message_type_str(&self) -> &'a str {
        std::str::from_utf8(self.message_type).unwrap_or("")
    }

    #[inline]
    pub fn trigger_event_str(&self) -> &'a str {
        std::str::from_utf8(self.trigger_event).unwrap_or("")
    }

    #[inline]
    pub fn control_id_str(&self) -> &'a str {
        std::str::from_utf8(self.control_id).unwrap_or("")
    }

    #[inline]
    pub fn version_str(&self) -> &'a str {
        std::str::from_utf8(self.version).unwrap_or("")
    }

    #[inline]
    pub fn sending_app_str(&self) -> &'a str {
        std::str::from_utf8(self.sending_app).unwrap_or("")
    }

    #[inline]
    pub fn sending_facility_str(&self) -> &'a str {
        std::str::from_utf8(self.sending_facility).unwrap_or("")
    }
}

/// Ultra-fast MSH-only parser for MLLP routers: scans only the first line using SIMD, zero allocations.
#[inline]
pub fn parse_header(raw: &[u8]) -> Result<Header<'_>, ParseError> {
    let mut start = 0usize;
    let raw_len = raw.len();
    if raw_len >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        start = 3;
    }
    while start < raw_len {
        let b = raw[start];
        if b <= b' ' && (b == 0x0B || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n') {
            start += 1;
        } else {
            break;
        }
    }
    if raw_len - start >= 3
        && raw[start] == 0xEF
        && raw[start + 1] == 0xBB
        && raw[start + 2] == 0xBF
    {
        start += 3;
    }
    let input = &raw[start..];
    let (delims, msh2_end) = Delimiters::detect(input)?;

    let mut fields: [&[u8]; 10] = [b""; 10]; // MSH-3 .. MSH-12
    let len = input.len();
    let field_sep = delims.field;

    if msh2_end < len && input[msh2_end] == field_sep {
        let mut cursor = msh2_end + 1;
        let mut slot_idx = 0usize;
        let mut base = cursor;

        #[cfg(not(kani))]
        while base + 64 <= len && slot_idx < 10 {
            let mut mask = crate::simd::scan_64_struct_only_slice(&input[base..], field_sep);
            while mask != 0 && slot_idx < 10 {
                let bit = mask.trailing_zeros();
                mask &= mask - 1;
                let pos = base + bit as usize;
                let b = input[pos];
                if b == field_sep {
                    fields[slot_idx] = &input[cursor..pos];
                    slot_idx += 1;
                    cursor = pos + 1;
                } else {
                    let end = if pos > cursor && input[pos - 1] == 0x1C {
                        pos - 1
                    } else {
                        pos
                    };
                    fields[slot_idx] = &input[cursor..end];
                    slot_idx = 10;
                    break;
                }
            }
            base += 64;
        }

        if slot_idx < 10 {
            let mut pos = base;
            while pos < len && slot_idx < 10 {
                let b = input[pos];
                if b == field_sep {
                    fields[slot_idx] = &input[cursor..pos];
                    slot_idx += 1;
                    cursor = pos + 1;
                } else if b == b'\r' || b == b'\n' || b == 0x1C {
                    fields[slot_idx] = &input[cursor..pos];
                    slot_idx = 10;
                    break;
                }
                pos += 1;
            }
            if slot_idx < 10 {
                let end = if len > cursor && input[len - 1] == 0x1C {
                    len - 1
                } else {
                    len
                };
                fields[slot_idx] = &input[cursor..end];
            }
        }
    }

    let msh9 = fields[6]; // MSH-9
    let comp = delims.component;
    let (msg_type, trigger, structure) = split_3_components(msh9, comp);
    let version = first_split(fields[9], comp);

    Ok(Header {
        delimiters: delims,
        sending_app: fields[0],
        sending_facility: fields[1],
        receiving_app: fields[2],
        receiving_facility: fields[3],
        timestamp: fields[4],
        security: fields[5],
        message_type: msg_type,
        trigger_event: trigger,
        message_structure: structure,
        control_id: fields[7],
        processing_id: fields[8],
        version,
    })
}

#[inline(always)]
fn split_3_components(bytes: &[u8], delim: u8) -> (&[u8], &[u8], &[u8]) {
    let len = bytes.len();
    let mut d0 = len;
    let mut d1 = len;
    let mut d2 = len;
    let mut found = 0u8;
    let mut i = 0usize;
    while i < len {
        if bytes[i] == delim {
            if found == 0 {
                d0 = i;
                found = 1;
            } else if found == 1 {
                d1 = i;
                found = 2;
            } else {
                d2 = i;
                break;
            }
        }
        i += 1;
    }
    let c0 = &bytes[..d0];
    let c1 = if d0 < len { &bytes[d0 + 1..d1] } else { b"" };
    let c2 = if d1 < len { &bytes[d1 + 1..d2] } else { b"" };
    (c0, c1, c2)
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
            // Single-pass extraction for repetition 0, component 1 (e.g. `PID.3.1`, `PID.5.1`, `MSH.9.1`).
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

/// Fast-path helper: parse a single message (allocates a fresh `OwnedMessage`).
#[inline]
pub fn parse(input: &[u8]) -> Result<OwnedMessage, ParseError> {
    OwnedMessage::parse(input)
}

#[inline(always)]
fn decode_and_maybe_unescape<'a>(
    bytes: &'a [u8],
    has_escape: bool,
    delims: &Delimiters,
) -> Cow<'a, str> {
    let s = decode_bytes(bytes);
    if !has_escape {
        return s;
    }
    match s {
        Cow::Borrowed(b) => escape::unescape(b, delims),
        Cow::Owned(o) => Cow::Owned(escape::unescape(&o, delims).into_owned()),
    }
}

#[inline(always)]
fn first_split(bytes: &[u8], delim: u8) -> &[u8] {
    if bytes.len() < 16 {
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == delim {
                return &bytes[..i];
            }
            i += 1;
        }
        return bytes;
    }
    match crate::simd::find_byte(delim, bytes) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    }
}

#[inline(always)]
fn first_split2(bytes: &[u8], d1: u8, d2: u8) -> &[u8] {
    if bytes.len() < 16 {
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == d1 || b == d2 {
                return &bytes[..i];
            }
            i += 1;
        }
        return bytes;
    }
    match crate::simd::find_byte2(d1, d2, bytes) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    }
}

#[inline(always)]
fn nth_split(mut bytes: &[u8], delim: u8, n: usize) -> Option<&[u8]> {
    for _ in 0..n {
        let pos = if bytes.len() < 16 {
            let mut found = None;
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == delim {
                    found = Some(i);
                    break;
                }
                i += 1;
            }
            found?
        } else {
            crate::simd::find_byte(delim, bytes)?
        };
        bytes = &bytes[pos + 1..];
    }
    Some(first_split(bytes, delim))
}

struct SplitIter<'a> {
    rest: Option<&'a [u8]>,
    delim: u8,
    verbatim: bool,
}

impl<'a> SplitIter<'a> {
    #[inline(always)]
    fn new(slice: &'a [u8], delim: u8, verbatim: bool) -> Self {
        Self {
            rest: Some(slice),
            delim,
            verbatim,
        }
    }
}

impl<'a> Iterator for SplitIter<'a> {
    type Item = &'a [u8];

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        let rem = self.rest?;
        if self.verbatim {
            self.rest = None;
            return Some(rem);
        }
        match crate::simd::find_byte(self.delim, rem) {
            Some(pos) => {
                self.rest = Some(&rem[pos + 1..]);
                Some(&rem[..pos])
            }
            None => {
                self.rest = None;
                Some(rem)
            }
        }
    }
}

/// Fast JSON string escaping writer directly into a byte buffer.
#[inline]
pub fn write_json_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.reserve(bytes.len() + 2);
    out.push(b'"');

    // Fast path: check whether any byte needs JSON escaping (< 0x20, '"', or '\\').
    if let Some(first_esc) = find_first_json_escape(bytes) {
        write_json_str_escaped(out, bytes, first_esc);
    } else {
        out.extend_from_slice(bytes);
    }
    out.push(b'"');
}

#[inline(always)]
fn find_first_json_escape(bytes: &[u8]) -> Option<usize> {
    let len = bytes.len();
    let mut i = 0usize;

    #[cfg(all(target_arch = "aarch64", not(feature = "pure-safe")))]
    {
        use std::arch::aarch64::*;
        if len >= 16 {
            unsafe {
                let ptr = bytes.as_ptr();
                let v_ctrl = vdupq_n_u8(0x20);
                let v_quote = vdupq_n_u8(b'"');
                let v_bslash = vdupq_n_u8(b'\\');
                while i + 16 <= len {
                    let v = vld1q_u8(ptr.add(i));
                    let m = vorrq_u8(
                        vcltq_u8(v, v_ctrl),
                        vorrq_u8(vceqq_u8(v, v_quote), vceqq_u8(v, v_bslash)),
                    );
                    if vmaxvq_u32(vreinterpretq_u32_u8(m)) != 0 {
                        break;
                    }
                    i += 16;
                }
            }
        }
    }

    while i < len {
        let b = bytes[i];
        if b < 0x20 || b == b'"' || b == b'\\' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cold]
#[inline(never)]
fn write_json_str_escaped(out: &mut Vec<u8>, bytes: &[u8], first_esc: usize) {
    if first_esc > 0 {
        out.extend_from_slice(&bytes[..first_esc]);
    }
    let mut last = first_esc;
    for (i, &b) in bytes.iter().enumerate().skip(first_esc) {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if i > last {
            out.extend_from_slice(&bytes[last..i]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            let hex = b"0123456789abcdef";
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                hex[(b >> 4) as usize],
                hex[(b & 0xF) as usize],
            ]);
        }
        last = i + 1;
    }
    if last < bytes.len() {
        out.extend_from_slice(&bytes[last..]);
    }
}
