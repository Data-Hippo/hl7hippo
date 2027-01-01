use std::borrow::Cow;

use crate::delimiters::Delimiters;
#[cfg(not(kani))]
use crate::simd::find_byte;

#[inline(always)]
fn find_esc(needle: u8, haystack: &[u8]) -> Option<usize> {
    #[cfg(not(kani))]
    {
        find_byte(needle, haystack)
    }
    #[cfg(kani)]
    {
        let mut i = 0usize;
        while i < haystack.len() {
            if haystack[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Maximum number of newlines emitted for a single `\.spN\` escape sequence
/// to prevent memory-amplification DoS (e.g. `\.sp5000000\`).
pub const MAX_SP_REPEAT: usize = 64;

const NEWLINES_64: &str = "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n";
const _: () = assert!(NEWLINES_64.len() == MAX_SP_REPEAT);

/// Thin output buffer: delegates directly to `String` in production, and uses a
/// fixed-capacity heap `Vec<u8>` under Kani to avoid `RawVec::grow_amortized`
/// symbolic realloc blowups and large stack-array SSA copies in CBMC.
struct EscapeOut {
    #[cfg(not(all(kani, not(feature = "pure-safe"))))]
    inner: String,
    #[cfg(all(kani, not(feature = "pure-safe")))]
    buf: Vec<u8>,
    #[cfg(all(kani, not(feature = "pure-safe")))]
    len: usize,
}

impl EscapeOut {
    #[inline(always)]
    fn with_capacity(cap: usize) -> Self {
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            Self {
                inner: String::with_capacity(cap),
            }
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            let _ = cap;
            Self {
                buf: Vec::from([0u8; 12]),
                len: 0,
            }
        }
    }

    #[cfg(all(kani, not(feature = "pure-safe")))]
    #[inline(always)]
    fn push_byte(&mut self, b: u8) {
        self.buf[self.len] = b;
        self.len += 1;
    }

    #[inline(always)]
    fn push(&mut self, c: char) {
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            self.inner.push(c);
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            let u = c as u32;
            if u < 0x80 {
                self.buf[self.len] = u as u8;
                self.len += 1;
            } else {
                self.buf[self.len] = 0xC0 | ((u >> 6) as u8);
                self.buf[self.len + 1] = 0x80 | ((u & 0x3F) as u8);
                self.len += 2;
            }
        }
    }

    #[inline(always)]
    fn push_str(&mut self, s: &str) {
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            self.inner.push_str(s);
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            let sb = s.as_bytes();
            let mut j = 0usize;
            while j < sb.len() {
                self.buf[self.len] = sb[j];
                self.len += 1;
                j += 1;
            }
        }
    }

    #[inline(always)]
    fn push_newlines(&mut self, count: usize) {
        let n = count.min(MAX_SP_REPEAT);
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            self.inner.push_str(&NEWLINES_64[..n]);
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            let cap_n = n.min(self.buf.len().saturating_sub(self.len));
            let mut j = 0usize;
            while j < cap_n {
                self.buf[self.len] = b'\n';
                self.len += 1;
                j += 1;
            }
        }
    }

    #[inline(always)]
    fn into_string(self) -> String {
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            self.inner
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            let mut v = self.buf;
            v.truncate(self.len);
            // SAFETY: only valid UTF-8 `char`/`&str` bytes were pushed.
            unsafe { String::from_utf8_unchecked(v) }
        }
    }
}

/// Parse the optional numeric repeat count after `\.sp` (e.g. `b"999"` -> `Some(64)`),
/// saturating at `MAX_SP_REPEAT` without 64-bit multiplication.
#[inline]
fn parse_sp_count(bytes: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if start == end {
        return Some(1);
    }
    let mut acc = 0usize;
    let mut i = start;
    while i < end {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        if acc < MAX_SP_REPEAT {
            acc = ((acc << 3) + (acc << 1) + (b - b'0') as usize).min(MAX_SP_REPEAT);
        }
        i += 1;
    }
    Some(acc)
}

/// Decode HL7 v2 escape sequences (`\F\`, `\S\`, `\T\`, `\R\`, `\E\`, `\.br\`, `\Xhh\`, etc.).
///
/// Zero-copy (`Cow::Borrowed`) when `raw` contains no escape character or when `delims.escape`
/// is non-ASCII (defense-in-depth against UTF-8 char-boundary panics).
#[inline]
pub fn unescape<'a>(raw: &'a str, delims: &Delimiters) -> Cow<'a, str> {
    let esc = delims.escape;
    if esc >= 0x80 {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let Some(first) = find_esc(esc, bytes) else {
        return Cow::Borrowed(raw);
    };
    // Zero-allocation fast path for standalone `\.spN\` (e.g. `\.sp999\`).
    let raw_len = bytes.len();
    if first == 0 && raw_len >= 6 && bytes[raw_len - 1] == esc {
        if let Some(rel) = find_esc(esc, &bytes[1..]) {
            if rel + 1 == raw_len - 1 {
                let code = &bytes[1..raw_len - 1];
                if code.len() >= 4 && code[0] == b'.' && code[1] == b's' && code[2] == b'p' {
                    if let Some(count) = parse_sp_count(&code[3..]) {
                        return Cow::Borrowed(&NEWLINES_64[..count.min(MAX_SP_REPEAT)]);
                    }
                }
            }
        }
    }
    Cow::Owned(unescape_slow(raw, first, delims))
}

#[inline]
fn decode_escape_code(
    code: &[u8],
    raw_len: usize,
    delims: &Delimiters,
    out: &mut EscapeOut,
) -> bool {
    let clen = code.len();
    if clen == 1 {
        match code[0] {
            b'F' => {
                out.push(delims.field as char);
                return true;
            }
            b'S' => {
                out.push(delims.component as char);
                return true;
            }
            b'T' => {
                out.push(delims.subcomponent as char);
                return true;
            }
            b'R' => {
                out.push(delims.repetition as char);
                return true;
            }
            b'E' => {
                out.push(delims.escape as char);
                return true;
            }
            b'L' => {
                if let Some(t) = delims.truncation {
                    out.push(t as char);
                    return true;
                }
                return false;
            }
            b'H' | b'N' => {
                // Highlighting markers — strip for plain text semantics.
                return true;
            }
            _ => return false,
        }
    }
    if clen == 3 && code[0] == b'.' && ((code[1] == b'b' && code[2] == b'r') || (code[1] == b's' && code[2] == b'p')) {
        out.push('\n');
        return true;
    }
    if raw_len >= 5 && clen >= 3 && code[0] == b'X' && (clen - 1).is_multiple_of(2) {
        // Hex-encoded bytes: \X0D0A\, \XC3A9\ (UTF-8), \XE9\ (Windows-1252).
        let hex = &code[1..];
        let byte_len = hex.len() / 2;
        #[cfg(not(kani))]
        const STACK_HEX_CAP: usize = 32;
        #[cfg(kani)]
        const STACK_HEX_CAP: usize = 2;
        if byte_len <= STACK_HEX_CAP {
            let mut stack_buf = [0u8; STACK_HEX_CAP];
            let mut idx = 0usize;
            while idx < byte_len {
                if let (Some(hi), Some(lo)) = (hex_val(hex[idx * 2]), hex_val(hex[idx * 2 + 1])) {
                    stack_buf[idx] = (hi << 4) | lo;
                } else {
                    return false;
                }
                idx += 1;
            }
                let decoded = &stack_buf[..byte_len];
                #[cfg(not(all(kani, not(feature = "pure-safe"))))]
                out.push_str(&crate::message::decode_bytes(decoded));
                #[cfg(all(kani, not(feature = "pure-safe")))]
                {
                    // Allocation-free exact equivalent of `decode_bytes` for `byte_len <= 2`.
                    if byte_len == 2
                        && (0xC2..=0xDF).contains(&decoded[0])
                        && (0x80..=0xBF).contains(&decoded[1])
                    {
                        out.push_byte(decoded[0]);
                        out.push_byte(decoded[1]);
                    } else {
                        let mut k = 0usize;
                        while k < byte_len {
                            let b = decoded[k];
                            if b < 0x80 {
                                out.push_byte(b);
                            } else {
                                out.push(b as char);
                            }
                            k += 1;
                        }
                    }
                }
                return true;
        }
        #[cfg(not(kani))]
        {
            let mut decoded = Vec::with_capacity(byte_len);
            for pair in hex.as_chunks::<2>().0 {
                if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
                    decoded.push((hi << 4) | lo);
                } else {
                    return false;
                }
            }
            out.push_str(&crate::message::decode_bytes(&decoded));
            return true;
        }
        #[cfg(kani)]
        {
            return false;
        }
    }
    if raw_len >= 7 && clen >= 4 && code[0] == b'.' && code[1] == b's' && code[2] == b'p' {
        if let Some(count) = parse_sp_count(&code[3..]) {
            out.push_newlines(count);
            return true;
        }
    }
    false
}

#[cold]
fn unescape_slow(raw: &str, first_esc: usize, delims: &Delimiters) -> String {
    let bytes = raw.as_bytes();
    let raw_len = bytes.len();
    let esc = delims.escape;
    let mut out = EscapeOut::with_capacity(raw_len);
    #[cfg(not(all(kani, not(feature = "pure-safe"))))]
    out.push_str(&raw[..first_esc]);
    #[cfg(all(kani, not(feature = "pure-safe")))]
    {
        let mut p = 0usize;
        while p < first_esc {
            out.push_byte(bytes[p]);
            p += 1;
        }
    }

    let mut i = first_esc;
    while i < raw_len {
        if bytes[i] == esc {
            // Find closing escape delimiter
            if let Some(rel_end) = find_esc(esc, &bytes[i + 1..]) {
                let end = i + 1 + rel_end;
                let code = &bytes[i + 1..end];
                if decode_escape_code(code, raw_len, delims, &mut out) {
                    i = end + 1;
                    continue;
                }
                // Unrecognized escape sequence: emit only the literal escape char and
                // advance by 1 so `bytes[end]` can still open a real escape (e.g. `\F\`, `\E\`).
                out.push(esc as char);
                i += 1;
                continue;
            }
        }
        // Copy bulk non-escape slice
        #[cfg(not(all(kani, not(feature = "pure-safe"))))]
        {
            let next = find_byte(esc, &bytes[i + 1..])
                .map(|r| i + 1 + r)
                .unwrap_or(bytes.len());
            out.push_str(&raw[i..next]);
            i = next;
        }
        #[cfg(all(kani, not(feature = "pure-safe")))]
        {
            out.push_byte(bytes[i]);
            i += 1;
        }
    }
    out.into_string()
}

/// Encode raw text into HL7 v2 escaped text using `delims`.
#[inline]
pub fn escape<'a>(raw: &'a str, delims: &Delimiters) -> Cow<'a, str> {
    let bytes = raw.as_bytes();
    let mut needs = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80
            && (b == delims.field
                || b == delims.component
                || b == delims.repetition
                || b == delims.escape
                || b == delims.subcomponent
                || b == b'\r'
                || b == b'\n'
                || delims.truncation == Some(b))
        {
            needs = true;
            break;
        }
        i += 1;
    }
    if !needs {
        return Cow::Borrowed(raw);
    }

    if delims.escape >= 0x80 {
        return Cow::Borrowed(raw);
    }

    let mut out = EscapeOut::with_capacity(raw.len() + 16);
    let esc = delims.escape as char;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b >= 0x80 {
            #[cfg(not(all(kani, not(feature = "pure-safe"))))]
            {
                // Copy maximal contiguous non-ASCII UTF-8 run verbatim without re-encoding.
                let start = idx;
                idx += 1;
                while idx < bytes.len() && bytes[idx] >= 0x80 {
                    idx += 1;
                }
                out.push_str(&raw[start..idx]);
                continue;
            }
            #[cfg(all(kani, not(feature = "pure-safe")))]
            {
                out.push_byte(b);
                idx += 1;
                continue;
            }
        }
        if b == delims.field {
            out.push(esc);
            out.push('F');
            out.push(esc);
        } else if b == delims.component {
            out.push(esc);
            out.push('S');
            out.push(esc);
        } else if b == delims.repetition {
            out.push(esc);
            out.push('R');
            out.push(esc);
        } else if b == delims.escape {
            out.push(esc);
            out.push('E');
            out.push(esc);
        } else if b == delims.subcomponent {
            out.push(esc);
            out.push('T');
            out.push(esc);
        } else if delims.truncation == Some(b) {
            out.push(esc);
            out.push('L');
            out.push(esc);
        } else if b == b'\n' {
            out.push(esc);
            out.push('.');
            out.push('b');
            out.push('r');
            out.push(esc);
        } else if b == b'\r' {
            out.push(esc);
            out.push('X');
            out.push('0');
            out.push('D');
            out.push(esc);
        } else {
            out.push(b as char);
        }
        idx += 1;
    }
    Cow::Owned(out.into_string())
}

#[inline(always)]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
