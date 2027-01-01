use std::borrow::Cow;

use crate::delimiters::Delimiters;
use crate::simd::find_byte;

/// Maximum number of newlines emitted for a single `\.spN\` escape sequence
/// to prevent memory-amplification DoS (e.g. `\.sp5000000\`).
pub const MAX_SP_REPEAT: usize = 64;

const NEWLINES_64: &str = "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n";
const _: () = assert!(NEWLINES_64.len() == MAX_SP_REPEAT);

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
    let Some(first) = find_byte(esc, bytes) else {
        return Cow::Borrowed(raw);
    };
    Cow::Owned(unescape_slow(raw, first, delims))
}

#[inline]
fn decode_escape_code(code: &[u8], delims: &Delimiters, out: &mut String) -> bool {
    match code {
        b"F" => {
            out.push(delims.field as char);
            true
        }
        b"S" => {
            out.push(delims.component as char);
            true
        }
        b"T" => {
            out.push(delims.subcomponent as char);
            true
        }
        b"R" => {
            out.push(delims.repetition as char);
            true
        }
        b"E" => {
            out.push(delims.escape as char);
            true
        }
        b"L" => {
            if let Some(t) = delims.truncation {
                out.push(t as char);
                true
            } else {
                false
            }
        }
        b".br" | b".sp" => {
            out.push('\n');
            true
        }
        b"H" | b"N" => {
            // Highlighting markers — strip for plain text semantics.
            true
        }
        _ if code.starts_with(b"X")
            && code.len() >= 3
            && (code.len() - 1).is_multiple_of(2) =>
        {
            // Hex-encoded bytes: \X0D0A\, \XC3A9\ (UTF-8), \XE9\ (Windows-1252).
            let hex = &code[1..];
            let byte_len = hex.len() / 2;
            if byte_len <= 32 {
                let mut stack_buf = [0u8; 32];
                for (idx, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
                    if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
                        stack_buf[idx] = (hi << 4) | lo;
                    } else {
                        return false;
                    }
                }
                let decoded = &stack_buf[..byte_len];
                out.push_str(&crate::message::decode_bytes(decoded));
                true
            } else {
                let mut decoded = Vec::with_capacity(byte_len);
                for pair in hex.as_chunks::<2>().0 {
                    if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
                        decoded.push((hi << 4) | lo);
                    } else {
                        return false;
                    }
                }
                out.push_str(&crate::message::decode_bytes(&decoded));
                true
            }
        }
        _ if code.starts_with(b".sp") => {
            let suffix = crate::message::utf8_validate(&code[3..]).ok().map(str::trim);
            match suffix {
                Some("") => {
                    out.push('\n');
                    true
                }
                Some(s) => {
                    if let Ok(count) = s.parse::<usize>() {
                        out.push_str(&NEWLINES_64[..count.min(MAX_SP_REPEAT)]);
                        true
                    } else {
                        false
                    }
                }
                None => false,
            }
        }
        _ => false,
    }
}

#[cold]
fn unescape_slow(raw: &str, first_esc: usize, delims: &Delimiters) -> String {
    let bytes = raw.as_bytes();
    let esc = delims.escape;
    let cap = if cfg!(kani) { 80 } else { raw.len() };
    let mut out = String::with_capacity(cap);
    out.push_str(&raw[..first_esc]);

    let mut i = first_esc;
    while i < bytes.len() {
        if bytes[i] == esc {
            // Find closing escape delimiter
            if let Some(rel_end) = find_byte(esc, &bytes[i + 1..]) {
                let end = i + 1 + rel_end;
                let code = &bytes[i + 1..end];
                if decode_escape_code(code, delims, &mut out) {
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
        let next = find_byte(esc, &bytes[i + 1..])
            .map(|r| i + 1 + r)
            .unwrap_or(bytes.len());
        out.push_str(&raw[i..next]);
        i = next;
    }
    out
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

    let cap = if cfg!(kani) { 24 } else { raw.len() + 16 };
    let mut out = String::with_capacity(cap);
    if delims.escape < 0x80 {
        let esc = delims.escape as char;
        let mut idx = 0usize;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b >= 0x80 {
                // Copy maximal contiguous non-ASCII UTF-8 run verbatim without re-encoding.
                let start = idx;
                idx += 1;
                while idx < bytes.len() && bytes[idx] >= 0x80 {
                    idx += 1;
                }
                out.push_str(&raw[start..idx]);
                continue;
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
                out.push_str(".br");
                out.push(esc);
            } else if b == b'\r' {
                out.push(esc);
                out.push_str("X0D");
                out.push(esc);
            } else {
                out.push(b as char);
            }
            idx += 1;
        }
        return Cow::Owned(out);
    }

    let esc = delims.escape as char;
    for ch in raw.chars() {
        if !ch.is_ascii() {
            out.push(ch);
            continue;
        }
        let b = ch as u8;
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
        } else if ch == '\n' {
            out.push(esc);
            out.push_str(".br");
            out.push(esc);
        } else if ch == '\r' {
            out.push(esc);
            out.push_str("X0D");
            out.push(esc);
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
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
