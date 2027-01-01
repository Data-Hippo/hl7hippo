use std::borrow::Cow;

use crate::delimiters::Delimiters;
use crate::simd::find_byte;

/// Decode HL7 v2 escape sequences (`\F\`, `\S\`, `\T\`, `\R\`, `\E\`, `\.br\`, `\Xhh\`, etc.).
///
/// Zero-copy (`Cow::Borrowed`) when `raw` contains no escape character.
#[inline]
pub fn unescape<'a>(raw: &'a str, delims: &Delimiters) -> Cow<'a, str> {
    let esc = delims.escape;
    let bytes = raw.as_bytes();
    let Some(first) = find_byte(esc, bytes) else {
        return Cow::Borrowed(raw);
    };
    Cow::Owned(unescape_slow(raw, first, delims))
}

#[cold]
fn unescape_slow(raw: &str, first_esc: usize, delims: &Delimiters) -> String {
    let bytes = raw.as_bytes();
    let esc = delims.escape;
    let mut out = String::with_capacity(raw.len());
    out.push_str(&raw[..first_esc]);

    let mut i = first_esc;
    while i < bytes.len() {
        if bytes[i] == esc {
            // Find closing escape delimiter
            if let Some(rel_end) = find_byte(esc, &bytes[i + 1..]) {
                let end = i + 1 + rel_end;
                let code = &bytes[i + 1..end];
                match code {
                    b"F" => out.push(delims.field as char),
                    b"S" => out.push(delims.component as char),
                    b"T" => out.push(delims.subcomponent as char),
                    b"R" => out.push(delims.repetition as char),
                    b"E" => out.push(delims.escape as char),
                    b"L" => {
                        if let Some(t) = delims.truncation {
                            out.push(t as char);
                        }
                    }
                    b".br" => out.push('\n'),
                    b".sp" => out.push('\n'),
                    b"H" | b"N" => {
                        // Highlighting markers — strip for plain text semantics.
                    }
                    _ if code.starts_with(b"X")
                        && code.len() >= 3
                        && (code.len() - 1).is_multiple_of(2) =>
                    {
                        // Hex-encoded bytes: \X0D0A\ (stack fast path up to 32 bytes).
                        let hex = &code[1..];
                        let byte_len = hex.len() / 2;
                        if byte_len <= 32 {
                            let mut stack_buf = [0u8; 32];
                            let mut ok = true;
                            for (idx, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
                                if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
                                    stack_buf[idx] = (hi << 4) | lo;
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                let decoded = &stack_buf[..byte_len];
                                match std::str::from_utf8(decoded) {
                                    Ok(s) => out.push_str(s),
                                    Err(_) => out.push_str(&String::from_utf8_lossy(decoded)),
                                }
                            } else {
                                out.push_str(&raw[i..=end]);
                            }
                        } else {
                            let mut decoded = Vec::with_capacity(byte_len);
                            let mut ok = true;
                            for pair in hex.as_chunks::<2>().0 {
                                if let (Some(hi), Some(lo)) = (hex_val(pair[0]), hex_val(pair[1])) {
                                    decoded.push((hi << 4) | lo);
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                out.push_str(&String::from_utf8_lossy(&decoded));
                            } else {
                                out.push_str(&raw[i..=end]);
                            }
                        }
                    }
                    _ if code.starts_with(b".sp") => {
                        let suffix = std::str::from_utf8(&code[3..]).ok().map(str::trim);
                        match suffix {
                            Some("") => out.push('\n'),
                            Some(s) => {
                                if let Ok(count) = s.parse::<usize>() {
                                    for _ in 0..count.min(64) {
                                        out.push('\n');
                                    }
                                } else {
                                    out.push_str(&raw[i..=end]);
                                }
                            }
                            None => out.push_str(&raw[i..=end]),
                        }
                    }
                    _ => {
                        // Unknown escape sequence: preserve verbatim
                        out.push_str(&raw[i..=end]);
                    }
                }
                i = end + 1;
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
    let needs = bytes.iter().any(|&b| {
        b == delims.field
            || b == delims.component
            || b == delims.repetition
            || b == delims.escape
            || b == delims.subcomponent
            || b == b'\r'
            || b == b'\n'
            || delims.truncation == Some(b)
    });
    if !needs {
        return Cow::Borrowed(raw);
    }

    let esc = delims.escape as char;
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        let b = if ch.is_ascii() { ch as u8 } else { 0 };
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
        } else if delims.truncation.is_some() && b == delims.truncation.unwrap() {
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
