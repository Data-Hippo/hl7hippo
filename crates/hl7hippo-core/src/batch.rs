use crate::delimiters::{ParseError, ParseMode};
use crate::path::FieldPath;
use crate::simd::{find_byte, find_msh, rfind_byte2};
use crate::tape::Parser;

/// Split a multi-message buffer into individual HL7 v2 message slices.
///
/// Automatically supports:
/// - MLLP-framed streams (`0x0B ... 0x1C 0x0D`)
/// - Concatenated `MSH|...` archives (with `\r`, `\n`, or `\r\n` separators)
/// - HL7 batch files wrapped in `FHS`/`BHS`/`BTS`/`FTS` envelopes
pub fn split_messages(mut input: &[u8]) -> Vec<&[u8]> {
    let raw_len = input.len();
    if raw_len == 0 {
        return Vec::new();
    }

    // Strip leading UTF-8 BOM if present.
    if raw_len >= 3 && input[0] == 0xEF && input[1] == 0xBB && input[2] == 0xBF {
        input = &input[3..];
    }

    // Fast path 1: MLLP framed stream (starts with 0x0B)
    if let Some(first_non_ws) = input
        .iter()
        .position(|&b| b != b' ' && b != b'\t' && b != b'\r' && b != b'\n')
    {
        if input[first_non_ws] == 0x0B {
            return split_mllp(input);
        }
    } else {
        return Vec::new();
    }

    // Fast path 2: Single-pass SIMD search for `MSH` at segment boundaries
    // (eliminates intermediate `starts` Vec allocation).
    // Any valid non-MLLP HL7 v2 message requires at least an 8-byte `MSH|^~\&` header.
    let len = input.len();
    if raw_len < 8 || len < 8 {
        return Vec::new();
    }
    #[cfg(not(kani))]
    let mut out = Vec::with_capacity((len >> 9).max(16));
    #[cfg(kani)]
    let mut out: Vec<&[u8]> = Vec::from([&b""[..]; 4]);
    #[cfg(kani)]
    let mut out_len = 0usize;
    let mut prev_start: Option<usize> = None;

    let mut search_from = 0usize;
    while let Some(rel) = find_msh(&input[search_from..]) {
        let pos = search_from + rel;
        let at_line_start = pos == 0
            || input[pos - 1] == b'\r'
            || input[pos - 1] == b'\n'
            || input[pos - 1] == 0x0B;
        if at_line_start && pos + 8 <= len {
            let sep = input[pos + 3];
            if (0x21..=0x7E).contains(&sep) && !sep.is_ascii_alphanumeric() {
                if let Some(prev) = prev_start {
                    let slice = trim_message_slice(&input[prev..pos]);
                    if !slice.is_empty() {
                        #[cfg(not(kani))]
                        out.push(slice);
                        #[cfg(kani)]
                        {
                            out[out_len] = slice;
                            out_len += 1;
                        }
                    }
                }
                prev_start = Some(pos);
            }
        }
        search_from = pos + 3;
    }

    if let Some(prev) = prev_start {
        let slice = trim_message_slice(&input[prev..]);
        if !slice.is_empty() {
            #[cfg(not(kani))]
            out.push(slice);
            #[cfg(kani)]
            {
                out[out_len] = slice;
                out_len += 1;
            }
        }
    }

    #[cfg(kani)]
    out.truncate(out_len);

    out
}

fn split_mllp(input: &[u8]) -> Vec<&[u8]> {
    #[cfg(not(kani))]
    {
        let mut out = Vec::with_capacity((input.len() >> 9).max(8));
        let mut pos = 0usize;
        while let Some(rel_start) = find_byte(0x0B, &input[pos..]) {
            let start = pos + rel_start + 1;
            if let Some(rel_end) = find_byte(0x1C, &input[start..]) {
                let end = start + rel_end;
                if end > start {
                    out.push(&input[start..end]);
                }
                pos = end + 1;
            } else {
                break;
            }
        }
        out
    }
    #[cfg(kani)]
    {
        // Equivalent single-pass state machine avoids nested `find_byte` loop unrolling in CBMC.
        let mut out: Vec<&[u8]> = Vec::from([&b""[..]; 4]);
        let mut out_len = 0usize;
        let mut frame_start: Option<usize> = None;
        let mut i = 0usize;
        while i < input.len() {
            let b = input[i];
            match frame_start {
                None => {
                    if b == 0x0B {
                        frame_start = Some(i + 1);
                    }
                }
                Some(start) => {
                    if b == 0x1C {
                        if i > start {
                            out[out_len] = &input[start..i];
                            out_len += 1;
                        }
                        frame_start = None;
                    }
                }
            }
            i += 1;
        }
        out.truncate(out_len);
        out
    }
}

#[inline(always)]
fn is_batch_envelope_line(line: &[u8]) -> bool {
    if line.len() < 3 {
        return false;
    }
    let is_tag = matches!(&line[..3], b"BTS" | b"FTS" | b"BHS" | b"FHS");
    is_tag && (line.len() == 3 || !line[3].is_ascii_alphanumeric())
}

#[inline]
fn trim_message_slice(mut slice: &[u8]) -> &[u8] {
    while let Some(&last) = slice.last() {
        if last == b'\r' || last == b'\n' || last == 0x1C || last == 0x0B {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    // Strip trailing batch envelope segments (BTS / FTS / BHS / FHS) if present.
    loop {
        let line_start = rfind_byte2(b'\r', b'\n', slice)
            .map(|p| p + 1)
            .unwrap_or(0);
        let tail = &slice[line_start..];
        if is_batch_envelope_line(tail) {
            slice = &slice[..line_start];
            while let Some(&last) = slice.last() {
                if last == b'\r' || last == b'\n' {
                    slice = &slice[..slice.len() - 1];
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    slice
}

/// Extract a fixed list of pre-compiled `FieldPath` columns across a slice of raw messages.
///
/// Uses Rayon parallel work-stealing with thread-local reusable `Parser` arenas (when `parallel` feature is enabled).
pub fn extract_columns(
    messages: &[&[u8]],
    paths: &[FieldPath],
    mode: ParseMode,
) -> Result<Vec<Vec<Option<String>>>, ParseError> {
    let ncols = paths.len();
    let nrows = messages.len();

    #[cfg(feature = "parallel")]
    {
        use rayon::prelude::*;

        // Process in chunks so each worker reuses a single Parser arena across thousands of messages.
        let chunk_size = (nrows / (rayon::current_num_threads() * 4)).clamp(64, 4096);
        let chunk_results: Result<Vec<Vec<Vec<Option<String>>>>, ParseError> = messages
            .par_chunks(chunk_size)
            .map(|chunk| {
                let mut parser = Parser::with_mode(mode);
                let mut cols: Vec<Vec<Option<String>>> = (0..ncols)
                    .map(|_| Vec::with_capacity(chunk.len()))
                    .collect();
                for &raw in chunk {
                    let msg = parser.parse(raw)?;
                    for (ci, path) in paths.iter().enumerate() {
                        cols[ci].push(msg.query_path(path).map(|c| c.into_owned()));
                    }
                }
                Ok(cols)
            })
            .collect();

        let chunks = chunk_results?;
        let mut merged: Vec<Vec<Option<String>>> = (0..ncols)
            .map(|_| Vec::with_capacity(nrows))
            .collect();
        for mut chunk_cols in chunks {
            for (ci, col) in chunk_cols.iter_mut().enumerate() {
                merged[ci].append(col);
            }
        }
        Ok(merged)
    }

    #[cfg(not(feature = "parallel"))]
    {
        let mut parser = Parser::with_mode(mode);
        let mut cols: Vec<Vec<Option<String>>> = (0..ncols)
            .map(|_| Vec::with_capacity(nrows))
            .collect();
        for &raw in messages {
            let msg = parser.parse(raw)?;
            for (ci, path) in paths.iter().enumerate() {
                cols[ci].push(msg.query_path(path).map(|c| c.into_owned()));
            }
        }
        Ok(cols)
    }
}

/// Memory-mapped HL7 batch archive for zero-copy multi-GB file ingestion
/// (uses safe buffered file read when `feature = "pure-safe"` is enabled).
#[cfg(feature = "mmap")]
pub struct MmapArchive {
    #[cfg(not(feature = "pure-safe"))]
    mmap: memmap2::Mmap,
    #[cfg(feature = "pure-safe")]
    bytes: Vec<u8>,
}

#[cfg(feature = "mmap")]
impl MmapArchive {
    /// Open and memory-map an HL7 file on disk (or read into memory under `pure-safe`).
    pub fn open<P: AsRef<std::path::Path>>(path: P) -> std::io::Result<Self> {
        #[cfg(not(feature = "pure-safe"))]
        {
            let file = std::fs::File::open(path)?;
            // SAFETY: read-only memory map of an immutable archive file.
            let mmap = unsafe { memmap2::Mmap::map(&file)? };
            Ok(Self { mmap })
        }
        #[cfg(feature = "pure-safe")]
        {
            let bytes = std::fs::read(path)?;
            Ok(Self { bytes })
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        #[cfg(not(feature = "pure-safe"))]
        {
            &self.mmap
        }
        #[cfg(feature = "pure-safe")]
        {
            &self.bytes
        }
    }

    /// Split the mapped archive into zero-copy message slices.
    pub fn messages(&self) -> Vec<&[u8]> {
        split_messages(self.as_bytes())
    }
}
