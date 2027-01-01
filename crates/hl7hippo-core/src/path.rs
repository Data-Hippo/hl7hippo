use crate::delimiters::ParseError;

/// Maximum segment ID byte length supported in `FieldPath` (standard HL7 v2 is 3 bytes;
/// up to 16 bytes supported for non-standard lenient segment IDs such as `MSHX`).
const MAX_SEG_ID_LEN: usize = 16;

/// A pre-compiled HL7 v2 field path for zero-allocation repeated evaluation.
///
/// Supported path syntax:
/// - `"PID.5.1"` or `"PID-5-1"` (1-based field, component, subcomponent)
/// - `"OBX[1].5.1"` (0-based segment occurrence index `[1]`)
/// - `"PID.3(1).1"` (0-based field repetition index `(1)`)
/// - `"OBX[0].5(0).1.2"` (full path: segment, occurrence, field, repetition, component, subcomponent)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPath {
    /// First 3 bytes of segment ID packed into little-endian `u32` (O(1) fast filter).
    pub seg_id_u32: u32,
    pub seg_name: [u8; 3],
    seg_id_buf: [u8; MAX_SEG_ID_LEN],
    seg_id_len: u8,
    /// 0-based segment occurrence (defaults to 0 = first matching segment).
    pub seg_occurrence: usize,
    /// 1-based field index (0 = segment name).
    pub field: usize,
    /// Optional 0-based field repetition index (defaults to 0 = first repetition).
    pub repetition: Option<usize>,
    /// Optional 1-based component index.
    pub component: Option<usize>,
    /// Optional 1-based subcomponent index.
    pub subcomponent: Option<usize>,
}

#[inline]
fn invalid_path(spec: &str) -> ParseError {
    if cfg!(kani) {
        ParseError::InvalidPath(String::new())
    } else {
        ParseError::InvalidPath(spec.to_string())
    }
}

#[inline]
fn parse_ascii_usize(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
        i += 1;
    }
    Some(acc)
}

impl FieldPath {
    /// Full exact segment ID byte slice (e.g. `b"PID"`, `b"MSHX"`).
    #[inline(always)]
    pub fn seg_id_bytes(&self) -> &[u8] {
        &self.seg_id_buf[..self.seg_id_len as usize]
    }

    /// Parse an HL7 path expression such as `"PID.5.1"`, `"PID-3-1"`, or `"OBX[2].5(0).1.2"`.
    pub fn parse(spec: &str) -> Result<Self, ParseError> {
        let spec = spec.trim_ascii();
        if spec.len() < 3 {
            return Err(invalid_path(spec));
        }

        // Split into up to 4 tokens on ASCII '.' or '-' (no Unicode searcher overhead).
        let bytes = spec.as_bytes();
        let mut ranges = [(0usize, 0usize); 4];
        let mut part_count = 0usize;
        let mut start = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'.' || bytes[i] == b'-' {
                if part_count >= 4 {
                    return Err(invalid_path(spec));
                }
                ranges[part_count] = (start, i);
                part_count += 1;
                start = i + 1;
            }
            i += 1;
        }
        if part_count >= 4 {
            return Err(invalid_path(spec));
        }
        ranges[part_count] = (start, bytes.len());
        part_count += 1;

        if part_count < 2 {
            return Err(invalid_path(spec));
        }

        let seg_part = &spec[ranges[0].0..ranges[0].1];
        let (seg_str, seg_occurrence) =
            parse_indexed_token(seg_part, b'[', b']').ok_or_else(|| invalid_path(spec))?;
        let seg_bytes = seg_str.as_bytes();
        if seg_bytes.len() < 3 || seg_bytes.len() > MAX_SEG_ID_LEN {
            return Err(invalid_path(spec));
        }
        let seg_name = [seg_bytes[0], seg_bytes[1], seg_bytes[2]];
        let seg_id_u32 = u32::from_le_bytes([seg_name[0], seg_name[1], seg_name[2], 0]);
        let mut seg_id_buf = [0u8; MAX_SEG_ID_LEN];
        seg_id_buf[..seg_bytes.len()].copy_from_slice(seg_bytes);
        let seg_id_len = seg_bytes.len() as u8;

        let field_part = &spec[ranges[1].0..ranges[1].1];
        let (field_num_str, repetition) = if field_part.as_bytes().contains(&b'(') {
            let (base, idx) =
                parse_indexed_token(field_part, b'(', b')').ok_or_else(|| invalid_path(spec))?;
            (base, Some(idx))
        } else if field_part.as_bytes().contains(&b'[') {
            let (base, idx) =
                parse_indexed_token(field_part, b'[', b']').ok_or_else(|| invalid_path(spec))?;
            (base, Some(idx))
        } else {
            (field_part, None)
        };

        let field = parse_ascii_usize(field_num_str).ok_or_else(|| invalid_path(spec))?;

        let component = if part_count >= 3 {
            let c = &spec[ranges[2].0..ranges[2].1];
            if c.is_empty() {
                None
            } else {
                Some(parse_ascii_usize(c).ok_or_else(|| invalid_path(spec))?)
            }
        } else {
            None
        };

        let subcomponent = if part_count >= 4 {
            let sc = &spec[ranges[3].0..ranges[3].1];
            if sc.is_empty() {
                None
            } else {
                Some(parse_ascii_usize(sc).ok_or_else(|| invalid_path(spec))?)
            }
        } else {
            None
        };

        if matches!(component, Some(0)) || matches!(subcomponent, Some(0)) {
            return Err(invalid_path(spec));
        }

        Ok(Self {
            seg_id_u32,
            seg_name,
            seg_id_buf,
            seg_id_len,
            seg_occurrence,
            field,
            repetition,
            component,
            subcomponent,
        })
    }
}

fn parse_indexed_token(token: &str, open: u8, close: u8) -> Option<(&str, usize)> {
    let bytes = token.as_bytes();
    let mut open_idx = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == open {
            open_idx = Some(i);
            break;
        }
        i += 1;
    }
    if let Some(oi) = open_idx {
        if bytes.last() != Some(&close) {
            return None;
        }
        let base = &token[..oi];
        let num_str = &token[oi + 1..token.len() - 1];
        let idx = parse_ascii_usize(num_str)?;
        Some((base, idx))
    } else {
        Some((token, 0))
    }
}
