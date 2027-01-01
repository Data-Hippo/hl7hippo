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

impl FieldPath {
    /// Full exact segment ID byte slice (e.g. `b"PID"`, `b"MSHX"`).
    #[inline(always)]
    pub fn seg_id_bytes(&self) -> &[u8] {
        &self.seg_id_buf[..self.seg_id_len as usize]
    }

    /// Parse an HL7 path expression such as `"PID.5.1"`, `"PID-3-1"`, or `"OBX[2].5(0).1.2"`.
    pub fn parse(spec: &str) -> Result<Self, ParseError> {
        let spec = spec.trim();
        if spec.len() < 3 {
            return Err(ParseError::InvalidPath(spec.to_string()));
        }

        // Split into tokens on '.' or '-'
        let mut parts = spec.split(['.', '-']);
        let seg_part = parts
            .next()
            .ok_or_else(|| ParseError::InvalidPath(spec.to_string()))?;

        let (seg_str, seg_occurrence) = parse_indexed_token(seg_part, '[', ']')
            .ok_or_else(|| ParseError::InvalidPath(spec.to_string()))?;
        let seg_bytes = seg_str.as_bytes();
        if seg_bytes.len() < 3 || seg_bytes.len() > MAX_SEG_ID_LEN {
            return Err(ParseError::InvalidPath(spec.to_string()));
        }
        let seg_name = [seg_bytes[0], seg_bytes[1], seg_bytes[2]];
        let seg_id_u32 = u32::from_le_bytes([seg_name[0], seg_name[1], seg_name[2], 0]);
        let mut seg_id_buf = [0u8; MAX_SEG_ID_LEN];
        seg_id_buf[..seg_bytes.len()].copy_from_slice(seg_bytes);
        let seg_id_len = seg_bytes.len() as u8;

        let field_part = parts
            .next()
            .ok_or_else(|| ParseError::InvalidPath(spec.to_string()))?;
        let (field_num_str, repetition) = if field_part.contains('(') {
            let (base, idx) = parse_indexed_token(field_part, '(', ')')
                .ok_or_else(|| ParseError::InvalidPath(spec.to_string()))?;
            (base, Some(idx))
        } else if field_part.contains('[') {
            let (base, idx) = parse_indexed_token(field_part, '[', ']')
                .ok_or_else(|| ParseError::InvalidPath(spec.to_string()))?;
            (base, Some(idx))
        } else {
            (field_part, None)
        };

        let field: usize = field_num_str
            .parse()
            .map_err(|_| ParseError::InvalidPath(spec.to_string()))?;

        let component = match parts.next() {
            Some(c) if !c.is_empty() => Some(
                c.parse::<usize>()
                    .map_err(|_| ParseError::InvalidPath(spec.to_string()))?,
            ),
            _ => None,
        };

        let subcomponent = match parts.next() {
            Some(sc) if !sc.is_empty() => Some(
                sc.parse::<usize>()
                    .map_err(|_| ParseError::InvalidPath(spec.to_string()))?,
            ),
            _ => None,
        };

        if parts.next().is_some() {
            return Err(ParseError::InvalidPath(spec.to_string()));
        }

        if matches!(component, Some(0)) || matches!(subcomponent, Some(0)) {
            return Err(ParseError::InvalidPath(spec.to_string()));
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

fn parse_indexed_token(token: &str, open: char, close: char) -> Option<(&str, usize)> {
    if let Some(open_idx) = token.find(open) {
        if !token.ends_with(close) {
            return None;
        }
        let base = &token[..open_idx];
        let num_str = &token[open_idx + 1..token.len() - 1];
        let idx = num_str.parse::<usize>().ok()?;
        Some((base, idx))
    } else {
        Some((token, 0))
    }
}
