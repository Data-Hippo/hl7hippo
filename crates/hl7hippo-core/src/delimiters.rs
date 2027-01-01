use std::fmt;

/// Encoding characters defined in `MSH-1` and `MSH-2` (HL7 v2.1–v2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delimiters {
    /// Field separator (`MSH-1`), default `|`.
    pub field: u8,
    /// Component separator (`MSH-2[0]`), default `^`.
    pub component: u8,
    /// Repetition separator (`MSH-2[1]`), default `~`.
    pub repetition: u8,
    /// Escape character (`MSH-2[2]`), default `\`.
    pub escape: u8,
    /// Subcomponent separator (`MSH-2[3]`), default `&`.
    pub subcomponent: u8,
    /// Optional HL7 v2.7+ truncation character (`MSH-2[4]`), commonly `#`.
    pub truncation: Option<u8>,
}

impl Default for Delimiters {
    #[inline]
    fn default() -> Self {
        Self {
            field: b'|',
            component: b'^',
            repetition: b'~',
            escape: b'\\',
            subcomponent: b'&',
            truncation: None,
        }
    }
}

impl Delimiters {
    /// Default HL7 v2.x delimiters (`|^~\&`).
    pub const STANDARD: Self = Self {
        field: b'|',
        component: b'^',
        repetition: b'~',
        escape: b'\\',
        subcomponent: b'&',
        truncation: None,
    };

    /// Format the `MSH-2` encoding characters string (4 or 5 bytes).
    #[inline]
    pub fn encoding_chars_buf(&self) -> ([u8; 5], usize) {
        match self.truncation {
            Some(t) => (
                [self.component, self.repetition, self.escape, self.subcomponent, t],
                5,
            ),
            None => (
                [self.component, self.repetition, self.escape, self.subcomponent, 0],
                4,
            ),
        }
    }

    /// Detect delimiters from the start of an HL7 v2 message (must begin with `MSH`, `FHS`, or `BHS`).
    #[inline]
    pub fn detect(input: &[u8]) -> Result<(Self, usize), ParseError> {
        if input.len() < 8 {
            return Err(ParseError::TooShort);
        }
        let header = &input[0..3];
        if header != b"MSH" && header != b"FHS" && header != b"BHS" {
            return Err(ParseError::MissingMshHeader);
        }
        let field = input[3];
        if field == b'\r' || field == b'\n' {
            return Err(ParseError::InvalidDelimiters);
        }

        // Scan MSH-2 up to next field separator or segment terminator (max 5 chars in v2.7+).
        let mut end = 4usize;
        let max_end = input.len().min(9);
        while end < max_end {
            let b = input[end];
            if b == field || b == b'\r' || b == b'\n' {
                break;
            }
            end += 1;
        }
        let enc = &input[4..end];
        if enc.len() < 4 {
            return Err(ParseError::InvalidDelimiters);
        }

        let truncation = if enc.len() >= 5 { Some(enc[4]) } else { None };
        Ok((
            Self {
                field,
                component: enc[0],
                repetition: enc[1],
                escape: enc[2],
                subcomponent: enc[3],
                truncation,
            },
            end,
        ))
    }
}

/// Parsing mode controlling tolerance for real-world clinical quirks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParseMode {
    /// Accepts `\r`, `\n`, `\r\n`, leading/trailing whitespace, MLLP wrappers,
    /// non-UTF-8 bytes (decoded lazily as ISO-8859-1), and Z-segments.
    #[default]
    Lenient,
    /// Enforces HL7 v2 structural rules (starts cleanly with MSH, valid UTF-8,
    /// 3-char uppercase/alphanumeric segment IDs, standard encoding characters).
    Strict,
}

/// Errors produced when parsing HL7 v2 messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    EmptyInput,
    TooShort,
    MissingMshHeader,
    InvalidDelimiters,
    InvalidSegmentId { offset: usize },
    InvalidUtf8 { offset: usize },
    MessageTooLarge { len: usize },
    InvalidPath(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "empty HL7 input"),
            Self::TooShort => write!(f, "HL7 input too short to contain MSH header"),
            Self::MissingMshHeader => write!(f, "HL7 message must start with MSH (or FHS/BHS)"),
            Self::InvalidDelimiters => write!(f, "invalid or incomplete MSH-1/MSH-2 delimiters"),
            Self::InvalidSegmentId { offset } => {
                write!(f, "invalid 3-character segment ID at byte offset {offset}")
            }
            Self::InvalidUtf8 { offset } => write!(f, "invalid UTF-8 at byte offset {offset}"),
            Self::MessageTooLarge { len } => {
                write!(f, "HL7 message exceeds 1 GiB tape limit ({len} bytes)")
            }
            Self::InvalidPath(p) => write!(f, "invalid HL7 field path: {p}"),
        }
    }
}

impl std::error::Error for ParseError {}
