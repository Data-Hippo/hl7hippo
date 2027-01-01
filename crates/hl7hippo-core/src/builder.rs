use crate::delimiters::Delimiters;
use crate::escape;
use crate::message::Message;

/// HL7 v2 MSA-1 acknowledgment codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckCode {
    /// Application Accept
    AA,
    /// Application Error
    AE,
    /// Application Reject
    AR,
    /// Commit Accept
    CA,
    /// Commit Error
    CE,
    /// Commit Reject
    CR,
}

impl AckCode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AA => "AA",
            Self::AE => "AE",
            Self::AR => "AR",
            Self::CA => "CA",
            Self::CE => "CE",
            Self::CR => "CR",
        }
    }
}

/// Mutable HL7 v2 message builder for lossless round-trip editing, generation, and ACK responses.
#[derive(Debug, Clone)]
pub struct MessageBuilder {
    pub delimiters: Delimiters,
    pub segments: Vec<SegmentBuilder>,
}

#[derive(Debug, Clone)]
pub struct SegmentBuilder {
    pub id: String,
    /// 1-based fields stored at `fields[idx - 1]` (excludes segment ID).
    /// For `MSH`/`FHS`/`BHS`, `fields[0]` is `MSH-1` and `fields[1]` is `MSH-2`.
    pub fields: Vec<String>,
}

impl MessageBuilder {
    /// Start a new HL7 v2 message with standard delimiters (`|^~\&`).
    pub fn new(delimiters: Delimiters) -> Self {
        Self {
            delimiters,
            segments: Vec::with_capacity(8),
        }
    }

    /// Construct a mutable builder cloned from an existing parsed `Message`.
    pub fn from_message(msg: &Message<'_, '_>) -> Self {
        let mut segments = Vec::with_capacity(msg.segment_count());
        for seg in msg.segments() {
            let mut fields = Vec::with_capacity(seg.field_count().saturating_sub(1));
            for fi in 1..seg.field_count() {
                if let Some(f) = seg.field(fi) {
                    fields.push(f.raw_str().into_owned());
                } else {
                    fields.push(String::new());
                }
            }
            segments.push(SegmentBuilder {
                id: seg.id().to_string(),
                fields,
            });
        }
        Self {
            delimiters: msg.delimiters(),
            segments,
        }
    }

    /// Add a new segment and return a mutable handle to set its 1-based fields.
    pub fn add_segment(&mut self, id: &str) -> &mut SegmentBuilder {
        let mut seg = SegmentBuilder {
            id: id.to_string(),
            fields: Vec::new(),
        };
        if id == "MSH" || id == "FHS" || id == "BHS" {
            let (enc, enc_len) = self.delimiters.encoding_chars_buf();
            seg.fields.push((self.delimiters.field as char).to_string());
            seg.fields.push(
                std::str::from_utf8(&enc[..enc_len])
                    .unwrap_or("^~\\&")
                    .to_string(),
            );
        }
        self.segments.push(seg);
        self.segments.last_mut().unwrap()
    }

    /// Set a 1-based field on the first segment matching `seg_id` (creating empty intermediate fields as needed).
    pub fn set_field(&mut self, seg_id: &str, field_1based: usize, value: &str) -> bool {
        if let Some(seg) = self.segments.iter_mut().find(|s| s.id == seg_id) {
            seg.set_raw(field_1based, value);
            true
        } else {
            false
        }
    }

    /// Redact (replace with `replacement`) a 1-based field across all occurrences of `seg_id`.
    pub fn redact_field(&mut self, seg_id: &str, field_1based: usize, replacement: &str) {
        if field_1based == 0 {
            return;
        }
        for seg in &mut self.segments {
            if seg.id == seg_id && seg.fields.len() >= field_1based {
                seg.fields[field_1based - 1].clear();
                seg.fields[field_1based - 1].push_str(replacement);
            }
        }
    }

    /// Serialize into standard ER7 HL7 v2 bytes using `\r` segment terminators.
    pub fn to_hl7_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.segments.len() * 64);
        let sep = self.delimiters.field;
        for seg in &self.segments {
            out.extend_from_slice(seg.id.as_bytes());
            let is_header = seg.id == "MSH" || seg.id == "FHS" || seg.id == "BHS";
            if is_header {
                out.push(sep);
                if let Some(msh2) = seg.fields.get(1) {
                    out.extend_from_slice(msh2.as_bytes());
                } else {
                    let (enc, enc_len) = self.delimiters.encoding_chars_buf();
                    out.extend_from_slice(&enc[..enc_len]);
                }
                for f in seg.fields.iter().skip(2) {
                    out.push(sep);
                    out.extend_from_slice(f.as_bytes());
                }
            } else {
                for f in &seg.fields {
                    out.push(sep);
                    out.extend_from_slice(f.as_bytes());
                }
            }
            out.push(b'\r');
        }
        out
    }

    /// Serialize into an ER7 HL7 v2 string.
    pub fn to_hl7_string(&self) -> String {
        String::from_utf8(self.to_hl7_bytes()).unwrap_or_default()
    }
}

impl SegmentBuilder {
    /// Set a 1-based field with raw HL7 content (already formatted with `^`, `~`, `&`).
    pub fn set_raw(&mut self, field_1based: usize, value: &str) -> &mut Self {
        if field_1based == 0 {
            return self;
        }
        if self.fields.len() < field_1based {
            self.fields.resize_with(field_1based, String::new);
        }
        self.fields[field_1based - 1].clear();
        self.fields[field_1based - 1].push_str(value);
        self
    }

    /// Set a 1-based field with plain text, automatically escaping HL7 delimiters.
    pub fn set_escaped(&mut self, field_1based: usize, value: &str, delims: &Delimiters) -> &mut Self {
        let escaped = escape::escape(value, delims);
        self.set_raw(field_1based, &escaped)
    }
}

/// Build an HL7 v2 ACK response for an incoming parsed message (zero intermediate allocations).
pub fn generate_ack(msg: &Message<'_, '_>, code: AckCode, text: Option<&str>) -> Vec<u8> {
    let delims = msg.delimiters();
    let sep = delims.field;
    let comp = delims.component;
    let (enc, enc_len) = delims.encoding_chars_buf();

    let msh = msg.segment_at(0);
    let send_app = msh.and_then(|s| s.field(3)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let send_fac = msh.and_then(|s| s.field(4)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let recv_app = msh.and_then(|s| s.field(5)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let recv_fac = msh.and_then(|s| s.field(6)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let ts = msh.and_then(|s| s.field(7)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let trigger = msh
        .and_then(|s| s.field(9))
        .and_then(|f| f.component(2))
        .map(|c| c.raw_bytes())
        .unwrap_or(b"");
    let ctrl_id = msh.and_then(|s| s.field(10)).map(|f| f.raw_bytes()).unwrap_or(b"");
    let proc_id = msh.and_then(|s| s.field(11)).map(|f| f.raw_bytes()).unwrap_or(b"P");
    let ver = msh.and_then(|s| s.field(12)).map(|f| f.raw_bytes()).unwrap_or(b"2.5.1");

    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(b"MSH");
    out.push(sep);
    out.extend_from_slice(&enc[..enc_len]);
    out.push(sep);
    out.extend_from_slice(recv_app);
    out.push(sep);
    out.extend_from_slice(recv_fac);
    out.push(sep);
    out.extend_from_slice(send_app);
    out.push(sep);
    out.extend_from_slice(send_fac);
    out.push(sep);
    out.extend_from_slice(ts);
    out.push(sep);
    // MSH-8 empty
    out.push(sep);
    out.extend_from_slice(b"ACK");
    if !trigger.is_empty() {
        out.push(comp);
        out.extend_from_slice(trigger);
    }
    out.push(sep);
    out.extend_from_slice(ctrl_id);
    out.extend_from_slice(b"-ACK");
    out.push(sep);
    out.extend_from_slice(proc_id);
    out.push(sep);
    out.extend_from_slice(ver);
    out.push(b'\r');

    out.extend_from_slice(b"MSA");
    out.push(sep);
    out.extend_from_slice(code.as_str().as_bytes());
    out.push(sep);
    out.extend_from_slice(ctrl_id);
    if let Some(t) = text {
        out.push(sep);
        let esc = escape::escape(t, &delims);
        out.extend_from_slice(esc.as_bytes());
    }
    out.push(b'\r');
    out
}
