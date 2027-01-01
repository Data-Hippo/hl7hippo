//! `hl7hippo-mllp`: Zero-copy MLLP framing, streaming decoder, sub-microsecond header router,
//! and sync/async TCP transport.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};

use hl7hippo_core::{Header, ParseError, parse_header};

/// MLLP Start Block character (VT, `0x0B`).
pub const MLLP_START: u8 = 0x0B;
/// MLLP End Block character 1 (FS, `0x1C`).
pub const MLLP_END_1: u8 = 0x1C;
/// MLLP End Block character 2 (CR, `0x0D`).
pub const MLLP_END_2: u8 = 0x0D;

/// Wrap a raw HL7 payload in an MLLP frame (`0x0B <payload> 0x1C 0x0D`).
#[inline]
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 3);
    frame_into(payload, &mut out);
    out
}

/// Append an MLLP-framed message into an existing reusable buffer.
#[inline]
pub fn frame_into(payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(payload.len() + 3);
    out.push(MLLP_START);
    out.extend_from_slice(payload);
    out.push(MLLP_END_1);
    out.push(MLLP_END_2);
}

/// Zero-copy slice view of a single MLLP-framed payload, returning `(payload, consumed_bytes)`.
#[inline]
pub fn decode_frame(buf: &[u8]) -> Option<(&[u8], usize)> {
    let start_pos = hl7hippo_core::simd::find_byte(MLLP_START, buf)?;
    let payload_start = start_pos + 1;
    let end_rel = hl7hippo_core::simd::find_byte(MLLP_END_1, &buf[payload_start..])?;
    let end_pos = payload_start + end_rel;
    // Standard MLLP ends with 0x1C 0x0D; tolerate missing 0x0D only if next byte isn't ready?
    // Wait until at least 0x0D arrives when available.
    if end_pos + 1 >= buf.len() {
        return None;
    }
    let consumed = if buf[end_pos + 1] == MLLP_END_2 {
        end_pos + 2
    } else {
        end_pos + 1
    };
    Some((&buf[payload_start..end_pos], consumed))
}

/// Streaming MLLP frame decoder backed by a single reusable contiguous buffer.
#[derive(Debug)]
pub struct MllpStreamDecoder {
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl Default for MllpStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MllpStreamDecoder {
    /// Default maximum frame size: 64 MiB (prevents OOM on malformed streams).
    pub const DEFAULT_MAX_FRAME: usize = 64 * 1024 * 1024;

    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            max_frame_bytes: Self::DEFAULT_MAX_FRAME,
        }
    }

    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            max_frame_bytes,
        }
    }

    /// Push newly received TCP bytes into the decoder buffer.
    pub fn push(&mut self, chunk: &[u8]) -> io::Result<()> {
        if chunk.len() > self.max_frame_bytes.saturating_sub(self.buf.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MLLP frame exceeds maximum configured size",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Pop the next complete MLLP message payload, if available.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        let (payload, consumed) = decode_frame(&self.buf)?;
        let out = payload.to_vec();
        self.buf.drain(..consumed);
        Some(out)
    }

    /// Drain all currently buffered complete frames, invoking `f` with zero-copy slices before compacting once.
    pub fn drain_frames<F: FnMut(&[u8])>(&mut self, mut f: F) -> usize {
        let mut offset = 0usize;
        let mut count = 0usize;
        while let Some((payload, consumed)) = decode_frame(&self.buf[offset..]) {
            f(payload);
            offset += consumed;
            count += 1;
        }
        if offset > 0 {
            self.buf.drain(..offset);
        }
        count
    }

    #[inline]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}

/// Rule matching against `MSH` header fields without parsing the message body.
#[derive(Debug, Clone)]
pub struct RouteRule {
    pub destination: String,
    pub message_type: Option<String>,
    pub trigger_event: Option<String>,
    pub sending_app: Option<String>,
    pub sending_facility: Option<String>,
    pub version_prefix: Option<String>,
}

impl RouteRule {
    pub fn new(destination: impl Into<String>) -> Self {
        Self {
            destination: destination.into(),
            message_type: None,
            trigger_event: None,
            sending_app: None,
            sending_facility: None,
            version_prefix: None,
        }
    }

    pub fn message_type(mut self, val: impl Into<String>) -> Self {
        self.message_type = Some(val.into());
        self
    }

    pub fn trigger_event(mut self, val: impl Into<String>) -> Self {
        self.trigger_event = Some(val.into());
        self
    }

    pub fn sending_app(mut self, val: impl Into<String>) -> Self {
        self.sending_app = Some(val.into());
        self
    }

    pub fn sending_facility(mut self, val: impl Into<String>) -> Self {
        self.sending_facility = Some(val.into());
        self
    }

    pub fn version_prefix(mut self, val: impl Into<String>) -> Self {
        self.version_prefix = Some(val.into());
        self
    }

    #[inline]
    pub fn matches(&self, hdr: &Header<'_>) -> bool {
        if let Some(ref mt) = self.message_type {
            if hdr.message_type != mt.as_bytes() {
                return false;
            }
        }
        if let Some(ref te) = self.trigger_event {
            if hdr.trigger_event != te.as_bytes() {
                return false;
            }
        }
        if let Some(ref sa) = self.sending_app {
            if hdr.sending_app != sa.as_bytes() {
                return false;
            }
        }
        if let Some(ref sf) = self.sending_facility {
            if hdr.sending_facility != sf.as_bytes() {
                return false;
            }
        }
        if let Some(ref vp) = self.version_prefix {
            if !hdr.version.starts_with(vp.as_bytes()) {
                return false;
            }
        }
        true
    }
}

/// Sub-microsecond HL7 message router using `MSH`-only header inspection (0 allocations).
#[derive(Debug, Default, Clone)]
pub struct HeaderRouter {
    rules: Vec<RouteRule>,
    default_destination: Option<String>,
}

impl HeaderRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_rule(&mut self, rule: RouteRule) -> &mut Self {
        self.rules.push(rule);
        self
    }

    pub fn with_default(mut self, dest: impl Into<String>) -> Self {
        self.default_destination = Some(dest.into());
        self
    }

    /// Inspect only the MSH header of `raw_hl7` and return the matching destination.
    #[inline]
    pub fn route<'a>(&'a self, raw_hl7: &[u8]) -> Result<Option<&'a str>, ParseError> {
        let hdr = parse_header(raw_hl7)?;
        Ok(self.route_header(&hdr))
    }

    #[inline]
    pub fn route_header<'a>(&'a self, hdr: &Header<'_>) -> Option<&'a str> {
        for rule in &self.rules {
            if rule.matches(hdr) {
                return Some(&rule.destination);
            }
        }
        self.default_destination.as_deref()
    }
}

/// Synchronous MLLP client over TCP.
pub struct MllpClient {
    stream: TcpStream,
    decoder: MllpStreamDecoder,
    write_buf: Vec<u8>,
}

impl MllpClient {
    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            decoder: MllpStreamDecoder::new(),
            write_buf: Vec::with_capacity(4096),
        })
    }

    /// Send an HL7 message and wait for the MLLP-framed ACK response.
    pub fn send_and_recv(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.write_buf.clear();
        frame_into(payload, &mut self.write_buf);
        self.stream.write_all(&self.write_buf)?;
        self.stream.flush()?;

        let mut tmp = [0u8; 4096];
        loop {
            if let Some(frame) = self.decoder.next_frame() {
                return Ok(frame);
            }
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed MLLP connection before ACK",
                ));
            }
            self.decoder.push(&tmp[..n])?;
        }
    }
}

/// Synchronous single-connection helper for handling an MLLP stream with a user callback.
pub fn serve_sync_connection<F>(mut stream: TcpStream, mut handler: F) -> io::Result<()>
where
    F: FnMut(&[u8]) -> Option<Vec<u8>>,
{
    stream.set_nodelay(true)?;
    let mut decoder = MllpStreamDecoder::new();
    let mut read_buf = [0u8; 16 * 1024];
    let mut out_buf = Vec::with_capacity(4096);

    loop {
        let n = stream.read(&mut read_buf)?;
        if n == 0 {
            return Ok(());
        }
        decoder.push(&read_buf[..n])?;
        out_buf.clear();
        decoder.drain_frames(|payload| {
            if let Some(resp) = handler(payload) {
                frame_into(&resp, &mut out_buf);
            }
        });
        if !out_buf.is_empty() {
            stream.write_all(&out_buf)?;
            stream.flush()?;
        }
    }
}

/// Bind a synchronous MLLP listener.
pub fn bind_sync<A: ToSocketAddrs>(addr: A) -> io::Result<TcpListener> {
    TcpListener::bind(addr)
}

#[cfg(feature = "async")]
pub mod async_io {
    //! Async MLLP client and server powered by Tokio.

    use std::io;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};

    use crate::{MllpStreamDecoder, frame_into};

    /// Async MLLP TCP client.
    pub struct AsyncMllpClient {
        stream: TcpStream,
        decoder: MllpStreamDecoder,
        write_buf: Vec<u8>,
    }

    impl AsyncMllpClient {
        pub async fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(Self {
                stream,
                decoder: MllpStreamDecoder::new(),
                write_buf: Vec::with_capacity(4096),
            })
        }

        pub async fn send_and_recv(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
            self.write_buf.clear();
            frame_into(payload, &mut self.write_buf);
            self.stream.write_all(&self.write_buf).await?;
            self.stream.flush().await?;

            let mut tmp = [0u8; 4096];
            loop {
                if let Some(frame) = self.decoder.next_frame() {
                    return Ok(frame);
                }
                let n = self.stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed async MLLP connection before ACK",
                    ));
                }
                self.decoder.push(&tmp[..n])?;
            }
        }
    }

    /// Run an async multi-connection MLLP server until cancelled.
    pub async fn serve_async<A, F>(addr: A, handler: F) -> io::Result<()>
    where
        A: ToSocketAddrs,
        F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(addr).await?;
        let handler = Arc::new(handler);
        loop {
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut decoder = MllpStreamDecoder::new();
                let mut read_buf = [0u8; 16 * 1024];
                let mut out_buf = Vec::with_capacity(4096);
                loop {
                    match stream.read(&mut read_buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if decoder.push(&read_buf[..n]).is_err() {
                                break;
                            }
                            out_buf.clear();
                            decoder.drain_frames(|payload| {
                                if let Some(resp) = h(payload) {
                                    frame_into(&resp, &mut out_buf);
                                }
                            });
                            if !out_buf.is_empty() && stream.write_all(&out_buf).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hl7hippo_core::{AckCode, Parser, generate_ack};

    #[test]
    fn streaming_decoder_handles_fragmented_and_coalesced_frames() {
        let m1 = b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\rPID|1||100\r";
        let m2 = b"MSH|^~\\&|A|B|C|D|20260101||ORU^R01|2|P|2.5\rOBX|1|NM|X||42\r";
        let mut wire = frame(m1);
        frame_into(m2, &mut wire);

        let mut dec = MllpStreamDecoder::new();
        let mut received = Vec::new();
        for chunk in wire.chunks(7) {
            dec.push(chunk).unwrap();
            dec.drain_frames(|p| received.push(p.to_vec()));
        }
        assert_eq!(received.len(), 2);
        assert_eq!(received[0], m1);
        assert_eq!(received[1], m2);
    }

    #[test]
    fn header_router_matches_without_body_parse() {
        let mut router = HeaderRouter::new().with_default("dead-letter");
        router
            .add_rule(RouteRule::new("adt-queue").message_type("ADT"))
            .add_rule(
                RouteRule::new("rad-results")
                    .message_type("ORU")
                    .sending_app("RIS"),
            );

        let adt = b"MSH|^~\\&|HIS|HOSP|EHR|HOSP|20260101||ADT^A01|1|P|2.5\rPID|1||99\r";
        let oru = b"MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260101||ORU^R01|2|P|2.5\rOBX|1|ST|R||Normal\r";
        let orm = b"MSH|^~\\&|HIS|HOSP|RIS|HOSP|20260101||ORM^O01|3|P|2.5\r";

        assert_eq!(router.route(adt).unwrap(), Some("adt-queue"));
        assert_eq!(router.route(oru).unwrap(), Some("rad-results"));
        assert_eq!(router.route(orm).unwrap(), Some("dead-letter"));
    }

    #[test]
    fn sync_mllp_roundtrip_over_loopback() {
        let listener = bind_sync("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut parser = Parser::new();
            let _ = serve_sync_connection(stream, |payload| {
                let msg = parser.parse(payload).ok()?;
                Some(generate_ack(&msg, AckCode::AA, Some("OK")))
            });
        });

        let mut client = MllpClient::connect(addr).unwrap();
        let msg = b"MSH|^~\\&|RIS|FAC|EHR|FAC|20260101||ORU^R01|CTRL77|P|2.5\rPID|1||P1\r";
        let ack = client.send_and_recv(msg).unwrap();
        let mut parser = Parser::new();
        let parsed = parser.parse(&ack).unwrap();
        assert_eq!(parsed.get("MSA.1").as_deref(), Some("AA"));
        assert_eq!(parsed.get("MSA.2").as_deref(), Some("CTRL77"));

        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn decoder_default_leading_garbage_1byte_chunks_and_max_frame_limit() {
        // Default must initialize with DEFAULT_MAX_FRAME (not 0).
        let mut dec = MllpStreamDecoder::default();
        let payload = b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|10|P|2.5\rPID|1||P10\r";
        let mut wire = vec![0x00, 0xFF, b'x']; // leading noise before 0x0B
        frame_into(payload, &mut wire);

        let mut got = Vec::new();
        // Feed 1 byte at a time (stresses split right between 0x1C and 0x0D).
        for byte in &wire {
            dec.push(std::slice::from_ref(byte)).unwrap();
            if let Some(f) = dec.next_frame() {
                got.push(f);
            }
        }
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], payload);
        assert_eq!(dec.buffered_len(), 0);

        // Enforce max_frame_bytes limit.
        let mut bounded = MllpStreamDecoder::with_max_frame_bytes(16);
        assert!(bounded.push(&[0x0B; 10]).is_ok());
        let err = bounded.push(&[b'A'; 10]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn router_handles_mllp_bom_custom_delims_and_all_rule_predicates() {
        let mut router = HeaderRouter::new().with_default("fallback");
        router.add_rule(
            RouteRule::new("v27-rad")
                .message_type("ORU")
                .trigger_event("R01")
                .sending_app("RIS")
                .sending_facility("METRO")
                .version_prefix("2.7"),
        );

        // MLLP-framed + UTF-8 BOM + custom delimiters + no `\r` before 0x1C
        let mut msg = vec![0x0B, 0xEF, 0xBB, 0xBF];
        msg.extend_from_slice(b"MSH#@^\\&#RIS#METRO#EHR#HOSP#20260101##ORU@R01#ID9#P#2.7.1");
        msg.push(0x1C);
        msg.push(0x0D);
        assert_eq!(router.route(&msg).unwrap(), Some("v27-rad"));

        // Standard MLLP-wrapped message without BOM
        let mut standard_mllp = vec![0x0B];
        standard_mllp.extend_from_slice(
            b"MSH#@^\\&#RIS#METRO#EHR#HOSP#20260101##ORU@R01#ID9#P#2.7.1",
        );
        standard_mllp.push(0x1C);
        standard_mllp.push(0x0D);
        assert_eq!(router.route(&standard_mllp).unwrap(), Some("v27-rad"));

        // Mismatched facility falls through to default
        let wrong_fac = b"MSH|^~\\&|RIS|OTHER|EHR|HOSP|20260101||ORU^R01|ID10|P|2.7.1\r";
        assert_eq!(router.route(wrong_fac).unwrap(), Some("fallback"));
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn async_mllp_roundtrip_over_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut decoder = MllpStreamDecoder::new();
            let mut parser = Parser::new();
            let mut rbuf = [0u8; 4096];
            let mut obuf = Vec::new();
            let n = stream.read(&mut rbuf).await.unwrap();
            decoder.push(&rbuf[..n]).unwrap();
            decoder.drain_frames(|payload| {
                let msg = parser.parse(payload).unwrap();
                let ack = generate_ack(&msg, AckCode::AA, Some("ASYNC_OK"));
                frame_into(&ack, &mut obuf);
            });
            stream.write_all(&obuf).await.unwrap();
        });

        let mut client = async_io::AsyncMllpClient::connect(addr).await.unwrap();
        let raw = b"MSH|^~\\&|RIS|FAC|EHR|FAC|20260101||ORU^R01|ASYNC99|P|2.5\rPID|1||P1\r";
        let ack = client.send_and_recv(raw).await.unwrap();
        let mut parser = Parser::new();
        let parsed = parser.parse(&ack).unwrap();
        assert_eq!(parsed.get("MSA.1").as_deref(), Some("AA"));
        assert_eq!(parsed.get("MSA.2").as_deref(), Some("ASYNC99"));
        assert_eq!(parsed.get("MSA.3").as_deref(), Some("ASYNC_OK"));

        server.await.unwrap();
    }
}
