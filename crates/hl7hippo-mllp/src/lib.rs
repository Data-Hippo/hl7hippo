//! `hl7hippo-mllp`: Zero-copy MLLP framing, streaming decoder, sub-microsecond header router,
//! and Post-Quantum TLS 1.3 (`X25519MLKEM768` + mTLS) sync/async MLLPS & HTTPS transport.

#![forbid(unsafe_code)]

pub mod tls_policy;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "tls")]
pub mod http_tls;

pub use tls_policy::{
    CipherSuiteKind, HandshakeObservation, KxGroupKind, PolicyViolation, ProtocolVersion,
    SecurityProfile, TlsSessionAttestation, validate_handshake,
};
#[cfg(feature = "tls")]
pub use tls::{
    MllpTlsClient, PqTlsClientBuilder, PqTlsClientConfig, PqTlsServerBuilder, PqTlsServerConfig,
    build_crypto_provider, cert_sha256_bytes, hex_sha256, load_certs_pem, load_private_key_pem,
    parse_sha256_hex, serve_sync_tls_connection,
};
#[cfg(feature = "tls-async")]
pub use tls::async_tls;
#[cfg(feature = "tls")]
pub use http_tls::{
    CONTENT_TYPE_FHIR_JSON, CONTENT_TYPE_HL7_V2, CONTENT_TYPE_PQ_ENVELOPE,
    DEFAULT_MAX_HTTP_BODY_BYTES, HttpsClient, HttpsRequest, HttpsResponse,
    serve_sync_https_connection,
};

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
            buf: Vec::with_capacity(max_frame_bytes.min(64 * 1024)),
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

    #[cfg(feature = "tls")]
    mod tls_integration_tests {
        use super::*;
        use crate::http_tls::{
            CONTENT_TYPE_FHIR_JSON, CONTENT_TYPE_HL7_V2, DEFAULT_MAX_HTTP_BODY_BYTES, HttpsClient,
            HttpsResponse, serve_sync_https_connection,
        };
        use crate::tls::{
            MllpTlsClient, PqTlsClientConfig, PqTlsServerConfig, cert_sha256_bytes, load_certs_pem,
            serve_sync_tls_connection,
        };
        use crate::tls_policy::{CipherSuiteKind, KxGroupKind, ProtocolVersion, SecurityProfile};
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, KeyUsagePurpose, SanType,
        };

        struct TestPki {
            ca_pem: Vec<u8>,
            server_cert_pem: Vec<u8>,
            server_key_pem: Vec<u8>,
            client_cert_pem: Vec<u8>,
            client_key_pem: Vec<u8>,
        }

        fn generate_test_pki() -> TestPki {
            // Root CA
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let mut ca_dn = DistinguishedName::new();
            ca_dn.push(rcgen::DnType::CommonName, "HL7Hippo Test Hospital Root CA");
            ca_params.distinguished_name = ca_dn;
            let ca_key = KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();

            // Server leaf cert (SAN: localhost)
            let mut srv_params = CertificateParams::default();
            srv_params.subject_alt_names =
                vec![SanType::DnsName("localhost".try_into().unwrap())];
            srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let srv_key = KeyPair::generate().unwrap();
            let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

            // Client leaf cert (mTLS)
            let mut cli_params = CertificateParams::default();
            cli_params.subject_alt_names =
                vec![SanType::DnsName("ehr-client.hospital.internal".try_into().unwrap())];
            cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            let cli_key = KeyPair::generate().unwrap();
            let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

            TestPki {
                ca_pem: ca_cert.pem().into_bytes(),
                server_cert_pem: srv_cert.pem().into_bytes(),
                server_key_pem: srv_key.serialize_pem().into_bytes(),
                client_cert_pem: cli_cert.pem().into_bytes(),
                client_key_pem: cli_key.serialize_pem().into_bytes(),
            }
        }

        #[test]
        fn mllps_cnsa2_strict_mtls_x25519mlkem768_roundtrip_and_attestation() {
            let pki = generate_test_pki();
            let srv_leaf = load_certs_pem(&pki.server_cert_pem).unwrap();
            let srv_pin = cert_sha256_bytes(&srv_leaf[0]);

            let srv_cfg = PqTlsServerConfig::builder(
                SecurityProfile::Cnsa2Strict,
                &pki.server_cert_pem,
                &pki.server_key_pem,
            )
            .with_client_ca_pem(&pki.ca_pem)
            .build()
            .unwrap();

            let cli_cfg = PqTlsClientConfig::builder(SecurityProfile::Cnsa2Strict, &pki.ca_pem)
                .with_client_identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
                .pin_cert_sha256(srv_pin)
                .build()
                .unwrap();

            let listener = bind_sync("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();

            let server = std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let mut parser = Parser::new();
                serve_sync_tls_connection(tcp, &srv_cfg, |payload, att| {
                    assert!(att.is_post_quantum);
                    assert!(att.is_cnsa2_compliant);
                    assert_eq!(att.kx_group, KxGroupKind::X25519MlKem768);
                    assert_eq!(att.cipher_suite, CipherSuiteKind::Tls13Aes256GcmSha384);
                    assert_eq!(att.protocol_version, ProtocolVersion::Tls13);
                    let msg = parser.parse(payload).ok()?;
                    Some(generate_ack(&msg, AckCode::AA, Some("PQ_TLS_OK")))
                })
                .unwrap()
            });

            let mut client = MllpTlsClient::connect(addr, "localhost", &cli_cfg).unwrap();
            assert!(client.attestation().is_post_quantum);
            assert!(client.attestation().is_cnsa2_compliant);
            assert_eq!(client.attestation().kx_group, KxGroupKind::X25519MlKem768);
            assert_eq!(
                client.attestation().cipher_suite,
                CipherSuiteKind::Tls13Aes256GcmSha384
            );

            let msg = b"MSH|^~\\&|RIS|FAC|EHR|FAC|20260101||ORU^R01|PQCTRL1|P|2.5\rPID|1||P1\r";
            let ack = client.send_and_recv(msg).unwrap();
            let mut parser = Parser::new();
            let parsed = parser.parse(&ack).unwrap();
            assert_eq!(parsed.get("MSA.1").as_deref(), Some("AA"));
            assert_eq!(parsed.get("MSA.2").as_deref(), Some("PQCTRL1"));
            assert_eq!(parsed.get("MSA.3").as_deref(), Some("PQ_TLS_OK"));

            drop(client);
            let srv_att = server.join().unwrap();
            assert!(srv_att.is_cnsa2_compliant);
        }

        #[test]
        fn mllps_rejects_unauthenticated_client_and_bad_pin() {
            let pki = generate_test_pki();

            // 1. Strict mTLS server MUST reject client without a client certificate
            let srv_cfg = PqTlsServerConfig::builder(
                SecurityProfile::PostQuantumStrict,
                &pki.server_cert_pem,
                &pki.server_key_pem,
            )
            .with_client_ca_pem(&pki.ca_pem)
            .build()
            .unwrap();

            // Client with NO client identity
            let no_mtls_client_cfg =
                PqTlsClientConfig::builder(SecurityProfile::PostQuantumStrict, &pki.ca_pem)
                    .build()
                    .unwrap();

            let listener = bind_sync("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_cfg_clone = srv_cfg.clone();
            let server = std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                serve_sync_tls_connection(tcp, &srv_cfg_clone, |_, _| None)
            });

            let client_res = MllpTlsClient::connect(addr, "localhost", &no_mtls_client_cfg);
            let srv_res = server.join().unwrap();
            // TLS 1.3 server rejects missing client cert during handshake or immediately on first read
            assert!(srv_res.is_err() || client_res.is_err());

            // 2. Client with wrong SHA-256 certificate pin MUST fail closed immediately!
            let bad_pin_cfg =
                PqTlsClientConfig::builder(SecurityProfile::PostQuantumStrict, &pki.ca_pem)
                    .with_client_identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
                    .pin_cert_sha256([0xAAu8; 32])
                    .build()
                    .unwrap();

            let listener2 = bind_sync("127.0.0.1:0").unwrap();
            let addr2 = listener2.local_addr().unwrap();
            let srv_cfg2 = srv_cfg.clone();
            let server2 = std::thread::spawn(move || {
                let (tcp, _) = listener2.accept().unwrap();
                let _ = serve_sync_tls_connection(tcp, &srv_cfg2, |_, _| None);
            });

            let err = match MllpTlsClient::connect(addr2, "localhost", &bad_pin_cfg) {
                Ok(_) => panic!("wrong pin must be rejected"),
                Err(e) => e,
            };
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            server2.join().unwrap();

            // 3. Classical-only TLS 1.3 client (X25519 only, no ML-KEM) MUST be rejected by PostQuantumStrict server!
            let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
            classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
            let mut root_store = rustls::RootCertStore::empty();
            for c in load_certs_pem(&pki.ca_pem).unwrap() {
                root_store.add(c).unwrap();
            }
            let classical_cli = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                classical_provider,
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(root_store)
            .with_client_auth_cert(
                load_certs_pem(&pki.client_cert_pem).unwrap(),
                crate::tls::load_private_key_pem(&pki.client_key_pem).unwrap(),
            )
            .unwrap();

            let listener3 = bind_sync("127.0.0.1:0").unwrap();
            let addr3 = listener3.local_addr().unwrap();
            let srv_cfg3 = srv_cfg.clone();
            let server3 = std::thread::spawn(move || {
                let (tcp, _) = listener3.accept().unwrap();
                serve_sync_tls_connection(tcp, &srv_cfg3, |_, _| None)
            });

            let mut tcp3 = std::net::TcpStream::connect(addr3).unwrap();
            let sni3 = rustls::pki_types::ServerName::try_from("localhost".to_owned()).unwrap();
            let mut conn3 =
                rustls::ClientConnection::new(std::sync::Arc::new(classical_cli), sni3).unwrap();
            let mut cli_failed = false;
            while conn3.is_handshaking() {
                if conn3.complete_io(&mut tcp3).is_err() {
                    cli_failed = true;
                    break;
                }
            }
            let srv3_res = server3.join().unwrap();
            assert!(
                cli_failed && srv3_res.is_err(),
                "classical-only X25519 client must be rejected by PostQuantumStrict server"
            );
        }

        #[test]
        fn https_pq_tls_hl7_and_fhir_roundtrip() {
            let pki = generate_test_pki();
            let srv_cfg = PqTlsServerConfig::builder(
                SecurityProfile::PostQuantumStrict,
                &pki.server_cert_pem,
                &pki.server_key_pem,
            )
            .with_client_ca_pem(&pki.ca_pem)
            .build()
            .unwrap();
            let cli_cfg = PqTlsClientConfig::builder(SecurityProfile::PostQuantumStrict, &pki.ca_pem)
                .with_client_identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
                .build()
                .unwrap();

            let listener = bind_sync("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();

            let server = std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                serve_sync_https_connection(tcp, &srv_cfg, DEFAULT_MAX_HTTP_BODY_BYTES, |req, att| {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/hl7");
                    assert_eq!(req.content_type.as_deref(), Some(CONTENT_TYPE_HL7_V2));
                    assert!(att.is_post_quantum);
                    let mut p = Parser::new();
                    let msg = p.parse(&req.body).unwrap();
                    let ack = generate_ack(&msg, AckCode::AA, Some("HTTPS_PQ_OK"));
                    HttpsResponse::ok(CONTENT_TYPE_HL7_V2, ack)
                })
                .unwrap()
            });

            let client = HttpsClient::new(cli_cfg);
            let hl7 = b"MSH|^~\\&|RIS|FAC|EHR|FAC|20260101||ORU^R01|HTTP99|P|2.5\rPID|1||P1\r";
            let resp = client.post_hl7(addr, "localhost", "/hl7", hl7).unwrap();
            assert_eq!(resp.status, 200);
            let att = resp.attestation.unwrap();
            assert!(att.is_post_quantum);
            assert_eq!(att.kx_group, KxGroupKind::X25519MlKem768);
            let mut parser = Parser::new();
            let parsed = parser.parse(&resp.body).unwrap();
            assert_eq!(parsed.get("MSA.2").as_deref(), Some("HTTP99"));
            assert_eq!(parsed.get("MSA.3").as_deref(), Some("HTTPS_PQ_OK"));
            let _ = CONTENT_TYPE_FHIR_JSON;

            server.join().unwrap();
        }

        #[cfg(feature = "tls-async")]
        #[tokio::test]
        async fn async_mllps_pq_tls_roundtrip() {
            let pki = generate_test_pki();
            let srv_cfg = std::sync::Arc::new(
                PqTlsServerConfig::builder(
                    SecurityProfile::Cnsa2Strict,
                    &pki.server_cert_pem,
                    &pki.server_key_pem,
                )
                .with_client_ca_pem(&pki.ca_pem)
                .build()
                .unwrap(),
            );
            let cli_cfg = PqTlsClientConfig::builder(SecurityProfile::Cnsa2Strict, &pki.ca_pem)
                .with_client_identity_pem(&pki.client_cert_pem, &pki.client_key_pem)
                .build()
                .unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);

            let srv_task = tokio::spawn(async move {
                let _ = crate::tls::async_tls::serve_async_tls(addr, srv_cfg, |payload, att| {
                    assert!(att.is_cnsa2_compliant);
                    let mut parser = Parser::new();
                    let msg = parser.parse(payload).ok()?;
                    Some(generate_ack(&msg, AckCode::AA, Some("ASYNC_PQ_OK")))
                })
                .await;
            });

            // Wait briefly for listener bind
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;

            let mut client =
                crate::tls::async_tls::AsyncMllpTlsClient::connect(addr, "localhost", &cli_cfg)
                    .await
                    .unwrap();
            assert!(client.attestation().is_cnsa2_compliant);
            assert_eq!(client.attestation().kx_group, KxGroupKind::X25519MlKem768);

            let msg = b"MSH|^~\\&|RIS|FAC|EHR|FAC|20260101||ORU^R01|APQ1|P|2.5\rPID|1||P1\r";
            let ack = client.send_and_recv(msg).await.unwrap();
            let mut parser = Parser::new();
            let parsed = parser.parse(&ack).unwrap();
            assert_eq!(parsed.get("MSA.2").as_deref(), Some("APQ1"));
            assert_eq!(parsed.get("MSA.3").as_deref(), Some("ASYNC_PQ_OK"));

            srv_task.abort();
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::MllpStreamDecoder;
    use super::tls_policy::{
        CipherSuiteKind, HandshakeObservation, KxGroupKind, ProtocolVersion, SecurityProfile,
        validate_handshake,
    };

    fn any_profile() -> SecurityProfile {
        match kani::any::<u8>() % 3 {
            0 => SecurityProfile::Cnsa2Strict,
            1 => SecurityProfile::PostQuantumStrict,
            _ => SecurityProfile::PostQuantumHybrid,
        }
    }

    fn any_version() -> ProtocolVersion {
        match kani::any::<u8>() % 3 {
            0 => ProtocolVersion::Tls13,
            1 => ProtocolVersion::Tls12,
            _ => ProtocolVersion::Legacy,
        }
    }

    fn any_kx() -> KxGroupKind {
        match kani::any::<u8>() % 7 {
            0 => KxGroupKind::X25519MlKem768,
            1 => KxGroupKind::MlKem768,
            2 => KxGroupKind::MlKem1024,
            3 => KxGroupKind::X25519,
            4 => KxGroupKind::Secp384r1,
            5 => KxGroupKind::Secp256r1,
            _ => KxGroupKind::Other,
        }
    }

    fn any_cipher() -> CipherSuiteKind {
        match kani::any::<u8>() % 4 {
            0 => CipherSuiteKind::Tls13Aes256GcmSha384,
            1 => CipherSuiteKind::Tls13ChaCha20Poly1305Sha256,
            2 => CipherSuiteKind::Tls13Aes128GcmSha256,
            _ => CipherSuiteKind::Other,
        }
    }

    /// Exhaustively proves across ALL combinations of security profile, TLS version,
    /// key exchange group, cipher suite, mTLS state, and certificate pinning that
    /// `validate_handshake` NEVER admits a downgrade, weak cipher, non-PQ KX in strict modes,
    /// unauthenticated client when required, or unpinned certificate when pins are configured.
    #[kani::proof]
    fn proof_tls_policy_no_downgrade_and_pq_enforced() {
        let profile = any_profile();
        let require_peer_cert: bool = kani::any();
        let obs = HandshakeObservation {
            version: any_version(),
            kx_group: any_kx(),
            cipher_suite: any_cipher(),
            peer_cert_verified: kani::any(),
            has_configured_pins: kani::any(),
            peer_pin_matched: kani::any(),
        };

        if validate_handshake(profile, require_peer_cert, obs).is_ok() {
            // Invariant 1: Strict TLS 1.3 everywhere (zero protocol downgrade)
            assert!(matches!(obs.version, ProtocolVersion::Tls13));
            // Invariant 2: Minimum 128-bit quantum symmetric security (256-bit AEAD)
            assert!(obs.cipher_suite.quantum_security_bits() >= 128);
            // Invariant 3: Strict PQ & CNSA 2.0 mandate ML-KEM post-quantum KX + mTLS
            if matches!(
                profile,
                SecurityProfile::PostQuantumStrict | SecurityProfile::Cnsa2Strict
            ) {
                assert!(obs.kx_group.is_post_quantum());
                assert!(obs.peer_cert_verified);
            }
            // Invariant 4: CNSA 2.0 exclusively permits AES-256-GCM-SHA384
            if matches!(profile, SecurityProfile::Cnsa2Strict) {
                assert!(matches!(
                    obs.cipher_suite,
                    CipherSuiteKind::Tls13Aes256GcmSha384
                ));
            }
            // Invariant 5: Caller-required mTLS enforced
            if require_peer_cert {
                assert!(obs.peer_cert_verified);
            }
            // Invariant 6: Certificate pinning strictly enforced when configured
            if obs.has_configured_pins {
                assert!(obs.peer_cert_verified && obs.peer_pin_matched);
            }
        }
    }

    /// Proves that `MllpStreamDecoder::push` never overflows `max_frame_bytes` or wraps `usize`.
    #[kani::proof]
    #[kani::unwind(12)]
    fn proof_mllp_decoder_bounded_no_overflow() {
        let max_bytes: usize = kani::any();
        kani::assume(max_bytes <= 8);
        let mut dec = MllpStreamDecoder::with_max_frame_bytes(max_bytes);
        let chunk1: [u8; 6] = kani::any();
        let l1: usize = kani::any();
        kani::assume(l1 <= 6);
        let _ = dec.push(&chunk1[..l1]);
        assert!(dec.buffered_len() <= max_bytes);

        let chunk2: [u8; 6] = kani::any();
        let l2: usize = kani::any();
        kani::assume(l2 <= 6);
        let res = dec.push(&chunk2[..l2]);
        assert!(dec.buffered_len() <= max_bytes);
        if l1 + l2 > max_bytes && l1 <= max_bytes {
            assert!(res.is_err());
        }
    }
}
