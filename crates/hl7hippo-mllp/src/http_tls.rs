//! Hardened Post-Quantum TLS 1.3 HTTP/1.1 Transport for HL7 v2, FHIR R4/R5, and PQ Envelopes.
//!
//! Zero-bloat, `#![forbid(unsafe_code)]`, bounded-memory HTTP/1.1 client & server running directly
//! over [`PqTlsClientConfig`] and [`PqTlsServerConfig`] with fail-closed PQ-TLS 1.3 + mTLS
//! attestation on every exchange.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, StreamOwned};

use crate::tls::{PqTlsClientConfig, PqTlsServerConfig};
use crate::tls_policy::TlsSessionAttestation;

/// Maximum HTTP header block size (16 KiB) — prevents header-flooding DoS.
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Default maximum HTTP body size (64 MiB).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Standard healthcare content types for HL7-over-HTTPS and FHIR REST.
pub const CONTENT_TYPE_HL7_V2: &str = "application/hl7-v2";
pub const CONTENT_TYPE_FHIR_JSON: &str = "application/fhir+json";
pub const CONTENT_TYPE_PQ_ENVELOPE: &str = "application/vnd.hl7hippo.pq-envelope+json";

/// Parsed HTTP/1.1 request received over an attested PQ-TLS 1.3 session.
#[derive(Debug, Clone)]
pub struct HttpsRequest {
    pub method: String,
    pub path: String,
    pub content_type: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// HTTP/1.1 response returned over an attested PQ-TLS 1.3 session.
#[derive(Debug, Clone)]
pub struct HttpsResponse {
    pub status: u16,
    pub reason: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub attestation: Option<TlsSessionAttestation>,
}

impl HttpsResponse {
    pub fn ok(content_type: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            reason: "OK".to_string(),
            content_type: content_type.into(),
            body,
            attestation: None,
        }
    }

    pub fn error(status: u16, reason: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
            content_type: "text/plain; charset=utf-8".to_string(),
            body: msg.into().into_bytes(),
            attestation: None,
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct ParsedHttpFrame {
    start_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_http_frame<R: Read>(
    stream: &mut R,
    max_body_bytes: usize,
) -> io::Result<ParsedHttpFrame> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed maximum allowed size (16 KiB)",
            ));
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed HTTPS connection before headers completed",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "HTTP headers are not valid UTF-8")
    })?;
    let mut lines = header_str.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP start line"))?
        .to_string();

    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if name == "content-length" {
                content_length = val.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
                })?;
                if content_length > max_body_bytes {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP Content-Length exceeds configured maximum body size",
                    ));
                }
            } else if name == "transfer-encoding" {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Transfer-Encoding not supported; send explicit Content-Length",
                ));
            }
            headers.push((name, val));
        }
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if body_start < buf.len() {
        let take = (buf.len() - body_start).min(content_length);
        body.extend_from_slice(&buf[body_start..body_start + take]);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed HTTPS connection mid-body",
            ));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(ParsedHttpFrame {
        start_line,
        headers,
        body,
    })
}

fn sanitize_header_token(s: &str, field: &str) -> io::Result<()> {
    if s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CRLF/NUL injection rejected in HTTP {field}"),
        ));
    }
    Ok(())
}

/// Synchronous PQ-TLS 1.3 HTTPS client for HL7 v2, FHIR R4/R5, and PQ Envelopes.
pub struct HttpsClient {
    tls_cfg: PqTlsClientConfig,
    max_body_bytes: usize,
}

impl HttpsClient {
    pub fn new(tls_cfg: PqTlsClientConfig) -> Self {
        Self {
            tls_cfg,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
        }
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Execute an HTTPS `POST` request over an attested PQ-TLS 1.3 session.
    pub fn post<A: ToSocketAddrs>(
        &self,
        addr: A,
        server_name: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> io::Result<HttpsResponse> {
        sanitize_header_token(server_name, "Host")?;
        sanitize_header_token(path, "path")?;
        sanitize_header_token(content_type, "Content-Type")?;
        if !path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP request path must start with `/`",
            ));
        }

        let mut tcp = TcpStream::connect(addr)?;
        tcp.set_nodelay(true)?;
        let sni = ServerName::try_from(server_name.to_owned()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name: `{server_name}`"),
            )
        })?;
        let mut conn = ClientConnection::new(self.tls_cfg.rustls_config(), sni)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS init: {e}")))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)?;
        }
        let attestation = match self.tls_cfg.attest_client_connection(&conn) {
            Ok(att) => att,
            Err(err) => {
                conn.send_close_notify();
                let _ = conn.complete_io(&mut tcp);
                return Err(err);
            }
        };

        let mut stream = StreamOwned::new(conn, tcp);
        let req_head = format!(
            "POST {path} HTTP/1.1\r\nHost: {server_name}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req_head.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;

        let frame = read_http_frame(&mut stream, self.max_body_bytes)?;
        let (status_line, headers, resp_body) = (frame.start_line, frame.headers, frame.body);
        let mut parts = status_line.splitn(3, ' ');
        let _proto = parts.next();
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status"))?;
        let reason = parts.next().unwrap_or("").to_string();
        let resp_ct = headers
            .iter()
            .find(|(k, _)| k == "content-type")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        Ok(HttpsResponse {
            status,
            reason,
            content_type: resp_ct,
            body: resp_body,
            attestation: Some(attestation),
        })
    }

    /// Convenience helper: POST a raw HL7 v2 message (`Content-Type: application/hl7-v2`).
    pub fn post_hl7<A: ToSocketAddrs>(
        &self,
        addr: A,
        server_name: &str,
        path: &str,
        hl7_bytes: &[u8],
    ) -> io::Result<HttpsResponse> {
        self.post(addr, server_name, path, CONTENT_TYPE_HL7_V2, hl7_bytes)
    }

    /// Convenience helper: POST a FHIR R4/R5 JSON payload (`Content-Type: application/fhir+json`).
    pub fn post_fhir<A: ToSocketAddrs>(
        &self,
        addr: A,
        server_name: &str,
        path: &str,
        fhir_json: &[u8],
    ) -> io::Result<HttpsResponse> {
        self.post(addr, server_name, path, CONTENT_TYPE_FHIR_JSON, fhir_json)
    }
}

/// Serve a single synchronous PQ-TLS 1.3 HTTPS request (for HL7/FHIR/PQ-Envelope endpoints).
pub fn serve_sync_https_connection<F>(
    mut tcp: TcpStream,
    tls_cfg: &PqTlsServerConfig,
    max_body_bytes: usize,
    mut handler: F,
) -> io::Result<TlsSessionAttestation>
where
    F: FnMut(HttpsRequest, &TlsSessionAttestation) -> HttpsResponse,
{
    tcp.set_nodelay(true)?;
    let mut conn = ServerConnection::new(tls_cfg.rustls_config())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS server init: {e}")))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }
    let attestation = match tls_cfg.attest_server_connection(&conn) {
        Ok(att) => att,
        Err(err) => {
            conn.send_close_notify();
            let _ = conn.complete_io(&mut tcp);
            return Err(err);
        }
    };

    let mut stream = StreamOwned::new(conn, tcp);
    let frame = read_http_frame(&mut stream, max_body_bytes)?;
    let (req_line, headers, body) = (frame.start_line, frame.headers, frame.body);
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP path"))?
        .to_string();
    let content_type = headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.clone());

    let req = HttpsRequest {
        method,
        path,
        content_type,
        headers,
        body,
    };
    let resp = handler(req, &attestation);
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-HL7Hippo-TLS-KX: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        attestation.kx_group.as_str()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()?;
    Ok(attestation)
}
