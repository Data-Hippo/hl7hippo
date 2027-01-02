//! Pure-Rust Post-Quantum TLS 1.3 PostgreSQL Connector (`PqPostgresTls`).
//!
//! Bridges `hl7hippo_mllp::PqTlsClientConfig` directly onto `postgres::tls::MakeTlsConnect`
//! with `#![forbid(unsafe_code)]`, enforcing:
//! - TLS 1.3 ONLY (compile-time removal of TLS 1.2)
//! - Hybrid Post-Quantum key exchange (`X25519MLKEM768`) per `SecurityProfile`
//! - Mandatory fail-closed [`validate_handshake`](hl7hippo_mllp::validate_handshake) attestation
//!   BEFORE sending PostgreSQL credentials or PHI
//! - RFC 5929 `tls-server-end-point` channel binding for `SCRAM-SHA-256-PLUS`

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use hl7hippo_mllp::{PqTlsClientConfig, TlsSessionAttestation, cert_sha256_bytes};
use postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsClientStream;

/// PostgreSQL `MakeTlsConnect` implementation enforcing `hl7hippo` PQ-TLS 1.3 & CNSA 2.0 policies.
#[derive(Clone)]
pub struct PqPostgresTls {
    config: PqTlsClientConfig,
}

impl PqPostgresTls {
    pub fn new(config: PqTlsClientConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PqTlsClientConfig {
        &self.config
    }
}

/// Active per-connection PQ-TLS 1.3 handshake connector for PostgreSQL.
pub struct PqPostgresTlsConnect {
    config: PqTlsClientConfig,
    server_name: ServerName<'static>,
}

/// Attested PQ-TLS 1.3 PostgreSQL transport stream with RFC 5929 channel binding.
pub struct PqPostgresTlsStream<S> {
    inner: RustlsClientStream<S>,
    attestation: TlsSessionAttestation,
    channel_binding_digest: Option<[u8; 32]>,
}

impl<S> PqPostgresTlsStream<S> {
    pub fn attestation(&self) -> &TlsSessionAttestation {
        &self.attestation
    }
}

impl<S> MakeTlsConnect<S> for PqPostgresTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PqPostgresTlsStream<S>;
    type TlsConnect = PqPostgresTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        let server_name = ServerName::try_from(domain.to_owned()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid PostgreSQL TLS server name: `{domain}`"),
            )
        })?;
        Ok(PqPostgresTlsConnect {
            config: self.config.clone(),
            server_name,
        })
    }
}

impl<S> TlsConnect<S> for PqPostgresTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PqPostgresTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let connector = TlsConnector::from(self.config.rustls_config());
            let tls_stream = connector.connect(self.server_name, stream).await?;
            let (_, conn) = tls_stream.get_ref();
            let attestation = self.config.attest_client_connection(conn)?;
            let channel_binding_digest = conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(cert_sha256_bytes);
            Ok(PqPostgresTlsStream {
                inner: tls_stream,
                attestation,
                channel_binding_digest,
            })
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PqPostgresTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PqPostgresTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for PqPostgresTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        match self.channel_binding_digest {
            Some(digest) => ChannelBinding::tls_server_end_point(digest.to_vec()),
            None => ChannelBinding::none(),
        }
    }
}
