//! Standard TLS 1.2/1.3 transport wrapper (SNI, ALPN, optional allow_insecure).

use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio_rustls::TlsConnector;

use crate::common::BoxStream;

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Build a `rustls::ClientConfig` using the `ring` crypto provider, `webpki-roots`,
/// optional `allow_insecure` verifier, and ALPN protocols (reused by TLS & QUIC/Hysteria2).
pub fn build_rustls_client_config(
    alpn: &[String],
    allow_insecure: bool,
) -> Result<rustls::ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("tls protocol versions")?;

    let mut cfg = if allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(cfg)
}

async fn connect_tls_raw(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    allow_insecure: bool,
) -> Result<tokio_rustls::client::TlsStream<BoxStream>> {
    let cfg = build_rustls_client_config(alpn, allow_insecure)?;

    let name = ServerName::try_from(sni.to_string())
        .with_context(|| format!("invalid TLS SNI '{sni}'"))?;
    let connector = TlsConnector::from(Arc::new(cfg));
    connector
        .connect(name, stream)
        .await
        .context("TLS handshake failed")
}

pub async fn wrap_tls(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    allow_insecure: bool,
) -> Result<BoxStream> {
    let tls_stream = connect_tls_raw(stream, sni, alpn, allow_insecure).await?;
    Ok(Box::new(tls_stream))
}

/// Split standard TLS connection supporting atomic single-record decryption and
/// transition into raw TCP direct-copy mode for XTLS-RPRX-Vision.
pub struct TlsVisionConn {
    pub reader: TlsVisionReader,
    pub writer: TlsVisionWriter,
}

pub struct TlsVisionReader {
    net_r: ReadHalf<BoxStream>,
    conn: Arc<Mutex<ClientConnection>>,
    plaintext_buf: VecDeque<u8>,
    direct_mode: bool,
}

pub struct TlsVisionWriter {
    net_w: WriteHalf<BoxStream>,
    conn: Arc<Mutex<ClientConnection>>,
    direct_mode: bool,
}

async fn read_one_tls_record(r: &mut ReadHalf<BoxStream>) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 5];
    let mut got = 0usize;
    while got < 5 {
        let n = r.read(&mut hdr[got..]).await.context("reading outer TLS record header")?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            bail!("unexpected EOF inside outer TLS record header ({got}/5 bytes)");
        }
        got += n;
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        bail!("outer TLS record too large ({len} bytes)");
    }
    let mut rec = vec![0u8; 5 + len];
    rec[..5].copy_from_slice(&hdr);
    r.read_exact(&mut rec[5..])
        .await
        .context("reading outer TLS record body")?;
    Ok(Some(rec))
}

impl TlsVisionReader {
    pub fn enable_direct_mode(&mut self) {
        self.direct_mode = true;
    }

    pub async fn read(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.plaintext_buf.is_empty() {
            let (front, _) = self.plaintext_buf.as_slices();
            if front.is_empty() {
                self.plaintext_buf.make_contiguous();
            }
            let (front, _) = self.plaintext_buf.as_slices();
            let n = front.len().min(dst.len());
            dst[..n].copy_from_slice(&front[..n]);
            self.plaintext_buf.drain(..n);
            return Ok(n);
        }
        if self.direct_mode {
            return Ok(self.net_r.read(dst).await?);
        }

        // First drain any plaintext already buffered inside rustls (e.g. post-handshake).
        {
            let mut c = self.conn.lock().unwrap();
            match c.reader().read(dst) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e.into()),
            }
        }

        loop {
            let Some(rec) = read_one_tls_record(&mut self.net_r).await? else {
                return Ok(0);
            };
            let (pt, peer_closed) = {
                let mut c = self.conn.lock().unwrap();
                let mut cursor = Cursor::new(rec.as_slice());
                while (cursor.position() as usize) < rec.len() {
                    let n = c.read_tls(&mut cursor)?;
                    if n == 0 {
                        break;
                    }
                }
                let io_state = c
                    .process_new_packets()
                    .context("outer TLS record decrypt/process failed")?;
                let mut drained = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match c.reader().read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => drained.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e.into()),
                    }
                }
                (drained, io_state.peer_has_closed())
            };

            if !pt.is_empty() {
                let n = pt.len().min(dst.len());
                dst[..n].copy_from_slice(&pt[..n]);
                if n < pt.len() {
                    self.plaintext_buf.extend(&pt[n..]);
                }
                return Ok(n);
            }
            if peer_closed {
                return Ok(0);
            }
        }
    }

    pub async fn read_exact(&mut self, dst: &mut [u8]) -> Result<()> {
        let mut off = 0usize;
        while off < dst.len() {
            let n = self.read(&mut dst[off..]).await?;
            if n == 0 {
                bail!("unexpected EOF reading outer TLS stream ({off}/{} bytes)", dst.len());
            }
            off += n;
        }
        Ok(())
    }
}

impl TlsVisionWriter {
    pub fn enable_direct_mode(&mut self) {
        self.direct_mode = true;
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if self.direct_mode {
            self.net_w.write_all(data).await?;
            return Ok(());
        }
        let enc = {
            let mut c = self.conn.lock().unwrap();
            c.writer().write_all(data)?;
            let mut out = Vec::with_capacity(data.len() + 64);
            while c.wants_write() {
                let n = c.write_tls(&mut out)?;
                if n == 0 {
                    break;
                }
            }
            out
        };
        if !enc.is_empty() {
            self.net_w.write_all(&enc).await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.net_w.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        if !self.direct_mode {
            let close_alert = {
                let mut c = self.conn.lock().unwrap();
                c.send_close_notify();
                let mut out = Vec::new();
                while c.wants_write() {
                    let Ok(n) = c.write_tls(&mut out) else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                }
                out
            };
            if !close_alert.is_empty() {
                let _ = self.net_w.write_all(&close_alert).await;
            }
        }
        self.net_w.shutdown().await?;
        Ok(())
    }
}

/// Complete a standard TLS handshake and return a split `TlsVisionConn`
/// (supporting atomic XTLS-RPRX-Vision direct-copy switching).
pub async fn connect_tls_vision(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    allow_insecure: bool,
) -> Result<TlsVisionConn> {
    let tls_stream = connect_tls_raw(stream, sni, alpn, allow_insecure).await?;
    let (raw_stream, client_conn) = tls_stream.into_inner();
    let (net_r, net_w) = tokio::io::split(raw_stream);
    let conn = Arc::new(Mutex::new(client_conn));
    Ok(TlsVisionConn {
        reader: TlsVisionReader {
            net_r,
            conn: conn.clone(),
            plaintext_buf: VecDeque::new(),
            direct_mode: false,
        },
        writer: TlsVisionWriter {
            net_w,
            conn,
            direct_mode: false,
        },
    })
}
