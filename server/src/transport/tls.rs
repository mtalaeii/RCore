//! Standard TLS 1.2/1.3 server acceptor using `tokio-rustls`.
//! Supports PEM certificate/key files on disk OR automatic self-signed Ed25519
//! certificates generated in memory.

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::model::TlsSettings;
use crate::net_util::{generate_self_signed_ed25519, BoxStream};

pub fn build_tls_acceptor(tls: &TlsSettings) -> Result<TlsAcceptor> {
    let (certs, key) = if !tls.cert_path.is_empty() && !tls.key_path.is_empty() {
        load_pem_cert_and_key(&tls.cert_path, &tls.key_path)?
    } else {
        let cn = if tls.sni.is_empty() {
            "localhost"
        } else {
            &tls.sni
        };
        let (cert_der, key_der) = generate_self_signed_ed25519(cn);
        (
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
    };

    #[allow(deprecated)]
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building rustls ServerConfig")?;

    if !tls.alpn.is_empty() {
        cfg.alpn_protocols = tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    } else {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }

    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub fn load_pem_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_file =
        File::open(cert_path).with_context(|| format!("opening TLS cert {cert_path}"))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parsing PEM certs from {cert_path}"))?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {cert_path}");
    }

    let key_file = File::open(key_path).with_context(|| format!("opening TLS key {key_path}"))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("parsing PEM private key from {key_path}"))?
        .ok_or_else(|| anyhow!("no private key found in {key_path}"))?;

    Ok((certs, key))
}

pub async fn accept_tls(stream: BoxStream, acceptor: &TlsAcceptor) -> Result<(BoxStream, Option<String>)> {
    let tls_stream = acceptor
        .accept(stream)
        .await
        .context("TLS server handshake failed")?;
    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.to_string());
    Ok((Box::new(tls_stream), alpn))
}
