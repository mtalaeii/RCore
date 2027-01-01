//! Standard TLS 1.2/1.3 server acceptor using `tokio-rustls`.
//! Supports PEM certificate/key files on disk OR automatic self-signed Ed25519
//! certificates generated in memory or written as PEM files.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use crate::model::{PanelConfig, TlsSettings};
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

/// Build a `TlsAcceptor` for the Web GUI Panel HTTPS server.
pub fn build_panel_tls_acceptor(panel: &PanelConfig, data_dir: &Path) -> Result<TlsAcceptor> {
    let (certs, key) = if !panel.cert_path.trim().is_empty() && !panel.key_path.trim().is_empty() {
        load_pem_cert_and_key(panel.cert_path.trim(), panel.key_path.trim())?
    } else {
        let domain = if panel.public_host.trim().is_empty() {
            "localhost"
        } else {
            panel.public_host.trim()
        };
        let (cert_path, key_path) = write_self_signed_pem_in_dir(data_dir, domain)?;
        load_pem_cert_and_key(&cert_path.to_string_lossy(), &key_path.to_string_lossy())?
    };

    #[allow(deprecated)]
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building panel HTTPS rustls ServerConfig")?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Validate that a PEM certificate + private key pair exists, parses cleanly,
/// and builds a valid `rustls::ServerConfig`.
pub fn validate_pem_pair(cert_path: &str, key_path: &str) -> Result<()> {
    let (certs, key) = load_pem_cert_and_key(cert_path.trim(), key_path.trim())?;
    #[allow(deprecated)]
    let _ = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificate and private key do not match or are invalid")?;
    Ok(())
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Generate a pure-Rust self-signed Ed25519 X.509 PEM certificate & private key
/// for `domain` inside `<data_dir>/certs/`.
pub fn write_self_signed_pem_in_dir(data_dir: &Path, domain: &str) -> Result<(PathBuf, PathBuf)> {
    let clean_dom = if domain.trim().is_empty() {
        "localhost"
    } else {
        domain.trim()
    };
    let safe_name: String = clean_dom
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let certs_dir = data_dir.join("certs");
    fs::create_dir_all(&certs_dir)
        .with_context(|| format!("creating {}", certs_dir.display()))?;

    let cert_path = certs_dir.join(format!("{safe_name}.crt"));
    let key_path = certs_dir.join(format!("{safe_name}.key"));
    let (cert_der, key_der) = generate_self_signed_ed25519(clean_dom);

    fs::write(&cert_path, der_to_pem("CERTIFICATE", &cert_der))
        .with_context(|| format!("writing {}", cert_path.display()))?;
    fs::write(&key_path, der_to_pem("PRIVATE KEY", &key_der))
        .with_context(|| format!("writing {}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    Ok((cert_path, key_path))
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
