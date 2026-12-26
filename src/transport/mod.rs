//! Shared pure-Rust transport & outer security stack used by VLESS, VMess,
//! and future protocols:
//! - Security: `none` | `tls` (SNI, ALPN, insecure) | `reality` (XTLS REALITY TLS 1.3)
//! - Transport: `tcp` | `ws` (WebSocket) | `httpupgrade` | `grpc` (HTTP/2 Gun)

pub mod grpc;
pub mod httpupgrade;
pub mod reality;
pub mod tls;
pub mod ws;

use std::net::SocketAddr;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::common::{dial_tcp, BoxStream};
use reality::RealityConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TransportConfig {
    #[default]
    Tcp,
    Ws {
        #[serde(default)]
        host: String,
        #[serde(default)]
        path: String,
    },
    HttpUpgrade {
        #[serde(default)]
        host: String,
        #[serde(default)]
        path: String,
    },
    Grpc {
        #[serde(default)]
        service_name: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SecurityConfig {
    #[default]
    None,
    Tls {
        #[serde(default)]
        sni: String,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        allow_insecure: bool,
    },
    Reality {
        sni: String,
        public_key: String,
        #[serde(default)]
        short_id: String,
        #[serde(default)]
        alpn: Vec<String>,
    },
}

impl SecurityConfig {
    pub fn is_tls_or_reality(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Dial a proxy server using the configured outer security (`none`/`tls`/`reality`)
/// and stream transport (`tcp`/`ws`/`httpupgrade`/`grpc`), returning a plain `BoxStream`.
pub async fn dial_transport(
    server_addr: SocketAddr,
    server_host: &str,
    bind_iface: Option<&str>,
    security: &SecurityConfig,
    transport: &TransportConfig,
) -> Result<BoxStream> {
    let tcp = dial_tcp(server_addr, bind_iface).await?;
    let mut stream: BoxStream = Box::new(tcp);

    // Choose sensible default ALPN when none is explicitly set.
    let default_alpn = |explicit: &[String]| -> Vec<String> {
        if !explicit.is_empty() {
            return explicit.to_vec();
        }
        match transport {
            TransportConfig::Grpc { .. } => vec!["h2".into()],
            TransportConfig::Ws { .. } | TransportConfig::HttpUpgrade { .. } => {
                vec!["http/1.1".into()]
            }
            TransportConfig::Tcp => vec![],
        }
    };

    // 1. Outer security layer (TLS / REALITY)
    match security {
        SecurityConfig::None => {}
        SecurityConfig::Tls {
            sni,
            alpn,
            allow_insecure,
        } => {
            let sni_host = if sni.is_empty() { server_host } else { sni.as_str() };
            let alpn_vec = default_alpn(alpn);
            stream = tls::wrap_tls(stream, sni_host, &alpn_vec, *allow_insecure).await?;
        }
        SecurityConfig::Reality {
            sni,
            public_key,
            short_id,
            alpn,
        } => {
            let sni_host = if sni.is_empty() { server_host } else { sni.as_str() };
            let rcfg = RealityConfig::parse(sni_host, public_key, short_id, default_alpn(alpn))?;
            stream = reality::connect_reality(stream, &rcfg).await?;
        }
    }

    // 2. Stream transport layer (TCP / WS / HTTPUpgrade / gRPC)
    match transport {
        TransportConfig::Tcp => Ok(stream),
        TransportConfig::Ws { host, path } => {
            let h = if host.is_empty() { server_host } else { host.as_str() };
            ws::connect_ws(stream, h, path).await
        }
        TransportConfig::HttpUpgrade { host, path } => {
            let h = if host.is_empty() { server_host } else { host.as_str() };
            httpupgrade::connect_httpupgrade(stream, h, path).await
        }
        TransportConfig::Grpc { service_name } => {
            grpc::connect_grpc(stream, server_host, service_name).await
        }
    }
}
