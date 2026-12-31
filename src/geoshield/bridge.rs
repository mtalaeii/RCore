//! Pure-Rust Local HTTP Bridge (`127.0.0.1:47821`) wire-compatible with the
//! GeoShield MV3 Browser Companion extension (`GET /api/health`, `GET /api/profile`).

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, RwLock};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeProfilePayload {
    pub active: bool,
    pub location_spoofing_enabled: bool,
    pub timezone_spoofing_enabled: bool,
    pub locale_sync_enabled: bool,
    pub webrtc_protection_enabled: bool,
    pub webrtc_strict_mode: bool,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_meters: u32,
    pub iana_timezone: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub locale: Option<String>,
    pub updated_at: String,
}

fn is_allowed_bridge_origin(origin: &str) -> bool {
    if origin.is_empty() || origin.contains('\r') || origin.contains('\n') {
        return false;
    }
    if origin.starts_with("chrome-extension://") || origin.starts_with("moz-extension://") {
        return true;
    }
    for prefix in ["http://127.0.0.1", "http://localhost"] {
        if let Some(rest) = origin.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with(':') || rest.starts_with('/') {
                return true;
            }
        }
    }
    false
}

pub struct LocalBridgeServer {
    port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
    payload: Arc<RwLock<BridgeProfilePayload>>,
}

impl LocalBridgeServer {
    pub fn new(initial: BridgeProfilePayload) -> Self {
        Self {
            port: 47821,
            shutdown_tx: None,
            payload: Arc::new(RwLock::new(initial)),
        }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub async fn update_payload(&self, next: BridgeProfilePayload) {
        let mut guard = self.payload.write().await;
        *guard = next;
    }

    pub async fn start(&mut self, port: u16) -> bool {
        if self.shutdown_tx.is_some() && self.port == port {
            return true;
        }
        self.stop();
        self.port = port;

        let addr = format!("127.0.0.1:{port}");
        let listener = match TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(_) => return false,
        };

        let (tx, mut rx) = oneshot::channel::<()>();
        self.shutdown_tx = Some(tx);
        let payload_ref = Arc::clone(&self.payload);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else { continue };
                        let payload_clone = Arc::clone(&payload_ref);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let n = match tokio::time::timeout(
                                Duration::from_secs(3),
                                stream.read(&mut buf),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => return,
                            };
                            let req_str = String::from_utf8_lossy(&buf[..n]);
                            let mut lines = req_str.lines();
                            let first = lines.next().unwrap_or("");
                            let mut parts = first.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("/");

                            let mut origin = String::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("origin") {
                                        origin = v.trim().to_string();
                                        break;
                                    }
                                }
                            }

                            let cors_header = if is_allowed_bridge_origin(&origin) {
                                format!("Access-Control-Allow-Origin: {origin}\r\n")
                            } else {
                                String::new()
                            };

                            if method == "OPTIONS" {
                                let resp = format!(
                                    "HTTP/1.1 204 No Content\r\n{cors_header}Access-Control-Allow-Methods: GET, OPTIONS\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(3),
                                    stream.write_all(resp.as_bytes()),
                                )
                                .await;
                                return;
                            }

                            let (status, body) = if method != "GET" {
                                ("405 Method Not Allowed", r#"{"error":"Method not allowed"}"#.to_string())
                            } else if path == "/api/health" {
                                (
                                    "200 OK",
                                    serde_json::json!({
                                        "status": "ok",
                                        "service": "GeoShield",
                                        "core": "rcore",
                                        "version": env!("CARGO_PKG_VERSION")
                                    })
                                    .to_string(),
                                )
                            } else if path == "/api/profile" {
                                let guard = payload_clone.read().await;
                                (
                                    "200 OK",
                                    serde_json::to_string(&*guard).unwrap_or_else(|_| "{}".to_string()),
                                )
                            } else {
                                ("404 Not Found", r#"{"error":"Not found"}"#.to_string())
                            };

                            let resp = format!(
                                "HTTP/1.1 {status}\r\n{cors_header}Access-Control-Allow-Methods: GET, OPTIONS\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = tokio::time::timeout(
                                Duration::from_secs(3),
                                stream.write_all(resp.as_bytes()),
                            )
                            .await;
                        });
                    }
                }
            }
        });

        true
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LocalBridgeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn cors_origin_validation_blocks_spoofed_and_crlf() {
        assert!(is_allowed_bridge_origin("chrome-extension://abcdefgh"));
        assert!(is_allowed_bridge_origin("moz-extension://1234"));
        assert!(is_allowed_bridge_origin("http://127.0.0.1:47821"));
        assert!(!is_allowed_bridge_origin("https://evil.example"));
        assert!(!is_allowed_bridge_origin("http://localhost.evil.example"));
        assert!(!is_allowed_bridge_origin("http://localhost\r\nX-Bad: 1"));
    }

    #[tokio::test]
    async fn bridge_serves_health_and_profile() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut srv = LocalBridgeServer::new(BridgeProfilePayload::default());
        assert!(srv.start(port).await);

        let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
        s.write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://abc\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"service\":\"GeoShield\""));
        assert!(resp.contains("Access-Control-Allow-Origin: chrome-extension://abc"));

        srv.stop();
    }
}
