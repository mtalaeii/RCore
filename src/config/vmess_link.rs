//! Share-link parsing. Currently: `vmess://` (v2rayN JSON format).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct VmessConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub uuid: uuid::Uuid,
    pub alter_id: u32,
    pub security: String,
    pub network: String,
    pub header_type: String,
    pub host: String,
    pub path: String,
    pub tls: String,
    pub sni: String,
    pub alpn: String,
    pub fingerprint: String,
}

fn decode_b64(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    for eng in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(v) = eng.decode(&s) {
            return Ok(v);
        }
    }
    bail!("link body is not valid base64")
}

/// v2rayN writes numbers sometimes as strings, sometimes as JSON numbers.
fn field(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn or_default(s: String, d: &str) -> String {
    if s.is_empty() {
        d.to_string()
    } else {
        s
    }
}

impl VmessConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        let body = link
            .strip_prefix("vmess://")
            .ok_or_else(|| anyhow!("link must start with vmess://"))?;
        let raw = decode_b64(body)?;
        let v: Value = serde_json::from_slice(&raw).context("link body is not valid JSON")?;

        let aid = field(&v, "aid");
        Ok(Self {
            name: field(&v, "ps"),
            address: field(&v, "add"),
            port: field(&v, "port").parse().context("invalid port")?,
            uuid: uuid::Uuid::parse_str(&field(&v, "id")).context("invalid uuid")?,
            alter_id: if aid.is_empty() { 0 } else { aid.parse().context("invalid aid")? },
            security: or_default(field(&v, "scy").to_lowercase(), "auto"),
            network: or_default(field(&v, "net").to_lowercase(), "tcp"),
            header_type: or_default(field(&v, "type").to_lowercase(), "none"),
            host: field(&v, "host"),
            path: field(&v, "path"),
            tls: field(&v, "tls").to_lowercase(),
            sni: field(&v, "sni"),
            alpn: field(&v, "alpn"),
            fingerprint: field(&v, "fp"),
        })
    }

    #[allow(dead_code)]
    pub fn ensure_supported(&self) -> Result<()> {
        if self.alter_id != 0 {
            bail!(
                "alterId={} (legacy MD5 auth) is not supported, only AEAD (alterId=0)",
                self.alter_id
            );
        }
        if self.network != "tcp" {
            bail!("transport '{}' is not supported yet (only tcp)", self.network);
        }
        if self.header_type != "none" {
            bail!("tcp header type '{}' is not supported yet", self.header_type);
        }
        if !(self.tls.is_empty() || self.tls == "none") {
            bail!("outer TLS ('{}') is not supported yet", self.tls);
        }
        Ok(())
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : vmess");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  UUID       : {}", self.uuid);
        println!(
            "  AlterId    : {} ({})",
            self.alter_id,
            if self.alter_id == 0 { "AEAD" } else { "legacy" }
        );
        println!("  Security   : {}", self.security);
        println!("  Network    : {} (header: {})", self.network, self.header_type);
        println!("  Host/Path  : {} {}", dash(&self.host), dash(&self.path));
        println!("  TLS        : {}", dash(&self.tls));
        println!("  SNI/ALPN/FP: {} / {} / {}", dash(&self.sni), dash(&self.alpn), dash(&self.fingerprint));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vmess_link() {
        let link = "vmess://eyJhZGQiOiJwcm94eS5leGFtcGxlLmNvbSIsImFpZCI6IjAiLCJhbHBuIjoiIiwiZnAiOiIiLCJob3N0IjoiIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJuZXQiOiJ0Y3AiLCJwYXRoIjoiIiwicG9ydCI6IjQ0MyIsInBzIjoiRXhhbXBsZSBWTWVzcyBOb2RlIiwic2N5IjoiYWVzLTEyOC1nY20iLCJzbmkiOiIiLCJ0bHMiOiIiLCJ0eXBlIjoibm9uZSIsInYiOiIyIn0=";
        let c = VmessConfig::parse(link).unwrap();
        assert_eq!(c.address, "proxy.example.com");
        assert_eq!(c.port, 443);
        assert_eq!(c.security, "aes-128-gcm");
        assert_eq!(c.network, "tcp");
        c.ensure_supported().unwrap();
    }
}
