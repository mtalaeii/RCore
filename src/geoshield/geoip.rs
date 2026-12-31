//! 100% Pure-Rust Exit GeoIP detector using `rcore`'s own `Outbound` + `rustls`
//! (zero external HTTP client crates, works directly through any active proxy outbound
//! even without OS System Proxy or TUN!).

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{BoxStream, TargetAddr};
use crate::net::{wrap_tls, Target};
use crate::outbound::Outbound;

use super::presets::iana_to_windows_timezone;
use super::utc_iso_now;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoLocationInfo {
    pub ip: String,
    pub ipv6: Option<String>,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub latitude: f64,
    pub longitude: f64,
    pub iana_timezone: String,
    pub windows_timezone: Option<String>,
    pub utc_offset: String,
    pub isp: String,
    pub org: String,
    pub asn: String,
    pub provider: String,
    pub fetched_at: String,
}

fn str_field(v: &Value, key: &str, default: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(String::from)
        .unwrap_or_else(|| default.to_string())
}

fn num_field(v: &Value, key: &str) -> f64 {
    v.get(key)
        .and_then(|x| {
            x.as_f64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        })
        .filter(|n| n.is_finite())
        .unwrap_or(0.0)
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[..crlf]);
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        data = &data[crlf + 2..];
        if chunk_len == 0 || data.len() < chunk_len {
            break;
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

async fn http_get_json(
    outbound: Option<Arc<dyn Outbound>>,
    url: &str,
    timeout_ms: u64,
) -> Option<Value> {
    let target = Target::parse(url, &[("https", true), ("http", false)]).ok()?;
    let fut = async move {
        let mut stream: BoxStream = match outbound {
            Some(ob) => {
                let addr = TargetAddr::from_host_port(&target.host, target.port);
                ob.connect_tcp(&addr).await.ok()?
            }
            None => {
                let tcp = TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .ok()?;
                Box::new(tcp)
            }
        };
        if target.tls {
            stream = wrap_tls(stream, &target.host).await.ok()?;
        }
        let path = if target.path.is_empty() {
            "/"
        } else {
            target.path.as_str()
        };
        let host_hdr = if (target.tls && target.port == 443) || (!target.tls && target.port == 80) {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: rcore-geoshield/{}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() >= 128 * 1024 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&raw[..header_end]);
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.contains(" 200") {
            return None;
        }
        let is_chunked = head
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        let body_bytes = if is_chunked {
            decode_chunked(&raw[header_end + 4..])
        } else {
            raw[header_end + 4..].to_vec()
        };
        serde_json::from_slice::<Value>(&body_bytes).ok()
    };

    tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .ok()
        .flatten()
}

pub async fn detect_public_ipv6(outbound: Option<Arc<dyn Outbound>>) -> Option<String> {
    let urls = [
        "https://api6.ipify.org?format=json",
        "https://v6.ident.me/.json",
    ];
    let futs = urls.into_iter().map(|url| {
        let ob = outbound.clone();
        Box::pin(async move {
            let v = http_get_json(ob, url, 2000).await.ok_or(())?;
            let cand = v
                .get("ip")
                .or_else(|| v.get("address"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim();
            if cand.contains(':') {
                Ok(cand.to_string())
            } else {
                Err(())
            }
        })
    });
    futures_util::future::select_ok(futs)
        .await
        .ok()
        .map(|(ip, _)| ip)
}

fn parse_ipwho(d: &Value) -> Option<GeoLocationInfo> {
    if d.get("success").and_then(|x| x.as_bool()) == Some(false) {
        return None;
    }
    let ip = d.get("ip")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let tz = d.get("timezone").unwrap_or(&Value::Null);
    let conn = d.get("connection").unwrap_or(&Value::Null);
    let iana = str_field(tz, "id", "UTC");
    let asn = conn
        .get("asn")
        .and_then(|x| x.as_u64())
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();

    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country: str_field(d, "country", "Unknown"),
        country_code: str_field(d, "country_code", "US").to_ascii_uppercase(),
        region: str_field(d, "region", ""),
        city: str_field(d, "city", "Unknown"),
        latitude: num_field(d, "latitude"),
        longitude: num_field(d, "longitude"),
        windows_timezone: iana_to_windows_timezone(&iana).map(String::from),
        iana_timezone: iana,
        utc_offset: str_field(tz, "utc", "+00:00"),
        isp: str_field(conn, "isp", "Unknown"),
        org: str_field(conn, "org", ""),
        asn,
        provider: "ipwho.is".into(),
        fetched_at: utc_iso_now(),
    })
}

fn parse_realix(d: &Value) -> Option<GeoLocationInfo> {
    if d.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return None;
    }
    let result = d.get("result")?;
    let ip = result.get("ip")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let geo = result.get("geo").unwrap_or(&Value::Null);
    let asn_obj = result.get("asn").unwrap_or(&Value::Null);
    let iana = str_field(geo, "timezone", "UTC");
    let asn = asn_obj
        .get("number")
        .and_then(|x| x.as_u64())
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();
    let org = str_field(asn_obj, "organization", "Unknown");

    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country: str_field(geo, "country", "Unknown"),
        country_code: str_field(geo, "country_code", "US").to_ascii_uppercase(),
        region: str_field(geo, "region", ""),
        city: str_field(geo, "city", "Unknown"),
        latitude: num_field(geo, "latitude"),
        longitude: num_field(geo, "longitude"),
        windows_timezone: iana_to_windows_timezone(&iana).map(String::from),
        iana_timezone: iana,
        utc_offset: String::new(),
        isp: org.clone(),
        org,
        asn,
        provider: "ip.realix.pro".into(),
        fetched_at: utc_iso_now(),
    })
}

fn parse_ipapi(d: &Value) -> Option<GeoLocationInfo> {
    if d.get("error").and_then(|x| x.as_bool()) == Some(true) {
        return None;
    }
    let ip = d.get("ip")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let iana = str_field(d, "timezone", "UTC");
    let org = str_field(d, "org", "Unknown");
    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country: str_field(d, "country_name", "Unknown"),
        country_code: str_field(d, "country_code", "US").to_ascii_uppercase(),
        region: str_field(d, "region", ""),
        city: str_field(d, "city", "Unknown"),
        latitude: num_field(d, "latitude"),
        longitude: num_field(d, "longitude"),
        windows_timezone: iana_to_windows_timezone(&iana).map(String::from),
        iana_timezone: iana,
        utc_offset: str_field(d, "utc_offset", "+0000"),
        isp: org.clone(),
        org,
        asn: str_field(d, "asn", ""),
        provider: "ipapi.co".into(),
        fetched_at: utc_iso_now(),
    })
}

fn parse_ip_api_com(d: &Value) -> Option<GeoLocationInfo> {
    if d.get("status").and_then(|x| x.as_str()) != Some("success") {
        return None;
    }
    let ip = d.get("query")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let iana = str_field(d, "timezone", "UTC");
    let offset_sec = d.get("offset").and_then(|x| x.as_i64()).unwrap_or(0);
    let sign = if offset_sec >= 0 { '+' } else { '-' };
    let abs = offset_sec.unsigned_abs();
    let utc_offset = format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60);

    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country: str_field(d, "country", "Unknown"),
        country_code: str_field(d, "countryCode", "US").to_ascii_uppercase(),
        region: str_field(d, "regionName", ""),
        city: str_field(d, "city", "Unknown"),
        latitude: num_field(d, "lat"),
        longitude: num_field(d, "lon"),
        windows_timezone: iana_to_windows_timezone(&iana).map(String::from),
        iana_timezone: iana,
        utc_offset,
        isp: str_field(d, "isp", "Unknown"),
        org: str_field(d, "org", ""),
        asn: str_field(d, "as", ""),
        provider: "ip-api.com".into(),
        fetched_at: utc_iso_now(),
    })
}

fn parse_freeipapi(d: &Value) -> Option<GeoLocationInfo> {
    let ip = d.get("ipAddress")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let iana = d
        .get("timeZones")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.as_str())
        .unwrap_or("UTC")
        .to_string();
    let org = str_field(d, "asnOrganization", "Unknown");
    let asn = d
        .get("asn")
        .and_then(|x| {
            x.as_str()
                .map(|s| format!("AS{s}"))
                .or_else(|| x.as_u64().map(|n| format!("AS{n}")))
        })
        .unwrap_or_default();

    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country: str_field(d, "countryName", "Unknown"),
        country_code: str_field(d, "countryCode", "US").to_ascii_uppercase(),
        region: str_field(d, "regionName", ""),
        city: str_field(d, "cityName", "Unknown"),
        latitude: num_field(d, "latitude"),
        longitude: num_field(d, "longitude"),
        windows_timezone: iana_to_windows_timezone(&iana).map(String::from),
        iana_timezone: iana,
        utc_offset: String::new(),
        isp: org.clone(),
        org,
        asn,
        provider: "freeipapi.com".into(),
        fetched_at: utc_iso_now(),
    })
}

fn parse_cloudflare_meta(d: &Value) -> Option<GeoLocationInfo> {
    let ip = d.get("clientIp")?.as_str()?.trim().to_string();
    if ip.is_empty() {
        return None;
    }
    let cc = str_field(d, "country", "US").to_ascii_uppercase();
    let city = str_field(d, "city", "Unknown");
    let region = str_field(d, "region", "");
    let org = str_field(d, "asOrganization", "Unknown");
    let asn = d
        .get("asn")
        .and_then(|x| x.as_u64())
        .map(|n| format!("AS{n}"))
        .unwrap_or_default();
    let preset_match = super::presets::location_presets()
        .into_iter()
        .find(|p| p.country_code.eq_ignore_ascii_case(&cc));
    let (country, iana, win_tz) = match preset_match {
        Some(p) => (p.country, p.iana_timezone, Some(p.windows_timezone)),
        None => (cc.clone(), "UTC".to_string(), iana_to_windows_timezone("UTC").map(String::from)),
    };
    Some(GeoLocationInfo {
        ip,
        ipv6: None,
        country,
        country_code: cc,
        region,
        city,
        latitude: num_field(d, "latitude"),
        longitude: num_field(d, "longitude"),
        windows_timezone: win_tz,
        iana_timezone: iana,
        utc_offset: String::new(),
        isp: org.clone(),
        org,
        asn,
        provider: "speed.cloudflare.com".into(),
        fetched_at: utc_iso_now(),
    })
}

/// Fast, zero-rate-limit proxy tunnel liveness probe (`generate_204`) routed directly
/// through `outbound`. Used by GeoShield's Kill Switch so third-party GeoIP API rate-limits
/// NEVER falsely cut off a healthy VPN connection.
pub async fn probe_proxy_alive(outbound: Option<Arc<dyn Outbound>>) -> bool {
    let urls = [
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "http://connectivitycheck.gstatic.com/generate_204",
    ];
    let futs = urls.into_iter().map(|url| {
        let ob = outbound.clone();
        Box::pin(async move {
            let target = Target::parse(url, &[("https", true), ("http", false)]).map_err(|_| ())?;
            let fut = async move {
                let mut stream: BoxStream = match ob {
                    Some(o) => {
                        let addr = TargetAddr::from_host_port(&target.host, target.port);
                        o.connect_tcp(&addr).await.ok()?
                    }
                    None => {
                        let tcp = TcpStream::connect((target.host.as_str(), target.port))
                            .await
                            .ok()?;
                        Box::new(tcp)
                    }
                };
                if target.tls {
                    stream = wrap_tls(stream, &target.host).await.ok()?;
                }
                let path = if target.path.is_empty() { "/" } else { target.path.as_str() };
                let req = format!(
                    "HEAD {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    target.host
                );
                stream.write_all(req.as_bytes()).await.ok()?;
                stream.flush().await.ok()?;
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await.ok()?;
                if n > 0 && buf[..n].starts_with(b"HTTP/") {
                    Some(())
                } else {
                    None
                }
            };
            tokio::time::timeout(Duration::from_millis(4500), fut)
                .await
                .ok()
                .flatten()
                .ok_or(())
        })
    });
    futures_util::future::select_ok(futs).await.is_ok()
}

type GeoParser = fn(&Value) -> Option<GeoLocationInfo>;

async fn race_geoip_batch(
    outbound: Option<Arc<dyn Outbound>>,
    providers: &[(&'static str, GeoParser)],
    timeout_ms: u64,
) -> Option<GeoLocationInfo> {
    let futs = providers.iter().map(|&(url, parser)| {
        let ob = outbound.clone();
        Box::pin(async move {
            let raw = http_get_json(ob, url, timeout_ms).await.ok_or(())?;
            parser(&raw).ok_or(())
        })
    });
    futures_util::future::select_ok(futs)
        .await
        .ok()
        .map(|(info, _)| info)
}

/// Fetch the current exit GeoIP metadata either through `outbound` (active proxy)
/// or directly over the host network when `outbound` is `None`.
pub async fn fetch_exit_geoip(outbound: Option<Arc<dyn Outbound>>) -> Option<GeoLocationInfo> {
    let ipv6_handle = tokio::spawn(detect_public_ipv6(outbound.clone()));

    let primary: &[(&'static str, GeoParser)] = &[
        ("https://ipwho.is/", parse_ipwho),
        ("https://ip.realix.pro/api/ip", parse_realix),
        ("https://speed.cloudflare.com/meta", parse_cloudflare_meta),
    ];
    let fallback: &[(&'static str, GeoParser)] = &[
        ("https://ipapi.co/json/", parse_ipapi),
        (
            "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,offset,isp,org,as,query",
            parse_ip_api_com,
        ),
        ("https://freeipapi.com/api/json", parse_freeipapi),
    ];

    let info_opt = match race_geoip_batch(outbound.clone(), primary, 5000).await {
        Some(info) => Some(info),
        None => race_geoip_batch(outbound, fallback, 5500).await,
    };

    if let Some(mut info) = info_opt {
        info.ipv6 = tokio::time::timeout(Duration::from_millis(800), ipv6_handle)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        return Some(info);
    }

    ipv6_handle.abort();
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_geoip_providers_and_sanitizes_nan() {
        let ipwho_ok = json!({
            "success": true,
            "ip": "198.51.100.1",
            "country": "Germany",
            "country_code": "de",
            "region": "Hesse",
            "city": "Frankfurt",
            "latitude": "NaN",
            "longitude": "8.6821",
            "timezone": { "id": "Europe/Berlin", "utc": "+01:00" },
            "connection": { "asn": 64496, "isp": "Example ISP", "org": "Example Org" }
        });
        let info = parse_ipwho(&ipwho_ok).unwrap();
        assert_eq!(info.ip, "198.51.100.1");
        assert_eq!(info.country_code, "DE");
        assert_eq!(info.latitude, 0.0);
        assert_eq!(info.windows_timezone.as_deref(), Some("W. Europe Standard Time"));

        assert!(parse_ipwho(&json!({"success": false})).is_none());
        assert!(parse_realix(&json!({"ok": false})).is_none());
        assert!(parse_ipapi(&json!({"error": true})).is_none());
        assert!(parse_ip_api_com(&json!({"status": "fail"})).is_none());
    }
}
