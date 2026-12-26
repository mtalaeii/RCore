//! 100% pure-Rust sing-box Rule-Set engine:
//! - Binary `.srs` parser (magic `"SRS"`, version 1..=3, pure-Rust zlib via `flate2`/`miniz_oxide`,
//!   succinct domain trie matcher, sorted IPv4/IPv6 range sets, logical rules).
//! - JSON `"format": "source"` parser.
//! - Pure-Rust HTTPS/HTTP remote rule-set downloader (supports `detour` via any `Outbound`,
//!   chunked transfer encoding, redirects, and on-disk caching).

use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

use crate::common::TargetAddr;
use crate::outbound::Outbound;
use crate::router::Cidr;
use crate::transport::tls::wrap_tls;
use crate::{log_debug, log_info, log_warn};

const SRS_MAGIC: &[u8; 3] = b"SRS";
const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum RuleSetConfig {
    Remote {
        tag: String,
        #[serde(default = "default_binary")]
        format: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        download_detour: Option<String>,
    },
    Local {
        tag: String,
        #[serde(default = "default_binary")]
        format: String,
        path: String,
    },
}

fn default_binary() -> String {
    "binary".into()
}

impl RuleSetConfig {
    pub fn tag(&self) -> &str {
        match self {
            Self::Remote { tag, .. } | Self::Local { tag, .. } => tag,
        }
    }
}

/// Compact succinct domain trie matching `SagerNet/sing/common/domain/matcher.go`
/// byte-for-byte in pure Rust.
#[derive(Debug, Clone)]
pub struct SuccinctDomainMatcher {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// Prefix sum of 1-bits before word `i` (`ranks.len() == label_bitmap.len() + 1`).
    ranks: Vec<usize>,
}

impl SuccinctDomainMatcher {
    fn from_raw(mut leaves: Vec<u64>, label_bitmap: Vec<u64>, labels: Vec<u8>) -> Result<Self> {
        let mut ranks = Vec::with_capacity(label_bitmap.len() + 1);
        let mut ones = 0usize;
        let mut last_one: Option<usize> = None;
        for (wi, &word) in label_bitmap.iter().enumerate() {
            ranks.push(ones);
            ones += word.count_ones() as usize;
            if word != 0 {
                last_one = Some((wi << 6) | (63 - word.leading_zeros() as usize));
            }
        }
        ranks.push(ones);
        let Some(last) = last_one else {
            bail!("empty succinct domain set");
        };
        let zeros = last + 1 - ones;
        if ones != zeros + 1 || labels.len() != zeros {
            bail!(
                "malformed succinct domain set (ones={ones}, zeros={zeros}, labels={})",
                labels.len()
            );
        }
        let needed_leaf_words = (ones + 63) >> 6;
        if leaves.len() < needed_leaf_words {
            leaves.resize(needed_leaf_words, 0);
        }
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
        })
    }

    #[inline]
    fn get_bit(bm: &[u64], i: usize) -> bool {
        let wi = i >> 6;
        wi < bm.len() && ((bm[wi] >> (i & 63)) & 1) != 0
    }

    #[inline]
    fn count_ones(&self, i: usize) -> usize {
        let wi = i >> 6;
        if wi >= self.label_bitmap.len() {
            return *self.ranks.last().unwrap_or(&0);
        }
        let bit = i & 63;
        let mask = if bit == 0 { 0 } else { (1u64 << bit) - 1 };
        self.ranks[wi] + (self.label_bitmap[wi] & mask).count_ones() as usize
    }

    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        i - self.count_ones(i)
    }

    /// Position of the `k`-th (0-indexed) 1-bit in `label_bitmap`.
    fn select_ith_one(&self, k: usize) -> usize {
        // Find largest word index `w` with `ranks[w] <= k`.
        let w = self.ranks.partition_point(|&r| r <= k).saturating_sub(1);
        let mut rem = k - self.ranks[w];
        let mut word = self.label_bitmap[w];
        loop {
            let tz = word.trailing_zeros() as usize;
            if rem == 0 {
                return (w << 6) | tz;
            }
            word &= word - 1;
            rem -= 1;
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.');
        if domain.is_empty() {
            return false;
        }
        let rev: Vec<u8> = domain.bytes().rev().map(|b| b.to_ascii_lowercase()).collect();
        let mut node_id = 0usize;
        let mut bm_idx = 0usize;

        for &ch in &rev {
            loop {
                if Self::get_bit(&self.label_bitmap, bm_idx) {
                    return false;
                }
                let next_label = self.labels[bm_idx - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node = self.count_zeros(bm_idx + 1);
                    if ch == b'.' && Self::get_bit(&self.leaves, next_node) {
                        return true;
                    }
                }
                if next_label == ch {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.count_zeros(bm_idx + 1);
            bm_idx = self.select_ith_one(node_id - 1) + 1;
        }

        if Self::get_bit(&self.leaves, node_id) {
            return true;
        }
        loop {
            if Self::get_bit(&self.label_bitmap, bm_idx) {
                return false;
            }
            let next_label = self.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            bm_idx += 1;
        }
    }
}

/// Sorted inclusive IPv4 & IPv6 range sets with O(log N) binary-search matching.
#[derive(Debug, Clone, Default)]
pub struct IpRangeSet {
    pub v4: Vec<(u32, u32)>,
    pub v6: Vec<(u128, u128)>,
}

impl IpRangeSet {
    pub fn sort(&mut self) {
        self.v4.sort_unstable_by_key(|&(from, _)| from);
        self.v4 = Self::merge_u32(&self.v4);
        self.v6.sort_unstable_by_key(|&(from, _)| from);
        self.v6 = Self::merge_u128(&self.v6);
    }

    fn merge_u32(sorted: &[(u32, u32)]) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
        for &(from, to) in sorted {
            if let Some(last) = out.last_mut() {
                if from <= last.1.saturating_add(1) {
                    if to > last.1 {
                        last.1 = to;
                    }
                    continue;
                }
            }
            out.push((from, to));
        }
        out
    }

    fn merge_u128(sorted: &[(u128, u128)]) -> Vec<(u128, u128)> {
        let mut out: Vec<(u128, u128)> = Vec::with_capacity(sorted.len());
        for &(from, to) in sorted {
            if let Some(last) = out.last_mut() {
                if from <= last.1.saturating_add(1) {
                    if to > last.1 {
                        last.1 = to;
                    }
                    continue;
                }
            }
            out.push((from, to));
        }
        out
    }

    pub fn push_cidr(&mut self, c: Cidr) {
        match c {
            Cidr::V4 { net, mask } => self.v4.push((net, net | !mask)),
            Cidr::V6 { net, mask } => self.v6.push((net, net | !mask)),
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                let idx = self.v4.partition_point(|&(from, _)| from <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                let x = u128::from(v6);
                let idx = self.v6.partition_point(|&(from, _)| from <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

#[derive(Debug, Clone)]
pub enum HeadlessRule {
    Default(DefaultHeadlessRule),
    Logical {
        and_mode: bool,
        rules: Vec<HeadlessRule>,
        invert: bool,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DefaultHeadlessRule {
    pub domain_matcher: Option<SuccinctDomainMatcher>,
    pub domains: Vec<String>,
    pub domain_suffixes: Vec<String>,
    pub domain_keywords: Vec<String>,
    pub ip_set: Option<IpRangeSet>,
    pub ports: Vec<u16>,
    pub invert: bool,
}

impl DefaultHeadlessRule {
    fn matches(&self, ip: Option<IpAddr>, domain: Option<&str>, port: u16) -> bool {
        let mut has_cond = false;
        let mut matched_all = true;

        if !self.ports.is_empty() {
            has_cond = true;
            if !self.ports.contains(&port) {
                matched_all = false;
            }
        }

        let has_domain_cond = self.domain_matcher.is_some()
            || !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty();
        if has_domain_cond {
            has_cond = true;
            let dom_ok = match domain {
                Some(d) => {
                    let dl = d.to_ascii_lowercase();
                    self.domain_matcher
                        .as_ref()
                        .map(|m| m.matches(&dl))
                        .unwrap_or(false)
                        || self.domains.iter().any(|x| *x == dl)
                        || self.domain_suffixes.iter().any(|suf| {
                            let s = suf.trim_start_matches('.');
                            dl == s || dl.ends_with(&format!(".{s}"))
                        })
                        || self.domain_keywords.iter().any(|kw| dl.contains(kw))
                }
                None => false,
            };
            if !dom_ok {
                matched_all = false;
            }
        }

        if let Some(ref ip_set) = self.ip_set {
            has_cond = true;
            let ip_ok = ip.map(|a| ip_set.matches(a)).unwrap_or(false);
            if !ip_ok {
                matched_all = false;
            }
        }

        let res = has_cond && matched_all;
        if self.invert { !res } else { res }
    }
}

impl HeadlessRule {
    pub fn matches(&self, ip: Option<IpAddr>, domain: Option<&str>, port: u16) -> bool {
        match self {
            Self::Default(r) => r.matches(ip, domain, port),
            Self::Logical {
                and_mode,
                rules,
                invert,
            } => {
                let res = if *and_mode {
                    !rules.is_empty() && rules.iter().all(|r| r.matches(ip, domain, port))
                } else {
                    rules.iter().any(|r| r.matches(ip, domain, port))
                };
                if *invert { !res } else { res }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub tag: String,
    pub rules: Vec<HeadlessRule>,
}

impl RuleSet {
    pub fn matches(&self, ip: Option<IpAddr>, domain: Option<&str>, port: u16) -> bool {
        self.rules.iter().any(|r| r.matches(ip, domain, port))
    }

    pub fn stats_summary(&self) -> String {
        let mut ip_ranges = 0usize;
        let mut domain_tries = 0usize;
        let mut keywords = 0usize;
        for r in &self.rules {
            if let HeadlessRule::Default(d) = r {
                if let Some(ref ips) = d.ip_set {
                    ip_ranges += ips.len();
                }
                if d.domain_matcher.is_some() {
                    domain_tries += 1;
                }
                keywords += d.domain_keywords.len() + d.domains.len() + d.domain_suffixes.len();
            }
        }
        format!(
            "{} rule(s) (ip_ranges={ip_ranges}, domain_tries={domain_tries}, domain_items={keywords})",
            self.rules.len()
        )
    }

    /// Parse a sing-box binary `.srs` buffer (version 1..=3).
    pub fn from_srs_bytes(tag: String, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 || &bytes[0..3] != SRS_MAGIC {
            bail!("not a valid sing-box .srs binary file (missing 'SRS' magic)");
        }
        let version = bytes[3];
        if version == 0 || version > 4 {
            bail!("unsupported sing-box .srs version {version}");
        }
        let mut dec = ZlibDecoder::new(&bytes[4..]);
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw)
            .context("decompressing .srs zlib stream")?;

        let mut cur = Cursor::new(raw.as_slice());
        let count = read_uvarint(&mut cur)? as usize;
        let mut rules = Vec::with_capacity(count);
        for i in 0..count {
            rules.push(read_rule(&mut cur, 0).with_context(|| format!("reading .srs rule[{i}]"))?);
        }
        Ok(Self { tag, rules })
    }

    /// Parse a sing-box JSON `"format": "source"` rule-set.
    pub fn from_source_json(tag: String, text: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(text).context("parsing source rule-set JSON")?;
        let arr = v
            .get("rules")
            .and_then(|r| r.as_array())
            .ok_or_else(|| anyhow!("source rule-set JSON missing 'rules' array"))?;
        let mut rules = Vec::new();
        for item in arr {
            let mut d = DefaultHeadlessRule::default();
            for s in str_or_vec(item.get("domain")) {
                d.domains.push(s.to_ascii_lowercase());
            }
            for s in str_or_vec(item.get("domain_suffix")) {
                d.domain_suffixes.push(s.to_ascii_lowercase());
            }
            for s in str_or_vec(item.get("domain_keyword")) {
                d.domain_keywords.push(s.to_ascii_lowercase());
            }
            let cidrs = str_or_vec(item.get("ip_cidr"));
            if !cidrs.is_empty() {
                let mut set = IpRangeSet::default();
                for c in cidrs {
                    if let Ok(parsed) = Cidr::parse(&c) {
                        set.push_cidr(parsed);
                    }
                }
                set.sort();
                d.ip_set = Some(set);
            }
            d.invert = item.get("invert").and_then(|b| b.as_bool()).unwrap_or(false);
            rules.push(HeadlessRule::Default(d));
        }
        Ok(Self { tag, rules })
    }
}

fn str_or_vec(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

// --- Binary reader primitives matching `github.com/sagernet/sing/common/varbin` ---

fn read_u8(r: &mut Cursor<&[u8]>) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_u16_be(r: &mut Cursor<&[u8]>) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}

fn read_u64_be(r: &mut Cursor<&[u8]>) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

fn read_uvarint(r: &mut Cursor<&[u8]>) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = read_u8(r)?;
        if shift >= 64 {
            bail!("uvarint overflow in .srs");
        }
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn read_string(r: &mut Cursor<&[u8]>) -> Result<String> {
    let len = read_uvarint(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_string_slice(r: &mut Cursor<&[u8]>) -> Result<Vec<String>> {
    let count = read_uvarint(r)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_string(r)?);
    }
    Ok(out)
}

fn read_u16_slice(r: &mut Cursor<&[u8]>) -> Result<Vec<u16>> {
    let count = read_uvarint(r)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_u16_be(r)?);
    }
    Ok(out)
}

fn read_u64_slice(r: &mut Cursor<&[u8]>) -> Result<Vec<u64>> {
    let count = read_uvarint(r)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_u64_be(r)?);
    }
    Ok(out)
}

fn read_byte_slice(r: &mut Cursor<&[u8]>) -> Result<Vec<u8>> {
    let count = read_uvarint(r)? as usize;
    let mut out = vec![0u8; count];
    r.read_exact(&mut out)?;
    Ok(out)
}

fn read_succinct_set(r: &mut Cursor<&[u8]>) -> Result<SuccinctDomainMatcher> {
    let _ver = read_u8(r)?;
    let leaves = read_u64_slice(r)?;
    let label_bitmap = read_u64_slice(r)?;
    let labels = read_byte_slice(r)?;
    SuccinctDomainMatcher::from_raw(leaves, label_bitmap, labels)
}

fn read_ip_set(r: &mut Cursor<&[u8]>) -> Result<IpRangeSet> {
    let ver = read_u8(r)?;
    if ver != 1 {
        bail!("unsupported .srs IPSet version {ver}");
    }
    let count = read_u64_be(r)? as usize;
    let mut set = IpRangeSet::default();
    for _ in 0..count {
        let flen = read_uvarint(r)? as usize;
        let mut fbuf = [0u8; 16];
        if flen != 4 && flen != 16 {
            bail!("invalid IP length {flen} in .srs IPSet");
        }
        r.read_exact(&mut fbuf[..flen])?;

        let tlen = read_uvarint(r)? as usize;
        let mut tbuf = [0u8; 16];
        if tlen != flen {
            bail!("mismatched IP range lengths {flen} vs {tlen}");
        }
        r.read_exact(&mut tbuf[..tlen])?;

        if flen == 4 {
            let from = u32::from_be_bytes([fbuf[0], fbuf[1], fbuf[2], fbuf[3]]);
            let to = u32::from_be_bytes([tbuf[0], tbuf[1], tbuf[2], tbuf[3]]);
            set.v4.push((from, to));
        } else {
            set.v6.push((u128::from_be_bytes(fbuf), u128::from_be_bytes(tbuf)));
        }
    }
    set.sort();
    Ok(set)
}

fn skip_prefix(r: &mut Cursor<&[u8]>) -> Result<()> {
    let len = read_uvarint(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let _bits = read_u8(r)?;
    Ok(())
}

fn read_rule(r: &mut Cursor<&[u8]>, depth: usize) -> Result<HeadlessRule> {
    if depth > 64 {
        bail!("logical rule nested too deep in .srs");
    }
    let rule_type = read_u8(r)?;
    match rule_type {
        0 => {
            let mut d = DefaultHeadlessRule::default();
            loop {
                let item = read_u8(r)?;
                match item {
                    0 => {
                        let _ = read_u16_slice(r)?;
                    } // QueryType
                    1 => {
                        let _ = read_string_slice(r)?;
                    } // Network
                    2 => {
                        d.domain_matcher = Some(read_succinct_set(r)?);
                    }
                    3 => {
                        d.domain_keywords = read_string_slice(r)?
                            .into_iter()
                            .map(|s| s.to_ascii_lowercase())
                            .collect();
                    }
                    4 => {
                        let _ = read_string_slice(r)?;
                    } // DomainRegex
                    5 => {
                        let _ = read_ip_set(r)?;
                    } // SourceIPCIDR
                    6 => {
                        d.ip_set = Some(read_ip_set(r)?);
                    }
                    7 => {
                        let _ = read_u16_slice(r)?;
                    } // SourcePort
                    8 | 10..=15 | 17 | 23 => {
                        let _ = read_string_slice(r)?;
                    }
                    9 => {
                        d.ports = read_u16_slice(r)?;
                    }
                    16 => {
                        let _ = read_succinct_set(r)?;
                    } // AdGuardDomain
                    18 => {
                        let _ = read_byte_slice(r)?;
                    } // NetworkType
                    19 | 20 => {} // NetworkIsExpensive / Constrained
                    21 => {
                        let n = read_uvarint(r)? as usize;
                        for _ in 0..n {
                            let _key = read_u8(r)?;
                            let pc = read_uvarint(r)? as usize;
                            for _ in 0..pc {
                                skip_prefix(r)?;
                            }
                        }
                    }
                    22 => {
                        let pc = read_uvarint(r)? as usize;
                        for _ in 0..pc {
                            skip_prefix(r)?;
                        }
                    }
                    0xFF => {
                        d.invert = read_u8(r)? != 0;
                        return Ok(HeadlessRule::Default(d));
                    }
                    other => bail!("unknown .srs rule item type {other}"),
                }
            }
        }
        1 => {
            let mode = read_u8(r)?;
            let count = read_uvarint(r)? as usize;
            let mut sub = Vec::with_capacity(count);
            for _ in 0..count {
                sub.push(read_rule(r, depth + 1)?);
            }
            let invert = read_u8(r)? != 0;
            Ok(HeadlessRule::Logical {
                and_mode: mode == 0,
                rules: sub,
                invert,
            })
        }
        other => bail!("unknown .srs rule type {other}"),
    }
}

// --- Pure-Rust HTTP(S) rule-set downloader + cache ---

fn cache_path_for(tag: &str, format: &str) -> PathBuf {
    let ext = if format == "source" { "json" } else { "srs" };
    let safe: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    std::env::temp_dir()
        .join("rcore-rulesets")
        .join(format!("{safe}.{ext}"))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let Ok(sz) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if sz == 0 || data.len() < sz {
            break;
        }
        out.extend_from_slice(&data[..sz]);
        data = if data.len() >= sz + 2 { &data[sz + 2..] } else { &[] };
    }
    out
}

pub(crate) async fn http_get_via_outbound(url_str: &str, outbound: &Arc<dyn Outbound>) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut current = url_str.to_string();
    for _redirect in 0..4 {
        let u = url::Url::parse(&current).with_context(|| format!("invalid rule_set URL '{current}'"))?;
        let tls = match u.scheme() {
            "https" => true,
            "http" => false,
            other => bail!("unsupported rule_set URL scheme '{other}'"),
        };
        let host = u
            .host_str()
            .ok_or_else(|| anyhow!("rule_set URL missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port_or_known_default().unwrap_or(if tls { 443 } else { 80 });
        let mut path = u.path().to_string();
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }

        let target = TargetAddr::from_host_port(&host, port);
        let mut s = tokio::time::timeout(Duration::from_secs(15), outbound.connect_tcp(&target))
            .await
            .context("rule_set connect timeout")??;
        if tls {
            s = tokio::time::timeout(Duration::from_secs(15), wrap_tls(s, &host, &[], false))
                .await
                .context("rule_set TLS timeout")??;
        }

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rcore/0.3\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut resp))
            .await
            .context("rule_set download timeout")??;

        let hdr_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response downloading {current}"))?;
        let head = String::from_utf8_lossy(&resp[..hdr_end]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
            }) {
                current = u.join(loc)?.to_string();
                continue;
            }
        }
        if status != 200 {
            bail!("HTTP {status} downloading rule_set {current}");
        }

        let is_chunked = head.lines().any(|l| {
            l.to_ascii_lowercase().contains("transfer-encoding:")
                && l.to_ascii_lowercase().contains("chunked")
        });
        let raw_body = &resp[hdr_end + 4..];
        return Ok(if is_chunked {
            decode_chunked(raw_body)
        } else {
            raw_body.to_vec()
        });
    }
    bail!("too many redirects downloading {url_str}")
}

/// Load a rule-set (local file or remote URL with on-disk cache).
pub async fn load_rule_set(
    cfg: &RuleSetConfig,
    detour: &Arc<dyn Outbound>,
) -> Result<RuleSet> {
    match cfg {
        RuleSetConfig::Local { tag, format, path } => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("reading local rule_set '{tag}' from {path}"))?;
            parse_rule_set(tag, format, &bytes)
        }
        RuleSetConfig::Remote { tag, format, url, .. } => {
            let cache = cache_path_for(tag, format);
            let bytes = match http_get_via_outbound(url, detour).await {
                Ok(b) => {
                    if let Some(parent) = cache.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&cache, &b);
                    log_debug!("ruleset", "downloaded '{tag}' ({} bytes) from {url}", b.len());
                    b
                }
                Err(e) => {
                    if Path::new(&cache).exists() {
                        log_warn!(
                            "ruleset",
                            "failed to download '{tag}' from {url} ({e:#}); using cached {}",
                            cache.display()
                        );
                        std::fs::read(&cache)?
                    } else {
                        return Err(e.context(format!("downloading remote rule_set '{tag}' ({url})")));
                    }
                }
            };
            let rs = parse_rule_set(tag, format, &bytes)?;
            log_info!("ruleset", "loaded '{tag}': {}", rs.stats_summary());
            Ok(rs)
        }
    }
}

fn parse_rule_set(tag: &str, format: &str, bytes: &[u8]) -> Result<RuleSet> {
    match format.to_ascii_lowercase().as_str() {
        "" | "binary" => RuleSet::from_srs_bytes(tag.to_string(), bytes),
        "source" => {
            let text = std::str::from_utf8(bytes).context("source rule_set is not UTF-8")?;
            RuleSet::from_source_json(tag.to_string(), text)
        }
        other => bail!("unsupported rule_set format '{other}' (expected 'binary' or 'source')"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    use std::net::Ipv4Addr;

    #[test]
    fn parses_synthetic_binary_srs_ipset_and_keywords() {
        // Build a valid sing-box `.srs` v1 binary with 1 default rule containing:
        // - item 6 (IPSet v1): 198.51.100.0..=198.51.100.255
        // - item 3 (domain_keyword): ["local-cdn"]
        // - item 0xFF (final): invert = 0
        let mut raw = Vec::new();
        raw.push(1); // uvarint rule count = 1
        raw.push(0); // rule_type = default

        // Item 6: IPSet
        raw.push(6);
        raw.push(1); // IPSet version = 1
        raw.extend_from_slice(&1u64.to_be_bytes()); // 1 range
        raw.push(4);
        raw.extend_from_slice(&[198, 51, 100, 0]);
        raw.push(4);
        raw.extend_from_slice(&[198, 51, 100, 255]);

        // Item 3: domain_keyword
        raw.push(3);
        raw.push(1); // 1 keyword
        raw.push(9); // len("local-cdn")
        raw.extend_from_slice(b"local-cdn");

        // Finalize default rule
        raw.push(0xFF);
        raw.push(0); // invert = false

        let mut srs = Vec::from(*SRS_MAGIC);
        srs.push(1); // version 1
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).unwrap();
        srs.extend_from_slice(&enc.finish().unwrap());

        let rs = RuleSet::from_srs_bytes("synthetic".into(), &srs).unwrap();
        // Default rule requires BOTH IP and domain_keyword when both are set in one rule:
        assert!(rs.matches(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
            Some("edge.local-cdn.example"),
            443
        ));
        assert!(!rs.matches(
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            Some("edge.local-cdn.example"),
            443
        ));
        assert!(!rs.matches(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
            Some("other.example.com"),
            443
        ));
    }

    #[test]
    fn parses_source_json_ruleset_and_merges_overlapping_cidrs() {
        let src = r#"{
            "version": 1,
            "rules": [
                {
                    "ip_cidr": ["198.51.100.0/24", "198.51.100.128/26"]
                },
                {
                    "domain_suffix": ["example.org"],
                    "domain": ["direct.example.com"]
                }
            ]
        }"#;
        let rs = RuleSet::from_source_json("source-test".into(), src).unwrap();
        assert!(rs.matches(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200))), None, 443));
        assert!(!rs.matches(Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))), None, 443));
        assert!(rs.matches(None, Some("sub.example.org"), 443));
        assert!(rs.matches(None, Some("direct.example.com"), 443));
        assert!(!rs.matches(None, Some("other.example.net"), 443));
    }
}
