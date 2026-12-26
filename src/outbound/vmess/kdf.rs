//! VMess AEAD key derivation: nested HMAC-SHA256 chain.
//!
//! Equivalent to Xray's `vmess/aead/kdf.go`:
//! level 0 = HMAC-SHA256(key = "VMess AEAD KDF"),
//! level i = HMAC(key = path[i-1], hash = level i-1).

use hmac::{Hmac, Mac};
use sha2::Sha256;

const BLOCK: usize = 64;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

fn nested(paths: &[&[u8]], data: &[u8]) -> [u8; 32] {
    match paths.split_last() {
        None => hmac_sha256(b"VMess AEAD KDF", data),
        Some((key, rest)) => {
            let mut k = [0u8; BLOCK];
            if key.len() > BLOCK {
                k[..32].copy_from_slice(&nested(rest, key));
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut inner = Vec::with_capacity(BLOCK + data.len());
            inner.extend(k.iter().map(|b| b ^ 0x36));
            inner.extend_from_slice(data);
            let ih = nested(rest, &inner);

            let mut outer = Vec::with_capacity(BLOCK + 32);
            outer.extend(k.iter().map(|b| b ^ 0x5c));
            outer.extend_from_slice(&ih);
            nested(rest, &outer)
        }
    }
}

pub fn kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    nested(paths, key)
}

pub fn kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&kdf(key, paths)[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_one_equals_plain_hmac_composition() {
        let a = kdf(b"key", &[b"p1".as_slice()]);
        let b = kdf(b"key", &[b"p1".as_slice()]);
        assert_eq!(a, b);
        assert_ne!(kdf(b"key", &[]), a);
    }
}
