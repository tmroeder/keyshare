//! Reading files written by the Go keyshare.
//!
//! The Go version stores the ciphertext as gob-encoded Go structs:
//!
//! ```go
//! type AuthCiphertext struct { Ciphertext []byte; Hmac []byte; Version uint32 }
//! type Ciphertext     struct { IV []byte; Enciphered []byte }
//! ```
//!
//! This module has a minimal gob decoder for exactly those two shapes. Gob
//! numbers fields in declaration order and Go always encodes them that way, so
//! the type-definition messages can be skipped. A wrong decoding can only
//! produce bytes that then fail the MAC.
//!
//! * Version 1 (the fixed Go code): keys derived from the 96 bytes of shared
//!   material; MAC over the inner gob bytes.
//! * Version 0 (the original Go code): the "MAC" was `Ciphertext ||
//!   HMAC(mac_key, "")` and doesn't cover the ciphertext. These files are only
//!   opened when the caller explicitly allows it.

use crate::crypto::{IV_LEN, TAG_LEN, aes256_ctr, derive_keys, hmac_sha512_verify};
use crate::error::{Error, Result, format_err};
use zeroize::Zeroizing;

/// Length of the key material the Go version shares.
pub const GO_KEY_MATERIAL_LEN: usize = 96;
const V1_MAC_DOMAIN: &[u8] = b"keyshare v1: HMAC-SHA512 over gob(Ciphertext) for AES-256-CTR\x00";
const V1_ENC_LABEL: &str = "keyshare v1: AES-256-CTR key";
const V1_MAC_LABEL: &str = "keyshare v1: HMAC-SHA512 key";

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self
            .b
            .split_first()
            .ok_or_else(|| Error::Format("truncated gob data".into()))?;
        self.b = rest;
        Ok(first)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.b.len() {
            return format_err("truncated gob data");
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }

    /// Gob unsigned integer: one byte if < 128, else a negated byte count
    /// followed by that many big-endian bytes.
    fn uint(&mut self) -> Result<u64> {
        let b = self.byte()?;
        if b < 0x80 {
            return Ok(b as u64);
        }
        let n = (b as i8).unsigned_abs() as usize;
        if n > 8 {
            return format_err("bad gob integer");
        }
        Ok(self
            .take(n)?
            .iter()
            .fold(0u64, |acc, &x| (acc << 8) | x as u64))
    }

    /// Gob signed integer: zig-zag style with the sign in the low bit.
    fn int(&mut self) -> Result<i64> {
        let u = self.uint()?;
        Ok(if u & 1 == 1 {
            !((u >> 1) as i64)
        } else {
            (u >> 1) as i64
        })
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n =
            usize::try_from(self.uint()?).map_err(|_| Error::Format("bad gob length".into()))?;
        self.take(n)
    }
}

#[derive(Clone, Copy)]
enum Field {
    Bytes,
    Uint,
}

enum Value<'a> {
    Bytes(&'a [u8]),
    Uint(u64),
}

/// Decodes one gob-encoded struct with the given field kinds, rejecting
/// trailing data. Missing fields (gob omits zero values) are `None`.
fn decode_struct<'a>(data: &'a [u8], fields: &[Field]) -> Result<Vec<Option<Value<'a>>>> {
    let mut r = Reader { b: data };
    loop {
        let len =
            usize::try_from(r.uint()?).map_err(|_| Error::Format("bad gob message".into()))?;
        let mut msg = Reader { b: r.take(len)? };
        let type_id = msg.int()?;
        if type_id < 0 {
            continue; // a type definition
        }
        let mut out: Vec<Option<Value<'a>>> = fields.iter().map(|_| None).collect();
        let mut field: i64 = -1;
        loop {
            let delta = msg.uint()?;
            if delta == 0 {
                break;
            }
            field += i64::try_from(delta).map_err(|_| Error::Format("bad gob field".into()))?;
            let idx = usize::try_from(field).map_err(|_| Error::Format("bad gob field".into()))?;
            let Some(&kind) = fields.get(idx) else {
                return format_err("unexpected gob field");
            };
            out[idx] = Some(match kind {
                Field::Bytes => Value::Bytes(msg.bytes()?),
                Field::Uint => Value::Uint(msg.uint()?),
            });
        }
        if !msg.b.is_empty() || !r.b.is_empty() {
            return format_err("trailing data after gob value");
        }
        return Ok(out);
    }
}

fn bytes_field<'a>(v: &Option<Value<'a>>) -> &'a [u8] {
    match v {
        Some(Value::Bytes(b)) => b,
        _ => &[],
    }
}

/// Returns true if `blob` looks like a Go keyshare ciphertext.
pub fn looks_like_go(blob: &[u8]) -> bool {
    decode_struct(blob, &[Field::Bytes, Field::Bytes, Field::Uint]).is_ok()
}

/// Authenticates and decrypts a Go keyshare ciphertext with the reassembled
/// 96 bytes of key material. Version-0 files are refused unless
/// `allow_legacy` is set.
pub fn open(blob: &[u8], material: &[u8], allow_legacy: bool) -> Result<Zeroizing<Vec<u8>>> {
    let ac = decode_struct(blob, &[Field::Bytes, Field::Bytes, Field::Uint])?;
    let inner = bytes_field(&ac[0]);
    let hmac = bytes_field(&ac[1]);
    let version = match ac[2] {
        Some(Value::Uint(v)) => v,
        _ => 0,
    };
    if material.len() != GO_KEY_MATERIAL_LEN {
        return Err(Error::Invalid(format!(
            "the shares hold {} bytes of key material; Go-version files need {GO_KEY_MATERIAL_LEN}",
            material.len()
        )));
    }
    let aes_key: Zeroizing<[u8; 32]> = match version {
        1 => {
            let (a, mac_key) = derive_keys(material, V1_ENC_LABEL, V1_MAC_LABEL);
            if !hmac_sha512_verify(&mac_key[..], &[V1_MAC_DOMAIN, inner], hmac) {
                return Err(Error::Authentication);
            }
            a
        }
        0 => {
            if !allow_legacy {
                return Err(Error::LegacyFormat);
            }
            // Old format: Hmac = Ciphertext || HMAC-SHA512(mac_key, "").
            // This only checks that the key's HMAC half is right.
            let ok_prefix = hmac.len() == inner.len() + TAG_LEN && &hmac[..inner.len()] == inner;
            if !ok_prefix || !hmac_sha512_verify(&material[32..], &[], &hmac[inner.len()..]) {
                return Err(Error::Authentication);
            }
            Zeroizing::new(material[..32].try_into().expect("96 bytes"))
        }
        v => return format_err(format!("unsupported Go ciphertext version {v}")),
    };
    let c = decode_struct(inner, &[Field::Bytes, Field::Bytes])?;
    let iv: [u8; IV_LEN] = bytes_field(&c[0])
        .try_into()
        .map_err(|_| Error::Format("bad IV length".into()))?;
    let mut plaintext = Zeroizing::new(bytes_field(&c[1]).to_vec());
    aes256_ctr(&aes_key, &iv, &mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gob_integers() {
        let mut r = Reader {
            b: &[0x05, 0xff, 0x81, 0xfe, 0x01, 0x00, 0x03],
        };
        assert_eq!(r.uint().unwrap(), 5);
        assert_eq!(r.uint().unwrap(), 0x81);
        assert_eq!(r.uint().unwrap(), 0x100);
        assert_eq!(r.int().unwrap(), -2);
        assert!(r.uint().is_err());
    }

    #[test]
    fn garbage_is_rejected_without_panicking() {
        for data in [
            &b""[..],
            b"\x00",
            b"\x05\x02",
            b"\xff",
            b"\x02\x02\x05",
            b"\x03\x02\x09\x01",
        ] {
            assert!(open(data, &[0u8; 96], true).is_err());
        }
    }
}
