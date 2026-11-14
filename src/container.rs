//! The version-2 encrypted container.
//!
//! ```text
//! "KSC2" | id (5) | iv (16) | ciphertext | tag (64)
//! tag = HMAC-SHA512(mac_key, "keyshare v2: container\0" || everything before the tag)
//! ```
//!
//! Each file gets 32 bytes of fresh random key material; that material is what
//! gets shared. The AES-256 key and the HMAC key are both derived from all of it
//! (see [`crate::crypto::derive_keys`]), so a share corrupted anywhere fails the
//! MAC instead of decrypting to garbage. The id is random and lets the tool
//! match shares to their ciphertext; it is covered by the MAC.

use crate::crypto::{IV_LEN, TAG_LEN, aes256_ctr, derive_keys, hmac_sha512, hmac_sha512_verify};
use crate::error::{Error, Result, format_err};
use crate::rng::Random;
use zeroize::Zeroizing;

/// Container magic.
pub const MAGIC: &[u8; 4] = b"KSC2";
/// Length of the file id.
pub const ID_LEN: usize = 5;
/// Length of the shared key material.
pub const KEY_MATERIAL_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + ID_LEN + IV_LEN;
const MAC_DOMAIN: &[u8] = b"keyshare v2: container\0";
const ENC_LABEL: &str = "keyshare v2: AES-256-CTR key";
const MAC_LABEL: &str = "keyshare v2: HMAC-SHA512 key";

/// A file id.
pub type Id = [u8; ID_LEN];

/// Encrypts `plaintext` under fresh key material. Returns the container, the
/// key material (to be shared) and the id.
pub fn seal(plaintext: &[u8], rng: &mut dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>, Id)> {
    let mut material = Zeroizing::new(vec![0u8; KEY_MATERIAL_LEN]);
    rng.fill(&mut material)?;
    let mut id = [0u8; ID_LEN];
    rng.fill(&mut id)?;
    let mut iv = [0u8; IV_LEN];
    rng.fill(&mut iv)?;

    let (aes_key, mac_key) = derive_keys(&material, ENC_LABEL, MAC_LABEL);
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&id);
    out.extend_from_slice(&iv);
    out.extend_from_slice(plaintext);
    aes256_ctr(&aes_key, &iv, &mut out[HEADER_LEN..]);
    let tag = hmac_sha512(&mac_key[..], &[MAC_DOMAIN, &out]);
    out.extend_from_slice(&tag);
    Ok((out, material, id))
}

/// Returns the id of a container, if it looks like one.
pub fn id_of(container: &[u8]) -> Option<Id> {
    if container.len() >= HEADER_LEN + TAG_LEN && container.starts_with(MAGIC) {
        container[MAGIC.len()..MAGIC.len() + ID_LEN].try_into().ok()
    } else {
        None
    }
}

/// Authenticates and decrypts a container with the reassembled key material.
pub fn open(container: &[u8], material: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if container.len() < HEADER_LEN + TAG_LEN || !container.starts_with(MAGIC) {
        return format_err("not a keyshare version-2 container");
    }
    if material.len() != KEY_MATERIAL_LEN {
        return Err(Error::Invalid(format!(
            "the shares hold {} bytes of key material; version-2 files need {KEY_MATERIAL_LEN} (are these shares for a Go-version file?)",
            material.len()
        )));
    }
    let (body, tag) = container.split_at(container.len() - TAG_LEN);
    let (aes_key, mac_key) = derive_keys(material, ENC_LABEL, MAC_LABEL);
    if !hmac_sha512_verify(&mac_key[..], &[MAC_DOMAIN, body], tag) {
        return Err(Error::Authentication);
    }
    let iv: [u8; IV_LEN] = body[MAGIC.len() + ID_LEN..HEADER_LEN]
        .try_into()
        .expect("length checked");
    let mut plaintext = Zeroizing::new(body[HEADER_LEN..].to_vec());
    aes256_ctr(&aes_key, &iv, &mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::OsRandom;

    #[test]
    fn round_trip_sizes() {
        for n in [0usize, 1, 15, 16, 17, 1000, 100_000] {
            let pt: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            let (c, m, id) = seal(&pt, &mut OsRandom).unwrap();
            assert_eq!(c.len(), n + HEADER_LEN + TAG_LEN);
            assert_eq!(id_of(&c), Some(id));
            assert_eq!(&*open(&c, &m).unwrap(), &pt);
        }
    }

    #[test]
    fn every_bit_flip_rejected() {
        let (c, m, _) = seal(b"pay alice $100", &mut OsRandom).unwrap();
        for i in 0..c.len() {
            for bit in 0..8 {
                let mut d = c.clone();
                d[i] ^= 1 << bit;
                assert!(open(&d, &m).is_err(), "byte {i} bit {bit}");
            }
        }
    }

    #[test]
    fn every_key_bit_matters() {
        let (c, m, _) = seal(b"data", &mut OsRandom).unwrap();
        for i in 0..m.len() {
            let mut k = m.to_vec();
            k[i] ^= 0x10;
            assert!(matches!(open(&c, &k), Err(Error::Authentication)));
        }
        assert!(open(&c, &m[..31]).is_err());
    }

    #[test]
    fn truncation_and_extension_rejected() {
        let (c, m, _) = seal(b"data", &mut OsRandom).unwrap();
        for n in 0..c.len() {
            assert!(open(&c[..n], &m).is_err());
        }
        let mut longer = c.clone();
        longer.push(0);
        assert!(open(&longer, &m).is_err());
    }

    #[test]
    fn ciphertext_is_fresh() {
        let (a, _, _) = seal(b"same", &mut OsRandom).unwrap();
        let (b, _, _) = seal(b"same", &mut OsRandom).unwrap();
        assert_ne!(a, b);
    }
}
