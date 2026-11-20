//! The version-2 encrypted container.
//!
//! ```text
//! "KSC2" | id (5) | iv (16) | ciphertext | tag (64)
//! tag = HMAC-SHA512(mac_key, "keyshare v2: container\0" || everything before the tag)
//! ```
//!
//! Each file gets 32 bytes of fresh random key material; that material is what
//! gets shared. The AES-256 key and the HMAC key are both derived from all of it
//! (see `keyshare_core::container`), so a share corrupted anywhere fails the
//! MAC instead of decrypting to garbage. The id is random and lets the tool
//! match shares to their ciphertext; it is covered by the MAC.
//!
//! The format is implemented, and proved, in `keyshare_core::container`; this
//! module draws the randomness and supplies AES-256 and HMAC-SHA512.

use crate::crypto::RustCrypto;
use crate::error::{Error, Result, format_err};
use crate::rng::Random;
use keyshare_core::container as core;
use zeroize::Zeroizing;

pub use keyshare_core::container::{HEADER_LEN, ID_LEN, IV_LEN, KEY_MATERIAL_LEN, TAG_LEN};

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
    let sealed = core::seal(&RustCrypto, plaintext, &material, &id, &iv);
    Ok((sealed, material, id))
}

/// Returns the id of a container, if it looks like one.
pub fn id_of(container: &[u8]) -> Option<Id> {
    if core::looks_like_container(container) {
        container[4..4 + ID_LEN].try_into().ok()
    } else {
        None
    }
}

/// Authenticates and decrypts a container with the reassembled key material.
pub fn open(container: &[u8], material: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match core::open(&RustCrypto, container, material) {
        Ok(p) => Ok(Zeroizing::new(p)),
        Err(core::Error::NotAContainer) => format_err("not a keyshare version-2 container"),
        Err(core::Error::WrongKeyLength) => Err(Error::Invalid(format!(
            "the shares hold {} bytes of key material; version-2 files need {KEY_MATERIAL_LEN} (are these shares for a Go-version file?)",
            material.len()
        ))),
        Err(core::Error::Authentication) => Err(Error::Authentication),
    }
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
