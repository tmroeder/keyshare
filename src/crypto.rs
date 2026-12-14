//! AES-256-CTR, HMAC-SHA512 and key derivation.
//!
//! CTR mode is implemented here over the `aes` block cipher (it's a few lines,
//! and saves a dependency). It matches Go's `cipher.NewCTR`: the 16-byte IV is
//! the initial counter block, incremented as a 128-bit big-endian integer.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

/// AES-256 key length.
pub const AES_KEY_LEN: usize = 32;
/// HMAC-SHA512 tag length.
pub const TAG_LEN: usize = 64;
/// AES block / CTR IV length.
pub const IV_LEN: usize = 16;

/// Computes HMAC-SHA512 over the concatenation of `parts`.
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; TAG_LEN] {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Checks an HMAC-SHA512 tag in constant time.
pub fn hmac_sha512_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.verify_slice(tag).is_ok()
}

/// SHA-512 of the concatenation of `parts`.
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    use sha2::Digest;
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Derives an AES-256 key and an HMAC-SHA512 key from shared key material:
/// each is HMAC-SHA512(material, label), the AES key truncated to 32 bytes.
/// Every byte of the material affects both keys.
pub fn derive_keys(
    material: &[u8],
    enc_label: &str,
    mac_label: &str,
) -> (Zeroizing<[u8; AES_KEY_LEN]>, Zeroizing<[u8; TAG_LEN]>) {
    let mut full = hmac_sha512(material, &[enc_label.as_bytes()]);
    let mut aes_key = Zeroizing::new([0u8; AES_KEY_LEN]);
    aes_key.copy_from_slice(&full[..AES_KEY_LEN]);
    full.zeroize();
    let mac_key = Zeroizing::new(hmac_sha512(material, &[mac_label.as_bytes()]));
    (aes_key, mac_key)
}

/// Encrypts or decrypts `data` in place with AES-256-CTR.
/// The primitives of the core's container, from RustCrypto.
pub struct RustCrypto;

impl keyshare_core::container::Primitives for RustCrypto {
    fn aes256_block(&self, key: &[u8], block: &[u8]) -> Vec<u8> {
        let key: [u8; AES_KEY_LEN] = key.try_into().expect("a 32-byte AES key");
        let cipher = Aes256::new(&Array::from(key));
        let mut b: [u8; 16] = block.try_into().expect("a 16-byte block");
        let mut arr = Array::from(b);
        cipher.encrypt_block(&mut arr);
        let out = arr.to_vec();
        arr.zeroize();
        b.zeroize();
        out
    }

    fn hmac_sha512(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        hmac_sha512(key, &[msg]).to_vec()
    }
}

impl keyshare_core::text::Hash for RustCrypto {
    fn sha512(&self, msg: &[u8]) -> Vec<u8> {
        sha512(&[msg]).to_vec()
    }
}

pub fn aes256_ctr(key: &[u8; AES_KEY_LEN], iv: &[u8; IV_LEN], data: &mut [u8]) {
    let cipher = Aes256::new(&Array::from(*key));
    let mut counter = u128::from_be_bytes(*iv);
    for chunk in data.chunks_mut(IV_LEN) {
        let mut block = Array::from(counter.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
        block.zeroize();
        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// NIST SP 800-38A, F.5.5 CTR-AES256.Encrypt.
    #[test]
    fn ctr_nist_vector() {
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
        let mut data = hex(
            "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
             30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
        );
        aes256_ctr(&key, &iv, &mut data);
        assert_eq!(
            data,
            hex(
                "601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5
                 2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6"
            )
        );
    }

    /// The counter carries across all 128 bits, as in Go.
    #[test]
    fn core_keystream_is_ctr() {
        for iv in [[0u8; 16], [0xffu8; 16], [0x12u8; 16]] {
            let key = [9u8; 32];
            for n in [0usize, 1, 15, 16, 17, 100] {
                let mut want = vec![0u8; n];
                aes256_ctr(&key, &iv, &mut want);
                assert_eq!(
                    keyshare_core::container::keystream(&RustCrypto, &key, &iv, n),
                    want
                );
            }
        }
    }

    #[test]
    fn ctr_counter_wraps_like_go() {
        let key = [7u8; 32];
        let iv = [0xffu8; 16];
        let mut two = [0u8; 32];
        aes256_ctr(&key, &iv, &mut two);
        let mut second = [0u8; 16];
        aes256_ctr(&key, &[0u8; 16], &mut second);
        assert_eq!(&two[16..], &second);
    }

    /// RFC 4231, test case 2.
    #[test]
    fn hmac_rfc4231() {
        let tag = hmac_sha512(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            tag.to_vec(),
            hex(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
            )
        );
        assert!(hmac_sha512_verify(
            b"Jefe",
            &[b"what do ya want for nothing?"],
            &tag
        ));
        let mut bad = tag;
        bad[63] ^= 1;
        assert!(!hmac_sha512_verify(
            b"Jefe",
            &[b"what do ya want for nothing?"],
            &bad
        ));
        assert!(!hmac_sha512_verify(
            b"Jefe",
            &[b"what do ya want for nothing?"],
            &tag[..63]
        ));
    }

    #[test]
    fn derived_keys_depend_on_every_byte() {
        let m = [9u8; 32];
        let (a, k) = derive_keys(&m, "a", "b");
        for i in 0..m.len() {
            let mut m2 = m;
            m2[i] ^= 1;
            let (a2, k2) = derive_keys(&m2, "a", "b");
            assert_ne!(*a, *a2);
            assert_ne!(*k, *k2);
        }
    }
}
