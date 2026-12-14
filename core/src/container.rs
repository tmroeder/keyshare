//! The version-2 encrypted container, over two cryptographic primitives.
//!
//! ```text
//! "KSC2" | id (5) | iv (16) | ciphertext | tag (64)
//! ciphertext = plaintext XOR keystream(aes_key, iv)
//! tag = HMAC-SHA512(mac_key, "keyshare v2: container\0" || everything before the tag)
//! aes_key = first 32 bytes of HMAC-SHA512(material, "keyshare v2: AES-256-CTR key")
//! mac_key = HMAC-SHA512(material, "keyshare v2: HMAC-SHA512 key")
//! ```
//!
//! The keystream is AES-256 in counter mode: block `j` is AES-256 of the
//! 16-byte big-endian counter `iv + j` (mod 2^128).
//!
//! AES-256 on one block and HMAC-SHA512 are the [`Primitives`]; everything
//! else (key derivation, counter mode, the layout, the tag check) is here.

use alloc::vec::Vec;

/// Length of the file id.
pub const ID_LEN: usize = 5;
/// Length of the counter-mode IV.
pub const IV_LEN: usize = 16;
/// Length of the HMAC-SHA512 tag.
pub const TAG_LEN: usize = 64;
/// Length of the shared key material.
pub const KEY_MATERIAL_LEN: usize = 32;
/// Length of the AES-256 key.
pub const AES_KEY_LEN: usize = 32;
/// Magic, id and IV.
pub const HEADER_LEN: usize = 4 + ID_LEN + IV_LEN;

/// The two primitives the container is built on.
pub trait Primitives {
    /// AES-256 encryption of the 16-byte `block` under the 32-byte `key`.
    fn aes256_block(&self, key: &[u8], block: &[u8]) -> Vec<u8>;
    /// HMAC-SHA512 of `msg` under `key` (64 bytes).
    fn hmac_sha512(&self, key: &[u8], msg: &[u8]) -> Vec<u8>;
}

/// Why opening a container failed.
pub enum Error {
    /// Not a version-2 container (too short, or wrong magic).
    NotAContainer,
    /// The key material isn't 32 bytes.
    WrongKeyLength,
    /// The tag doesn't match: the container was modified or the key material
    /// is for a different file.
    Authentication,
}

/// `"KSC2"`.
pub fn magic() -> Vec<u8> {
    let mut m: Vec<u8> = Vec::new();
    m.push(0x4b);
    m.push(0x53);
    m.push(0x43);
    m.push(0x32);
    m
}

/// `bytes` as a vector.
fn from_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        v.push(bytes[i]);
        i += 1;
    }
    v
}

/// The label for the AES key: `"keyshare v2: AES-256-CTR key"`.
pub fn enc_label() -> Vec<u8> {
    from_bytes(b"keyshare v2: AES-256-CTR key")
}

/// The label for the MAC key: `"keyshare v2: HMAC-SHA512 key"`.
pub fn mac_label() -> Vec<u8> {
    from_bytes(b"keyshare v2: HMAC-SHA512 key")
}

/// The domain separator for the tag: `"keyshare v2: container\0"`.
pub fn mac_domain() -> Vec<u8> {
    from_bytes(b"keyshare v2: container\0")
}

/// `a` followed by `b`.
fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = from_bytes(a);
    let mut i = 0;
    while i < b.len() {
        v.push(b[i]);
        i += 1;
    }
    v
}

/// `bytes[start .. start + len]`.
fn sub(bytes: &[u8], start: usize, len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < len {
        v.push(bytes[start + i]);
        i += 1;
    }
    v
}

/// Overwrites `v` with zeros.
fn wipe(v: &mut [u8]) {
    let mut i = 0;
    while i < v.len() {
        v[i] = 0;
        i += 1;
    }
}

/// The AES key and the MAC key for the key material.
pub fn derive_keys<P: Primitives>(p: &P, material: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut full = p.hmac_sha512(material, &enc_label());
    let aes_key = sub(&full, 0, AES_KEY_LEN);
    wipe(&mut full);
    let mac_key = p.hmac_sha512(material, &mac_label());
    (aes_key, mac_key)
}

/// Adds 1 to the 16-byte big-endian counter, mod 2^128.
fn increment(counter: &mut [u8]) {
    let mut carry = true;
    let mut i = IV_LEN;
    while i > 0 {
        i -= 1;
        if carry {
            if counter[i] == 0xff {
                counter[i] = 0;
            } else {
                counter[i] += 1;
                carry = false;
            }
        }
    }
}

/// `n` bytes of AES-256 counter-mode keystream.
pub fn keystream<P: Primitives>(p: &P, key: &[u8], iv: &[u8], n: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut counter = sub(iv, 0, IV_LEN);
    while out.len() < n {
        let mut block = p.aes256_block(key, &counter);
        let mut i = 0;
        while i < IV_LEN && out.len() < n {
            out.push(block[i]);
            i += 1;
        }
        wipe(&mut block);
        increment(&mut counter);
    }
    out
}

/// `data XOR ks` (over the length of `data`).
pub fn xor(data: &[u8], ks: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < data.len() {
        out.push(data[i] ^ ks[i]);
        i += 1;
    }
    out
}

/// Whether `a` and `b` are equal, in time that depends only on their lengths.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Encrypts `plaintext` under the 32 bytes of key `material`, with the given
/// 5-byte file `id` and 16-byte `iv` (both random, from the caller).
pub fn seal<P: Primitives>(
    p: &P,
    plaintext: &[u8],
    material: &[u8],
    id: &[u8],
    iv: &[u8],
) -> Vec<u8> {
    let (mut aes_key, mut mac_key) = derive_keys(p, material);
    let mut ks = keystream(p, &aes_key, iv, plaintext.len());
    let ct = xor(plaintext, &ks);
    let header = concat(&concat(&magic(), id), iv);
    let body = concat(&header, &ct);
    let tag = p.hmac_sha512(&mac_key, &concat(&mac_domain(), &body));
    wipe(&mut ks);
    wipe(&mut aes_key);
    wipe(&mut mac_key);
    concat(&body, &tag)
}

/// Whether `sealed` starts with the magic and is long enough.
pub fn looks_like_container(sealed: &[u8]) -> bool {
    if sealed.len() < HEADER_LEN + TAG_LEN {
        return false;
    }
    let m = magic();
    let mut ok = true;
    let mut i = 0;
    while i < 4 {
        if sealed[i] != m[i] {
            ok = false;
        }
        i += 1;
    }
    ok
}

/// Authenticates and decrypts the container `sealed` with the reassembled key material.
pub fn open<P: Primitives>(p: &P, sealed: &[u8], material: &[u8]) -> Result<Vec<u8>, Error> {
    if !looks_like_container(sealed) {
        return Err(Error::NotAContainer);
    }
    if material.len() != KEY_MATERIAL_LEN {
        return Err(Error::WrongKeyLength);
    }
    let body_len = sealed.len() - TAG_LEN;
    let body = sub(sealed, 0, body_len);
    let tag = sub(sealed, body_len, TAG_LEN);
    let (mut aes_key, mut mac_key) = derive_keys(p, material);
    let want = p.hmac_sha512(&mac_key, &concat(&mac_domain(), &body));
    if !equal(&want, &tag) {
        wipe(&mut aes_key);
        wipe(&mut mac_key);
        return Err(Error::Authentication);
    }
    let iv = sub(sealed, 4 + ID_LEN, IV_LEN);
    let ct_len = body_len - HEADER_LEN;
    let ct = sub(sealed, HEADER_LEN, ct_len);
    let mut ks = keystream(p, &aes_key, &iv, ct_len);
    let plaintext = xor(&ct, &ks);
    wipe(&mut ks);
    wipe(&mut aes_key);
    wipe(&mut mac_key);
    Ok(plaintext)
}
