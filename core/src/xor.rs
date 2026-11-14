//! The arithmetic of XOR (n-of-n) sharing.
//!
//! The first n-1 shares are uniformly random and the last is the secret XOR
//! all of them, so all n XOR to the secret and any n-1 are independent of it.
//! XOR is addition (and subtraction) in GF(2^8).

use alloc::vec::Vec;

/// The last share: `secret XOR r_1 XOR ... XOR r_{n-1}`, where
/// `randoms[j * width .. (j + 1) * width]` is random share j and
/// `width == secret.len()`.
pub fn last_share(secret: &[u8], randoms: &[u8]) -> Vec<u8> {
    let width = secret.len();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < width {
        out.push(secret[i]);
        i += 1;
    }
    if width == 0 {
        return out;
    }
    let count = randoms.len() / width;
    let mut j = 0;
    while j < count {
        let mut i = 0;
        while i < width {
            out[i] ^= randoms[j * width + i];
            i += 1;
        }
        j += 1;
    }
    out
}

/// XORs the shares `shares[j * width .. (j + 1) * width]` together.
pub fn combine(shares: &[u8], width: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < width {
        out.push(0);
        i += 1;
    }
    if width == 0 {
        return out;
    }
    let count = shares.len() / width;
    let mut j = 0;
    while j < count {
        let mut i = 0;
        while i < width {
            out[i] ^= shares[j * width + i];
            i += 1;
        }
        j += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_shares_xor_to_the_secret() {
        let secret = [1u8, 2, 3];
        let randoms = [9u8, 9, 9, 200, 100, 50];
        let last = last_share(&secret, &randoms);
        let mut all = randoms.to_vec();
        all.extend(&last);
        assert_eq!(combine(&all, 3), secret.to_vec());
        assert_eq!(last_share(&secret, &[]), secret.to_vec());
        assert!(combine(&[], 0).is_empty());
    }
}
