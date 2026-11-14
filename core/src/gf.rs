//! Arithmetic in GF(2^8) = GF(2)[x] / (x^8 + x^4 + x^3 + x^2 + 1).
//!
//! This is the Reed–Solomon field (polynomial 0x11d) that the Go keyshare
//! uses, so Go shares reassemble here. Addition is XOR. Multiplication and
//! inversion do no secret-dependent branches or memory lookups.

/// Multiplies `a` and `b` in constant time.
pub fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut p: u8 = 0;
    let mut i = 0;
    while i < 8 {
        // (b & 1).wrapping_neg() is 0xff if the low bit of b is set, else 0.
        p ^= (0u8.wrapping_sub(b & 1)) & a;
        let hi = a >> 7;
        a = (a << 1) ^ (0u8.wrapping_sub(hi) & 0x1d);
        b >>= 1;
        i += 1;
    }
    p
}

/// Multiplicative inverse, computed as `a^254` in constant time. `inv(0) = 0`.
pub fn inv(a: u8) -> u8 {
    let mut sq = mul(a, a); // a^2
    let mut r = sq;
    let mut i = 0;
    while i < 6 {
        sq = mul(sq, sq); // a^4, a^8, ..., a^128
        r = mul(r, sq); // a^6, a^14, ..., a^254
        i += 1;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Table-based reference built from the generator 2, as in
    /// rsc.io/qr/gf256 (which the Go code used originally).
    fn reference_tables() -> ([u8; 256], [u8; 256]) {
        let mut exp = [0u8; 256];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255 {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        (exp, log)
    }

    #[test]
    fn mul_matches_reference_exhaustively() {
        let (exp, log) = reference_tables();
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let want = if a == 0 || b == 0 {
                    0
                } else {
                    exp[(log[a as usize] as usize + log[b as usize] as usize) % 255]
                };
                assert_eq!(mul(a, b), want, "{a} * {b}");
            }
        }
    }

    #[test]
    fn inverse_exhaustive() {
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
    }

    #[test]
    fn field_axioms_exhaustive() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let ab = mul(a, b);
                assert_eq!(ab, mul(b, a));
                assert!(a == 0 || b == 0 || ab != 0, "zero divisor");
                for c in (0..=255u8).step_by(7) {
                    assert_eq!(mul(ab, c), mul(a, mul(b, c)));
                    assert_eq!(mul(a, b ^ c), ab ^ mul(a, c));
                }
            }
        }
    }
}
