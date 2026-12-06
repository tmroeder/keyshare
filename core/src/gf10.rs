//! Arithmetic in GF(2^10) = GF(2)[x] / (x^10 + x^3 + 1), the field of the
//! code within each printed line (a symbol is two base32 characters).
//!
//! Elements are `u16` values below 1024. Addition is XOR. Multiplication and
//! inversion do no secret-dependent branches or memory lookups.

/// The field's size.
pub const SIZE: u16 = 1024;

/// Multiplies `a` and `b` (both below 1024) in constant time.
pub fn mul(a: u16, b: u16) -> u16 {
    let mut a = a & 1023;
    let mut b = b & 1023;
    let mut p: u16 = 0;
    let mut i = 0;
    while i < 10 {
        // 0u16.wrapping_sub(b & 1) is all ones if the low bit of b is set.
        p ^= (0u16.wrapping_sub(b & 1)) & a;
        let hi = (a >> 9) & 1;
        // x^10 = x^3 + 1.
        a = ((a << 1) & 1023) ^ (0u16.wrapping_sub(hi) & 9);
        b >>= 1;
        i += 1;
    }
    p
}

/// Multiplicative inverse, computed as `a^1022` in constant time.
/// `inv(0) = 0`.
pub fn inv(a: u16) -> u16 {
    let mut sq = mul(a, a); // a^2
    let mut r = sq;
    let mut i = 0;
    while i < 8 {
        sq = mul(sq, sq); // a^4, a^8, ..., a^512
        r = mul(r, sq); // a^6, a^14, ..., a^1022
        i += 1;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Carry-less multiplication reduced by the field polynomial, bit by bit.
    fn reference(a: u16, b: u16) -> u16 {
        let mut p: u32 = 0;
        for i in 0..10 {
            if b >> i & 1 == 1 {
                p ^= (a as u32) << i;
            }
        }
        for i in (10..19).rev() {
            if p >> i & 1 == 1 {
                p ^= 0x409 << (i - 10);
            }
        }
        p as u16
    }

    #[test]
    fn mul_matches_reference_exhaustively() {
        for a in 0..SIZE {
            for b in 0..SIZE {
                assert_eq!(mul(a, b), reference(a, b), "{a} * {b}");
            }
        }
    }

    #[test]
    fn inverse_exhaustive() {
        assert_eq!(inv(0), 0);
        for a in 1..SIZE {
            assert_eq!(mul(a, inv(a)), 1, "a = {a}");
        }
    }

    #[test]
    fn x_generates_the_nonzero_elements() {
        // x^10 + x^3 + 1 is primitive: the powers of x reach all 1023
        // nonzero elements.
        let mut seen = [false; 1024];
        let mut v = 1u16;
        for _ in 0..1023 {
            assert!(!seen[v as usize]);
            seen[v as usize] = true;
            v = mul(v, 2);
        }
        assert_eq!(v, 1);
    }
}
