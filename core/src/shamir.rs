//! The arithmetic of byte-wise Shamir sharing.
//!
//! Byte `i` of the secret is shared with its own polynomial
//! `f_i(z) = secret[i] + c[i][0] z + c[i][1] z^2 + ... + c[i][m-1] z^m`
//! (degree at most `m = t - 1`), with the coefficients `c` uniformly random.
//! Share number `x` holds `f_i(x)` for every `i`.

use crate::gf::mul;
use crate::poly::{dot, lagrange_at};
use alloc::vec::Vec;

/// The share data for evaluation point `x`: byte `i` is `f_i(x)`, where the
/// coefficients of `f_i` above the constant term are
/// `coeffs[i*m .. (i+1)*m]`. Requires `coeffs.len() == secret.len() * m`.
pub fn share_at(secret: &[u8], coeffs: &[u8], m: usize, x: u8) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < secret.len() {
        // Horner: f_i(x) = s + x * (c_0 + x * (c_1 + ... + x * c_{m-1})).
        let mut acc: u8 = 0;
        let mut k = m;
        while k > 0 {
            k -= 1;
            acc = mul(acc, x) ^ coeffs[i * m + k];
        }
        out.push(mul(acc, x) ^ secret[i]);
        i += 1;
    }
    out
}

/// Recovers the secret from shares: `xs[j]` is share j's evaluation point and
/// `ys[j * width .. (j + 1) * width]` its data. Byte `i` of the result is the
/// value at 0 of the polynomial through `(xs[j], ys[j * width + i])`, so with
/// exactly `t` shares (distinct points) it is `secret[i]`.
pub fn recover(xs: &[u8], ys: &[u8], width: usize) -> Vec<u8> {
    recover_at(xs, ys, width, 0)
}

/// Like [`recover`], but evaluates at `x` instead of 0: with `t` shares at
/// distinct points, the result is the data of share number `x`.
pub fn recover_at(xs: &[u8], ys: &[u8], width: usize, x: u8) -> Vec<u8> {
    let l = lagrange_at(xs, x);
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < width {
        let mut col: Vec<u8> = Vec::new();
        let mut j = 0;
        while j < xs.len() {
            col.push(ys[j * width + i]);
            j += 1;
        }
        out.push(dot(&col, &l));
        // The column holds share bytes; wipe it.
        let mut j = 0;
        while j < col.len() {
            col[j] = 0;
            j += 1;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poly::eval;
    use alloc::vec;

    #[test]
    fn share_at_is_polynomial_evaluation() {
        let secret = [7u8, 0, 255];
        let coeffs = [1u8, 2, 3, 4, 5, 6]; // m = 2
        for x in 0..=255u8 {
            let s = share_at(&secret, &coeffs, 2, x);
            for i in 0..3 {
                assert_eq!(
                    s[i],
                    eval(&[secret[i], coeffs[2 * i], coeffs[2 * i + 1]], x)
                );
            }
        }
        assert_eq!(share_at(&secret, &coeffs, 2, 0), secret.to_vec());
    }

    #[test]
    fn recover_from_any_t() {
        let secret = [9u8, 8, 7, 6];
        let coeffs = [11u8, 22, 33, 44, 55, 66, 77, 88];
        let points = [3u8, 200, 17];
        let mut ys = vec![];
        for &x in &points {
            ys.extend(share_at(&secret, &coeffs, 2, x));
        }
        assert_eq!(recover(&points, &ys, 4), secret.to_vec());
    }
}
