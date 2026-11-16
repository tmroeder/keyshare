//! Polynomials over GF(2^8): evaluation, Lagrange interpolation and
//! Berlekamp–Welch decoding.
//!
//! Both Shamir sharing and the printed-file error correction are
//! Reed–Solomon codes in evaluation form: a message is a polynomial of
//! degree < k, and its codeword is the polynomial's values at distinct points.
//! Any k correct values recover the polynomial (erasure decoding); with n
//! values, Berlekamp–Welch also corrects up to (n - k) / 2 wrong ones.
//!
//! Polynomials are coefficient vectors, lowest degree first.

use crate::gf::{inv, mul};
use alloc::vec;
use alloc::vec::Vec;

/// Evaluates the polynomial `coeffs` at `x` (Horner's rule).
pub fn eval(coeffs: &[u8], x: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut i = coeffs.len();
    while i > 0 {
        i -= 1;
        acc = mul(acc, x) ^ coeffs[i];
    }
    acc
}

/// `sum_j a[j] * b[j]` over the common length.
pub fn dot(a: &[u8], b: &[u8]) -> u8 {
    let n = if a.len() < b.len() { a.len() } else { b.len() };
    let mut acc: u8 = 0;
    let mut j = 0;
    while j < n {
        acc ^= mul(a[j], b[j]);
        j += 1;
    }
    acc
}

/// Lagrange basis values at `x`: returns `l` with
/// `l[j] = prod_{m != j} (x - xs[m]) / (xs[j] - xs[m])`, so that
/// `f(x) = dot(ys, l)` for every polynomial `f` of degree < `xs.len()` with
/// `ys[j] = f(xs[j])`. The points must be distinct.
pub fn lagrange_at(xs: &[u8], x: u8) -> Vec<u8> {
    let n = xs.len();
    let mut l = vec![0u8; n];
    let mut j = 0;
    while j < n {
        let mut num: u8 = 1;
        let mut den: u8 = 1;
        let mut m = 0;
        while m < n {
            if m != j {
                num = mul(num, x ^ xs[m]);
                den = mul(den, xs[j] ^ xs[m]);
            }
            m += 1;
        }
        l[j] = mul(num, inv(den));
        j += 1;
    }
    l
}

/// The value at `x` of the polynomial of degree < `xs.len()` through the
/// points `(xs[j], ys[j])`.
pub fn interpolate_at(xs: &[u8], ys: &[u8], x: u8) -> u8 {
    let l = lagrange_at(xs, x);
    dot(ys, &l)
}

/// Swaps rows `a` and `b` of the row-major matrix `m` with `cols` columns.
fn swap_rows(m: &mut [u8], cols: usize, a: usize, b: usize) {
    let mut k = 0;
    while k < cols {
        let t = m[a * cols + k];
        m[a * cols + k] = m[b * cols + k];
        m[b * cols + k] = t;
        k += 1;
    }
}

/// Multiplies row `r` of `m` by `f`.
fn scale_row(m: &mut [u8], cols: usize, r: usize, f: u8) {
    let mut k = 0;
    while k < cols {
        m[r * cols + k] = mul(m[r * cols + k], f);
        k += 1;
    }
}

/// Adds `f` times row `r` to row `i` (in characteristic 2, adding is
/// subtracting).
fn add_row_multiple(m: &mut [u8], cols: usize, i: usize, r: usize, f: u8) {
    let mut k = 0;
    while k < cols {
        m[i * cols + k] ^= mul(f, m[r * cols + k]);
        k += 1;
    }
}

/// The first row at or after `r` with a non-zero entry in column `c`, or
/// `rows` if there is none.
fn find_pivot(m: &[u8], rows: usize, cols: usize, r: usize, c: usize) -> usize {
    let mut p = r;
    while p < rows && m[p * cols + c] == 0 {
        p += 1;
    }
    p
}

/// Clears column `c` in every row except the pivot row `r` (whose entry in
/// column `c` is 1), updating `rhs` to match.
fn eliminate_column(m: &mut [u8], rhs: &mut [u8], rows: usize, cols: usize, r: usize, c: usize) {
    let mut i = 0;
    while i < rows {
        let f = m[i * cols + c];
        if i != r && f != 0 {
            add_row_multiple(m, cols, i, r, f);
            rhs[i] ^= mul(f, rhs[r]);
        }
        i += 1;
    }
}

/// Solves `m · v = rhs` over GF(2^8) by Gauss–Jordan elimination, where `m`
/// has `rows` rows and `cols` columns stored row-major. Returns some solution
/// (free variables set to 0), or `None` if the system is inconsistent.
fn solve(m: &mut [u8], rhs: &mut [u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
    let mut pivots: Vec<usize> = Vec::new();
    let mut r = 0;
    let mut c = 0;
    while c < cols && r < rows {
        let p = find_pivot(m, rows, cols, r, c);
        if p < rows {
            if p != r {
                swap_rows(m, cols, p, r);
                let t = rhs[p];
                rhs[p] = rhs[r];
                rhs[r] = t;
            }
            let iv = inv(m[r * cols + c]);
            scale_row(m, cols, r, iv);
            rhs[r] = mul(rhs[r], iv);
            eliminate_column(m, rhs, rows, cols, r, c);
            pivots.push(c);
            r += 1;
        }
        c += 1;
    }
    let mut i = r;
    while i < rows {
        if rhs[i] != 0 {
            return None;
        }
        i += 1;
    }
    let mut v = vec![0u8; cols];
    let mut i = 0;
    while i < pivots.len() {
        v[pivots[i]] = rhs[i];
        i += 1;
    }
    Some(v)
}

/// Divides `num` by the monic polynomial `den`. Returns the quotient if the
/// remainder is zero.
fn divide_exact(num: &[u8], den: &[u8]) -> Option<Vec<u8>> {
    let dd = den.len() - 1; // degree of den; den[dd] == 1
    if num.len() <= dd {
        let mut i = 0;
        while i < num.len() {
            if num[i] != 0 {
                return None;
            }
            i += 1;
        }
        return Some(Vec::new());
    }
    let mut rem: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < num.len() {
        rem.push(num[i]);
        i += 1;
    }
    let qlen = num.len() - dd;
    let mut q = vec![0u8; qlen];
    let mut i = qlen;
    while i > 0 {
        i -= 1;
        let coef = rem[i + dd];
        q[i] = coef;
        if coef != 0 {
            let mut j = 0;
            while j < den.len() {
                rem[i + j] ^= mul(coef, den[j]);
                j += 1;
            }
        }
    }
    let mut i = 0;
    while i < rem.len() {
        if rem[i] != 0 {
            return None;
        }
        i += 1;
    }
    Some(q)
}

/// The number of `j` with `eval(f, xs[j]) != ys[j]`.
pub fn disagreements(f: &[u8], xs: &[u8], ys: &[u8]) -> usize {
    let mut wrong = 0;
    let mut j = 0;
    while j < xs.len() {
        if eval(f, xs[j]) != ys[j] {
            wrong += 1;
        }
        j += 1;
    }
    wrong
}

/// Berlekamp–Welch decoding. Given values `ys` at distinct points `xs`, finds
/// the polynomial of degree < `k` that disagrees with at most
/// `e = (n - k) / 2` of them, and returns its `k` coefficients. Returns `None`
/// if there is no such polynomial (too many errors).
///
/// The result is checked before it is returned: it has degree < k and
/// disagrees with at most e values. Any polynomial with those two properties
/// is the unique one (`proofs/V2/ReedSolomon.lean`, `unique_decoding`), so
/// the answer is right whenever it is returned, however it was found.
pub fn berlekamp_welch(xs: &[u8], ys: &[u8], k: usize) -> Option<Vec<u8>> {
    let n = xs.len();
    if k == 0 || n < k || ys.len() != n {
        return None;
    }
    let e = (n - k) / 2;
    // Unknowns: Q (k + e coefficients) and the low e coefficients of the
    // monic error locator E of degree e. Equation for point i:
    //   Q(x_i) - y_i * (E(x_i) - x_i^e) = y_i * x_i^e      (minus is XOR).
    let cols = k + 2 * e;
    let mut m = vec![0u8; n * cols];
    let mut rhs = vec![0u8; n];
    let mut i = 0;
    while i < n {
        let mut pow: u8 = 1;
        let mut j = 0;
        while j < k + e {
            m[i * cols + j] = pow;
            if j < e {
                m[i * cols + k + e + j] = mul(ys[i], pow);
            }
            pow = mul(pow, xs[i]);
            j += 1;
        }
        let mut xe: u8 = 1;
        let mut j = 0;
        while j < e {
            xe = mul(xe, xs[i]);
            j += 1;
        }
        rhs[i] = mul(ys[i], xe);
        i += 1;
    }
    let sol = match solve(&mut m, &mut rhs, n, cols) {
        Some(v) => v,
        None => return None,
    };
    let mut q: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < k + e {
        q.push(sol[j]);
        j += 1;
    }
    let mut el: Vec<u8> = Vec::new();
    let mut j = k + e;
    while j < cols {
        el.push(sol[j]);
        j += 1;
    }
    el.push(1);
    let mut f = match divide_exact(&q, &el) {
        Some(v) => v,
        None => return None,
    };
    while f.len() < k {
        f.push(0);
    }
    if f.len() > k || disagreements(&f, xs, ys) > e {
        return None;
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lcg(u64);
    impl Lcg {
        fn byte(&mut self) -> u8 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 56) as u8
        }
    }

    #[test]
    fn lagrange_interpolates() {
        let mut r = Lcg(1);
        for deg in 0..12 {
            let f: Vec<u8> = (0..=deg).map(|_| r.byte()).collect();
            let xs: Vec<u8> = (0..=deg as u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(5))
                .collect();
            let ys: Vec<u8> = xs.iter().map(|&x| eval(&f, x)).collect();
            for x in 0..=255u8 {
                assert_eq!(dot(&ys, &lagrange_at(&xs, x)), eval(&f, x));
                assert_eq!(interpolate_at(&xs, &ys, x), eval(&f, x));
            }
        }
    }

    #[test]
    fn berlekamp_welch_corrects_up_to_half_the_redundancy() {
        let mut r = Lcg(2);
        for &(n, k) in &[
            (1usize, 1usize),
            (5, 3),
            (10, 4),
            (30, 10),
            (255, 200),
            (255, 1),
        ] {
            let f: Vec<u8> = (0..k).map(|_| r.byte()).collect();
            let xs: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let e = (n - k) / 2;
            for errors in 0..=e {
                let mut ys: Vec<u8> = xs.iter().map(|&x| eval(&f, x)).collect();
                for i in 0..errors {
                    let pos = (i * 7 + 3) % n;
                    if ys[pos] == eval(&f, xs[pos]) {
                        ys[pos] ^= 1 + (r.byte() % 255);
                    }
                }
                assert_eq!(
                    berlekamp_welch(&xs, &ys, k),
                    Some(f.clone()),
                    "n={n} k={k} errors={errors}"
                );
            }
        }
    }

    #[test]
    fn berlekamp_welch_never_returns_a_far_polynomial() {
        let mut r = Lcg(3);
        let (n, k) = (12, 4);
        let f: Vec<u8> = (0..k).map(|_| r.byte()).collect();
        let xs: Vec<u8> = (1..=n as u8).collect();
        let mut ys: Vec<u8> = xs.iter().map(|&x| eval(&f, x)).collect();
        for y in ys.iter_mut().take(5) {
            *y ^= 0x5a; // 5 errors > (12-4)/2 = 4
        }
        if let Some(g) = berlekamp_welch(&xs, &ys, k) {
            assert!(disagreements(&g, &xs, &ys) <= 4 && g != f);
        }
        assert_eq!(berlekamp_welch(&xs, &ys[..3], k), None);
        assert_eq!(berlekamp_welch(&xs, &ys, 0), None);
    }
}
