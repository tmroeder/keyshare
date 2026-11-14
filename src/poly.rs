//! Polynomials over GF(2^8): evaluation, Lagrange interpolation and
//! Berlekamp–Welch decoding.
//!
//! Both Shamir sharing and the printed-file error correction are
//! Reed–Solomon codes in evaluation form: a message is a polynomial of
//! degree < k, and its codeword is the polynomial's values at distinct points.
//! Any k correct values recover the polynomial (erasure decoding); with n
//! values, Berlekamp–Welch also finds and corrects up to (n - k) / 2 wrong ones.

use crate::gf::{inv, mul};

/// Evaluates a polynomial given by coefficients (lowest degree first) at `x`.
pub fn eval(coeffs: &[u8], x: u8) -> u8 {
    coeffs.iter().rev().fold(0, |acc, &c| mul(acc, x) ^ c)
}

/// Lagrange basis values: returns `l` with `f(x) = sum_j f(xs[j]) * l[j]` for
/// every polynomial `f` of degree < `xs.len()`. The points must be distinct.
pub fn lagrange_at(xs: &[u8], x: u8) -> Vec<u8> {
    xs.iter()
        .enumerate()
        .map(|(j, &xj)| {
            let (mut num, mut den) = (1u8, 1u8);
            for (k, &xk) in xs.iter().enumerate() {
                if k != j {
                    num = mul(num, x ^ xk);
                    den = mul(den, xj ^ xk);
                }
            }
            mul(num, inv(den))
        })
        .collect()
}

/// Dot product `sum_j a[j] * b[j]`.
pub fn dot(a: &[u8], b: &[u8]) -> u8 {
    a.iter().zip(b).fold(0, |acc, (&x, &y)| acc ^ mul(x, y))
}

/// Solves `m · v = rhs` over GF(2^8), where `m` has `rows` rows and `cols`
/// columns stored row-major. Returns some solution (free variables set to 0),
/// or `None` if the system is inconsistent.
fn solve(mut m: Vec<u8>, mut rhs: Vec<u8>, rows: usize, cols: usize) -> Option<Vec<u8>> {
    let mut pivots = Vec::new();
    let mut r = 0;
    for c in 0..cols {
        if r == rows {
            break;
        }
        let Some(p) = (r..rows).find(|&i| m[i * cols + c] != 0) else {
            continue;
        };
        if p != r {
            for k in 0..cols {
                m.swap(p * cols + k, r * cols + k);
            }
            rhs.swap(p, r);
        }
        let iv = inv(m[r * cols + c]);
        for k in 0..cols {
            m[r * cols + k] = mul(m[r * cols + k], iv);
        }
        rhs[r] = mul(rhs[r], iv);
        for i in 0..rows {
            let f = m[i * cols + c];
            if i != r && f != 0 {
                for k in 0..cols {
                    m[i * cols + k] ^= mul(f, m[r * cols + k]);
                }
                rhs[i] ^= mul(f, rhs[r]);
            }
        }
        pivots.push(c);
        r += 1;
    }
    if rhs[r..rows].iter().any(|&v| v != 0) {
        return None;
    }
    let mut v = vec![0u8; cols];
    for (i, &c) in pivots.iter().enumerate() {
        v[c] = rhs[i];
    }
    Some(v)
}

/// Divides `num` by the monic polynomial `den` (coefficients lowest first).
/// Returns the quotient if the remainder is zero.
fn divide_exact(num: &[u8], den: &[u8]) -> Option<Vec<u8>> {
    let dd = den.len() - 1; // degree of den; den[dd] == 1
    if num.len() <= dd {
        return if num.iter().all(|&c| c == 0) {
            Some(Vec::new())
        } else {
            None
        };
    }
    let mut rem = num.to_vec();
    let mut q = vec![0u8; num.len() - dd];
    for i in (0..q.len()).rev() {
        let coef = rem[i + dd];
        q[i] = coef;
        if coef != 0 {
            for (j, &d) in den.iter().enumerate() {
                rem[i + j] ^= mul(coef, d);
            }
        }
    }
    if rem.iter().any(|&c| c != 0) {
        None
    } else {
        Some(q)
    }
}

/// Berlekamp–Welch decoding. Given values `ys` at distinct points `xs`, finds
/// the unique polynomial of degree < `k` that disagrees with at most
/// `e = (n - k) / 2` of them, and returns its `k` coefficients. Returns `None`
/// if there is no such polynomial (too many errors).
pub fn berlekamp_welch(xs: &[u8], ys: &[u8], k: usize) -> Option<Vec<u8>> {
    let n = xs.len();
    assert_eq!(n, ys.len());
    if k == 0 || n < k {
        return None;
    }
    let e = (n - k) / 2;
    // Unknowns: Q (k + e coefficients) and the low e coefficients of the monic
    // error locator E of degree e. Equation per point:
    //   Q(x_i) - y_i * (E(x_i) - x_i^e) = y_i * x_i^e      (minus is XOR).
    let cols = k + 2 * e;
    let mut m = vec![0u8; n * cols];
    let mut rhs = vec![0u8; n];
    for i in 0..n {
        let mut pow = 1u8;
        for j in 0..k + e {
            m[i * cols + j] = pow;
            if j < e {
                m[i * cols + k + e + j] = mul(ys[i], pow);
            }
            pow = mul(pow, xs[i]);
        }
        // pow is now x_i^(k+e); recompute x_i^e for the right-hand side.
        let mut xe = 1u8;
        for _ in 0..e {
            xe = mul(xe, xs[i]);
        }
        rhs[i] = mul(ys[i], xe);
    }
    let sol = solve(m, rhs, n, cols)?;
    let q = &sol[..k + e];
    let mut el = sol[k + e..].to_vec();
    el.push(1);
    let mut f = divide_exact(q, &el)?;
    f.resize(k, 0);
    let wrong = xs
        .iter()
        .zip(ys)
        .filter(|&(&x, &y)| eval(&f, x) != y)
        .count();
    (wrong <= e).then_some(f)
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
                    // Make sure each corrupted position is distinct and wrong.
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
    fn berlekamp_welch_rejects_too_many_errors() {
        let mut r = Lcg(3);
        let (n, k) = (12, 4);
        let f: Vec<u8> = (0..k).map(|_| r.byte()).collect();
        let xs: Vec<u8> = (1..=n as u8).collect();
        let mut ys: Vec<u8> = xs.iter().map(|&x| eval(&f, x)).collect();
        for y in ys.iter_mut().take(5) {
            *y ^= 0x5a; // 5 errors > (12-4)/2 = 4
        }
        if let Some(g) = berlekamp_welch(&xs, &ys, k) {
            // If it returns anything, it must be a polynomial within distance e.
            let wrong = xs
                .iter()
                .zip(&ys)
                .filter(|&(&x, &y)| eval(&g, x) != y)
                .count();
            assert!(wrong <= 4 && g != f);
        }
    }
}
