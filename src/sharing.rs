//! Secret sharing: XOR (n-of-n) and byte-wise Shamir (t-of-n) over GF(2^8).
//!
//! Share bytes use the Go keyshare layout, so Go shares can be read directly:
//! XOR shares are `[0, data...]` and Shamir shares are `[1, x, data...]`.
//!
//! Every byte of the secret gets its own Shamir instance with independent,
//! uniformly random coefficients. `proofs/Keyshare.lean` proves that any t-1
//! shares then carry no information about the secret.

use crate::error::{Error, Result, format_err};
use crate::poly::{berlekamp_welch, dot, eval, lagrange_at};
use crate::rng::Random;
use zeroize::{Zeroize, Zeroizing};

/// Share type byte for XOR shares.
pub const XOR: u8 = 0;
/// Share type byte for Shamir threshold shares.
pub const THRESHOLD: u8 = 1;
/// Maximum number of Shamir shares: the evaluation points are 1..=255, since
/// the point 0 holds the secret.
pub const MAX_SHARES: usize = 255;

/// One share, as stored.
#[derive(Clone, PartialEq, Eq)]
pub struct Share {
    /// Encoded share bytes (see module docs).
    pub bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Share(kind={}, {} bytes)",
            self.bytes.first().copied().unwrap_or(255),
            self.bytes.len()
        )
    }
}

impl Share {
    /// Parses and validates the share header.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Share> {
        let bytes = Zeroizing::new(bytes);
        match bytes.first() {
            Some(&XOR) => {}
            Some(&THRESHOLD) => {
                if bytes.len() < 2 {
                    return format_err("threshold share is too short");
                }
                if bytes[1] == 0 {
                    return format_err("invalid share number 0");
                }
            }
            Some(t) => return format_err(format!("unknown share type {t}")),
            None => return format_err("empty share"),
        }
        Ok(Share { bytes })
    }

    /// The share type byte.
    pub fn kind(&self) -> u8 {
        self.bytes[0]
    }

    /// The Shamir evaluation point, or `None` for an XOR share.
    pub fn x(&self) -> Option<u8> {
        (self.kind() == THRESHOLD).then(|| self.bytes[1])
    }

    fn data(&self) -> &[u8] {
        &self.bytes[if self.kind() == THRESHOLD { 2 } else { 1 }..]
    }
}

/// Splits `secret` into `n` XOR shares, all of which are needed.
pub fn split_xor(secret: &[u8], n: usize, rng: &mut dyn Random) -> Result<Vec<Share>> {
    if n == 0 {
        return Err(Error::Invalid("need at least one share".into()));
    }
    let mut last = Zeroizing::new(vec![XOR]);
    last.extend_from_slice(secret);
    let mut shares = Vec::with_capacity(n);
    for _ in 0..n - 1 {
        let mut s = Zeroizing::new(vec![0u8; secret.len() + 1]);
        rng.fill(&mut s[1..])?;
        for (l, b) in last[1..].iter_mut().zip(&s[1..]) {
            *l ^= b;
        }
        shares.push(Share { bytes: s });
    }
    shares.push(Share { bytes: last });
    Ok(shares)
}

/// Splits `secret` into `n` Shamir shares, any `t` of which recover it.
pub fn split_shamir(secret: &[u8], t: usize, n: usize, rng: &mut dyn Random) -> Result<Vec<Share>> {
    if t == 0 {
        return Err(Error::Invalid("the threshold must be at least 1".into()));
    }
    if n > MAX_SHARES {
        return Err(Error::Invalid(format!(
            "can't create more than {MAX_SHARES} shares"
        )));
    }
    if t > n {
        return Err(Error::Invalid(
            "the threshold can't exceed the number of shares".into(),
        ));
    }
    let m = t - 1;
    let mut coeffs = Zeroizing::new(vec![0u8; secret.len() * m]);
    rng.fill(&mut coeffs)?;
    let mut poly = Zeroizing::new(vec![0u8; t]);
    let mut shares: Vec<Share> = (1..=n)
        .map(|x| {
            let mut b = Zeroizing::new(Vec::with_capacity(secret.len() + 2));
            b.extend_from_slice(&[THRESHOLD, x as u8]);
            Share { bytes: b }
        })
        .collect();
    for (i, &s) in secret.iter().enumerate() {
        poly[0] = s;
        poly[1..].copy_from_slice(&coeffs[i * m..(i + 1) * m]);
        for (j, share) in shares.iter_mut().enumerate() {
            share.bytes.push(eval(&poly, (j + 1) as u8));
        }
    }
    poly.zeroize();
    Ok(shares)
}

/// The result of combining shares.
pub struct Combined {
    /// The recovered secret.
    pub secret: Zeroizing<Vec<u8>>,
    /// Share numbers that were found to be corrupted and were corrected for.
    pub bad_shares: Vec<u8>,
}

/// Combines shares. For Shamir shares, `threshold` is the t they were made
/// with if known: with more than t shares, up to (m - t) / 2 corrupted shares
/// are found and corrected for. If the threshold isn't known (shares from the
/// Go version carry no header), all shares are interpolated together.
pub fn combine(shares: &[Share], threshold: Option<usize>) -> Result<Combined> {
    let Some(first) = shares.first() else {
        return Err(Error::NotEnoughShares {
            have: 0,
            need: threshold.unwrap_or(1),
        });
    };
    let len = first.bytes.len();
    for s in shares {
        if s.kind() != first.kind() {
            return format_err("can't mix XOR and threshold shares");
        }
        if s.bytes.len() != len {
            return format_err("the shares have different lengths");
        }
    }
    if first.kind() == XOR {
        if let Some(t) = threshold
            && shares.len() < t
        {
            return Err(Error::NotEnoughShares {
                have: shares.len(),
                need: t,
            });
        }
        let mut secret = Zeroizing::new(vec![0u8; len - 1]);
        for s in shares {
            for (o, b) in secret.iter_mut().zip(s.data()) {
                *o ^= b;
            }
        }
        return Ok(Combined {
            secret,
            bad_shares: Vec::new(),
        });
    }

    let mut seen = [false; 256];
    let mut xs = Vec::with_capacity(shares.len());
    for s in shares {
        let x = s.x().expect("threshold share");
        if seen[x as usize] {
            return format_err(format!("share {x} was given twice"));
        }
        seen[x as usize] = true;
        xs.push(x);
    }
    let t = threshold.unwrap_or(shares.len());
    if t == 0 || shares.len() < t {
        return Err(Error::NotEnoughShares {
            have: shares.len(),
            need: t,
        });
    }
    let width = len - 2;
    let column = |i: usize| -> Zeroizing<Vec<u8>> {
        Zeroizing::new(shares.iter().map(|s| s.data()[i]).collect())
    };

    // Fast path: interpolate from the first t shares and check the rest.
    let base = &xs[..t];
    let lambda0 = lagrange_at(base, 0);
    let checks: Vec<Vec<u8>> = xs[t..].iter().map(|&x| lagrange_at(base, x)).collect();
    let mut secret = Zeroizing::new(vec![0u8; width]);
    let mut diff = 0u8;
    for (i, out) in secret.iter_mut().enumerate() {
        let col = column(i);
        *out = dot(&col[..t], &lambda0);
        for (e, l) in checks.iter().enumerate() {
            diff |= dot(&col[..t], l) ^ col[t + e];
        }
    }
    if diff == 0 {
        return Ok(Combined {
            secret,
            bad_shares: Vec::new(),
        });
    }

    // Some share is corrupted: decode each byte position with
    // Berlekamp–Welch and collect the shares that disagree.
    let max_bad = (shares.len() - t) / 2;
    let mut bad = [false; 256];
    for (i, out) in secret.iter_mut().enumerate() {
        let col = column(i);
        let f = Zeroizing::new(berlekamp_welch(&xs, &col, t).ok_or(Error::InconsistentShares)?);
        *out = f[0];
        for (j, &x) in xs.iter().enumerate() {
            if eval(&f, x) != col[j] {
                bad[x as usize] = true;
            }
        }
    }
    let bad_shares: Vec<u8> = (0..=255u8).filter(|&x| bad[x as usize]).collect();
    if bad_shares.len() > max_bad {
        secret.zeroize();
        return Err(Error::InconsistentShares);
    }
    Ok(Combined { secret, bad_shares })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic "randomness" for exhaustive tests.
    pub struct Fixed(pub Vec<u8>);
    impl Random for Fixed {
        fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
            assert!(self.0.len() >= buf.len(), "fixed randomness exhausted");
            let rest = self.0.split_off(buf.len());
            buf.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    pub struct Counter(pub u64);
    impl Random for Counter {
        fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
            for b in buf {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    fn secret(n: usize, seed: u64) -> Vec<u8> {
        let mut v = vec![0u8; n];
        Counter(seed).fill(&mut v).unwrap();
        v
    }

    #[test]
    fn parameters() {
        let mut r = Counter(1);
        assert!(split_shamir(b"x", 0, 3, &mut r).is_err());
        assert!(split_shamir(b"x", 4, 3, &mut r).is_err());
        assert!(split_shamir(b"x", 2, 256, &mut r).is_err());
        assert!(split_shamir(b"x", 255, 255, &mut r).is_ok());
        assert!(split_xor(b"x", 0, &mut r).is_err());
    }

    #[test]
    fn shamir_every_subset() {
        let mut r = Counter(2);
        for n in 1..=7usize {
            for t in 1..=n {
                let s = secret(33, (n * 10 + t) as u64);
                let shares = split_shamir(&s, t, n, &mut r).unwrap();
                for mask in 1u32..(1 << n) {
                    let subset: Vec<Share> = (0..n)
                        .filter(|j| mask & (1 << j) != 0)
                        .map(|j| shares[j].clone())
                        .rev()
                        .collect();
                    let res = combine(&subset, Some(t));
                    if subset.len() < t {
                        assert!(matches!(res, Err(Error::NotEnoughShares { .. })));
                    } else {
                        let c = res.unwrap();
                        assert_eq!(&*c.secret, &s, "n={n} t={t} mask={mask:b}");
                        assert!(c.bad_shares.is_empty());
                        // Without the threshold, all shares are interpolated.
                        assert_eq!(&*combine(&subset, None).unwrap().secret, &s);
                    }
                }
            }
        }
    }

    #[test]
    fn shamir_255() {
        let mut r = Counter(3);
        let s = secret(32, 9);
        for t in [1, 2, 100, 255] {
            let shares = split_shamir(&s, t, 255, &mut r).unwrap();
            assert_eq!(&*combine(&shares[255 - t..], Some(t)).unwrap().secret, &s);
        }
    }

    /// The executable version of `shamir_perfect` for t = 2: for each secret
    /// byte and each share number, the coefficient → share map is a bijection.
    #[test]
    fn perfect_secrecy_t2_exhaustive() {
        for s in 0..=255u8 {
            let mut seen = vec![[false; 256]; 255];
            for a in 0..=255u8 {
                let shares = split_shamir(&[s], 2, 255, &mut Fixed(vec![a])).unwrap();
                for (j, sh) in shares.iter().enumerate() {
                    let y = sh.bytes[2] as usize;
                    assert!(!seen[j][y], "s={s} x={} repeats", j + 1);
                    seen[j][y] = true;
                }
            }
        }
    }

    #[test]
    fn zero_coefficients_allowed() {
        let shares = split_shamir(&[0x42, 0x99], 4, 5, &mut Fixed(vec![0; 6])).unwrap();
        for s in &shares {
            assert_eq!(&s.bytes[2..], &[0x42, 0x99]);
        }
    }

    #[test]
    fn corrects_corrupted_shares() {
        let mut r = Counter(4);
        let s = secret(32, 5);
        let (t, n) = (3, 9); // 9 shares, threshold 3: corrects up to 3 bad shares
        let shares = split_shamir(&s, t, n, &mut r).unwrap();
        for bad in 1..=3usize {
            let mut sub = shares.clone();
            for b in 0..bad {
                let k = b * 3 + 1;
                for i in (2..sub[k].bytes.len()).step_by(5) {
                    sub[k].bytes[i] ^= 0xa5;
                }
            }
            let c = combine(&sub, Some(t)).unwrap();
            assert_eq!(&*c.secret, &s);
            let want: Vec<u8> = (0..bad).map(|b| (b * 3 + 2) as u8).collect();
            assert_eq!(c.bad_shares, want);
        }
        // Four bad shares out of nine is too many.
        let mut sub = shares.clone();
        for k in [0, 2, 4, 6] {
            sub[k].bytes[5] ^= 1;
        }
        assert!(combine(&sub, Some(t)).is_err() || *combine(&sub, Some(t)).unwrap().secret != s);
    }

    #[test]
    fn exactly_t_shares_cant_detect_corruption() {
        let mut r = Counter(6);
        let s = secret(8, 7);
        let mut shares = split_shamir(&s, 3, 3, &mut r).unwrap();
        shares[0].bytes[2] ^= 1;
        let c = combine(&shares, Some(3)).unwrap();
        assert_ne!(&*c.secret, &s); // caught later by the ciphertext MAC
    }

    #[test]
    fn rejects_malformed() {
        let mut r = Counter(8);
        let shares = split_shamir(b"secret", 2, 4, &mut r).unwrap();
        assert!(Share::from_bytes(vec![]).is_err());
        assert!(Share::from_bytes(vec![7, 1, 2]).is_err());
        assert!(Share::from_bytes(vec![THRESHOLD]).is_err());
        assert!(Share::from_bytes(vec![THRESHOLD, 0, 5]).is_err());
        assert!(combine(&[], Some(2)).is_err());
        assert!(combine(&shares[..1], Some(2)).is_err());
        assert!(combine(&[shares[0].clone(), shares[0].clone()], Some(2)).is_err());
        let mut short = shares[1].clone();
        short.bytes.pop();
        assert!(combine(&[shares[0].clone(), short], Some(2)).is_err());
        let x = split_xor(b"secret", 2, &mut r).unwrap();
        assert!(combine(&[shares[0].clone(), x[0].clone()], None).is_err());
    }

    #[test]
    fn xor_round_trip_and_secrecy() {
        let mut r = Counter(9);
        for n in 1..=8 {
            let s = secret(40, n as u64);
            let shares = split_xor(&s, n, &mut r).unwrap();
            assert_eq!(&*combine(&shares, Some(n)).unwrap().secret, &s);
            if n > 1 {
                assert!(combine(&shares[1..], Some(n)).is_err());
            }
        }
        // Exhaustive: with n = 2 each single share takes every value once.
        for k in 0..=255u8 {
            let mut seen = [[false; 256]; 2];
            for a in 0..=255u8 {
                let sh = split_xor(&[k], 2, &mut Fixed(vec![a])).unwrap();
                for j in 0..2 {
                    assert!(!seen[j][sh[j].bytes[1] as usize]);
                    seen[j][sh[j].bytes[1] as usize] = true;
                }
            }
        }
    }

    #[test]
    fn uniform_single_share() {
        // A single share must take the secret's own value about 1/256 of the
        // time (the old Go bug made it never do so).
        let s = vec![0x42u8; 1 << 16];
        let shares = split_shamir(&s, 2, 2, &mut Counter(10)).unwrap();
        let hits = shares[0].bytes[2..].iter().filter(|&&y| y == 0x42).count();
        assert!(hits > 150 && hits < 370, "hits = {hits}");
    }
}
