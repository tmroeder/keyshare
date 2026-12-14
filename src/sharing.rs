//! Secret sharing: XOR (n-of-n) and byte-wise Shamir (t-of-n) over GF(2^8).
//!
//! Share bytes use the Go keyshare layout, so Go shares can be read directly:
//! XOR shares are `[0, data...]` and Shamir shares are `[1, x, data...]`.
//!
//! The work is done in `keyshare_core::sharing`, which the Lean proofs cover
//! (`proofs/aeneas/Spec.lean`). This module only reads the randomness, wraps
//! the shares and translates errors.

use crate::error::{Error, Result};
use crate::rng::Random;
use keyshare_core::sharing as core;
use zeroize::Zeroizing;

pub use keyshare_core::sharing::{MAX_SHARES, THRESHOLD, XOR};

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

/// The error for a core sharing error.
fn error(e: core::Error) -> Error {
    match e {
        core::Error::NoShares => Error::Invalid("need at least one share".into()),
        core::Error::ZeroThreshold => Error::Invalid("the threshold must be at least 1".into()),
        core::Error::TooManyShares => {
            Error::Invalid(format!("can't create more than {MAX_SHARES} shares"))
        }
        core::Error::ThresholdTooLarge => {
            Error::Invalid("the threshold can't exceed the number of shares".into())
        }
        core::Error::WrongRandomLength => Error::Invalid("wrong amount of randomness".into()),
        core::Error::EmptyShare => Error::Format("empty share".into()),
        core::Error::UnknownKind(t) => Error::Format(format!("unknown share type {t}")),
        core::Error::TooShort => Error::Format("threshold share is too short".into()),
        core::Error::ZeroPoint => Error::Format("invalid share number 0".into()),
        core::Error::MixedKinds => Error::Format("can't mix XOR and threshold shares".into()),
        core::Error::LengthMismatch => Error::Format("the shares have different lengths".into()),
        core::Error::Duplicate(x) => Error::Format(format!("share {x} was given twice")),
        core::Error::NotEnough { have, need } => Error::NotEnoughShares { have, need },
        core::Error::Inconsistent => Error::InconsistentShares,
    }
}

impl Share {
    /// Parses and validates the share header.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Share> {
        let bytes = Zeroizing::new(bytes);
        core::check_share(&bytes).map_err(error)?;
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
}

/// Why a share page can't be used, if the share inside it is not the one its
/// header names (`X=`). XOR shares carry no number, so any header fits them.
pub fn number_mismatch(header_x: u8, payload: &[u8]) -> Option<String> {
    match payload {
        [THRESHOLD, x, ..] if *x != header_x => Some(format!(
            "the page says it is share {header_x}, but the share inside it is share {x}"
        )),
        _ => None,
    }
}

/// Wraps the core's shares.
fn wrap(shares: Vec<Vec<u8>>) -> Vec<Share> {
    shares
        .into_iter()
        .map(|b| Share {
            bytes: Zeroizing::new(b),
        })
        .collect()
}

/// Splits `secret` into `n` XOR shares, all of which are needed.
pub fn split_xor(secret: &[u8], n: usize, rng: &mut dyn Random) -> Result<Vec<Share>> {
    if n == 0 {
        return Err(error(core::Error::NoShares));
    }
    let mut randoms = Zeroizing::new(vec![0u8; core::xor_random_len(secret.len(), n)]);
    rng.fill(&mut randoms)?;
    Ok(wrap(core::split_xor(secret, &randoms, n).map_err(error)?))
}

/// Splits `secret` into `n` Shamir shares, any `t` of which recover it.
pub fn split_shamir(secret: &[u8], t: usize, n: usize, rng: &mut dyn Random) -> Result<Vec<Share>> {
    if t == 0 {
        return Err(error(core::Error::ZeroThreshold));
    }
    let mut coeffs = Zeroizing::new(vec![0u8; core::shamir_random_len(secret.len(), t)]);
    rng.fill(&mut coeffs)?;
    Ok(wrap(
        core::split_shamir(secret, &coeffs, t, n).map_err(error)?,
    ))
}

/// The result of combining shares.
pub struct Combined {
    /// The recovered secret.
    pub secret: Zeroizing<Vec<u8>>,
    /// Share numbers that were found to be corrupted and were corrected for.
    pub bad_shares: Vec<u8>,
}

/// Combines shares. For Shamir shares, `threshold` is the t they were made
/// with if known: with more than t shares, up to (n - t) / 2 corrupted shares
/// are found and corrected for. If the threshold isn't known (shares from the
/// Go version carry no header), all shares are interpolated together.
pub fn combine(shares: &[Share], threshold: Option<usize>) -> Result<Combined> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut lens = Vec::with_capacity(shares.len());
    for s in shares {
        bytes.extend_from_slice(&s.bytes);
        lens.push(s.bytes.len());
    }
    let c = core::combine(&bytes, &lens, threshold).map_err(error)?;
    Ok(Combined {
        secret: Zeroizing::new(c.secret),
        bad_shares: c.bad_shares,
    })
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
