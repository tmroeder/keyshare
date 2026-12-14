//! Splitting a secret into shares and combining shares again.
//!
//! Share bytes use the Go keyshare layout, so Go shares can be read directly:
//! XOR shares are `[0, data...]` and Shamir shares are `[1, x, data...]`,
//! where `x` (1..=255) is the share's evaluation point.
//!
//! The randomness is an input: the caller fills a buffer of
//! [`shamir_random_len`] (or [`xor_random_len`]) bytes from the operating
//! system and passes it in, so that everything about how those bytes are used
//! is in this crate and covered by the proofs.
//!
//! Buffers that held secret data are overwritten with zeros before they are
//! dropped. This is best effort: the compiler may remove such writes.

use crate::poly::{berlekamp_welch, eval};
use crate::shamir::{recover_at, share_at};
use crate::xor::{combine as xor_combine, last_share};
use alloc::vec::Vec;

/// Share type byte for XOR shares.
pub const XOR: u8 = 0;
/// Share type byte for Shamir threshold shares.
pub const THRESHOLD: u8 = 1;
/// Maximum number of Shamir shares: the evaluation points are 1..=255, since
/// the point 0 holds the secret.
pub const MAX_SHARES: usize = 255;

/// Why splitting or combining failed.
pub enum Error {
    /// Splitting into zero shares.
    NoShares,
    /// A threshold of 0.
    ZeroThreshold,
    /// More than [`MAX_SHARES`] Shamir shares.
    TooManyShares,
    /// A threshold above the number of shares.
    ThresholdTooLarge,
    /// The randomness buffer has the wrong length.
    WrongRandomLength,
    /// A share with no bytes.
    EmptyShare,
    /// A share whose type byte is neither [`XOR`] nor [`THRESHOLD`].
    UnknownKind(u8),
    /// A threshold share with no evaluation point.
    TooShort,
    /// A threshold share with evaluation point 0.
    ZeroPoint,
    /// XOR and threshold shares mixed together.
    MixedKinds,
    /// Shares of different lengths.
    LengthMismatch,
    /// The same evaluation point twice.
    Duplicate(u8),
    /// Fewer shares than the threshold.
    NotEnough { have: usize, need: usize },
    /// The shares don't lie on one polynomial and too many are corrupted to
    /// say which.
    Inconsistent,
}

/// The result of combining shares.
pub struct Combined {
    /// The recovered secret.
    pub secret: Vec<u8>,
    /// Evaluation points of shares that were found to be corrupted and were
    /// corrected for, in increasing order.
    pub bad_shares: Vec<u8>,
}

/// Overwrites `v` with zeros.
pub fn wipe(v: &mut [u8]) {
    let mut i = 0;
    while i < v.len() {
        v[i] = 0;
        i += 1;
    }
}

/// The number of random bytes [`split_shamir`] needs for a secret of `width`
/// bytes and threshold `t >= 1`: `t - 1` coefficients per byte.
pub fn shamir_random_len(width: usize, t: usize) -> usize {
    width * (t - 1)
}

/// The number of random bytes [`split_xor`] needs for a secret of `width`
/// bytes and `n >= 1` shares: one random share less than `n`.
pub fn xor_random_len(width: usize, n: usize) -> usize {
    (n - 1) * width
}

/// `prefix` followed by `data`.
fn with_header(prefix: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < prefix.len() {
        out.push(prefix[i]);
        i += 1;
    }
    let mut i = 0;
    while i < data.len() {
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Splits `secret` into `n` Shamir shares, any `t` of which recover it.
/// `coeffs` must hold [`shamir_random_len`] uniformly random bytes. Share `j`
/// (from 0) has evaluation point `j + 1`.
pub fn split_shamir(
    secret: &[u8],
    coeffs: &[u8],
    t: usize,
    n: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    if t == 0 {
        return Err(Error::ZeroThreshold);
    }
    if n > MAX_SHARES {
        return Err(Error::TooManyShares);
    }
    if t > n {
        return Err(Error::ThresholdTooLarge);
    }
    let m = t - 1;
    if coeffs.len() != shamir_random_len(secret.len(), t) {
        return Err(Error::WrongRandomLength);
    }
    let mut shares: Vec<Vec<u8>> = Vec::new();
    let mut j = 0;
    while j < n {
        let x = (j + 1) as u8;
        let mut data = share_at(secret, coeffs, m, x);
        shares.push(with_header(&[THRESHOLD, x], &data));
        wipe(&mut data);
        j += 1;
    }
    Ok(shares)
}

/// Splits `secret` into `n` XOR shares, all of which are needed. `randoms`
/// must hold [`xor_random_len`] uniformly random bytes: they are the first
/// `n - 1` shares.
pub fn split_xor(secret: &[u8], randoms: &[u8], n: usize) -> Result<Vec<Vec<u8>>, Error> {
    if n == 0 {
        return Err(Error::NoShares);
    }
    let width = secret.len();
    if randoms.len() != xor_random_len(width, n) {
        return Err(Error::WrongRandomLength);
    }
    let mut shares: Vec<Vec<u8>> = Vec::new();
    let mut j = 0;
    while j + 1 < n {
        let mut s: Vec<u8> = Vec::new();
        s.push(XOR);
        let mut i = 0;
        while i < width {
            s.push(randoms[j * width + i]);
            i += 1;
        }
        shares.push(s);
        j += 1;
    }
    let mut tail = last_share(secret, randoms);
    shares.push(with_header(&[XOR], &tail));
    wipe(&mut tail);
    Ok(shares)
}

/// Checks the header of one share.
pub fn check_share(s: &[u8]) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::EmptyShare);
    }
    if s[0] == XOR {
        return Ok(());
    }
    if s[0] != THRESHOLD {
        return Err(Error::UnknownKind(s[0]));
    }
    if s.len() < 2 {
        return Err(Error::TooShort);
    }
    if s[1] == 0 {
        return Err(Error::ZeroPoint);
    }
    Ok(())
}

/// Checks the lengths of the shares in [`combine`]'s input and returns the
/// common length: share `j` is `bytes[j * len .. (j + 1) * len]`.
fn check_lengths(bytes: &[u8], lens: &[usize]) -> Result<usize, Error> {
    let len = lens[0];
    let mut total: usize = 0;
    let mut j = 0;
    while j < lens.len() {
        if lens[j] != len {
            return Err(Error::LengthMismatch);
        }
        if bytes.len() - total < len {
            return Err(Error::LengthMismatch);
        }
        total += len;
        j += 1;
    }
    if total != bytes.len() {
        return Err(Error::LengthMismatch);
    }
    Ok(len)
}

/// Checks the header of share `j` (of length `len`) in `bytes`; also that it
/// has the same type as share 0.
fn check_header(bytes: &[u8], len: usize, j: usize) -> Result<(), Error> {
    if len == 0 {
        return Err(Error::EmptyShare);
    }
    let kind = bytes[j * len];
    if kind == XOR {
        if bytes[0] != XOR {
            return Err(Error::MixedKinds);
        }
        return Ok(());
    }
    if kind != THRESHOLD {
        return Err(Error::UnknownKind(kind));
    }
    if bytes[0] != THRESHOLD {
        return Err(Error::MixedKinds);
    }
    if len < 2 {
        return Err(Error::TooShort);
    }
    if bytes[j * len + 1] == 0 {
        return Err(Error::ZeroPoint);
    }
    Ok(())
}

/// Checks the headers of all `n` shares.
fn check_headers(bytes: &[u8], n: usize, len: usize) -> Result<(), Error> {
    let mut j = 0;
    while j < n {
        match check_header(bytes, len, j) {
            Ok(()) => {}
            Err(e) => return Err(e),
        }
        j += 1;
    }
    Ok(())
}

/// The data of all `n` shares, one after another: byte `i` of share `j`'s
/// data is at `j * width + i`, skipping a header of `skip` bytes.
fn gather(bytes: &[u8], n: usize, len: usize, skip: usize) -> Vec<u8> {
    let width = len - skip;
    let mut out: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < n {
        let mut i = 0;
        while i < width {
            out.push(bytes[j * len + skip + i]);
            i += 1;
        }
        j += 1;
    }
    out
}

/// The evaluation points of threshold shares, or the first one given twice.
fn points(bytes: &[u8], n: usize, len: usize) -> Result<Vec<u8>, Error> {
    let mut seen = [false; 256];
    let mut xs: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < n {
        let x = bytes[j * len + 1];
        if seen[x as usize] {
            return Err(Error::Duplicate(x));
        }
        seen[x as usize] = true;
        xs.push(x);
        j += 1;
    }
    Ok(xs)
}

/// The first `t` entries of `xs`.
pub(crate) fn prefix(xs: &[u8], t: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < t {
        out.push(xs[j]);
        j += 1;
    }
    out
}

/// Whether every share after the first `t` lies on the polynomials through
/// the first `t`. `ys` holds the share data as in [`gather`].
pub(crate) fn consistent(xs: &[u8], ys: &[u8], t: usize, width: usize) -> bool {
    let base = prefix(xs, t);
    let mut diff: u8 = 0;
    let mut j = t;
    while j < xs.len() {
        let mut v = recover_at(&base, ys, width, xs[j]);
        let mut i = 0;
        while i < width {
            diff |= v[i] ^ ys[j * width + i];
            i += 1;
        }
        wipe(&mut v);
        j += 1;
    }
    diff == 0
}

/// Byte `i` of every share: `ys[j * width + i]` for each `j < n`.
fn column(ys: &[u8], n: usize, width: usize, i: usize) -> Vec<u8> {
    let mut col: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < n {
        col.push(ys[j * width + i]);
        j += 1;
    }
    col
}

/// Decodes byte position `i` with Berlekamp–Welch: returns the secret byte,
/// and marks in `bad` the points of shares that disagree with the decoded
/// polynomial.
fn decode_column(
    xs: &[u8],
    ys: &[u8],
    width: usize,
    i: usize,
    t: usize,
    bad: &mut [bool; 256],
) -> Option<u8> {
    let mut col = column(ys, xs.len(), width, i);
    let mut f = match berlekamp_welch(xs, &col, t) {
        Some(f) => f,
        None => {
            wipe(&mut col);
            return None;
        }
    };
    let s = eval(&f, 0);
    let mut j = 0;
    while j < xs.len() {
        if eval(&f, xs[j]) != col[j] {
            bad[xs[j] as usize] = true;
        }
        j += 1;
    }
    wipe(&mut col);
    wipe(&mut f);
    Some(s)
}

/// The points marked in `bad`, in increasing order.
fn marked(bad: &[bool; 256]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut x = 0;
    while x < 256 {
        if bad[x] {
            out.push(x as u8);
        }
        x += 1;
    }
    out
}

/// Decodes every byte position with Berlekamp–Welch, for when the shares are
/// inconsistent. At most `(n - t) / 2` corrupted shares are corrected for.
fn decode(xs: &[u8], ys: &[u8], t: usize, width: usize) -> Result<Combined, Error> {
    let mut bad = [false; 256];
    let mut secret: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < width {
        match decode_column(xs, ys, width, i, t, &mut bad) {
            Some(s) => secret.push(s),
            None => {
                wipe(&mut secret);
                return Err(Error::Inconsistent);
            }
        }
        i += 1;
    }
    let bad_shares = marked(&bad);
    if bad_shares.len() > (xs.len() - t) / 2 {
        wipe(&mut secret);
        return Err(Error::Inconsistent);
    }
    Ok(Combined { secret, bad_shares })
}

/// Combines `n` threshold shares of length `len` (headers already checked).
fn combine_shamir(
    bytes: &[u8],
    n: usize,
    len: usize,
    threshold: Option<usize>,
) -> Result<Combined, Error> {
    let xs = match points(bytes, n, len) {
        Ok(xs) => xs,
        Err(e) => return Err(e),
    };
    let t = match threshold {
        Some(t) => t,
        None => n,
    };
    if t == 0 || n < t {
        return Err(Error::NotEnough { have: n, need: t });
    }
    let width = len - 2;
    let mut ys = gather(bytes, n, len, 2);
    // Fast path: interpolate from the first t shares and check the rest.
    if consistent(&xs, &ys, t, width) {
        let base = prefix(&xs, t);
        let secret = recover_at(&base, &ys, width, 0);
        wipe(&mut ys);
        return Ok(Combined {
            secret,
            bad_shares: Vec::new(),
        });
    }
    // Some share is corrupted.
    let r = decode(&xs, &ys, t, width);
    wipe(&mut ys);
    r
}

/// Combines `n` XOR shares of length `len` (headers already checked).
fn combine_xor(
    bytes: &[u8],
    n: usize,
    len: usize,
    threshold: Option<usize>,
) -> Result<Combined, Error> {
    match threshold {
        Some(t) => {
            if n < t {
                return Err(Error::NotEnough { have: n, need: t });
            }
        }
        None => {}
    }
    let width = len - 1;
    let mut ys = gather(bytes, n, len, 1);
    let secret = xor_combine(&ys, width);
    wipe(&mut ys);
    Ok(Combined {
        secret,
        bad_shares: Vec::new(),
    })
}

/// Combines shares, given one after another in `bytes`: share `j` has length
/// `lens[j]`, and all must have the same length.
///
/// For Shamir shares, `threshold` is the t they were made with if known: with
/// more than t shares, up to (n - t) / 2 corrupted shares are found and
/// corrected for. If the threshold isn't known (shares from the Go version
/// carry no header), all shares are interpolated together. For XOR shares,
/// the threshold is the number of shares, if known.
pub fn combine(bytes: &[u8], lens: &[usize], threshold: Option<usize>) -> Result<Combined, Error> {
    let n = lens.len();
    if n == 0 {
        let need = match threshold {
            Some(t) => t,
            None => 1,
        };
        return Err(Error::NotEnough { have: 0, need });
    }
    let len = match check_lengths(bytes, lens) {
        Ok(len) => len,
        Err(e) => return Err(e),
    };
    match check_headers(bytes, n, len) {
        Ok(()) => {}
        Err(e) => return Err(e),
    }
    if bytes[0] == XOR {
        combine_xor(bytes, n, len, threshold)
    } else {
        combine_shamir(bytes, n, len, threshold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn concat(shares: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
        (shares.concat(), shares.iter().map(|s| s.len()).collect())
    }

    #[test]
    fn round_trip() {
        let secret = [5u8, 6, 7];
        let coeffs = [1u8, 2, 3, 4, 5, 6];
        let shares = split_shamir(&secret, &coeffs, 3, 5).ok().unwrap();
        let (b, l) = concat(&shares[1..4]);
        let c = combine(&b, &l, Some(3)).ok().unwrap();
        assert_eq!(c.secret, secret.to_vec());
        let (b, l) = concat(&shares);
        let c = combine(&b, &l, Some(3)).ok().unwrap();
        assert_eq!(c.secret, secret.to_vec());
        assert!(c.bad_shares.is_empty());

        let x = split_xor(&secret, &coeffs, 3).ok().unwrap();
        let (b, l) = concat(&x);
        assert_eq!(combine(&b, &l, None).ok().unwrap().secret, secret.to_vec());
    }
}
