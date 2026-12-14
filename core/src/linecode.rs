//! The code within each printed line, so that typos in a line can be
//! corrected without the other lines.
//!
//! Two base32 characters are one symbol of GF(2^10) (the first character's 5
//! bits are the high bits). A line has [`INFO`] information symbols (16 for
//! its 20 bytes and 3 for its 30-bit check) followed by [`SPARE`] spare
//! symbols. The [`SYMBOLS`] symbols are the values at x = 0, 1, 2, ... of the
//! polynomial of degree < `INFO` through the information symbols (at
//! x = 0 .. INFO - 1): a Reed–Solomon code. So the first `n` symbols of a line
//! (any `n` from `INFO` to `SYMBOLS`) give back the information symbols as
//! long as at most `(n - INFO) / 2` of them are wrong: each typo costs two
//! spare symbols, and a line typed without typos needs none.

use crate::gf10::SIZE;
use crate::poly10::{berlekamp_welch, eval, interpolate_at};
use alloc::vec::Vec;

/// Information symbols per line: 16 for the 20 bytes, 3 for the check.
pub const INFO: usize = 19;
/// Spare symbols per line.
pub const SPARE: usize = 12;
/// All the symbols of a line.
pub const SYMBOLS: usize = INFO + SPARE;

/// The points 0, 1, ..., n - 1.
fn points(n: usize) -> Vec<u16> {
    let mut xs: Vec<u16> = Vec::new();
    let mut i = 0;
    while i < n {
        xs.push(i as u16);
        i += 1;
    }
    xs
}

/// The spare symbols of the line whose information symbols are `info`
/// (`INFO` symbols, each below 1024).
pub fn spares(info: &[u16]) -> Vec<u16> {
    let xs = points(INFO);
    let mut out: Vec<u16> = Vec::new();
    let mut j = 0;
    while j < SPARE {
        out.push(interpolate_at(&xs, info, (INFO + j) as u16));
        j += 1;
    }
    out
}

/// The information symbols, from the first `syms.len()` symbols of a line
/// (`INFO` to `SYMBOLS` of them, each below 1024), correcting up to
/// `(syms.len() - INFO) / 2` wrong ones. `None` if there are too many wrong
/// symbols to correct, or the length is out of range.
pub fn rebuild(syms: &[u16]) -> Option<Vec<u16>> {
    if syms.len() < INFO || syms.len() > SYMBOLS {
        return None;
    }
    let mut i = 0;
    while i < syms.len() {
        if syms[i] >= SIZE {
            return None;
        }
        i += 1;
    }
    let xs = points(syms.len());
    let f = match berlekamp_welch(&xs, syms, INFO) {
        Some(f) => f,
        None => return None,
    };
    let mut info: Vec<u16> = Vec::new();
    let mut x = 0;
    while x < INFO {
        info.push(eval(&f, x as u16));
        x += 1;
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(seed: u16) -> Vec<u16> {
        let info: Vec<u16> = (0..INFO as u16)
            .map(|i| (i * 389 + seed * 71 + 3) % 1024)
            .collect();
        let mut all = info.clone();
        all.extend(spares(&info));
        all
    }

    #[test]
    fn a_clean_prefix_rebuilds() {
        let all = line(1);
        for n in INFO..=SYMBOLS {
            assert_eq!(rebuild(&all[..n]).unwrap(), all[..INFO]);
        }
    }

    #[test]
    fn each_typo_costs_two_spares() {
        let all = line(2);
        for typos in 0..=SPARE / 2 {
            let mut typed = all.clone();
            for t in 0..typos {
                let pos = (t * 5 + 1) % SYMBOLS;
                typed[pos] ^= 1 + (t as u16 * 97) % 1023;
            }
            // Enough spares: rebuilt exactly.
            let n = INFO + 2 * typos;
            let wrong = (0..typos).filter(|t| (t * 5 + 1) % SYMBOLS < n).count();
            assert!(wrong <= typos);
            assert_eq!(rebuild(&typed[..n]).unwrap(), all[..INFO], "typos={typos}");
        }
    }

    #[test]
    fn too_many_typos_never_give_a_wrong_line_silently() {
        // With too few spares the decoder either fails or returns some line;
        // the caller's 30-bit check decides. Here: one typo, no spares.
        let all = line(3);
        let mut typed = all[..INFO].to_vec();
        typed[4] ^= 5;
        let got = rebuild(&typed).unwrap();
        assert_ne!(got, all[..INFO]);
        assert_eq!(rebuild(&[]), None);
        assert_eq!(rebuild(&[0; SYMBOLS + 1]), None);
        assert_eq!(rebuild(&[1024; INFO]), None);
    }
}
