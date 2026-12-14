//! Forward error correction for the printed format.
//!
//! A payload is cut into lines of [`LINE_BYTES`] bytes (the last padded with
//! zeros) and the lines into blocks of `k` data lines (the last block may be
//! shorter: `kb` lines). Each block gets `p` parity lines. Within a block,
//! byte column `c` is a Reed–Solomon codeword in evaluation form: data line
//! `j` holds the value at `x = j` of the polynomial of degree < kb through
//! the data, and parity line `j` its value at `x = kb + j`.
//!
//! Decoding gets the lines with a flag saying which were read (the others are
//! erasures). Any `kb` read lines of a block determine it. With more, the
//! extra lines are checked, and if some disagree, Berlekamp–Welch corrects up
//! to half the surplus of wrong lines.
//!
//! Lines are flat: line `i` is `lines[i * LINE_BYTES .. (i + 1) * LINE_BYTES]`.

use crate::poly::{berlekamp_welch, eval};
use crate::shamir::recover_at;
use crate::sharing::{consistent, prefix, wipe};
use alloc::vec::Vec;

/// Bytes per line.
pub const LINE_BYTES: usize = 20;
/// Lines per block, at most: the evaluation points are bytes.
pub const MAX_BLOCK_LINES: usize = 255;

/// Why decoding failed.
pub enum Error {
    /// The layout is invalid: no data lines per block, more than
    /// [`MAX_BLOCK_LINES`] lines per block, an empty payload, or the wrong
    /// number of lines.
    BadLayout,
    /// Block `block` has only `have` read lines and needs `need`.
    TooFewLines {
        block: usize,
        have: usize,
        need: usize,
    },
    /// Block `block` has too many wrong lines to correct.
    TooManyErrors { block: usize },
}

/// A decoded payload.
pub struct Decoded {
    /// The payload.
    pub payload: Vec<u8>,
    /// Indices of read lines that were wrong and were corrected, in order.
    pub corrected: Vec<usize>,
}

/// Number of data lines for a payload of `bytes` bytes.
pub fn data_lines(bytes: usize) -> usize {
    bytes / LINE_BYTES + if bytes % LINE_BYTES == 0 { 0 } else { 1 }
}

/// Number of blocks with `k` data lines each (the last may have fewer).
pub fn blocks(bytes: usize, k: usize) -> usize {
    let d = data_lines(bytes);
    d / k + if d % k == 0 { 0 } else { 1 }
}

/// Total number of lines.
pub fn total_lines(bytes: usize, k: usize, p: usize) -> usize {
    data_lines(bytes) + blocks(bytes, k) * p
}

/// Number of data lines in block `b`.
pub fn block_data(bytes: usize, k: usize, b: usize) -> usize {
    let rest = data_lines(bytes) - b * k;
    if rest < k { rest } else { k }
}

/// Whether `k` and `p` give a valid layout for a payload of `bytes` bytes.
pub fn layout_ok(bytes: usize, k: usize, p: usize) -> bool {
    bytes > 0 && k > 0 && k <= MAX_BLOCK_LINES && p <= MAX_BLOCK_LINES - k
}

/// The `kb` data lines of block `b`: the payload's bytes, zero-padded.
fn block_rows(payload: &[u8], k: usize, b: usize, kb: usize) -> Vec<u8> {
    let mut rows: Vec<u8> = Vec::new();
    let start = b * k * LINE_BYTES;
    let mut i = 0;
    while i < kb * LINE_BYTES {
        if start + i < payload.len() {
            rows.push(payload[start + i]);
        } else {
            rows.push(0);
        }
        i += 1;
    }
    rows
}

/// The points `0, 1, ..., n - 1` as bytes (`n ≤ 256`).
fn positions(n: usize) -> Vec<u8> {
    let mut xs: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < n {
        xs.push(j as u8);
        j += 1;
    }
    xs
}

/// Appends `v` to `out`.
fn append(out: &mut Vec<u8>, v: &[u8]) {
    let mut i = 0;
    while i < v.len() {
        out.push(v[i]);
        i += 1;
    }
}

/// The lines of block `b`: its data lines, then `p` parity lines.
fn encode_block(payload: &[u8], k: usize, p: usize, b: usize, kb: usize, out: &mut Vec<u8>) {
    let mut rows = block_rows(payload, k, b, kb);
    append(out, &rows);
    let xs = positions(kb);
    let mut j = 0;
    while j < p {
        let parity = recover_at(&xs, &rows, LINE_BYTES, (kb + j) as u8);
        append(out, &parity);
        j += 1;
    }
    wipe(&mut rows);
}

/// Encodes `payload` into lines, with `k` data lines and `p` parity lines per
/// block. Returns `None` if the layout is invalid.
pub fn encode(payload: &[u8], k: usize, p: usize) -> Option<Vec<u8>> {
    if !layout_ok(payload.len(), k, p) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let nb = blocks(payload.len(), k);
    let mut b = 0;
    while b < nb {
        let kb = block_data(payload.len(), k, b);
        encode_block(payload, k, p, b, kb, &mut out);
        b += 1;
    }
    Some(out)
}

/// The positions in block `b` (starting at line `start`, `len` lines) of the
/// lines that were read.
fn read_positions(present: &[bool], start: usize, len: usize) -> Vec<u8> {
    let mut xs: Vec<u8> = Vec::new();
    let mut q = 0;
    while q < len {
        if present[start + q] {
            xs.push(q as u8);
        }
        q += 1;
    }
    xs
}

/// The lines at the positions `xs` of the block starting at `start`, one after
/// another.
fn read_lines(lines: &[u8], start: usize, xs: &[u8]) -> Vec<u8> {
    let mut ys: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < xs.len() {
        let base = (start + xs[j] as usize) * LINE_BYTES;
        let mut c = 0;
        while c < LINE_BYTES {
            ys.push(lines[base + c]);
            c += 1;
        }
        j += 1;
    }
    ys
}

/// Byte `c` of every read line.
fn column(ys: &[u8], n: usize, c: usize) -> Vec<u8> {
    let mut col: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < n {
        col.push(ys[j * LINE_BYTES + c]);
        j += 1;
    }
    col
}

/// Decodes byte column `c` with Berlekamp–Welch: writes the values at
/// `0 .. kb` into `rows` and marks in `wrong` the read lines that disagree.
fn decode_column(
    xs: &[u8],
    ys: &[u8],
    kb: usize,
    c: usize,
    rows: &mut [u8],
    wrong: &mut [bool; 256],
) -> bool {
    let mut col = column(ys, xs.len(), c);
    let mut f = match berlekamp_welch(xs, &col, kb) {
        Some(f) => f,
        None => {
            wipe(&mut col);
            return false;
        }
    };
    let mut q = 0;
    while q < kb {
        rows[q * LINE_BYTES + c] = eval(&f, q as u8);
        q += 1;
    }
    let mut j = 0;
    while j < xs.len() {
        if eval(&f, xs[j]) != col[j] {
            wrong[xs[j] as usize] = true;
        }
        j += 1;
    }
    wipe(&mut col);
    wipe(&mut f);
    true
}

/// Decodes one block from its read lines (positions `xs`, lines `ys`):
/// appends its `kb` data lines to `out` and the indices of corrected lines
/// (block starting at line `start`) to `corrected`.
fn decode_block(
    xs: &[u8],
    ys: &[u8],
    kb: usize,
    b: usize,
    start: usize,
    out: &mut Vec<u8>,
    corrected: &mut Vec<usize>,
) -> Result<(), Error> {
    if consistent(xs, ys, kb, LINE_BYTES) {
        let base = prefix(xs, kb);
        let mut q = 0;
        while q < kb {
            let mut row = recover_at(&base, ys, LINE_BYTES, q as u8);
            append(out, &row);
            wipe(&mut row);
            q += 1;
        }
        return Ok(());
    }
    let mut rows: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < kb * LINE_BYTES {
        rows.push(0);
        i += 1;
    }
    let mut wrong = [false; 256];
    let mut c = 0;
    while c < LINE_BYTES {
        if !decode_column(xs, ys, kb, c, &mut rows, &mut wrong) {
            wipe(&mut rows);
            return Err(Error::TooManyErrors { block: b });
        }
        c += 1;
    }
    append(out, &rows);
    wipe(&mut rows);
    let mut q = 0;
    while q < 256 {
        if wrong[q] {
            corrected.push(start + q);
        }
        q += 1;
    }
    Ok(())
}

/// Decodes block `b`, appending its data lines to `out`.
#[allow(clippy::too_many_arguments)]
fn decode_one(
    lines: &[u8],
    present: &[bool],
    bytes: usize,
    k: usize,
    p: usize,
    b: usize,
    out: &mut Vec<u8>,
    corrected: &mut Vec<usize>,
) -> Result<(), Error> {
    let kb = block_data(bytes, k, b);
    let start = b * (k + p);
    let xs = read_positions(present, start, kb + p);
    if xs.len() < kb {
        return Err(Error::TooFewLines {
            block: b,
            have: xs.len(),
            need: kb,
        });
    }
    let mut ys = read_lines(lines, start, &xs);
    let r = decode_block(&xs, &ys, kb, b, start, out, corrected);
    wipe(&mut ys);
    r
}

/// Decodes the payload of `bytes` bytes from its lines, `k` data and `p`
/// parity lines per block. `present[i]` says whether line `i` was read; the
/// contents of the other lines are ignored.
pub fn decode(
    lines: &[u8],
    present: &[bool],
    bytes: usize,
    k: usize,
    p: usize,
) -> Result<Decoded, Error> {
    if !layout_ok(bytes, k, p) {
        return Err(Error::BadLayout);
    }
    let total = total_lines(bytes, k, p);
    if present.len() != total || lines.len() / LINE_BYTES != total || lines.len() % LINE_BYTES != 0
    {
        return Err(Error::BadLayout);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut corrected: Vec<usize> = Vec::new();
    let nb = blocks(bytes, k);
    let mut status: Result<(), Error> = Ok(());
    let mut b = 0;
    while b < nb {
        status = match status {
            Ok(()) => decode_one(lines, present, bytes, k, p, b, &mut out, &mut corrected),
            Err(e) => Err(e),
        };
        b += 1;
    }
    match status {
        Ok(()) => {}
        Err(e) => {
            wipe(&mut out);
            return Err(e);
        }
    }
    let mut payload: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes {
        payload.push(out[i]);
        i += 1;
    }
    wipe(&mut out);
    Ok(Decoded { payload, corrected })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn payload(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect()
    }

    #[test]
    fn round_trip_with_erasures() {
        for (n, k, p) in [
            (1usize, 1usize, 2usize),
            (34, 2, 2),
            (400, 20, 3),
            (4000, 30, 5),
        ] {
            let pl = payload(n);
            let lines = encode(&pl, k, p).ok_or(()).unwrap();
            let total = total_lines(n, k, p);
            assert_eq!(lines.len(), total * LINE_BYTES);
            let all = vec![true; total];
            let d = decode(&lines, &all, n, k, p).ok().unwrap();
            assert_eq!(d.payload, pl);
            assert!(d.corrected.is_empty());
            // Drop the first p lines of every block.
            let mut present = vec![true; total];
            let mut garbled = lines.clone();
            for b in 0..blocks(n, k) {
                for q in 0..p.min(block_data(n, k, b)) {
                    let i = b * (k + p) + q;
                    present[i] = false;
                    garbled[i * LINE_BYTES] ^= 0xff;
                }
            }
            let d = decode(&garbled, &present, n, k, p).ok().unwrap();
            assert_eq!(d.payload, pl);
        }
    }

    #[test]
    fn corrects_wrong_lines() {
        let (n, k, p) = (400, 20, 6);
        let pl = payload(n);
        let mut lines = encode(&pl, k, p).ok_or(()).unwrap();
        let total = total_lines(n, k, p);
        for i in [3usize, 11, 25] {
            lines[i * LINE_BYTES + 5] ^= 0x5a;
        }
        let d = decode(&lines, &vec![true; total], n, k, p).ok().unwrap();
        assert_eq!(d.payload, pl);
        assert_eq!(d.corrected, vec![3, 11, 25]);
    }
}
