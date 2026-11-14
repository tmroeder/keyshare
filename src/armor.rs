//! The printable, error-correcting text format.
//!
//! A file (a ciphertext or a share) is written as numbered lines of 20 bytes
//! each, in Crockford base32 (see [`crate::base32`]), framed by a header line
//! that is repeated at the bottom:
//!
//! ```text
//! KEYSHARE-2 SHARE ID=7Q2M-K4XD X=3 N=5 T=3 BYTES=34 LINES=2+2 CHECK=R8VZ
//! 1  0R4G 7HVX 2KQM ... (8 groups of 4)  QF2M
//! ...
//! ```
//!
//! Every line ends with a 4-character checksum (20 bits of SHA-512 over the
//! file id, the line number and the line's bytes), so a mistyped or faded line
//! is caught on its own, and a line can't be mixed up with a line of another
//! file or another position.
//!
//! **Error correction.** The lines are grouped into blocks of `K` data lines
//! plus `P` parity lines (`LINES=K+P`). Within a block, byte column `c` of the
//! lines is a Reed–Solomon codeword over GF(2^8) in evaluation form: the
//! data lines are the values of a polynomial of degree < K at x = 0..K-1, and
//! the parity lines are its values at x = K..K+P-1. So:
//!
//! * any `K` readable lines of a block recover the whole block (unreadable
//!   lines are erasures, found by their checksums), and
//! * with more than `K` readable lines, Berlekamp–Welch also corrects up to
//!   half the surplus of lines whose checksum matched by chance.
//!
//! Error correction is not a security mechanism: the ciphertext's MAC still
//! decides whether the decrypted file is authentic.

use crate::base32;
use crate::container::{ID_LEN, Id};
use crate::crypto::sha512;
use crate::error::{Error, Result, format_err};
use crate::poly::{berlekamp_welch, dot, eval, lagrange_at};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// How to read the characters.
pub const CHARACTERS: &str =
    "Characters are 0-9 and A-Z without I, L, O, U; case and spaces don't matter.";

/// Bytes per line.
pub const LINE_BYTES: usize = 20;
/// Default parity overhead, in percent of the data lines.
pub const DEFAULT_PARITY_PERCENT: u32 = 14;
/// Every block gets at least this many parity lines.
pub const MIN_PARITY_LINES: usize = 2;
/// Largest allowed parity percentage.
pub const MAX_PARITY_PERCENT: u32 = 400;
const MAX_BLOCK_LINES: usize = 255;
const MAX_BYTES: usize = 1 << 30;
const MAGIC: &str = "KEYSHARE-2";

type Line = [u8; LINE_BYTES];

/// What a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An encrypted container.
    Ciphertext,
    /// Share number `x` of `n`; any `t` recover the key.
    Share { x: u8, n: u8, t: u8 },
}

/// The header line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub id: Id,
    /// Payload length in bytes.
    pub bytes: usize,
    /// Data lines per block (`K`).
    pub block_data: usize,
    /// Parity lines per block (`P`).
    pub block_parity: usize,
}

fn parity_for(k: usize, percent: u32) -> usize {
    (k * percent as usize).div_ceil(100).max(MIN_PARITY_LINES)
}

/// Formats an id as `XXXX-XXXX`.
pub fn format_id(id: &Id) -> String {
    let s = base32::encode(id);
    format!("{}-{}", &s[..4], &s[4..])
}

/// Parses an id written as `XXXX-XXXX` (hyphens and case don't matter).
pub fn parse_id(s: &str) -> Option<Id> {
    let s: String = s.chars().filter(|&c| c != '-').collect();
    base32::decode(&s, ID_LEN)?.try_into().ok()
}

fn check20(parts: &[&[u8]]) -> u32 {
    let h = sha512(parts);
    ((h[0] as u32) << 12) | ((h[1] as u32) << 4) | ((h[2] as u32) >> 4)
}

impl Header {
    /// Chooses the block layout for a payload of `bytes` bytes and the given
    /// parity overhead.
    pub fn new(kind: Kind, id: Id, bytes: usize, parity_percent: u32) -> Result<Header> {
        if parity_percent > MAX_PARITY_PERCENT {
            return Err(Error::Invalid(format!(
                "the parity can be at most {MAX_PARITY_PERCENT}%"
            )));
        }
        if bytes == 0 || bytes > MAX_BYTES {
            return Err(Error::Invalid("payload size out of range".into()));
        }
        let d = bytes.div_ceil(LINE_BYTES);
        let k = if d + parity_for(d, parity_percent) <= MAX_BLOCK_LINES {
            d
        } else {
            (1..=MAX_BLOCK_LINES)
                .rev()
                .find(|&k| k + parity_for(k, parity_percent) <= MAX_BLOCK_LINES)
                .expect("k = 1 always fits")
        };
        let h = Header {
            kind,
            id,
            bytes,
            block_data: k,
            block_parity: parity_for(k, parity_percent),
        };
        h.validate()?;
        Ok(h)
    }

    fn validate(&self) -> Result<()> {
        if self.bytes == 0 || self.bytes > MAX_BYTES {
            return format_err("header: BYTES out of range");
        }
        if self.block_data == 0 || self.block_data + self.block_parity > MAX_BLOCK_LINES {
            return format_err("header: LINES out of range");
        }
        if let Kind::Share { x, n, t } = self.kind
            && (x == 0 || x > n || t == 0 || t > n)
        {
            return format_err("header: bad X, N or T");
        }
        Ok(())
    }

    /// Number of data lines.
    pub fn data_lines(&self) -> usize {
        self.bytes.div_ceil(LINE_BYTES)
    }

    /// Number of blocks.
    pub fn blocks(&self) -> usize {
        self.data_lines().div_ceil(self.block_data)
    }

    /// Total number of numbered lines.
    pub fn total_lines(&self) -> usize {
        self.data_lines() + self.blocks() * self.block_parity
    }

    /// For block `b`: (index of its first line, its data line count).
    pub fn block(&self, b: usize) -> (usize, usize) {
        let k = self.block_data.min(self.data_lines() - b * self.block_data);
        (b * (self.block_data + self.block_parity), k)
    }

    /// The block a line belongs to and its position in that block.
    pub fn locate(&self, index: usize) -> (usize, usize) {
        let per = self.block_data + self.block_parity;
        (index / per, index % per)
    }

    fn kind_bytes(&self) -> [u8; 2] {
        match self.kind {
            Kind::Ciphertext => [b'C', 0],
            Kind::Share { x, .. } => [b'S', x],
        }
    }

    fn canonical(&self) -> String {
        let id = format_id(&self.id);
        let lines = format!("{}+{}", self.block_data, self.block_parity);
        match self.kind {
            Kind::Ciphertext => format!(
                "{MAGIC} CIPHERTEXT ID={id} BYTES={} LINES={lines}",
                self.bytes
            ),
            Kind::Share { x, n, t } => {
                format!(
                    "{MAGIC} SHARE ID={id} X={x} N={n} T={t} BYTES={} LINES={lines}",
                    self.bytes
                )
            }
        }
    }

    fn check(&self) -> u32 {
        check20(&[b"keyshare v2 header\0", self.canonical().as_bytes()])
    }

    /// The header line as printed.
    pub fn render(&self) -> String {
        format!(
            "{} CHECK={}",
            self.canonical(),
            base32::encode20(self.check())
        )
    }

    /// Parses and verifies a header line.
    pub fn parse(line: &str) -> Result<Header> {
        let upper = line.trim().to_ascii_uppercase();
        let mut tokens = upper.split_whitespace();
        if tokens.next() != Some(MAGIC) {
            return format_err("not a KEYSHARE-2 header");
        }
        let kind_word = tokens.next().unwrap_or("");
        let mut fields: HashMap<&str, &str> = HashMap::new();
        for t in tokens {
            let (k, v) = t
                .split_once('=')
                .ok_or_else(|| Error::Format(format!("header: bad field {t}")))?;
            if fields.insert(k, v).is_some() {
                return format_err(format!("header: {k} given twice"));
            }
        }
        let get = |k: &str| {
            fields
                .get(k)
                .copied()
                .ok_or_else(|| Error::Format(format!("header: missing {k}")))
        };
        let num = |k: &str| -> Result<usize> {
            get(k)?
                .parse::<usize>()
                .map_err(|_| Error::Format(format!("header: bad {k}")))
        };
        let byte = |k: &str| -> Result<u8> {
            u8::try_from(num(k)?).map_err(|_| Error::Format(format!("header: bad {k}")))
        };
        let kind = match kind_word {
            "CIPHERTEXT" => Kind::Ciphertext,
            "SHARE" => Kind::Share {
                x: byte("X")?,
                n: byte("N")?,
                t: byte("T")?,
            },
            _ => return format_err("header: unknown kind"),
        };
        let id = parse_id(get("ID")?).ok_or_else(|| Error::Format("header: bad ID".into()))?;
        let (k, p) = get("LINES")?
            .split_once('+')
            .ok_or_else(|| Error::Format("header: bad LINES".into()))?;
        let parse = |s: &str| {
            s.parse::<usize>()
                .map_err(|_| Error::Format("header: bad LINES".into()))
        };
        let h = Header {
            kind,
            id,
            bytes: num("BYTES")?,
            block_data: parse(k)?,
            block_parity: parse(p)?,
        };
        let want = if matches!(kind, Kind::Share { .. }) {
            7
        } else {
            4
        };
        if fields.len() != want {
            return format_err("header: unexpected fields");
        }
        h.validate()?;
        let check = base32::decode20(get("CHECK")?)
            .ok_or_else(|| Error::Format("header: bad CHECK".into()))?;
        if check != h.check() {
            return format_err("header checksum mismatch (a typo, or a damaged line)");
        }
        Ok(h)
    }

    fn line_check(&self, index: usize, line: &Line) -> u32 {
        check20(&[
            b"keyshare v2 line\0",
            &self.id,
            &self.kind_bytes(),
            &(index as u32).to_be_bytes(),
            line,
        ])
    }

    fn render_line(&self, index: usize, line: &Line) -> String {
        let width = self.total_lines().to_string().len();
        let chars = base32::encode(line);
        let groups: Vec<&str> = (0..chars.len())
            .step_by(4)
            .map(|i| &chars[i..i + 4])
            .collect();
        format!(
            "{:>width$}  {}  {}",
            index + 1,
            groups.join(" "),
            base32::encode20(self.line_check(index, line))
        )
    }

    /// A one-line description of what the file is.
    pub fn description(&self) -> String {
        match self.kind {
            Kind::Ciphertext => "keyshare ciphertext".to_string(),
            Kind::Share { x, n, t } if t == n => {
                format!("keyshare share {x} of {n}; all {n} shares are needed to decrypt")
            }
            Kind::Share { x, n, t } => {
                format!("keyshare share {x} of {n}; any {t} shares decrypt the file")
            }
        }
    }
}

impl Header {
    /// What is needed to decrypt, as a sentence.
    pub fn requirement(&self) -> String {
        let id = format_id(&self.id);
        match self.kind {
            Kind::Ciphertext => {
                format!("To decrypt it you need these pages and the shares with file id {id}.")
            }
            Kind::Share { n, t, .. } if t == n => {
                format!(
                    "To decrypt the file you need the ciphertext pages and all {n} shares with file id {id}."
                )
            }
            Kind::Share { n, t, .. } => {
                format!(
                    "To decrypt the file you need the ciphertext pages and any {t} of the {n} shares with file id {id}."
                )
            }
        }
    }

    /// The instructions printed above the lines (as `#` comments in files).
    pub fn instructions(&self) -> Vec<String> {
        vec![
            format!("{}.", self.description()),
            format!("File id {}. {} lines.", format_id(&self.id), self.total_lines()),
            "Held by: ________________________________   Date: ______________".to_string(),
            self.requirement(),
            format!("Program: {}", crate::spec::PROJECT_URL),
            "  keyshare decrypt --out FILE CIPHERTEXT SHARE...".to_string(),
            "  keyshare type OUTPUT   (type a printed page back in; unreadable lines can be skipped)".to_string(),
            CHARACTERS.to_string(),
            "Without the program: see \"KEYSHARE-2: how to recover the file\" (keyshare spec).".to_string(),
        ]
    }
}

/// Splits a typed or scanned line into (optional line number, the 36 base32
/// characters of data and checksum). Spaces, hyphens and a ':' or '.' after the
/// number are ignored.
fn split_line(text: &str) -> Option<(Option<usize>, String)> {
    let mut tokens: Vec<&str> = text.split_whitespace().collect();
    let mut number = None;
    if let Some(first) = tokens.first() {
        let t = first.trim_end_matches([':', '.']);
        if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) && tokens.len() > 1 {
            number = t.parse().ok();
            tokens.remove(0);
        }
    }
    let chars: String = tokens.concat().chars().filter(|&c| c != '-').collect();
    (chars.chars().count() == 32 + 4).then_some((number, chars))
}

/// What happened to an offered line.
#[derive(Debug, PartialEq, Eq)]
pub enum LineResult {
    /// Accepted as line `index` (0-based).
    Accepted(usize),
    /// The line has the wrong number of characters or invalid characters.
    Malformed,
    /// The characters don't match the checksum: a typo or damage.
    ChecksumMismatch,
}

/// What [`Collector::next`] says to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Ask for this line (0-based index).
    Line(usize),
    /// Enough lines to recover the payload.
    Done,
    /// Block `block` can't be recovered: it has `have` good lines and needs
    /// `need`, and no lines are left to try.
    Impossible {
        block: usize,
        have: usize,
        need: usize,
    },
}

/// What was repaired.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    /// 1-based numbers of lines that were missing or failed their checksum.
    pub missing: Vec<usize>,
    /// 1-based numbers of lines that passed their checksum but were wrong
    /// (caught by the error-correcting code).
    pub corrected: Vec<usize>,
}

impl Report {
    /// True if nothing needed repair.
    pub fn clean(&self) -> bool {
        self.missing.is_empty() && self.corrected.is_empty()
    }
}

/// Collects lines (all at once from a file, or one at a time as they're
/// typed) and recovers the payload.
pub struct Collector {
    pub header: Header,
    lines: Vec<Option<Line>>,
    unavailable: Vec<bool>,
}

impl Collector {
    pub fn new(header: Header) -> Collector {
        let n = header.total_lines();
        Collector {
            header,
            lines: vec![None; n],
            unavailable: vec![false; n],
        }
    }

    fn parse_payload(&self, chars: &str) -> Option<(Line, u32)> {
        let line: Line = base32::decode(&chars[..32], LINE_BYTES)?.try_into().ok()?;
        Some((line, base32::decode20(&chars[32..])?))
    }

    /// Offers `text` as line `index` (0-based). If the text carries a
    /// different line number whose checksum matches, it's stored there.
    pub fn offer(&mut self, index: usize, text: &str) -> LineResult {
        let Some((number, chars)) = split_line(text) else {
            return LineResult::Malformed;
        };
        let Some((line, check)) = self.parse_payload(&chars) else {
            return LineResult::Malformed;
        };
        let mut candidates = vec![index];
        if let Some(n) = number.filter(|&n| n >= 1 && n <= self.lines.len() && n - 1 != index) {
            candidates.insert(0, n - 1);
        }
        for i in candidates {
            if i < self.lines.len() && self.header.line_check(i, &line) == check {
                self.lines[i] = Some(line);
                return LineResult::Accepted(i);
            }
        }
        LineResult::ChecksumMismatch
    }

    /// Records that line `index` can't be read.
    pub fn skip(&mut self, index: usize) {
        if index < self.unavailable.len() {
            self.unavailable[index] = true;
        }
    }

    fn good_in_block(&self, b: usize) -> (usize, usize, usize, bool) {
        let (start, k) = self.header.block(b);
        let len = k + self.header.block_parity;
        let good = (start..start + len)
            .filter(|&i| self.lines[i].is_some())
            .count();
        let all_data = (start..start + k).all(|i| self.lines[i].is_some());
        (start, k, good, all_data)
    }

    /// The next line worth asking for, or whether we're done.
    pub fn next(&self) -> Next {
        for b in 0..self.header.blocks() {
            let (start, k, good, all_data) = self.good_in_block(b);
            if all_data || good >= k {
                continue;
            }
            let len = k + self.header.block_parity;
            match (start..start + len).find(|&i| self.lines[i].is_none() && !self.unavailable[i]) {
                Some(i) => return Next::Line(i),
                None => {
                    return Next::Impossible {
                        block: b,
                        have: good,
                        need: k,
                    };
                }
            }
        }
        Next::Done
    }

    /// Recovers the payload from the lines collected so far.
    pub fn finish(&self) -> Result<(Zeroizing<Vec<u8>>, Report)> {
        let h = &self.header;
        let mut report = Report::default();
        let mut out = Zeroizing::new(Vec::with_capacity(h.data_lines() * LINE_BYTES));
        let mut basis_cache: HashMap<(usize, usize), Vec<u8>> = HashMap::new();
        for b in 0..h.blocks() {
            let (start, k) = h.block(b);
            let len = k + h.block_parity;
            let good: Vec<usize> = (0..len)
                .filter(|&p| self.lines[start + p].is_some())
                .collect();
            report.missing.extend(
                (0..len)
                    .filter(|&p| self.lines[start + p].is_none())
                    .map(|p| start + p + 1),
            );
            if good.len() < k {
                return Err(Error::Unrecoverable(format!(
                    "block {} (lines {}-{}) has only {} readable lines and needs {}",
                    b + 1,
                    start + 1,
                    start + len,
                    good.len(),
                    k
                )));
            }
            let present = |p: usize| self.lines[start + p].is_some();
            let value = |p: usize, c: usize| self.lines[start + p].as_ref().expect("present")[c];
            let col =
                |c: usize, ps: &[usize]| -> Vec<u8> { ps.iter().map(|&p| value(p, c)).collect() };
            // Interpolate from k good lines (the data lines themselves when
            // they're all readable), fill in missing data lines, and check that
            // every other readable line agrees.
            let all_data = (0..k).all(present);
            let base: Vec<usize> = if all_data {
                (0..k).collect()
            } else {
                good[..k].to_vec()
            };
            let base_x: Vec<u8> = base.iter().map(|&p| p as u8).collect();
            let fill: Vec<usize> = (0..k).filter(|&p| !present(p)).collect();
            let verify: Vec<usize> = good.iter().copied().filter(|p| !base.contains(p)).collect();
            let mut basis = |p: usize| -> Vec<u8> {
                if all_data {
                    basis_cache
                        .entry((k, p))
                        .or_insert_with(|| lagrange_at(&base_x, p as u8))
                        .clone()
                } else {
                    lagrange_at(&base_x, p as u8)
                }
            };
            let fill_b: Vec<Vec<u8>> = fill.iter().map(|&p| basis(p)).collect();
            let verify_b: Vec<Vec<u8>> = verify.iter().map(|&p| basis(p)).collect();
            let mut block = vec![[0u8; LINE_BYTES]; k];
            for (p, row) in block.iter_mut().enumerate() {
                if present(p) {
                    *row = *self.lines[start + p].as_ref().expect("present");
                }
            }
            let mut consistent = true;
            for c in 0..LINE_BYTES {
                let ys = col(c, &base);
                for (i, &p) in fill.iter().enumerate() {
                    block[p][c] = dot(&ys, &fill_b[i]);
                }
                for (i, &p) in verify.iter().enumerate() {
                    if dot(&ys, &verify_b[i]) != value(p, c) {
                        consistent = false;
                    }
                }
            }
            if !consistent {
                // Some line passed its checksum by chance: correct with
                // Berlekamp–Welch over all good lines.
                let xs: Vec<u8> = good.iter().map(|&p| p as u8).collect();
                let mut wrong = vec![false; len];
                for c in 0..LINE_BYTES {
                    let ys = col(c, &good);
                    let f = berlekamp_welch(&xs, &ys, k).ok_or_else(|| {
                        Error::Unrecoverable(format!(
                            "block {} has too many damaged lines to correct",
                            b + 1
                        ))
                    })?;
                    for (p, row) in block.iter_mut().enumerate() {
                        row[c] = eval(&f, p as u8);
                    }
                    for (i, &p) in good.iter().enumerate() {
                        if eval(&f, p as u8) != ys[i] {
                            wrong[p] = true;
                        }
                    }
                }
                report
                    .corrected
                    .extend((0..len).filter(|&p| wrong[p]).map(|p| start + p + 1));
            }
            for row in &block {
                out.extend_from_slice(row);
            }
        }
        out.truncate(h.bytes);
        Ok((out, report))
    }
}

/// Encodes `payload` as printable text under `header`.
pub fn encode(header: &Header, payload: &[u8]) -> String {
    assert_eq!(payload.len(), header.bytes);
    let mut s = String::new();
    for line in header.instructions() {
        s.push_str("# ");
        s.push_str(&line);
        s.push('\n');
    }
    s.push('\n');
    s.push_str(&header.render());
    s.push('\n');
    let mut index = 0;
    let mut cache: HashMap<(usize, usize), Vec<u8>> = HashMap::new();
    for b in 0..header.blocks() {
        let (_, k) = header.block(b);
        let rows: Vec<Line> = (0..k)
            .map(|j| {
                let mut row = [0u8; LINE_BYTES];
                let off = (b * header.block_data + j) * LINE_BYTES;
                let end = (off + LINE_BYTES).min(payload.len());
                row[..end - off].copy_from_slice(&payload[off..end]);
                row
            })
            .collect();
        let xs: Vec<u8> = (0..k as u8).collect();
        for row in &rows {
            s.push_str(&header.render_line(index, row));
            s.push('\n');
            index += 1;
        }
        for j in 0..header.block_parity {
            let x = k + j;
            let basis = cache
                .entry((k, x))
                .or_insert_with(|| lagrange_at(&xs, x as u8));
            let mut row = [0u8; LINE_BYTES];
            for (c, out) in row.iter_mut().enumerate() {
                let col: Vec<u8> = rows.iter().map(|r| r[c]).collect();
                *out = dot(&col, basis);
            }
            s.push_str(&header.render_line(index, &row));
            s.push('\n');
            index += 1;
        }
        if b + 1 < header.blocks() {
            s.push('\n');
        }
    }
    s.push_str(&header.render());
    s.push('\n');
    s
}

/// True if `text` looks like a KEYSHARE-2 file.
pub fn is_armored(text: &str) -> bool {
    text.lines()
        .any(|l| l.trim_start().to_ascii_uppercase().starts_with(MAGIC))
}

/// A decoded file.
pub struct Decoded {
    pub header: Header,
    pub payload: Zeroizing<Vec<u8>>,
    pub report: Report,
}

/// Parses a KEYSHARE-2 file, repairing what it can.
pub fn decode(text: &str) -> Result<Decoded> {
    let mut header = None;
    let mut header_err = None;
    let mut body = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.to_ascii_uppercase().starts_with(MAGIC) {
            match Header::parse(line) {
                Ok(h) if header.is_none() => header = Some(h),
                Ok(h) => {
                    if Some(&h) != header.as_ref() {
                        return format_err("the two header lines disagree");
                    }
                }
                Err(e) => header_err = Some(e),
            }
            continue;
        }
        body.push(line);
    }
    let Some(header) = header else {
        return Err(header_err.unwrap_or_else(|| Error::Format("no KEYSHARE-2 header line".into())));
    };
    let mut c = Collector::new(header.clone());
    // Lines carry their numbers; fall back to their position for lines
    // whose number is damaged.
    for (pos, line) in body.iter().enumerate() {
        if let LineResult::Accepted(_) = c.offer(pos, line) {}
    }
    let (payload, report) = c.finish()?;
    Ok(Decoded {
        header,
        payload,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn header(bytes: usize, pct: u32) -> Header {
        Header::new(
            Kind::Share { x: 3, n: 5, t: 3 },
            [1, 2, 3, 4, 5],
            bytes,
            pct,
        )
        .unwrap()
    }

    #[test]
    fn header_round_trip_and_checksum() {
        let h = header(34, 14);
        let line = h.render();
        assert_eq!(Header::parse(&line).unwrap(), h);
        assert_eq!(Header::parse(&line.to_lowercase()).unwrap(), h);
        // Any single-character change is caught.
        for (i, c) in line.char_indices() {
            if c == ' ' {
                continue;
            }
            for r in ['0', '7', 'Z', 'X'] {
                if r == c {
                    continue;
                }
                let mut s = line.clone();
                s.replace_range(i..i + 1, &r.to_string());
                if let Ok(h2) = Header::parse(&s) {
                    assert_eq!(h2, h, "accepted a changed header: {s}");
                }
            }
        }
        let c = Header::new(Kind::Ciphertext, [9; 5], 1000, 14).unwrap();
        assert_eq!(Header::parse(&c.render()).unwrap(), c);
    }

    #[test]
    fn layout() {
        let h = header(34, 14);
        assert_eq!(
            (h.data_lines(), h.block_data, h.block_parity, h.blocks()),
            (2, 2, 2, 1)
        );
        let h = header(20 * 223, 14);
        assert_eq!((h.block_data, h.block_parity, h.blocks()), (223, 32, 1));
        let h = header(20 * 1000, 14);
        assert!(h.block_data + h.block_parity <= 255);
        assert_eq!(h.blocks(), 1000usize.div_ceil(h.block_data));
        assert!(Header::new(Kind::Ciphertext, [0; 5], 10, 401).is_err());
        let h = header(100, 100);
        assert_eq!((h.block_data, h.block_parity), (5, 5));
    }

    #[test]
    fn round_trip_many_sizes() {
        for n in [1usize, 19, 20, 21, 34, 400, 4460, 20_000] {
            let p = payload(n, n as u8);
            let h = header(n, 14);
            let d = decode(&encode(&h, &p)).unwrap();
            assert_eq!(&*d.payload, &p);
            assert_eq!(d.header, h);
            assert!(d.report.clean());
        }
    }

    fn numbered_lines(text: &str) -> Vec<usize> {
        text.lines()
            .enumerate()
            .filter(|(_, l)| l.trim().chars().next().is_some_and(|c| c.is_ascii_digit()))
            .map(|(i, _)| i)
            .collect()
    }

    fn damage(text: &str, which: &[usize], f: impl Fn(&str) -> String) -> String {
        let idx = numbered_lines(text);
        text.lines()
            .enumerate()
            .map(|(i, l)| {
                if which.iter().any(|&w| idx[w] == i) {
                    f(l)
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn recovers_any_p_missing_lines_per_block() {
        let p = payload(400, 7); // 20 data lines, 3 parity
        let h = header(400, 14);
        assert_eq!((h.block_data, h.block_parity), (20, 3));
        let text = encode(&h, &p);
        let total = h.total_lines();
        for a in 0..total {
            for b in a + 1..total {
                for cc in [b + 1, total - 1] {
                    if cc <= b || cc >= total {
                        continue;
                    }
                    let t = damage(&text, &[a, b, cc], |_| String::new());
                    let d = decode(&t).unwrap();
                    assert_eq!(&*d.payload, &p);
                    assert_eq!(d.report.missing, vec![a + 1, b + 1, cc + 1]);
                }
            }
        }
        // One more is too many.
        let t = damage(&text, &[0, 1, 2, 3], |_| String::new());
        assert!(matches!(decode(&t), Err(Error::Unrecoverable(_))));
    }

    #[test]
    fn typos_are_caught_by_line_checksums() {
        let p = payload(200, 1);
        let h = header(200, 30);
        let text = encode(&h, &p);
        // Change one character in a line: that line becomes an erasure.
        let t = damage(&text, &[4], |l| {
            let mut s = l.to_string();
            let i = s.len() - 10;
            let c = if &s[i..i + 1] == "7" { "8" } else { "7" };
            s.replace_range(i..i + 1, c);
            s
        });
        let d = decode(&t).unwrap();
        assert_eq!(&*d.payload, &p);
        assert_eq!(d.report.missing, vec![5]);
    }

    #[test]
    fn confusable_characters_and_spacing_are_tolerated() {
        let p = payload(60, 9);
        let h = header(60, 14);
        let text = encode(&h, &p);
        // Lower case, O for 0, l for 1 and no spaces in the data part.
        let messy = damage(&text, &[0, 1, 2], |l| {
            let l = l.trim_start();
            let n = l.chars().take_while(|c| c.is_ascii_digit()).count();
            let rest: String = l[n..]
                .to_lowercase()
                .replace('0', "o")
                .replace('1', "l")
                .split_whitespace()
                .collect();
            format!("{}: {rest}", &l[..n])
        });
        let d = decode(&messy).unwrap();
        assert_eq!(&*d.payload, &p);
        assert!(d.report.clean(), "{:?}", d.report);
    }

    #[test]
    fn line_moved_between_files_or_positions_is_rejected() {
        let h = header(100, 14);
        let p = payload(100, 3);
        let text = encode(&h, &p);
        let other = encode(
            &Header {
                id: [9, 9, 9, 9, 9],
                ..h.clone()
            },
            &p,
        );
        let idx = numbered_lines(&text);
        let lines: Vec<&str> = text.lines().collect();
        let olines: Vec<&str> = other.lines().collect();
        let mut mixed: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
        mixed[idx[1]] = olines[idx[1]].to_string(); // same position, other file
        mixed[idx[2]] = lines[idx[3]].to_string(); // line 4 duplicated as line 3
        let d = decode(&mixed.join("\n")).unwrap();
        assert_eq!(&*d.payload, &p);
        assert_eq!(d.report.missing, vec![2, 3]);
    }

    #[test]
    fn header_damage_uses_the_footer() {
        let h = header(80, 14);
        let p = payload(80, 4);
        let text = encode(&h, &p);
        let broken = text.replacen("KEYSHARE-2 SHARE ID=", "KEYSHARE-2 SHARE ID=Z", 1);
        assert_eq!(&*decode(&broken).unwrap().payload, &p);
        let both = text.replace("KEYSHARE-2 SHARE ID=", "KEYSHARE-2 SHARE ID=Z");
        assert!(decode(&both).is_err());
    }

    /// If a wrong line slips past its checksum (by forging it here),
    /// Berlekamp–Welch corrects it when the block has spare lines.
    #[test]
    fn undetected_errors_are_corrected() {
        let h = header(200, 50); // 10 data + 5 parity lines
        let p = payload(200, 5);
        let text = encode(&h, &p);
        let mut c = Collector::new(h.clone());
        let body: Vec<&str> = text
            .lines()
            .filter(|l| l.trim().chars().next().is_some_and(|c| c.is_ascii_digit()))
            .collect();
        for (i, l) in body.iter().enumerate() {
            assert_eq!(c.offer(i, l), LineResult::Accepted(i));
        }
        // Forge line 4 with a wrong value but a "valid" checksum, as a chance
        // collision would.
        let mut bad = c.lines[3].unwrap();
        bad[0] ^= 0x55;
        bad[7] ^= 0x01;
        c.lines[3] = Some(bad);
        let mut bad2 = c.lines[12].unwrap();
        bad2[19] ^= 0x80;
        c.lines[12] = Some(bad2);
        let (out, report) = c.finish().unwrap();
        assert_eq!(&*out, &p);
        assert_eq!(report.corrected, vec![4, 13]);
    }

    #[test]
    fn collector_asks_only_for_needed_lines() {
        let h = header(100, 60); // 5 data, 3 parity
        let p = payload(100, 6);
        let text = encode(&h, &p);
        let body: Vec<&str> = text
            .lines()
            .filter(|l| l.trim().chars().next().is_some_and(|c| c.is_ascii_digit()))
            .collect();
        let mut c = Collector::new(h);
        assert_eq!(c.next(), Next::Line(0));
        c.offer(0, body[0]);
        c.skip(1); // unreadable
        assert_eq!(c.next(), Next::Line(2));
        for i in 2..5 {
            assert_eq!(c.offer(i, body[i]), LineResult::Accepted(i));
        }
        // Data line 2 is missing, so one parity line is needed.
        assert_eq!(c.next(), Next::Line(5));
        assert_eq!(c.offer(5, "garbage"), LineResult::Malformed);
        assert_eq!(c.next(), Next::Line(5));
        c.offer(5, body[5]);
        assert_eq!(c.next(), Next::Done);
        assert_eq!(&*c.finish().unwrap().0, &p);
    }

    #[test]
    fn collector_reports_impossible() {
        let h = header(40, 0); // 2 data, 2 parity
        let mut c = Collector::new(h);
        for i in 0..3 {
            c.skip(i);
        }
        assert_eq!(c.next(), Next::Line(3));
        c.skip(3);
        assert_eq!(
            c.next(),
            Next::Impossible {
                block: 0,
                have: 0,
                need: 2
            }
        );
    }
}
