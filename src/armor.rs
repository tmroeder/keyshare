//! The printable, error-correcting text format.
//!
//! A file (a ciphertext or a share) is written as numbered lines of 20 bytes
//! each, in Crockford base32 (see [`crate::base32`]), framed by a header line
//! that is repeated at the bottom:
//!
//! ```text
//! KEYSHARE-3 SHARE ID=7Q2M-K4XD X=3 N=5 T=3 BYTES=34 LINES=2+3 CHECK=R8VZ
//!  1  0R4G 7HVX 2KQM ... (8 groups of 4)  QF2M7X | AB12 CD34 ... (6 groups of 4)
//! ...
//! ```
//!
//! Every line has a 6-character check (30 bits of SHA-512 over the file id,
//! the line number and the line's bytes), so a mistyped or faded line is
//! caught on its own, and a line can't be mixed up with a line of another
//! file or another position. After the `|` come 24 spare characters: a
//! Reed–Solomon code within the line (over GF(2^10), two characters per
//! symbol), so that typos are corrected by typing a few of them. A line typed
//! without typos needs none; each typo costs about four.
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

use crate::container::Id;
use crate::crypto::RustCrypto;
use crate::error::{Error, Result, format_err};
use keyshare_core::fec;
use keyshare_core::text as core;
use zeroize::Zeroizing;

/// How to read the characters.
pub const CHARACTERS: &str =
    "Characters are 0-9 and A-Z without I, L, O, U; case and spaces don't matter.";

/// Bytes per line.
pub const LINE_BYTES: usize = 20;
/// Characters of a line before the `|` (data and check), and after it.
pub use core::{LINE_CHARS, SPARE_CHARS};

/// How many characters of a line were typed (after its number, if any).
pub fn typed_chars(text: &str) -> usize {
    core::typed_chars(text.as_bytes())
}

/// The text to offer for a line being typed. `pending` is what was typed for
/// it so far that didn't check out; `input` continues it (more spare
/// characters) when it is too short to be a whole line, and replaces it
/// otherwise.
pub fn continue_line(pending: Option<&str>, input: &str) -> String {
    match pending {
        Some(p) if typed_chars(input) < LINE_CHARS => format!("{p} {input}"),
        _ => input.to_string(),
    }
}
/// Default parity overhead, in percent of the data lines.
pub const DEFAULT_PARITY_PERCENT: u32 = 25;
/// Every block gets at least this many parity lines.
pub const MIN_PARITY_LINES: usize = 3;
/// Largest allowed parity percentage.
pub const MAX_PARITY_PERCENT: u32 = 400;
const MAX_BLOCK_LINES: usize = 255;
const MAX_BYTES: usize = 1 << 30;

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

fn text(v: Vec<u8>) -> String {
    String::from_utf8(v).expect("the core writes ASCII")
}

/// Formats an id as `XXXX-XXXX`.
pub fn format_id(id: &Id) -> String {
    text(core::format_id(id))
}

/// Parses an id written as `XXXX-XXXX` (hyphens and case don't matter).
pub fn parse_id(s: &str) -> Option<Id> {
    core::parse_id(s.as_bytes())?.try_into().ok()
}

impl Header {
    fn to_core(&self) -> core::Header {
        let (share, x, n, t) = match self.kind {
            Kind::Ciphertext => (false, 0, 0, 0),
            Kind::Share { x, n, t } => (true, x, n, t),
        };
        core::Header {
            share,
            x,
            n,
            t,
            id: self.id.to_vec(),
            bytes: self.bytes,
            k: self.block_data,
            p: self.block_parity,
        }
    }

    fn from_core(h: &core::Header) -> Header {
        Header {
            kind: if h.share {
                Kind::Share {
                    x: h.x,
                    n: h.n,
                    t: h.t,
                }
            } else {
                Kind::Ciphertext
            },
            id: h
                .id
                .as_slice()
                .try_into()
                .expect("a valid header has a 5-byte id"),
            bytes: h.bytes,
            block_data: h.k,
            block_parity: h.p,
        }
    }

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
        if !core::header_valid(&h.to_core()) {
            return format_err("header: values out of range");
        }
        Ok(h)
    }

    /// Number of data lines.
    pub fn data_lines(&self) -> usize {
        fec::data_lines(self.bytes)
    }

    /// Number of blocks.
    pub fn blocks(&self) -> usize {
        fec::blocks(self.bytes, self.block_data)
    }

    /// Total number of numbered lines.
    pub fn total_lines(&self) -> usize {
        fec::total_lines(self.bytes, self.block_data, self.block_parity)
    }

    /// For block `b`: (index of its first line, its data line count).
    pub fn block(&self, b: usize) -> (usize, usize) {
        (
            b * (self.block_data + self.block_parity),
            fec::block_data(self.bytes, self.block_data, b),
        )
    }

    /// The block a line belongs to and its position in that block.
    pub fn locate(&self, index: usize) -> (usize, usize) {
        let per = self.block_data + self.block_parity;
        (index / per, index % per)
    }

    /// The header line, with its checksum.
    pub fn render(&self) -> String {
        text(core::render_header(&RustCrypto, &self.to_core()))
    }

    /// Parses a header line and checks its checksum.
    pub fn parse(line: &str) -> Result<Header> {
        match core::parse_header(&RustCrypto, line.as_bytes()) {
            Ok(h) => Ok(Header::from_core(&h)),
            Err(e) => Err(header_error(e)),
        }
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
            "Held by:".to_string(),
            "Date:".to_string(),
            self.requirement(),
            format!("Program: {}", crate::spec::PROJECT_URL),
            "  keyshare recover   (step by step: type in the pages or load the files, then save)".to_string(),
            "  keyshare decrypt --out FILE CIPHERTEXT SHARE...   (when all the files are at hand)".to_string(),
            "Or, in a web browser: open recover.html from the program's site (it works offline).".to_string(),
            CHARACTERS.to_string(),
            "Type each line up to the |. The characters after it fix typos; type them only if a line doesn't check out.".to_string(),
            "Without the program: see \"KEYSHARE-3: how to recover the file\" (keyshare spec).".to_string(),
        ]
    }
}

fn header_error(e: core::HeaderError) -> Error {
    Error::Format(
        match e {
            core::HeaderError::NotHeader => "not a KEYSHARE-3 header",
            core::HeaderError::BadField => "header: a field is missing, extra or malformed",
            core::HeaderError::OutOfRange => "header: values out of range",
            core::HeaderError::Checksum => "header checksum mismatch (a typo, or a damaged line)",
        }
        .into(),
    )
}

/// The result of offering a line to a [`Collector`].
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
    inner: core::Collector,
}

fn fec_error(h: &Header, e: fec::Error) -> Error {
    match e {
        fec::Error::TooFewLines { block, have, need } => {
            let (start, k) = h.block(block);
            let len = k + h.block_parity;
            Error::Unrecoverable(format!(
                "block {} (lines {}-{}) has only {have} readable lines and needs {need}",
                block + 1,
                start + 1,
                start + len,
            ))
        }
        fec::Error::TooManyErrors { block } => Error::Unrecoverable(format!(
            "block {} has too many damaged lines to correct",
            block + 1
        )),
        fec::Error::BadLayout => Error::Format("bad line layout".into()),
    }
}

fn report(present: &[bool], d: &fec::Decoded) -> Report {
    Report {
        missing: (0..present.len())
            .filter(|&i| !present[i])
            .map(|i| i + 1)
            .collect(),
        corrected: d.corrected.iter().map(|i| i + 1).collect(),
    }
}

impl Collector {
    pub fn new(header: Header) -> Collector {
        let inner = core::collector(header.to_core());
        Collector { header, inner }
    }

    /// Offers the text of line `index` (0-based). A line number typed in
    /// front of the line takes precedence if its checksum matches.
    pub fn offer(&mut self, index: usize, text: &str) -> LineResult {
        match core::offer(&RustCrypto, &mut self.inner, index, text.as_bytes()) {
            core::LineResult::Accepted(i) => LineResult::Accepted(i),
            core::LineResult::Malformed => LineResult::Malformed,
            core::LineResult::ChecksumMismatch => LineResult::ChecksumMismatch,
        }
    }

    /// The line (0-based) that a refused text checks out as, trying every
    /// line number; nothing is stored. Ask before offering it as that line.
    pub fn locate(&self, text: &str) -> Option<usize> {
        core::locate(&RustCrypto, &self.inner, text.as_bytes())
    }

    /// Whether line `index` (0-based) has been accepted.
    pub fn has(&self, index: usize) -> bool {
        self.inner.present.get(index).copied().unwrap_or(false)
    }

    /// Marks a line as unreadable.
    pub fn skip(&mut self, index: usize) {
        core::skip(&mut self.inner, index)
    }

    /// The next line worth asking for.
    pub fn next(&self) -> Next {
        match core::next(&self.inner) {
            core::Next::Line(i) => Next::Line(i),
            core::Next::Done => Next::Done,
            core::Next::Impossible { block, have, need } => Next::Impossible { block, have, need },
        }
    }

    /// For each line: `Some(true)` if read, `Some(false)` if skipped as
    /// unreadable, `None` if not yet asked for.
    pub fn status(&self) -> Vec<Option<bool>> {
        (0..self.inner.present.len())
            .map(|i| {
                if self.inner.present[i] {
                    Some(true)
                } else if self.inner.unavailable[i] {
                    Some(false)
                } else {
                    None
                }
            })
            .collect()
    }

    /// How many more good lines are needed, over all blocks.
    pub fn still_needed(&self) -> usize {
        let h = &self.header;
        (0..h.blocks())
            .map(|b| {
                let (start, k) = h.block(b);
                let p = &self.inner.present[start..start + k + h.block_parity];
                if p[..k].iter().all(|&x| x) {
                    0
                } else {
                    k.saturating_sub(p.iter().filter(|&&x| x).count())
                }
            })
            .sum()
    }

    /// Recovers the payload.
    pub fn finish(&self) -> Result<(Zeroizing<Vec<u8>>, Report)> {
        match core::finish(&self.inner) {
            Ok(d) => Ok((
                Zeroizing::new(d.payload.clone()),
                report(&self.inner.present, &d),
            )),
            Err(e) => Err(fec_error(&self.header, e)),
        }
    }
}

/// Encodes `payload` as printable text under `header`.
pub fn encode(header: &Header, payload: &[u8]) -> String {
    let (bytes, lens) = core::encode(&RustCrypto, &header.to_core(), payload)
        .expect("a valid header for this payload");
    let mut s = String::new();
    for line in header.instructions() {
        s.push_str("# ");
        s.push_str(&line);
        s.push('\n');
    }
    s.push('\n');
    let mut start = 0;
    for len in lens {
        s.push_str(std::str::from_utf8(&bytes[start..start + len]).expect("ASCII"));
        s.push('\n');
        start += len;
    }
    s
}

/// True if `text` looks like a KEYSHARE-3 file.
pub fn is_armored(text: &str) -> bool {
    text.lines()
        .any(|l| core::is_header_line(l.trim_start().as_bytes()))
}

/// A decoded file.
pub struct Decoded {
    pub header: Header,
    pub payload: Zeroizing<Vec<u8>>,
    pub report: Report,
}

/// Decodes a file: finds the header, reads the numbered lines (repairing
/// what it can), and returns the payload.
pub fn decode(text: &str) -> Result<Decoded> {
    let mut bytes = Zeroizing::new(Vec::new());
    let mut lens = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        bytes.extend_from_slice(line.as_bytes());
        lens.push(line.len());
    }
    match core::decode(&RustCrypto, &bytes, &lens) {
        Ok(d) => {
            let header = Header::from_core(&d.header);
            let present = present_lines(&header, &bytes, &lens);
            let report = report(&present, &d.fec);
            Ok(Decoded {
                header,
                payload: Zeroizing::new(d.fec.payload.clone()),
                report,
            })
        }
        Err(core::Error::NoHeader(e)) => Err(match e {
            Some(e) => header_error(e),
            None => Error::Format("no KEYSHARE-3 header line".into()),
        }),
        Err(core::Error::HeadersDisagree) => format_err("the two header lines disagree"),
        Err(core::Error::TooFewLines { have, need }) => Err(Error::Unrecoverable(format!(
            "the file has {have} readable numbered lines, but needs at least {need}"
        ))),
        Err(core::Error::Fec(e)) => {
            let h = text_header(text).expect("decode found a header");
            Err(fec_error(&h, e))
        }
    }
}

fn text_header(text: &str) -> Option<Header> {
    text.lines().find_map(|l| Header::parse(l.trim()).ok())
}

/// Which lines a decode accepted (for the report).
fn present_lines(header: &Header, bytes: &[u8], lens: &[usize]) -> Vec<bool> {
    let mut c = Collector::new(header.clone());
    let mut pos = 0;
    let mut start = 0;
    for &len in lens {
        let line = &bytes[start..start + len];
        start += len;
        if line.is_empty() || line[0] == b'#' || core::is_header_line(line) {
            continue;
        }
        let _ = c.offer(pos, std::str::from_utf8(line).unwrap_or(""));
        pos += 1;
    }
    c.inner.present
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
            (2, 2, 3, 1)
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
        let broken = text.replacen("KEYSHARE-3 SHARE ID=", "KEYSHARE-3 SHARE ID=Z", 1);
        assert_eq!(&*decode(&broken).unwrap().payload, &p);
        let both = text.replace("KEYSHARE-3 SHARE ID=", "KEYSHARE-3 SHARE ID=Z");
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
        c.inner.lines[3 * LINE_BYTES] ^= 0x55;
        c.inner.lines[3 * LINE_BYTES + 7] ^= 0x01;
        c.inner.lines[12 * LINE_BYTES + 19] ^= 0x80;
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
    fn collector_locates_another_line_without_storing_it() {
        let h = header(100, 60); // 5 data, 3 parity
        let p = payload(100, 6);
        let text = encode(&h, &p);
        let body: Vec<&str> = text
            .lines()
            .filter(|l| l.trim().chars().next().is_some_and(|c| c.is_ascii_digit()))
            .collect();
        // Line 4's characters, without its number, offered as line 1.
        let bare = body[3].trim().split_once(char::is_whitespace).unwrap().1;
        let bare = bare.split('|').next().unwrap().trim();
        let mut c = Collector::new(h);
        assert_eq!(c.offer(0, bare), LineResult::ChecksumMismatch);
        assert_eq!(c.locate(bare), Some(3));
        assert!(!c.has(3));
        // With a wrong number in front, and with a typo fixed by spares.
        assert_eq!(c.locate(&format!("7 {bare}")), Some(3));
        let spares = body[3].split('|').nth(1).unwrap();
        let typo = format!(
            "{}{}",
            if bare.starts_with('Z') { "Y" } else { "Z" },
            &bare[1..]
        );
        assert_eq!(c.locate(&typo), None);
        assert_eq!(c.locate(&format!("{typo} {spares}")), Some(3));
        // Offered at the index found, it is stored there.
        assert_eq!(c.offer(3, bare), LineResult::Accepted(3));
        assert!(c.has(3));
        // A line of another file.
        let h2 = Header::new(Kind::Share { x: 3, n: 5, t: 3 }, [9, 9, 9, 9, 9], 100, 60).unwrap();
        let other = encode(&h2, &payload(100, 6));
        let foreign = other.lines().find(|l| l.trim().starts_with("4 ")).unwrap();
        let foreign = foreign.trim()[2..].split('|').next().unwrap();
        assert_eq!(c.locate(foreign), None);
    }

    #[test]
    fn collector_reports_impossible() {
        let h = header(40, 0); // 2 data, 3 parity (the minimum)
        let mut c = Collector::new(h);
        for i in 0..3 {
            c.skip(i);
        }
        assert_eq!(c.next(), Next::Line(3));
        // With one line left and two needed, there's no point asking for it.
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

    #[test]
    fn lines_typed_without_numbers_starting_with_digits_are_read() {
        // About 1% of lines start with a group of four digits. Typed without
        // the line number, that group was once taken for the number.
        let p = payload(20_000, 5);
        let h = header(20_000, 14);
        let text = encode(&h, &p);
        let mut digit_first = 0;
        let bare: String = text
            .lines()
            .map(|l| {
                let t = l.trim_start();
                if t.is_empty() || core::is_header_line(t.as_bytes()) || t.starts_with('#') {
                    return format!("{l}\n");
                }
                let rest = t.split_once(' ').map(|(_, r)| r.trim_start()).unwrap_or(t);
                if rest
                    .split(' ')
                    .next()
                    .is_some_and(|g| g.bytes().all(|c| c.is_ascii_digit()))
                {
                    digit_first += 1;
                }
                format!("{rest}\n")
            })
            .collect();
        assert!(digit_first > 0, "the test payload has no digit-first line");
        let d = decode(&bare).unwrap();
        assert_eq!(&*d.payload, &p);
        assert!(d.report.clean(), "{:?}", d.report);
    }

    #[test]
    fn huge_claimed_payload_is_refused_without_allocating() {
        // A valid header can be forged (its check is unkeyed). One claiming a
        // gigabyte in blocks of 1 data and 254 parity lines must be refused
        // at once, not allocate for 1.4e10 lines.
        let mut h = header(1 << 30, 14);
        h.block_data = 1;
        h.block_parity = 254;
        let line = h.render();
        let text = format!("{line}\n{line}\n");
        let start = std::time::Instant::now();
        assert!(decode(&text).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
}
