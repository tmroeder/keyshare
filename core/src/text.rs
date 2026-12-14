//! The printed text format: header line, numbered lines, base32.
//!
//! ```text
//! KEYSHARE-3 SHARE ID=7Q2M-K4XD X=3 N=5 T=3 BYTES=34 LINES=2+3 CHECK=R8VZ
//!  1  0R4G 7HVX 2KQM 9A0B 1C2D 3E4F 5G6H 7J8K  QF2M7X | AB12 CD34 EF56 GH78 JK90 MN12
//! ...
//! KEYSHARE-3 SHARE ID=7Q2M-K4XD X=3 N=5 T=3 BYTES=34 LINES=2+3 CHECK=R8VZ
//! ```
//!
//! The header line is repeated after the last numbered line. `CHECK` is 20
//! bits of SHA-512 over `"keyshare v3 header\0"` and the header without
//! ` CHECK=...`. Each numbered line holds 20 bytes in Crockford base32 (8
//! groups of 4 characters), a 6-character check, and after the `|`, 24 spare
//! characters. The check is 30 bits of SHA-512 over `"keyshare v3 line\0"`,
//! the file id, the kind (`'C', 0` or `'S', x`), the line index (4 bytes,
//! big-endian) and the line's bytes. The spare characters are a Reed–Solomon
//! code over the line's 38 other characters ([`crate::linecode`]): typing
//! them corrects typos in the line, each typo costs four spare characters,
//! and they are only needed when the line doesn't check out.
//!
//! Text is handled as lists of lines, each a list of ASCII bytes: the caller
//! splits a file into lines (and trims them), and joins the lines it gets with
//! newlines. Reading is forgiving: base32 is case-insensitive and reads `O` as
//! `0` and `I`, `L` as `1`; hyphens, `|` and extra spaces in lines are
//! ignored; header field names are case-insensitive. SHA-512 is the [`Hash`]
//! primitive.

use crate::fec;
use crate::linecode;
use alloc::vec::Vec;

/// SHA-512.
pub trait Hash {
    /// SHA-512 of `msg` (64 bytes).
    fn sha512(&self, msg: &[u8]) -> Vec<u8>;
}

/// Bytes per line.
pub const LINE_BYTES: usize = 20;
/// Largest payload.
pub const MAX_BYTES: usize = 1 << 30;

/// The Crockford base32 alphabet: `0-9`, `A-Z` without `I`, `L`, `O`, `U`.
pub fn alphabet() -> Vec<u8> {
    from_bytes(b"0123456789ABCDEFGHJKMNPQRSTVWXYZ")
}

fn from_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        v.push(bytes[i]);
        i += 1;
    }
    v
}

fn append(out: &mut Vec<u8>, v: &[u8]) {
    let mut i = 0;
    while i < v.len() {
        out.push(v[i]);
        i += 1;
    }
}

/// The character for a 5-bit value.
pub fn b32_char(v: u8) -> u8 {
    alphabet()[(v & 31) as usize]
}

/// The 5-bit value of a character, if it is one (case-insensitive; `O` reads
/// as `0`, `I` and `L` as `1`).
pub fn b32_value(c: u8) -> Option<u8> {
    let u = if c >= b'a' && c <= b'z' { c - 32 } else { c };
    let u = if u == b'O' {
        b'0'
    } else if u == b'I' || u == b'L' {
        b'1'
    } else {
        u
    };
    let a = alphabet();
    let mut i = 0;
    while i < 32 {
        if a[i] == u {
            return Some(i as u8);
        }
        i += 1;
    }
    None
}

/// Encodes groups of 5 bytes as 8 characters each (`bytes.len()` must be a
/// multiple of 5).
pub fn b32_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut g = 0;
    while g + 5 <= bytes.len() {
        let mut v: u64 = 0;
        let mut i = 0;
        while i < 5 {
            v = (v << 8) | bytes[g + i] as u64;
            i += 1;
        }
        let mut j: u32 = 0;
        while j < 8 {
            out.push(b32_char(((v >> (35 - 5 * j)) & 31) as u8));
            j += 1;
        }
        g += 5;
    }
    out
}

/// The 40-bit value of the 8 characters at `g`, if all are base32.
fn decode_group(chars: &[u8], g: usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut j = 0;
    while j < 8 {
        match b32_value(chars[g + j]) {
            Some(d) => v = (v << 5) | d as u64,
            None => return None,
        }
        j += 1;
    }
    Some(v)
}

/// Appends the 5 bytes of the 40-bit value `v`.
fn push_group(out: &mut Vec<u8>, v: u64) {
    let mut i: u32 = 0;
    while i < 5 {
        out.push(((v >> (32 - 8 * i)) & 255) as u8);
        i += 1;
    }
}

/// Decodes 8 characters per 5 bytes; `None` unless every character is base32
/// and `chars.len()` is a multiple of 8.
pub fn b32_decode(chars: &[u8]) -> Option<Vec<u8>> {
    if chars.len() % 8 != 0 {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut g = 0;
    while g < chars.len() {
        match decode_group(chars, g) {
            Some(v) => push_group(&mut out, v),
            None => return None,
        }
        g += 8;
    }
    Some(out)
}

/// A 20-bit value as 4 characters.
pub fn encode20(v: u32) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut j: u32 = 0;
    while j < 4 {
        out.push(b32_char(((v >> (15 - 5 * j)) & 31) as u8));
        j += 1;
    }
    out
}

/// 4 characters as a 20-bit value.
pub fn decode20(chars: &[u8]) -> Option<u32> {
    if chars.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    let mut j = 0;
    while j < 4 {
        match b32_value(chars[j]) {
            Some(d) => v = (v << 5) | d as u32,
            None => return None,
        }
        j += 1;
    }
    Some(v)
}

/// A 30-bit value as 6 characters.
pub fn encode30(v: u32) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut j: u32 = 0;
    while j < 6 {
        out.push(b32_char(((v >> (25 - 5 * j)) & 31) as u8));
        j += 1;
    }
    out
}

/// 6 characters as a 30-bit value.
pub fn decode30(chars: &[u8]) -> Option<u32> {
    if chars.len() != 6 {
        return None;
    }
    let mut v: u32 = 0;
    let mut j = 0;
    while j < 6 {
        match b32_value(chars[j]) {
            Some(d) => v = (v << 5) | d as u32,
            None => return None,
        }
        j += 1;
    }
    Some(v)
}

/// The decimal digits of `n`.
pub fn decimal(n: usize) -> Vec<u8> {
    let mut rev: Vec<u8> = Vec::new();
    let mut m = n;
    rev.push(b'0' + (m % 10) as u8);
    m /= 10;
    while m > 0 {
        rev.push(b'0' + (m % 10) as u8);
        m /= 10;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i = rev.len();
    while i > 0 {
        i -= 1;
        out.push(rev[i]);
    }
    out
}

/// A decimal number of 1 to 12 digits.
pub fn parse_decimal(s: &[u8]) -> Option<usize> {
    if s.is_empty() || s.len() > 12 {
        return None;
    }
    let mut v: usize = 0;
    let mut i = 0;
    while i < s.len() {
        if s[i] < b'0' || s[i] > b'9' {
            return None;
        }
        if v > (usize::MAX - 9) / 10 {
            return None;
        }
        v = v * 10 + (s[i] - b'0') as usize;
        i += 1;
    }
    Some(v)
}

/// What a file holds and how it is laid out.
pub struct Header {
    /// A share (else a ciphertext).
    pub share: bool,
    /// The share number (shares only).
    pub x: u8,
    /// The number of shares (shares only).
    pub n: u8,
    /// The threshold (shares only).
    pub t: u8,
    /// The file id (5 bytes).
    pub id: Vec<u8>,
    /// Payload length in bytes.
    pub bytes: usize,
    /// Data lines per block.
    pub k: usize,
    /// Parity lines per block.
    pub p: usize,
}

/// Whether two headers are equal.
pub fn header_eq(a: &Header, b: &Header) -> bool {
    a.share == b.share
        && a.x == b.x
        && a.n == b.n
        && a.t == b.t
        && same(&a.id, &b.id)
        && a.bytes == b.bytes
        && a.k == b.k
        && a.p == b.p
}

/// Whether a header is valid: 5-byte id, payload of 1 to [`MAX_BYTES`] bytes,
/// a valid block layout, and for shares `1 ≤ x ≤ n`, `1 ≤ t ≤ n`.
pub fn header_valid(h: &Header) -> bool {
    if h.id.len() != 5 || h.bytes == 0 || h.bytes > MAX_BYTES || !fec::layout_ok(h.bytes, h.k, h.p)
    {
        return false;
    }
    if h.share {
        h.x >= 1 && h.x <= h.n && h.t >= 1 && h.t <= h.n
    } else {
        h.x == 0 && h.n == 0 && h.t == 0
    }
}

/// `XXXX-XXXX`.
pub fn format_id(id: &[u8]) -> Vec<u8> {
    let s = b32_encode(id);
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if i == 4 {
            out.push(b'-');
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// `" X=x N=n T=t"` for a share; nothing for a ciphertext.
fn share_part(h: &Header) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if h.share {
        append(&mut out, b" X=");
        append(&mut out, &decimal(h.x as usize));
        append(&mut out, b" N=");
        append(&mut out, &decimal(h.n as usize));
        append(&mut out, b" T=");
        append(&mut out, &decimal(h.t as usize));
    }
    out
}

/// `"SHARE"` or `"CIPHERTEXT"`.
fn kind_word(h: &Header) -> Vec<u8> {
    if h.share {
        from_bytes(b"SHARE")
    } else {
        from_bytes(b"CIPHERTEXT")
    }
}

/// The header without ` CHECK=...`.
pub fn canonical(h: &Header) -> Vec<u8> {
    let mut out = from_bytes(b"KEYSHARE-3 ");
    append(&mut out, &kind_word(h));
    append(&mut out, b" ID=");
    append(&mut out, &format_id(&h.id));
    append(&mut out, &share_part(h));
    append(&mut out, b" BYTES=");
    append(&mut out, &decimal(h.bytes));
    append(&mut out, b" LINES=");
    append(&mut out, &decimal(h.k));
    out.push(b'+');
    append(&mut out, &decimal(h.p));
    out
}

/// 20 bits of SHA-512 of `msg`.
pub fn check20<H: Hash>(hash: &H, msg: &[u8]) -> u32 {
    let d = hash.sha512(msg);
    ((d[0] as u32) << 12) | ((d[1] as u32) << 4) | ((d[2] as u32) >> 4)
}

/// 30 bits of SHA-512 of `msg`.
pub fn check30<H: Hash>(hash: &H, msg: &[u8]) -> u32 {
    let d = hash.sha512(msg);
    ((d[0] as u32) << 22) | ((d[1] as u32) << 14) | ((d[2] as u32) << 6) | ((d[3] as u32) >> 2)
}

/// The header's checksum.
pub fn header_check<H: Hash>(hash: &H, h: &Header) -> u32 {
    let mut msg = from_bytes(b"keyshare v3 header\0");
    append(&mut msg, &canonical(h));
    check20(hash, &msg)
}

/// The header line.
pub fn render_header<H: Hash>(hash: &H, h: &Header) -> Vec<u8> {
    let mut out = canonical(h);
    append(&mut out, b" CHECK=");
    append(&mut out, &encode20(header_check(hash, h)));
    out
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' || c == 11 || c == 12
}

fn upper(c: u8) -> u8 {
    if c >= b'a' && c <= b'z' { c - 32 } else { c }
}

/// The whitespace-separated words of `line`, upper-cased, one after another
/// with their lengths.
pub fn words(line: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut bytes: Vec<u8> = Vec::new();
    let mut lens: Vec<usize> = Vec::new();
    let mut cur: usize = 0;
    let mut i = 0;
    while i < line.len() {
        if is_space(line[i]) {
            if cur > 0 {
                lens.push(cur);
                cur = 0;
            }
        } else {
            bytes.push(upper(line[i]));
            cur += 1;
        }
        i += 1;
    }
    if cur > 0 {
        lens.push(cur);
    }
    (bytes, lens)
}

/// Word `w` (given by its start and length in `bytes`): the part after
/// `name`, if the word starts with it.
fn field(bytes: &[u8], start: usize, len: usize, name: &[u8]) -> Option<Vec<u8>> {
    if len < name.len() {
        return None;
    }
    let mut i = 0;
    while i < name.len() {
        if bytes[start + i] != name[i] {
            return None;
        }
        i += 1;
    }
    let mut v: Vec<u8> = Vec::new();
    let mut j = name.len();
    while j < len {
        v.push(bytes[start + j]);
        j += 1;
    }
    Some(v)
}

fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Parses `XXXX-XXXX` (hyphens anywhere are ignored).
pub fn parse_id(s: &[u8]) -> Option<Vec<u8>> {
    let mut c: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'-' {
            c.push(s[i]);
        }
        i += 1;
    }
    if c.len() != 8 {
        return None;
    }
    b32_decode(&c)
}

/// `"K+P"`.
fn parse_lines_field(s: &[u8]) -> Option<(usize, usize)> {
    let mut plus = s.len();
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'+' && plus == s.len() {
            plus = i;
        }
        i += 1;
    }
    if plus == s.len() {
        return None;
    }
    let mut a: Vec<u8> = Vec::new();
    let mut b: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if i < plus {
            a.push(s[i]);
        } else if i > plus {
            b.push(s[i]);
        }
        i += 1;
    }
    match (parse_decimal(&a), parse_decimal(&b)) {
        (Some(k), Some(p)) => Some((k, p)),
        _ => None,
    }
}

fn byte_value(v: usize) -> Option<u8> {
    if v > 255 { None } else { Some(v as u8) }
}

/// Why a header line was rejected.
pub enum HeaderError {
    /// Not a `KEYSHARE-3` header.
    NotHeader,
    /// A missing, extra or malformed field.
    BadField,
    /// Values out of range.
    OutOfRange,
    /// The checksum doesn't match: a typo or a damaged line.
    Checksum,
}

/// The start of each word in the bytes of all words.
fn starts_of(lens: &[usize]) -> Vec<usize> {
    let mut starts: Vec<usize> = Vec::new();
    let mut s = 0;
    let mut i = 0;
    while i < lens.len() {
        starts.push(s);
        s += lens[i];
        i += 1;
    }
    starts
}

/// The value of field `name` in word `w`.
fn field_at(ws: &[u8], starts: &[usize], lens: &[usize], w: usize, name: &[u8]) -> Option<Vec<u8>> {
    field(ws, starts[w], lens[w], name)
}

/// A decimal field.
fn num_at(ws: &[u8], starts: &[usize], lens: &[usize], w: usize, name: &[u8]) -> Option<usize> {
    match field_at(ws, starts, lens, w, name) {
        Some(v) => parse_decimal(&v),
        None => None,
    }
}

/// A decimal field of at most 255.
fn byte_at(ws: &[u8], starts: &[usize], lens: &[usize], w: usize, name: &[u8]) -> Option<u8> {
    match num_at(ws, starts, lens, w, name) {
        Some(d) => byte_value(d),
        None => None,
    }
}

/// Whether a word is exactly `name`.
fn word_is(ws: &[u8], starts: &[usize], lens: &[usize], w: usize, name: &[u8]) -> bool {
    match field_at(ws, starts, lens, w, name) {
        Some(rest) => rest.is_empty(),
        None => false,
    }
}

/// `X`, `N` and `T` of a share (zeros for a ciphertext).
fn share_fields(ws: &[u8], starts: &[usize], lens: &[usize], share: bool) -> Option<(u8, u8, u8)> {
    if !share {
        return Some((0, 0, 0));
    }
    let x = match byte_at(ws, starts, lens, 3, b"X=") {
        Some(b) => b,
        None => return None,
    };
    let n = match byte_at(ws, starts, lens, 4, b"N=") {
        Some(b) => b,
        None => return None,
    };
    let t = match byte_at(ws, starts, lens, 5, b"T=") {
        Some(b) => b,
        None => return None,
    };
    Some((x, n, t))
}

/// The header fields and the checksum, from the words of a header line of the
/// given kind (with the right number of words).
fn parse_fields(ws: &[u8], starts: &[usize], lens: &[usize], share: bool) -> Option<(Header, u32)> {
    let id = match field_at(ws, starts, lens, 2, b"ID=") {
        Some(v) => match parse_id(&v) {
            Some(id) => id,
            None => return None,
        },
        None => return None,
    };
    let (x, n, t) = match share_fields(ws, starts, lens, share) {
        Some(f) => f,
        None => return None,
    };
    let w = if share { 6 } else { 3 };
    let bytes = match num_at(ws, starts, lens, w, b"BYTES=") {
        Some(d) => d,
        None => return None,
    };
    let (k, p) = match field_at(ws, starts, lens, w + 1, b"LINES=") {
        Some(v) => match parse_lines_field(&v) {
            Some(kp) => kp,
            None => return None,
        },
        None => return None,
    };
    let check = match field_at(ws, starts, lens, w + 2, b"CHECK=") {
        Some(v) => match decode20(&v) {
            Some(c) => c,
            None => return None,
        },
        None => return None,
    };
    Some((
        Header {
            share,
            x,
            n,
            t,
            id,
            bytes,
            k,
            p,
        },
        check,
    ))
}

/// Parses a header line. The fields must be in the order they are printed.
pub fn parse_header<H: Hash>(hash: &H, line: &[u8]) -> Result<Header, HeaderError> {
    let (ws, lens) = words(line);
    if lens.is_empty() {
        return Err(HeaderError::NotHeader);
    }
    let starts = starts_of(&lens);
    if !word_is(&ws, &starts, &lens, 0, b"KEYSHARE-3") {
        return Err(HeaderError::NotHeader);
    }
    if lens.len() < 2 {
        return Err(HeaderError::BadField);
    }
    let share = word_is(&ws, &starts, &lens, 1, b"SHARE");
    let cipher = word_is(&ws, &starts, &lens, 1, b"CIPHERTEXT");
    let want = if share { 9 } else { 6 };
    if !(share || cipher) || lens.len() != want {
        return Err(HeaderError::BadField);
    }
    let (h, check) = match parse_fields(&ws, &starts, &lens, share) {
        Some(r) => r,
        None => return Err(HeaderError::BadField),
    };
    if !header_valid(&h) {
        return Err(HeaderError::OutOfRange);
    }
    if header_check(hash, &h) != check {
        return Err(HeaderError::Checksum);
    }
    Ok(h)
}

/// The 30-bit check of line `index` holding `line`.
pub fn line_check<H: Hash>(hash: &H, h: &Header, index: usize, line: &[u8]) -> u32 {
    let mut msg = from_bytes(b"keyshare v3 line\0");
    append(&mut msg, &h.id);
    if h.share {
        msg.push(b'S');
        msg.push(h.x);
    } else {
        msg.push(b'C');
        msg.push(0);
    }
    let i = index as u32;
    msg.push((i >> 24) as u8);
    msg.push((i >> 16) as u8);
    msg.push((i >> 8) as u8);
    msg.push(i as u8);
    append(&mut msg, line);
    check30(hash, &msg)
}

/// Characters per line before the spares: 32 for the bytes, 6 for the check.
pub const LINE_CHARS: usize = 2 * linecode::INFO;
/// Spare characters per line.
pub const SPARE_CHARS: usize = 2 * linecode::SPARE;

/// The symbols of a line: each pair of 5-bit values is one 10-bit symbol (a
/// trailing odd value is left out).
pub fn symbols_of(vals: &[u8]) -> Vec<u16> {
    let mut syms: Vec<u16> = Vec::new();
    let mut i = 0;
    while i + 1 < vals.len() {
        syms.push(((vals[i] as u16 & 31) << 5) | (vals[i + 1] as u16 & 31));
        i += 2;
    }
    syms
}

/// The characters of symbols (two per symbol).
pub fn symbol_chars(syms: &[u16]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < syms.len() {
        out.push(b32_char(((syms[i] >> 5) & 31) as u8));
        out.push(b32_char((syms[i] & 31) as u8));
        i += 1;
    }
    out
}

/// The 5-bit values of `chars`, if all are base32.
pub fn char_values(chars: &[u8]) -> Option<Vec<u8>> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match b32_value(chars[i]) {
            Some(d) => v.push(d),
            None => return None,
        }
        i += 1;
    }
    Some(v)
}

/// The 38 characters of line `index` holding `line` (its bytes, then its
/// check), and the 24 spare characters after them.
// Plain `match`es here and below, without closures, so that Aeneas can
// translate the code.
#[allow(clippy::manual_unwrap_or_default)]
pub fn line_chars<H: Hash>(hash: &H, h: &Header, index: usize, line: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut chars = b32_encode(line);
    append(&mut chars, &encode30(line_check(hash, h, index, line)));
    let vals = match char_values(&chars) {
        Some(v) => v,
        None => Vec::new(),
    };
    let spare = symbol_chars(&linecode::spares(&symbols_of(&vals)));
    (chars, spare)
}

/// Numbered line `index` (counting from 0; printed from 1): the number, the
/// bytes in 8 groups of 4, the check, a `|`, and the spares in groups of 4.
pub fn render_line<H: Hash>(hash: &H, h: &Header, index: usize, line: &[u8]) -> Vec<u8> {
    let width = decimal(fec::total_lines(h.bytes, h.k, h.p)).len();
    let num = decimal(index + 1);
    let mut out: Vec<u8> = Vec::new();
    let mut i = num.len();
    while i < width {
        out.push(b' ');
        i += 1;
    }
    append(&mut out, &num);
    out.push(b' ');
    let (chars, spare) = line_chars(hash, h, index, line);
    let mut j = 0;
    while j < 32 {
        if j % 4 == 0 {
            out.push(b' ');
        }
        out.push(chars[j]);
        j += 1;
    }
    out.push(b' ');
    out.push(b' ');
    while j < LINE_CHARS {
        out.push(chars[j]);
        j += 1;
    }
    out.push(b' ');
    out.push(b'|');
    let mut j = 0;
    while j < spare.len() {
        if j % 4 == 0 {
            out.push(b' ');
        }
        out.push(spare[j]);
        j += 1;
    }
    out
}

/// The printed line number at the start of the words of a line, and how many
/// bytes of `ws` it takes: the first word, if there are at least two words and
/// it is digits optionally followed by `:` or `.` characters.
pub fn line_number(ws: &[u8], lens: &[usize]) -> (Option<usize>, usize) {
    if lens.len() < 2 {
        return (None, 0);
    }
    let mut e = lens[0];
    while e > 0 && (ws[e - 1] == b':' || ws[e - 1] == b'.') {
        e -= 1;
    }
    if e == 0 {
        return (None, 0);
    }
    let mut digits = true;
    let mut i = 0;
    while i < e {
        if ws[i] < b'0' || ws[i] > b'9' {
            digits = false;
        }
        i += 1;
    }
    if !digits {
        return (None, 0);
    }
    let mut d: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < e {
        d.push(ws[i]);
        i += 1;
    }
    (parse_decimal(&d), lens[0])
}

/// The bytes of `ws` from `skip` on, without hyphens and `|`.
fn strip_marks(ws: &[u8], skip: usize) -> Vec<u8> {
    let mut chars: Vec<u8> = Vec::new();
    let mut i = skip;
    while i < ws.len() {
        if ws[i] != b'-' && ws[i] != b'|' {
            chars.push(ws[i]);
        }
        i += 1;
    }
    chars
}

/// `s[start .. start + len]`.
fn slice_of(s: &[u8], start: usize, len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < len {
        v.push(s[start + i]);
        i += 1;
    }
    v
}

/// A line's bytes and check read directly from its first 38 characters
/// (`chars` has at least 38), without the spares. `None` if they aren't
/// base32.
#[allow(clippy::manual_map)]
pub fn direct_line(chars: &[u8]) -> Option<(Vec<u8>, u32)> {
    let line = match b32_decode(&slice_of(chars, 0, 32)) {
        Some(l) => l,
        None => return None,
    };
    match decode30(&slice_of(chars, 32, 6)) {
        Some(check) => Some((line, check)),
        None => None,
    }
}

/// A line's bytes and check from its typed characters: the 38 characters,
/// then any number of its spare characters (up to all 24). Typos are
/// corrected when enough spares were typed: each wrong symbol (pair of
/// characters) costs two spare symbols. `None` if the characters aren't
/// base32, there are too few or too many, or too many typos to correct.
pub fn rebuild_line(chars: &[u8]) -> Option<(Vec<u8>, u32)> {
    if chars.len() < LINE_CHARS || chars.len() > LINE_CHARS + SPARE_CHARS {
        return None;
    }
    let vals = match char_values(chars) {
        Some(v) => v,
        None => return None,
    };
    let info = match linecode::rebuild(&symbols_of(&vals)) {
        Some(i) => i,
        None => return None,
    };
    direct_line(&symbol_chars(&info))
}

/// How a typed line reads: with its first word taken as the printed line
/// number (when it is digits), and as a whole. Each reading is the typed
/// characters without spaces, hyphens and `|`, upper-cased; it is `None`
/// when it has characters that aren't base32 or the wrong number of them.
pub struct Readings {
    /// The printed number, if the first word is one.
    pub number: Option<usize>,
    /// The characters after the number.
    pub after: Option<Vec<u8>>,
    /// All the characters.
    pub whole: Option<Vec<u8>>,
}

/// `chars` if it has 38 to 62 characters, all base32.
#[allow(clippy::manual_map)]
fn fits(chars: Vec<u8>) -> Option<Vec<u8>> {
    if chars.len() < LINE_CHARS || chars.len() > LINE_CHARS + SPARE_CHARS {
        return None;
    }
    match char_values(&chars) {
        Some(_) => Some(chars),
        None => None,
    }
}

/// The readings of a typed line.
pub fn readings(input: &[u8]) -> Readings {
    let (ws, lens) = words(input);
    let (number, skip) = line_number(&ws, &lens);
    let after = if skip > 0 {
        fits(strip_marks(&ws, skip))
    } else {
        None
    };
    let whole = fits(strip_marks(&ws, 0));
    Readings {
        number,
        after,
        whole,
    }
}

/// How many characters of a typed line count (after a printed number, if
/// there is one): at most 38 plus 24 matter.
pub fn typed_chars(input: &[u8]) -> usize {
    let (ws, lens) = words(input);
    let (_, skip) = line_number(&ws, &lens);
    strip_marks(&ws, skip).len()
}

/// The result of offering a line to a [`Collector`].
pub enum LineResult {
    /// Accepted as line `index` (counting from 0).
    Accepted(usize),
    /// Not a numbered line.
    Malformed,
    /// The checksum matches neither the printed number nor the expected line.
    ChecksumMismatch,
}

/// What a [`Collector`] still needs.
pub enum Next {
    /// Line `index` would help.
    Line(usize),
    /// Every block can be recovered.
    Done,
    /// Block `block` has `have` lines and needs `need`, and the lines not yet
    /// tried can't make up the difference.
    Impossible {
        block: usize,
        have: usize,
        need: usize,
    },
}

/// Collects numbered lines, all at once or one at a time.
pub struct Collector {
    /// The header.
    pub header: Header,
    /// The lines (20 bytes each; zeros where none was accepted).
    pub lines: Vec<u8>,
    /// Which lines were accepted.
    pub present: Vec<bool>,
    /// Which lines the user said are unreadable.
    pub unavailable: Vec<bool>,
}

/// A collector for a file with header `h`.
pub fn collector(h: Header) -> Collector {
    let total = fec::total_lines(h.bytes, h.k, h.p);
    let mut lines: Vec<u8> = Vec::new();
    let mut present: Vec<bool> = Vec::new();
    let mut unavailable: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < total {
        let mut c = 0;
        while c < LINE_BYTES {
            lines.push(0);
            c += 1;
        }
        present.push(false);
        unavailable.push(false);
        i += 1;
    }
    Collector {
        header: h,
        lines,
        present,
        unavailable,
    }
}

fn store(c: &mut Collector, i: usize, line: &[u8]) {
    let mut j = 0;
    while j < LINE_BYTES {
        c.lines[i * LINE_BYTES + j] = line[j];
        j += 1;
    }
    c.present[i] = true;
}

/// The line a candidate (`line`, `check`) is, if any: the printed number
/// `number`, if given and its check matches, else `index` if its check
/// matches.
#[allow(clippy::too_many_arguments)]
fn pick<H: Hash>(
    hash: &H,
    h: &Header,
    total: usize,
    index: usize,
    number: Option<usize>,
    line: &[u8],
    check: u32,
) -> Option<usize> {
    match number {
        Some(n) => {
            if n >= 1 && n <= total && n - 1 != index && line_check(hash, h, n - 1, line) == check {
                return Some(n - 1);
            }
        }
        None => {}
    }
    if index < total && line_check(hash, h, index, line) == check {
        Some(index)
    } else {
        None
    }
}

/// Stores a candidate line if [`pick`] places it; the line it was stored as.
fn try_line<H: Hash>(
    hash: &H,
    c: &mut Collector,
    index: usize,
    number: Option<usize>,
    cand: Option<(Vec<u8>, u32)>,
) -> Option<usize> {
    match cand {
        Some((line, check)) => {
            let total = c.present.len();
            match pick(hash, &c.header, total, index, number, &line, check) {
                Some(i) => {
                    store(c, i, &line);
                    Some(i)
                }
                None => None,
            }
        }
        None => None,
    }
}

/// Offers `input` as line `index` (counting from 0): its 38 characters,
/// then any of its spare characters, optionally after its printed number.
/// The 38 characters are tried as they are, then (if spares were typed)
/// rebuilt with the spares, correcting typos; the line is accepted when its
/// check matches. A printed line number, if there is one and the check
/// matches it, takes precedence.
pub fn offer<H: Hash>(hash: &H, c: &mut Collector, index: usize, input: &[u8]) -> LineResult {
    let r = readings(input);
    let mut any = false;
    match r.after {
        Some(chars) => {
            any = true;
            match try_line(hash, c, index, r.number, direct_line(&chars)) {
                Some(i) => return LineResult::Accepted(i),
                None => {}
            }
            if chars.len() > LINE_CHARS {
                match try_line(hash, c, index, r.number, rebuild_line(&chars)) {
                    Some(i) => return LineResult::Accepted(i),
                    None => {}
                }
            }
        }
        None => {}
    }
    match r.whole {
        Some(chars) => {
            any = true;
            match try_line(hash, c, index, None, direct_line(&chars)) {
                Some(i) => return LineResult::Accepted(i),
                None => {}
            }
            if chars.len() > LINE_CHARS {
                match try_line(hash, c, index, None, rebuild_line(&chars)) {
                    Some(i) => return LineResult::Accepted(i),
                    None => {}
                }
            }
        }
        None => {}
    }
    if any {
        LineResult::ChecksumMismatch
    } else {
        LineResult::Malformed
    }
}

/// The first line, counting from 0, whose check matches `cand`.
fn match_any<H: Hash>(hash: &H, c: &Collector, cand: Option<(Vec<u8>, u32)>) -> Option<usize> {
    match cand {
        Some((line, check)) => {
            // No early return inside the loop: Aeneas doesn't support one.
            let total = c.present.len();
            let mut found: Option<usize> = None;
            let mut i = total;
            while i > 0 {
                i -= 1;
                if line_check(hash, &c.header, i, &line) == check {
                    found = Some(i);
                }
            }
            found
        }
        None => None,
    }
}

/// The line that `input` checks out as, whatever its number: for a line
/// that [`offer`] refused because it isn't the line asked for and has no
/// printed number (or a wrong one). Nothing is stored. Trying every line
/// gives a wrong line that many more chances to pass its 30-bit check by
/// chance, so the caller asks before storing it (with [`offer`] at the
/// index found); a wrong line that is stored anyway is corrected by the
/// block's spare lines or caught by the MAC.
pub fn locate<H: Hash>(hash: &H, c: &Collector, input: &[u8]) -> Option<usize> {
    let r = readings(input);
    match r.after {
        Some(chars) => match locate_chars(hash, c, &chars) {
            Some(i) => return Some(i),
            None => {}
        },
        None => {}
    }
    match r.whole {
        Some(chars) => locate_chars(hash, c, &chars),
        None => None,
    }
}

/// [`locate`] for one reading: its 38 characters as they are, then rebuilt
/// with its spares.
fn locate_chars<H: Hash>(hash: &H, c: &Collector, chars: &[u8]) -> Option<usize> {
    match match_any(hash, c, direct_line(chars)) {
        Some(i) => Some(i),
        None => {
            if chars.len() > LINE_CHARS {
                match_any(hash, c, rebuild_line(chars))
            } else {
                None
            }
        }
    }
}

/// Marks line `index` as unreadable.
pub fn skip(c: &mut Collector, index: usize) {
    if index < c.unavailable.len() {
        c.unavailable[index] = true;
    }
}

/// Which line would help next.
pub fn next(c: &Collector) -> Next {
    let h = &c.header;
    let nb = fec::blocks(h.bytes, h.k);
    let mut b = 0;
    while b < nb {
        let kb = fec::block_data(h.bytes, h.k, b);
        let start = b * (h.k + h.p);
        let len = kb + h.p;
        let mut good = 0;
        let mut open = 0;
        let mut all_data = true;
        let mut q = 0;
        while q < len {
            if c.present[start + q] {
                good += 1;
            } else {
                if !c.unavailable[start + q] {
                    open += 1;
                }
                if q < kb {
                    all_data = false;
                }
            }
            q += 1;
        }
        if !all_data && good + open < kb {
            return Next::Impossible {
                block: b,
                have: good,
                need: kb,
            };
        }
        if !all_data && good < kb {
            let mut q = 0;
            while q < len {
                if !c.present[start + q] && !c.unavailable[start + q] {
                    return Next::Line(start + q);
                }
                q += 1;
            }
            return Next::Impossible {
                block: b,
                have: good,
                need: kb,
            };
        }
        b += 1;
    }
    Next::Done
}

/// Recovers the payload from the collected lines.
pub fn finish(c: &Collector) -> Result<fec::Decoded, fec::Error> {
    fec::decode(&c.lines, &c.present, c.header.bytes, c.header.k, c.header.p)
}

/// The lines of a file: the header, the numbered lines (with an empty line
/// between blocks), and the header again. Lines are one after another in the
/// first vector, with their lengths in the second. `None` if the header is
/// invalid or doesn't match the payload's length.
pub fn encode<H: Hash>(hash: &H, h: &Header, payload: &[u8]) -> Option<(Vec<u8>, Vec<usize>)> {
    if !header_valid(h) || payload.len() != h.bytes {
        return None;
    }
    let lines = match fec::encode(payload, h.k, h.p) {
        Some(l) => l,
        None => return None,
    };
    let mut bytes: Vec<u8> = Vec::new();
    let mut lens: Vec<usize> = Vec::new();
    let hl = render_header(hash, h);
    append(&mut bytes, &hl);
    lens.push(hl.len());
    let total = fec::total_lines(h.bytes, h.k, h.p);
    let per = h.k + h.p;
    let mut i = 0;
    while i < total {
        if i > 0 && i % per == 0 {
            lens.push(0);
        }
        let mut line: Vec<u8> = Vec::new();
        let mut c = 0;
        while c < LINE_BYTES {
            line.push(lines[i * LINE_BYTES + c]);
            c += 1;
        }
        let r = render_line(hash, h, i, &line);
        append(&mut bytes, &r);
        lens.push(r.len());
        i += 1;
    }
    append(&mut bytes, &hl);
    lens.push(hl.len());
    Some((bytes, lens))
}

/// Why a file could not be read.
pub enum Error {
    /// No valid header line (the last header error, if a header was found).
    NoHeader(Option<HeaderError>),
    /// Two valid header lines differ.
    HeadersDisagree,
    /// The payload could not be recovered.
    Fec(fec::Error),
    /// The file has `have` numbered lines, fewer than the `need` data lines
    /// its header claims, so it can't be decoded.
    TooFewLines { have: usize, need: usize },
}

/// Whether `line` starts with `KEYSHARE-3` (any case).
pub fn is_header_line(line: &[u8]) -> bool {
    let m = b"KEYSHARE-3";
    if line.len() < m.len() {
        return false;
    }
    let mut i = 0;
    while i < m.len() {
        if upper(line[i]) != m[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A file read back.
pub struct Decoded {
    /// The header.
    pub header: Header,
    /// The payload and the corrected lines.
    pub fec: fec::Decoded,
}

/// Line `j` of `bytes`/`lens`, with `start` its offset.
fn get_line(bytes: &[u8], start: usize, len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < len {
        v.push(bytes[start + i]);
        i += 1;
    }
    v
}

/// Reads a file given as lines (one after another in `bytes`, lengths in
/// `lens`). Empty lines and lines starting with `#` are ignored; lines
/// starting with `KEYSHARE-3` are headers; the others are numbered lines, in
/// order.
pub fn decode<H: Hash>(hash: &H, bytes: &[u8], lens: &[usize]) -> Result<Decoded, Error> {
    let h = match find_header(hash, bytes, lens) {
        Ok(h) => h,
        Err(e) => return Err(e),
    };
    // The header's check is an unkeyed hash, so anyone can write a valid
    // header that claims a huge payload. Refuse before allocating for it when
    // the file has fewer lines than the payload's data lines: such a file
    // could never be decoded anyway.
    let need = fec::data_lines(h.bytes);
    let have = numbered_lines(bytes, lens);
    if have < need {
        return Err(Error::TooFewLines { have, need });
    }
    let mut c = collector(h);
    offer_all(hash, &mut c, bytes, lens);
    match finish(&c) {
        Ok(d) => Ok(Decoded {
            header: c.header,
            fec: d,
        }),
        Err(e) => Err(Error::Fec(e)),
    }
}

/// The state of the search for the header.
struct Found {
    header: Option<Header>,
    last_err: Option<HeaderError>,
    disagree: bool,
}

/// Takes one more header-line parse into account.
fn found_one(f: Found, r: Result<Header, HeaderError>) -> Found {
    match r {
        Ok(h) => match f.header {
            None => Found {
                header: Some(h),
                last_err: f.last_err,
                disagree: f.disagree,
            },
            Some(h0) => {
                let d = f.disagree || !header_eq(&h0, &h);
                Found {
                    header: Some(h0),
                    last_err: f.last_err,
                    disagree: d,
                }
            }
        },
        Err(e) => Found {
            header: f.header,
            last_err: Some(e),
            disagree: f.disagree,
        },
    }
}

/// The header of a file: the first valid header line; all valid header lines
/// must agree.
pub fn find_header<H: Hash>(hash: &H, bytes: &[u8], lens: &[usize]) -> Result<Header, Error> {
    let mut f = Found {
        header: None,
        last_err: None,
        disagree: false,
    };
    let mut start = 0;
    let mut j = 0;
    while j < lens.len() {
        let line = get_line(bytes, start, lens[j]);
        if is_header_line(&line) {
            f = found_one(f, parse_header(hash, &line));
        }
        start += lens[j];
        j += 1;
    }
    if f.disagree {
        return Err(Error::HeadersDisagree);
    }
    match f.header {
        Some(h) => Ok(h),
        None => Err(Error::NoHeader(f.last_err)),
    }
}

/// Whether `offer_all` offers `line`: it is not empty, not a `#` line and not
/// a header line.
pub fn is_numbered(line: &[u8]) -> bool {
    if line.is_empty() || line[0] == b'#' {
        false
    } else {
        !is_header_line(line)
    }
}

/// How many lines `offer_all` would offer (see `is_numbered`).
pub fn numbered_lines(bytes: &[u8], lens: &[usize]) -> usize {
    let mut n = 0;
    let mut start = 0;
    let mut j = 0;
    while j < lens.len() {
        let line = get_line(bytes, start, lens[j]);
        if is_numbered(&line) {
            n += 1;
        }
        start += lens[j];
        j += 1;
    }
    n
}

/// Offers every numbered line, in order (empty lines, `#` lines and header
/// lines are skipped).
pub fn offer_all<H: Hash>(hash: &H, c: &mut Collector, bytes: &[u8], lens: &[usize]) {
    let mut pos = 0;
    let mut start = 0;
    let mut j = 0;
    while j < lens.len() {
        let line = get_line(bytes, start, lens[j]);
        if !(lens[j] == 0 || line[0] == b'#' || is_header_line(&line)) {
            let _ = offer(hash, c, pos, &line);
            pos += 1;
        }
        start += lens[j];
        j += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn base32_round_trip() {
        let b: Vec<u8> = (0..20u8)
            .map(|i| i.wrapping_mul(53).wrapping_add(7))
            .collect();
        let s = b32_encode(&b);
        assert_eq!(s.len(), 32);
        assert_eq!(b32_decode(&s).unwrap(), b);
        for v in [0u32, 1, 0xfffff, 0x12345] {
            assert_eq!(decode20(&encode20(v)), Some(v));
        }
        for v in [0u32, 1, (1 << 30) - 1, 0x2345_6789 & ((1 << 30) - 1)] {
            assert_eq!(decode30(&encode30(v)), Some(v));
        }
        assert_eq!(b32_value(b'o'), Some(0));
        assert_eq!(b32_value(b'L'), Some(1));
        assert_eq!(b32_value(b'U'), None);
    }

    /// A hash for tests: not SHA-512, but deterministic and well mixed.
    struct TestHash;
    impl Hash for TestHash {
        fn sha512(&self, msg: &[u8]) -> Vec<u8> {
            let mut h: u64 = 0xcbf29ce484222325;
            let mut out = Vec::new();
            for round in 0..8u64 {
                for &b in msg {
                    h = (h ^ b as u64).wrapping_mul(0x100000001b3);
                }
                h ^= round.wrapping_mul(0x9e3779b97f4a7c15);
                out.extend_from_slice(&h.to_be_bytes());
            }
            out
        }
    }

    fn header() -> Header {
        Header {
            share: true,
            x: 2,
            n: 3,
            t: 2,
            id: vec![1, 2, 3, 4, 5],
            bytes: 40,
            k: 2,
            p: 3,
        }
    }

    /// Line 0's printed text, and its characters without spaces, number or bar.
    fn printed() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let h = header();
        let line: Vec<u8> = (0..20u8)
            .map(|i| i.wrapping_mul(29).wrapping_add(3))
            .collect();
        let text = render_line(&TestHash, &h, 0, &line);
        let (chars, spare) = line_chars(&TestHash, &h, 0, &line);
        assert_eq!((chars.len(), spare.len()), (LINE_CHARS, SPARE_CHARS));
        (text, chars, spare)
    }

    fn typo(c: u8) -> u8 {
        if c == b'Z' { b'Y' } else { b'Z' }
    }

    #[test]
    fn printed_line_reads_back() {
        let (text, chars, _) = printed();
        let mut c = collector(header());
        assert!(matches!(
            offer(&TestHash, &mut c, 0, &text),
            LineResult::Accepted(0)
        ));
        // Without its number or spares, in lower case.
        let mut c = collector(header());
        let lower: Vec<u8> = chars.iter().map(|b| b.to_ascii_lowercase()).collect();
        assert!(matches!(
            offer(&TestHash, &mut c, 0, &lower),
            LineResult::Accepted(0)
        ));
    }

    #[test]
    fn typos_are_corrected_with_spares() {
        let (_, chars, spare) = printed();
        for typos in 1..=3usize {
            let mut typed = chars.clone();
            for t in 0..typos {
                let i = t * 13 + 1;
                typed[i] = typo(typed[i]);
            }
            // Without enough spares the line doesn't check out...
            let mut c = collector(header());
            let mut short = typed.clone();
            short.extend_from_slice(&spare[..4 * typos - 1]);
            assert!(matches!(
                offer(&TestHash, &mut c, 0, &short),
                LineResult::ChecksumMismatch
            ));
            // ...and with 4 spare characters per typo, it does.
            let mut enough = typed.clone();
            enough.extend_from_slice(&spare[..4 * typos]);
            let mut c = collector(header());
            assert!(
                matches!(
                    offer(&TestHash, &mut c, 0, &enough),
                    LineResult::Accepted(0)
                ),
                "typos={typos}"
            );
        }
    }

    #[test]
    fn a_line_starting_with_digits_typed_without_its_number_reads() {
        // Find a line whose data starts with 4 digits.
        let h = header();
        for seed in 0..=255u8 {
            let line: Vec<u8> = (0..20u8)
                .map(|i| i.wrapping_mul(seed).wrapping_add(seed))
                .collect();
            let (chars, _) = line_chars(&TestHash, &h, 0, &line);
            if !chars[..4].iter().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let mut typed = chars[..4].to_vec();
            typed.push(b' ');
            typed.extend_from_slice(&chars[4..]);
            let mut c = collector(header());
            assert!(matches!(
                offer(&TestHash, &mut c, 0, &typed),
                LineResult::Accepted(0)
            ));
            return;
        }
        panic!("no line starting with digits");
    }

    #[test]
    fn decimal_round_trip() {
        for n in [0usize, 7, 10, 255, 123456, 1 << 30] {
            assert_eq!(parse_decimal(&decimal(n)), Some(n));
        }
        assert_eq!(decimal(0), vec![b'0']);
        assert_eq!(parse_decimal(b""), None);
        assert_eq!(parse_decimal(b"1a"), None);
    }
}
