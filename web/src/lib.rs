//! The recovery engine of the offline browser page (`web/recover.html`).
//!
//! This is `keyshare-core`, the code the Lean proofs are about, compiled to
//! WebAssembly, with the same RustCrypto primitives as the command line. The
//! page's JavaScript only shows screens and passes text in and bytes out:
//! parsing and checking lines, choosing which line to ask for next, error
//! correction, combining shares and decrypting all happen here.
//!
//! The interface is a few C functions over the module's memory (no
//! JavaScript glue library). Results go to two buffers that the page reads
//! after each call: `out` (bytes) and `info` (a JSON object).

use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use keyshare_core::{container, fec, sharing, text};
use sha2::{Digest, Sha512};
use std::cell::RefCell;
use zeroize::{Zeroize, Zeroizing};

/// The default allocator, but every block is wiped before it is freed, so the
/// copies left behind when buffers grow or are dropped (including inside
/// `keyshare-core`, which can't use `zeroize`) don't stay in the page's
/// memory. `realloc` is the trait's default (allocate, copy, free), so a
/// buffer that moves is wiped at its old place too.
#[cfg(target_arch = "wasm32")]
mod wiping {
    use std::alloc::{GlobalAlloc, Layout, System};

    struct WipingAlloc;

    // SAFETY: allocation is delegated to `System`; `dealloc` only writes
    // zeros to the block it is given before passing it to `System`.
    unsafe impl GlobalAlloc for WipingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's guarantees are passed on.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's guarantees are passed on.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes that we
            // allocated; `zeroize` uses volatile stores, which aren't removed.
            unsafe {
                zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(ptr, layout.size()));
                System.dealloc(ptr, layout)
            }
        }
    }

    #[global_allocator]
    static ALLOC: WipingAlloc = WipingAlloc;
}

/// AES-256, HMAC-SHA512 and SHA-512 from RustCrypto.
pub struct Crypto;

impl container::Primitives for Crypto {
    fn aes256_block(&self, key: &[u8], block: &[u8]) -> Vec<u8> {
        let key: [u8; 32] = key.try_into().expect("a 32-byte AES key");
        let cipher = Aes256::new(&Array::from(key));
        let b: [u8; 16] = block.try_into().expect("a 16-byte block");
        let mut arr = Array::from(b);
        cipher.encrypt_block(&mut arr);
        let out = arr.to_vec();
        arr.zeroize();
        out
    }

    fn hmac_sha512(&self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }
}

impl text::Hash for Crypto {
    fn sha512(&self, msg: &[u8]) -> Vec<u8> {
        Sha512::digest(msg).to_vec()
    }
}

/// A page read back: its header and payload.
struct Page {
    header: text::Header,
    payload: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct State {
    out: Zeroizing<Vec<u8>>,
    info: String,
    collectors: Vec<Option<text::Collector>>,
    pages: Vec<Option<Page>>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// A header as JSON.
fn header_json(h: &text::Header) -> String {
    let id = String::from_utf8(text::format_id(&h.id)).unwrap_or_default();
    format!(
        "{{\"share\":{},\"x\":{},\"n\":{},\"t\":{},\"id\":{},\"bytes\":{},\"k\":{},\"p\":{},\"total\":{}}}",
        h.share,
        h.x,
        h.n,
        h.t,
        json_str(&id),
        h.bytes,
        h.k,
        h.p,
        fec::total_lines(h.bytes, h.k, h.p)
    )
}

fn error_json(msg: &str) -> String {
    format!("{{\"error\":{}}}", json_str(msg))
}

fn header_error(e: &text::HeaderError) -> &'static str {
    match e {
        text::HeaderError::NotHeader => "not a KEYSHARE-3 line",
        text::HeaderError::BadField => "a part of the line is missing or garbled",
        text::HeaderError::OutOfRange => "a number on the line is out of range",
        text::HeaderError::Checksum => "the line's check characters don't match (a typo?)",
    }
}

fn fec_error(e: &fec::Error) -> String {
    match e {
        fec::Error::BadLayout => "the page's layout is invalid".into(),
        fec::Error::TooFewLines { block, have, need } => format!(
            "block {} has only {have} readable lines and needs {need}",
            block + 1
        ),
        fec::Error::TooManyErrors { block } => {
            format!("block {} has too many damaged lines", block + 1)
        }
    }
}

/// Stores a page: a page handle (header in `info`), or -1 and an error in
/// `info` if it is a share page holding a different share from the one its
/// header names (`X=`; XOR shares carry no number).
fn store_page(s: &mut State, header: text::Header, payload: Vec<u8>) -> i32 {
    let payload = Zeroizing::new(payload);
    if header.share
        && let [sharing::THRESHOLD, x, ..] = payload[..]
        && x != header.x
    {
        s.info = error_json(&format!(
            "the page says it is share {}, but the share inside it is share {x}",
            header.x
        ));
        return -1;
    }
    s.info = header_json(&header);
    s.pages.push(Some(Page { header, payload }));
    (s.pages.len() - 1) as i32
}

// ---- memory -------------------------------------------------------------

/// Allocates `len` bytes for the page to write into.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Frees what [`alloc`] returned, after wiping it.
///
/// # Safety
/// `ptr` and `len` must come from one call of [`alloc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    // SAFETY: as documented.
    let mut v = unsafe { Vec::from_raw_parts(ptr, len, len.max(1)) };
    v.zeroize();
}

/// # Safety
/// `ptr` must point to `len` readable bytes.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: as documented.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn out_ptr() -> *const u8 {
    with(|s| s.out.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn out_len() -> usize {
    with(|s| s.out.len())
}

#[unsafe(no_mangle)]
pub extern "C" fn info_ptr() -> *const u8 {
    with(|s| s.info.as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn info_len() -> usize {
    with(|s| s.info.len())
}

/// Wipes the output buffer (the recovered file) once the page has it.
#[unsafe(no_mangle)]
pub extern "C" fn clear_out() {
    with(|s| s.out = Zeroizing::new(Vec::new()))
}

// ---- pages --------------------------------------------------------------

/// Checks a header line. 0 and the header in `info`, or -1 and an error.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check_header(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let line = unsafe { input(ptr, len) };
    with(|s| match text::parse_header(&Crypto, line) {
        Ok(h) => {
            s.info = header_json(&h);
            0
        }
        Err(e) => {
            s.info = error_json(header_error(&e));
            -1
        }
    })
}

/// Starts typing in a page with the given header line. Returns a collector
/// handle, or -1 and an error in `info`.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn collector_new(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let line = unsafe { input(ptr, len) };
    with(|s| match text::parse_header(&Crypto, line) {
        Ok(h) => {
            s.info = header_json(&h);
            s.collectors.push(Some(text::collector(h)));
            (s.collectors.len() - 1) as i32
        }
        Err(e) => {
            s.info = error_json(header_error(&e));
            -1
        }
    })
}

/// Offers a typed line as line `index`. The line it was stored as (0-based),
/// or -1 if it isn't a whole line, or -2 if its check characters don't match.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn collector_offer(c: i32, index: usize, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let line = unsafe { input(ptr, len) };
    with(|s| {
        let Some(Some(col)) = s.collectors.get_mut(c as usize) else {
            return -3;
        };
        match text::offer(&Crypto, col, index, line) {
            text::LineResult::Accepted(i) => i as i32,
            text::LineResult::Malformed => -1,
            text::LineResult::ChecksumMismatch => -2,
        }
    })
}

/// The line (0-based) that a refused typed line checks out as, trying
/// every line number, or -1 if none; nothing is stored. The page asks
/// before offering it as that line.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn collector_locate(c: i32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let line = unsafe { input(ptr, len) };
    with(|s| {
        let Some(Some(col)) = s.collectors.get(c as usize) else {
            return -3;
        };
        match text::locate(&Crypto, col, line) {
            Some(i) => i as i32,
            None => -1,
        }
    })
}

/// How many characters of a typed line count (after its number, if any):
/// 38 make a line, and up to 24 spare characters follow.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn typed_chars(ptr: *const u8, len: usize) -> usize {
    // SAFETY: passed on.
    text::typed_chars(unsafe { input(ptr, len) })
}

/// Marks line `index` as unreadable.
#[unsafe(no_mangle)]
pub extern "C" fn collector_skip(c: i32, index: usize) {
    with(|s| {
        if let Some(Some(col)) = s.collectors.get_mut(c as usize) {
            text::skip(col, index);
        }
    })
}

/// The next line to ask for (0-based); -1 when enough lines are in; -2 when
/// the page can't be recovered (details in `info`).
#[unsafe(no_mangle)]
pub extern "C" fn collector_next(c: i32) -> i32 {
    with(|s| {
        let Some(Some(col)) = s.collectors.get(c as usize) else {
            return -3;
        };
        match text::next(col) {
            text::Next::Line(i) => i as i32,
            text::Next::Done => -1,
            text::Next::Impossible { block, have, need } => {
                let k = col.header.k;
                let start = block * (k + col.header.p);
                let len = fec::block_data(col.header.bytes, k, block) + col.header.p;
                s.info = format!(
                    "{{\"first\":{},\"last\":{},\"have\":{have},\"need\":{need}}}",
                    start + 1,
                    start + len
                );
                -2
            }
        }
    })
}

/// Each line's state in `out`: 0 not asked yet, 1 read, 2 skipped.
#[unsafe(no_mangle)]
pub extern "C" fn collector_status(c: i32) {
    with(|s| {
        let v = match s.collectors.get(c as usize) {
            Some(Some(col)) => (0..col.present.len())
                .map(|i| {
                    if col.present[i] {
                        1
                    } else if col.unavailable[i] {
                        2
                    } else {
                        0
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        s.out = Zeroizing::new(v);
    })
}

/// How many more good lines are needed, over all blocks.
#[unsafe(no_mangle)]
pub extern "C" fn collector_needed(c: i32) -> usize {
    with(|s| {
        let Some(Some(col)) = s.collectors.get(c as usize) else {
            return 0;
        };
        let h = &col.header;
        let (bytes, k, p) = (h.bytes, h.k, h.p);
        (0..fec::blocks(bytes, k))
            .map(|b| {
                let kb = fec::block_data(bytes, k, b);
                let start = b * (k + p);
                let present = &col.present[start..start + kb + p];
                if present[..kb].iter().all(|&x| x) {
                    0
                } else {
                    kb.saturating_sub(present.iter().filter(|&&x| x).count())
                }
            })
            .sum()
    })
}

/// Finishes typing in a page. A page handle, or -1 and an error in `info`.
#[unsafe(no_mangle)]
pub extern "C" fn collector_finish(c: i32) -> i32 {
    with(|s| {
        let Some(slot) = s.collectors.get_mut(c as usize) else {
            return -3;
        };
        let Some(mut col) = slot.take() else {
            return -3;
        };
        match text::finish(&col) {
            Ok(d) => {
                let header = std::mem::replace(
                    &mut col.header,
                    text::Header {
                        share: false,
                        x: 0,
                        n: 0,
                        t: 0,
                        id: Vec::new(),
                        bytes: 0,
                        k: 0,
                        p: 0,
                    },
                );
                col.lines.zeroize();
                store_page(s, header, d.payload)
            }
            Err(e) => {
                s.info = error_json(&fec_error(&e));
                *slot = Some(col);
                -1
            }
        }
    })
}

/// Reads a whole page from the text of a file. A page handle (header in
/// `info`), or -1 and an error in `info`.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn read_file(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let data = unsafe { input(ptr, len) };
    let mut bytes = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut lens = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        bytes.extend_from_slice(line);
        lens.push(line.len());
    }
    with(|s| match text::decode(&Crypto, &bytes, &lens) {
        Ok(d) => store_page(s, d.header, d.fec.payload),
        Err(e) => {
            s.info = error_json(&match e {
                text::Error::NoHeader(None) => "this file has no KEYSHARE-3 line".into(),
                text::Error::NoHeader(Some(he)) => {
                    format!("the KEYSHARE-3 line can't be read: {}", header_error(&he))
                }
                text::Error::HeadersDisagree => {
                    "the two KEYSHARE-3 lines in this file disagree".into()
                }
                text::Error::Fec(fe) => {
                    format!("too much of this page is damaged: {}", fec_error(&fe))
                }
                text::Error::TooFewLines { have, need } => format!(
                    "too much of this page is missing: it has {have} numbered lines and needs at least {need}"
                ),
            });
            -1
        }
    })
}

/// Forgets a collector whose page is being abandoned.
#[unsafe(no_mangle)]
pub extern "C" fn collector_drop(c: i32) {
    with(|s| {
        if let Some(slot) = s.collectors.get_mut(c as usize) {
            *slot = None;
        }
    })
}

/// Forgets a page.
#[unsafe(no_mangle)]
pub extern "C" fn page_drop(p: i32) {
    with(|s| {
        if let Some(slot) = s.pages.get_mut(p as usize) {
            *slot = None;
        }
    })
}

// ---- recovery -----------------------------------------------------------

/// Combines the share pages and decrypts the ciphertext page. The share
/// page handles are `len` bytes at `ptr`, as little-endian `i32`s. 0 and the
/// file in `out` (and `{"bad":[...]}` in `info`), or -1 and an error in `info`.
///
/// # Safety
/// `ptr` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn recover(ciphertext: i32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: passed on.
    let raw = unsafe { input(ptr, len) };
    let hs: Vec<i32> = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| i32::from_le_bytes(*c))
        .collect();
    with(|s| {
        let Some(Some(ct)) = s.pages.get(ciphertext as usize) else {
            s.info = error_json("no ciphertext");
            return -1;
        };
        let mut bytes = Zeroizing::new(Vec::new());
        let mut lens = Vec::new();
        let mut t = None;
        for &h in &hs {
            let Some(Some(p)) = s.pages.get(h as usize) else {
                s.info = error_json("a share is missing");
                return -1;
            };
            bytes.extend_from_slice(&p.payload);
            lens.push(p.payload.len());
            t = Some(p.header.t as usize);
        }
        let combined = match sharing::combine(&bytes, &lens, t) {
            Ok(c) => c,
            Err(e) => {
                s.info = error_json(match e {
                    sharing::Error::NotEnough { .. } => "not enough shares",
                    sharing::Error::Inconsistent => {
                        "the shares don't agree with each other, and there aren't enough to tell which is wrong"
                    }
                    sharing::Error::Duplicate(_) => "the same share was given twice",
                    _ => "the shares can't be combined",
                });
                return -1;
            }
        };
        let secret = Zeroizing::new(combined.secret);
        match container::open(&Crypto, &ct.payload, &secret) {
            Ok(p) => {
                let bad: Vec<String> = combined.bad_shares.iter().map(|x| x.to_string()).collect();
                s.info = format!("{{\"bad\":[{}]}}", bad.join(","));
                s.out = Zeroizing::new(p);
                0
            }
            Err(_) => {
                s.info = error_json(
                    "the shares and the ciphertext don't fit together: a share was copied wrong, or is from another set",
                );
                -1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A share page's text: `payload` under a header naming share `x`.
    fn page(x: u8, payload: &[u8]) -> Vec<u8> {
        let h = text::Header {
            share: true,
            x,
            n: 3,
            t: 2,
            id: vec![1, 2, 3, 4, 5],
            bytes: payload.len(),
            k: 4,
            p: 2,
        };
        let (bytes, lens) = text::encode(&Crypto, &h, payload).expect("encodes");
        let mut out = Vec::new();
        let mut start = 0;
        for l in lens {
            out.extend_from_slice(&bytes[start..start + l]);
            out.push(b'\n');
            start += l;
        }
        out
    }

    fn info() -> String {
        with(|s| s.info.clone())
    }

    #[test]
    fn share_page_must_hold_the_share_its_header_names() {
        let share1 = [sharing::THRESHOLD, 1, 9, 8, 7, 6];
        let good = page(1, &share1);
        // SAFETY: the pointer and length are those of `good`.
        assert!(
            unsafe { read_file(good.as_ptr(), good.len()) } >= 0,
            "{}",
            info()
        );
        let bad = page(2, &share1);
        // SAFETY: the pointer and length are those of `bad`.
        assert_eq!(unsafe { read_file(bad.as_ptr(), bad.len()) }, -1);
        assert!(
            info().contains("says it is share 2, but the share inside it is share 1"),
            "{}",
            info()
        );
    }
}
