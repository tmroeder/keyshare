# keyshare (Rust)

Encrypt a file and split its key into shares that can be printed on paper and
typed back in years later, even when the ink has faded or someone mistypes.

```
keyshare encrypt --shares 5 --threshold 3 secret.txt vault
#   vault.ciphertext.txt, vault.share1.txt ... vault.share5.txt

keyshare decrypt --out secret.txt vault.ciphertext.txt vault.share1.txt vault.share4.txt vault.share5.txt
keyshare recover                # guided recovery from printed pages: start here
keyshare recovery-page recover.html   # the same in any web browser, offline
keyshare type share4.txt        # type in a printed share, line by line
keyshare check FILE...          # report damage
keyshare repair DAMAGED CLEAN   # write a repaired copy
keyshare print --out pages.html vault.ciphertext.txt vault.share*.txt
keyshare spec                   # the one-page format description
```

## Recovering

`keyshare recover` walks through a recovery step by step: the shares, then
the ciphertext, then where to save. Pages can be typed in or loaded from
files; every line is checked as it is typed, unreadable lines can be
skipped, and pages from the wrong set are caught at once.

[`web/recover.html`](web/recover.html) does the same in any web browser,
with nothing to install: download it (or write it with `keyshare
recovery-page`) and open the saved file. It runs keyshare's core code,
compiled to WebAssembly, and its Content-Security-Policy forbids it from
loading or sending anything over the network. That protection holds only for
a copy opened from disk: a site that serves the page controls its bytes,
CSP included, and when the page is shown inside the claude.ai artifact
viewer, "Save" passes the recovered file to the viewer. The page warns when
it isn't running from a local file.
Keep a copy with the ciphertext. Rebuild it with `web/build.sh` after
changing the core.

## Printing and handing out

`keyshare print` (or `encrypt --print`) writes one HTML file to print from any
browser. The ciphertext and every share each start on a new sheet with:

* a "Held by / Date" line;
* what's needed to decrypt;
* how to use the program;
* the one-page format description ([SPEC.txt](SPEC.txt)) on the next sheet.

So every holder has everything needed to recover the file, even if this
program is gone. The HTML holds every share, so delete it after printing.

The format description assumes only AES-256, SHA-512 and HMAC-SHA-512. As
a check that it's enough, `tests/spec_decoder.py` is a separate decoder
written from that page alone. The tests run it on damaged files made by
this program.

Without `--threshold`, all shares are needed (XOR sharing). Outputs are
created with mode 0600 and are never overwritten without `--force`.

## A printed share

```
KEYSHARE-3 SHARE ID=1D16-KVTZ X=1 N=3 T=2 BYTES=34 LINES=2+3 CHECK=7T0K
1  040P F66W 7RAX 6KF2 HXPD 0RB0 85TW WXZV  TTQH5B | TZN5 SSMD XG9E 92FV F2Z1 T7ZJ
2  DABB ETHM 7ABH 20Z9 F9Q6 P480 0000 0000  7V4SN7 | 04GG 2QZA GE13 0RCH 6784 9XW4
3  TWSD MR8H 6R64 NMFM F1MB Q0D0 REFM Z68G  HYV2TD | GB6X GETA 9S8Z 109D YH24 PWCQ
4  QJJG N4ZS 6A78 H7ZZ HNN0 1WE0 GBN8 3VQB  JH61ZF | FV73 ZEY6 V9T2 2FVQ P1NM NP4M
5  P1KG 0XTV 5RKZ RT6E FHJ0 DF7X B2YD 3DHG  R2EWPY | 4VPK CAZM VJ45 8J8Q NK4S 4XWN
KEYSHARE-3 SHARE ID=1D16-KVTZ X=1 N=3 T=2 BYTES=34 LINES=2+3 CHECK=7T0K
```

* **Alphabet.** Crockford base32: `0-9` and `A-Z` without `I L O U`. Case
  and spacing don't matter, `O` reads as `0`, and `I`/`L` read as `1`.
* **Line checks.** The 6 characters before the `|` are a 30-bit check over
  the file id, the line number and the line's data, so a line can't be
  confused with another line or another file's line.
* **Typos within a line.** The 24 characters after the `|` are spares: a
  Reed–Solomon code over GF(2^10) (two characters per symbol) on the line's
  38 characters. They are typed only when a line doesn't check out, and only
  until it does: each typo costs about four. A line typed without typos
  needs none of them. A line too damaged to fix counts as missing.
* **Parity lines.** `LINES=K+P` means blocks of K data lines plus P parity
  lines (default 25% of K, at least 3; set with `--parity`). Any K readable
  lines of a block rebuild the block. The header is printed at the top and
  the bottom of the page.
* **Incremental typing.** `keyshare type` checks every line as you enter
  it, and asks for spare characters when it doesn't check out; the web page
  checks it character by character and takes it as soon as it is right.
  Press Enter to skip an unreadable line. It stops asking as soon as it
  can rebuild the file, and writes a clean copy.

## How it works

* **Encryption.** 32 bytes of fresh random key material per file. The AES-256
  and HMAC-SHA512 keys are both derived from all of it with HMAC-SHA512. The
  file is encrypted with AES-256-CTR and authenticated with HMAC-SHA512
  (encrypt-then-MAC). The MAC covers the magic number, the file id, the IV and
  the ciphertext.
* **Sharing.** XOR (n of n), or byte-wise Shamir (t of n, n ≤ 255) over
  GF(2^8) with uniformly random coefficients. Field arithmetic is
  constant-time. All of this arithmetic lives in the dependency-free
  `keyshare-core` crate (`core/`).
* **Proofs.** `proofs/` has machine-checked Lean proofs: the secrecy of both
  sharing schemes, correct reconstruction, and the error correction (any K
  good lines rebuild a block; a Berlekamp–Welch result that passes its check
  is right). `proofs/V1` keeps the proofs about the original Go scheme, and
  `proofs/aeneas` is set up for proofs about the Rust code itself, through
  Aeneas. See [proofs/README.md](proofs/README.md).
* **Bad shares.** Shamir shares are Reed–Solomon codewords. Given more than
  t shares, `decrypt` uses Berlekamp–Welch decoding to find and ignore up to
  (m−t)/2 corrupted shares, and names them.
* **Error correction on paper.** Byte column c of a block's lines is a
  Reed–Solomon codeword over GF(2^8): the data lines are the values of a
  polynomial of degree < K at x = 0..K−1, and the parity lines are its values
  at x = K..K+P−1. Lines that fail their check are erasures. If a damaged
  line passes its check by chance, Berlekamp–Welch corrects it when the
  block has spare lines.
* **Error correction is not security.** Damage beyond what the parity can
  fix, and deliberate tampering, are caught by the MAC. No output is written
  unless the MAC verifies.

## Files from the Go version

`decrypt` reads the base64 files written by the Go keyshare:

* Version-1 files (the fixed Go code) just work.
* Files from before the Go HMAC fix (version 0) need `--legacy`, because
  their integrity can't be checked. Decrypt them and re-encrypt.
* `--threshold T` lets `decrypt` correct a bad Go share. Without it, the
  given shares are interpolated together.

The Rust tool writes only the new format.

## Building

Dependencies are RustCrypto only (`aes`, `hmac`, `sha2`, `zeroize`).
The program and the recovery page wipe every heap buffer when it is freed
(a wiping global allocator), so keys, shares, typed lines and plaintext
aren't left behind in memory that was released or moved.
Randomness comes from `/dev/urandom`, so keyshare builds on Unix-like systems
(Linux, macOS, the BSDs). CTR mode, GF(2^8), Shamir, Reed–Solomon,
Berlekamp–Welch, base32/base64, the Go gob reader and argument parsing are
implemented here.

```
cargo build --release
cargo test
```

The tests cover:

* exhaustive GF(2^8) checks, and exhaustive perfect-secrecy checks for XOR
  and t = 2 Shamir;
* NIST CTR and RFC 4231 HMAC vectors;
* every-bit tampering;
* Go fixtures (`tests/fixtures`, produced by the Go code);
* simulated fading, typos and lost lines;
* corrupted shares;
* scripted `type` sessions.
