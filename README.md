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
KEYSHARE-2 SHARE ID=YBTN-AX2W X=2 N=5 T=3 BYTES=34 LINES=2+2 CHECK=2ZSG
1  0411 4HY3 Y2KC EPY3 C7YH HZ1V 5FGZ TKT7  T5C9
2  GFXY Z70R CTCR 9PPX CYWM 32R0 0000 0000  FJ4V
3  33PZ BV38 R7C4 2H7Z DNTT M4JD FMZ1 NME9  8MZ9
4  K8A0 GDXK AZKG 5HF1 DCRZ 6SBP AVFY F7ME  321E
KEYSHARE-2 SHARE ID=YBTN-AX2W X=2 N=5 T=3 BYTES=34 LINES=2+2 CHECK=2ZSG
```

* **Alphabet.** Crockford base32: `0-9` and `A-Z` without `I L O U`. Case
  and spacing don't matter, `O` reads as `0`, and `I`/`L` read as `1`.
* **Line checksums.** The last group on each line is a 20-bit checksum over
  the file id, the line number and the line's data. A typo or a faded
  character makes that line count as missing, and a line can't be confused
  with another line or another file's line.
* **Parity lines.** `LINES=K+P` means blocks of K data lines plus P parity
  lines (default 14% of K, at least 2; set with `--parity`). Any K readable
  lines of a block rebuild the block. The header is printed at the top and
  the bottom of the page.
* **Incremental typing.** `keyshare type` checks every line as you enter
  it. Press Enter to skip an unreadable line. It stops asking as soon as it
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
  at x = K..K+P−1. Lines that fail their checksum are erasures. If a damaged
  line passes its checksum by chance, Berlekamp–Welch corrects it when the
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
