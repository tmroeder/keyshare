# Proofs

Three layers, each a Lake project or library. `paper/keyshare-proofs.pdf`
explains all of them in ordinary mathematical notation (source:
`paper/keyshare-proofs.tex`, built with `latexmk -xelatex`).

| Directory | About | Checked with |
|---|---|---|
| `V1/` | The original Go keyshare (format 1). Kept unchanged. | plain Lean 4 (no Mathlib) |
| `V2/` | The mathematics of format 2 (this Rust keyshare). | plain Lean 4 (no Mathlib) |
| `aeneas/` | The Rust code itself (`../core`), translated to Lean by Aeneas. | Lean + Aeneas library + Mathlib |

`V1` and `V2` build with `lake build` here. Both projects use the same Lean
(4.36.0-rc2, set in `lean-toolchain` and `aeneas/lean-toolchain`), the
version the pinned Aeneas revision requires; change them together. Every theorem uses only Lean's
standard axioms (`propext`, `Classical.choice`, `Quot.sound`), with no
`sorry`.

## V1: the original scheme

`V1/Keyshare.lean`: byte-wise Shamir sharing with uniformly random
coefficients is perfectly secret over any field (`shamir_perfect`), perfect
secrecy survives running instances side by side (`parallel_perfect`), and so
byte-wise sharing over GF(2^8) gives the same guarantee as one instance over
GF(2^256) (`bytewise_shamir_perfect`).

## V2: format 2

All over an arbitrary field (so in particular GF(2^8)).

`V2/Poly.lean`
* `eval_zero_of_roots`: a polynomial of degree < k with k distinct roots is
  zero.
* `poly_eq_of_agree`: polynomials of degree < k that agree at k distinct
  points are equal.
* `lagrange_correct`: the Lagrange formula, the one
  `keyshare_core::poly::lagrange_at` computes, through k distinct points of a
  polynomial of degree < k equals that polynomial everywhere.

`V2/ReedSolomon.lean` (one byte column of one block of a printed page)
* `codeword_is_poly`: data and parity lines are the values of one polynomial
  of degree < k.
* `erasure_decode`: any k correct lines (distinct positions) give back every
  data line by interpolation. This is the decoding the printed format relies
  on: the line checksums say which lines are correct.
* `unique_decoding` and `berlekamp_welch_output_correct`: a polynomial of
  degree < k that disagrees with at most (n − k)/2 of n values is the
  original whenever the original has at most (n − k)/2 errors.
  `berlekamp_welch` checks exactly these two conditions before returning, so
  its output is right whenever it returns one, however it found it.

`V2/Sharing.lean`
* `shamir_key_perfect`: any t − 1 Shamir shares of the 32-byte key material
  reveal nothing (V1's theorem with k = 32).
* `shamir_recover`: interpolating at 0 through any t shares gives the
  secret.
* `shamir_robust_recover`: with more than t shares, Berlekamp–Welch's
  checked output gives the secret if at most (n − t)/2 shares are corrupted.
* `xor_perfect` and `xor_key_perfect`: XOR sharing is perfectly secret
  against any coalition missing a share.
* `xor_recover`: all the shares XOR (sum) to the secret.

Not covered, by design: AES, SHA-512 and HMAC (trusted, from RustCrypto),
the authenticity guarantee (it rests on HMAC's security, a computational
assumption), file formats, I/O and the CLI.

## aeneas: proofs about the code

**To review: `aeneas/KeyshareSpec.lean` and `aeneas/KeyshareSpec/Defs.lean`.**
They state what the Rust core does, in terms of the translated functions
themselves: `split_shamir`, `split_xor` and `combine` (secret sharing),
`fec::encode` and `fec::decode` (the printed format's line code),
`text::encode` and `text::decode` (the printed format: header line, base32
lines with numbers, checksums and spare characters), `text::rebuild_line`
(the code within each line), and `container::seal` and `container::open`
(the encrypted file):

| Theorem | Says |
|---|---|
| `split_shamir_shape`, `split_xor_shape` | with valid parameters, `n` shares with the documented headers and lengths; otherwise an error; never a panic |
| `shamir_round_trip` | any `t` or more distinct shares, in any order, combine to exactly the secret (threshold given or unknown) |
| `shamir_corrupted` | with at most (k − t)/2 of k shares altered after the header, any secret `combine` returns is the right one |
| `shamir_secrecy`, `xor_secrecy` | fewer than `t` shares (XOR: any set missing a share) have the same distribution of views for every secret, with uniform randomness |
| `shamir_secrecy_rng`, `xor_secrecy_rng` | with a real generator, telling real shares from a dummy secret's is no easier than telling the generator from uniform |
| `fec_round_trip` | if each block keeps at least as many read lines as data lines, and the read lines are the ones written, `decode` returns exactly the payload |
| `fec_corrupted` | if at most half the surplus of read lines in each block is wrong, any payload `decode` returns is the original |
| `container_round_trip` | `open` returns the plaintext of anything `seal` produced, for any AES-256 and HMAC-SHA512 that return 16 and 64 bytes |
| `container_canonical` | anything `open` accepts is, byte for byte, `seal` of what it returns, with the id and IV it carries; so forging needs an HMAC forgery |
| `pipeline` | seal, split the key material, combine any `t` shares, open: the plaintext |
| `header_round_trip` | a rendered header line parses back to the same header |
| `text_round_trip` | from any lines of a printed file (any order, repeats, empty and `#` lines allowed) that keep a header line and, in each block, as many numbered lines as data lines, `text::decode` returns the header and the payload |
| `typos_in_a_line` | a line typed with at most (spare symbols typed)/2 wrong symbols (pairs of characters) is rebuilt, if at all, to its original bytes and checksum |

The file ends with a check that fails the build if any of these theorems
depends on `sorry` or on an axiom beyond Lean's standard three and the
GF(2^8) and GF(2^10) `native_decide` checks. The proofs behind them are in
`CodeProofs/Split.lean` (the share layout), `CodeProofs/Combine.lean`
(header and length checks, duplicate points, the fast path, and
Berlekamp–Welch decoding), `CodeProofs/Fec.lean` (the line code: block
layout, encoding as a pure model, decoding with erasures and with wrong
lines), `CodeProofs/Container.lean` (key derivation, counter mode, layout,
tag check), `CodeProofs/Text.lean` (base32, decimal numbers, words,
numbered lines), `CodeProofs/TextLine.lean` (printing and reading a
numbered line), `CodeProofs/TextTypo.lean` (typos within a line),
`CodeProofs/GF10.lean`, `Field10.lean`, `Poly10.lean` and `LineCode.lean`
(GF(2^10) and the code within each line), `CodeProofs/TextHeader.lean` (the
header line),
`CodeProofs/TextFile.lean` (collecting lines, printing a file),
`CodeProofs/TextDecode.lean` (reading a file), and `CodeProofs/Top.lean`.

What is still trusted outside Lean: Aeneas/Charon and rustc, `native_decide`
for the GF(2^8) and GF(2^10) tables, that AES-256, HMAC-SHA512 and SHA-512 return 16, 64
and 64 bytes (and the cryptographic strength of AES and HMAC), and the thin
unproved layer in `../src`: reading `/dev/urandom`, file I/O, splitting a
file into lines, the `#` instruction comments, the command line, and reading
Go-version files.

The rest of this section describes the building blocks.

`../core` (the `keyshare-core` crate) holds all the arithmetic: GF(2^8),
polynomials, Berlekamp–Welch, and the Shamir and XOR share computations. It
has no dependencies and is written in the subset of Rust that Aeneas
translates. `./extract.sh` translates it to Lean (`KeyshareCore/`, checked
in), and `CodeProofs/` proves, about that translation:

| Theorem | Says |
|---|---|
| `gf_mul_eq`, `gf_inv_eq` | `gf::mul`, `gf::inv` never fail and are GF(2^8) multiplication and inversion |
| `GF8.field` | bytes with these operations form a field, so every V2 theorem applies to them |
| `eval_spec` | `poly::eval` is Horner evaluation |
| `interpolate_correct` | `poly::interpolate_at` returns f(x) for distinct points on a polynomial f of degree < n |
| `share_at_spec` | `shamir::share_at` returns each secret byte's Shamir share |
| `recover_shares` | `shamir::recover` on Shamir shares from ≥ m + 1 distinct points returns the secret |
| `combine_spec`, `last_share_spec`, `xor_round_trip` | XOR sharing: `combine` over the random shares and `last_share`'s output returns the secret |
| `berlekamp_welch_correct` | whenever `poly::berlekamp_welch` returns a polynomial, it is the original, if at most (n − k)/2 values are wrong |
| `share_at_perfect`, `share_at_same_distribution` | a coalition of ≤ m parties at non-zero points, viewing the extracted `share_at`'s outputs, sees the same distribution of views for every secret, when the flat coefficient bytes are uniform |
| `last_share_perfect`, `last_share_same_distribution` | the same for XOR: a coalition missing any share, viewing the random shares and the extracted `last_share`'s output |

The last two are in the `Security` library (`CodeProofs/Security.lean`,
which uses Mathlib's finite sets). They join the code theorems to the V1/V2
secrecy theorems. Perfect secrecy transfers along the bijections between the
code's flat random bytes and the math's per-byte coefficient lists, and
between bytes and `GF8`. The paper's Lemma 3 (bijections give equal
distributions) is proved there as `PerfectlySecret.card_eq` and
`PerfectlySecret.prob_eq`.

`CodeProofs/RNG.lean` drops the uniformity assumption. The generator's
output (secret and randomness together, as the program reads them from one
stream) is any distribution `ν`, and a test's *advantage* is how differently
it behaves on `ν` than on uniform bytes:

| Theorem | Says |
|---|---|
| `share_at_vs_rng`, `last_share_vs_rng` | no test `D` tells the coalition's real view from the view of a fixed dummy secret with better than the sum of the advantages of two tests on the generator's output (`D` composed with the extracted code) |
| `share_at_vs_rng_stat`, `last_share_vs_rng_stat` | if the generator is ε-close to uniform against all tests, the views are 2ε-close to a dummy secret's |

So if `/dev/urandom`'s output is computationally indistinguishable from
uniform (its BLAKE2s extractor and ChaCha20 generator are sound and it is
seeded), the shares are computationally independent of the secret. That
the composed tests cost only slightly more than `D` is a remark, not a
theorem: there is no cost model.

What the secrecy theorems still assume, outside the proofs:
* **The generator.** That `/dev/urandom` is indistinguishable from uniform,
  or for the perfect-secrecy statements, that it is uniform.
* **The main crate's glue.** Now only reading `/dev/urandom` into the
  randomness buffer, wrapping the shares and translating errors
  (`src/sharing.rs`); splitting, the share layout and combining moved into
  `core/src/sharing.rs` and are proved (`KeyshareSpec.lean`).
* The Aeneas translation, the `native_decide` checks, and what the model
  can't see: timing and memory.

Every function returns `ok` under the stated preconditions, so these also
rule out panics and integer overflow. `berlekamp_welch_correct` is the one
partial result: it says what a returned answer must be, not that one is
always returned (the tests cover that; if it returned nothing, the program
would report the block or shares as unrecoverable).

**Trust.** Besides Lean's standard axioms, these theorems use eleven
`native_decide` checks (`GFCheck/`, `CodeProofs/GF.lean`): the field laws of
GF(2^8) over all bytes (associativity and distributivity over all 2^24
triples) and the agreement of the extracted `gf.mul`/`gf.inv` with a plain
Lean model over all inputs. `native_decide` trusts the Lean compiler for
these facts; each adds one named axiom (`#print axioms` lists them). They
take about 1.5 minutes. Replacing them with a kernel-checked algebraic
proof would not change any theorem that uses them.

To rebuild (Charon, Aeneas and Mathlib needed):
1. Build Charon and Aeneas at the commits pinned in `lakefile.toml` and
   Aeneas's `charon-pin` (OCaml 5 with opam, rustup; `make setup-charon` and
   `make` in Aeneas, using GNU make on macOS), or with Nix:
   `nix build github:AeneasVerif/aeneas/0d21a9ec7bbbb110110cacc14464a47fd71c8705 -o .aeneas`.
2. Put `charon`, `charon-driver` and `aeneas` in `.aeneas/bin` (or set
   `AENEAS_BIN`), then `./extract.sh`. The output should match
   `KeyshareCore/`; a diff means the Rust changed and the proofs need updating.
3. `lake exe cache get`, then `lake build`.

### How much to trust Aeneas

Aeneas models Rust with a calculus called LLBC. Its ICFP 2024 paper proves,
on paper, that LLBC is a correct view of a low-level pointer model and that
Aeneas's symbolic execution soundly borrow-checks it. **The translation from
LLBC to Lean is not proved**; the paper leaves its correctness to future
work. Charon (which extracts the code from the Rust compiler), the Aeneas
implementation and its Lean models of `u8`, `usize` and `Vec` are trusted.
Theorems about `KeyshareCore` are therefore about Aeneas's model of the code.
Proof checking itself is done by Lean's kernel.
