# Proofs

Three layers, each a Lake project or library. `paper/keyshare-proofs.pdf`
explains all of them in ordinary mathematical notation (source:
`paper/keyshare-proofs.tex`, built with `latexmk -xelatex`).

| Directory | About | Checked with |
|---|---|---|
| `V1/` | The original Go keyshare (format 1). Kept unchanged. | plain Lean 4 (no Mathlib) |
| `V2/` | The mathematics of format 2 (this Rust keyshare). | plain Lean 4 (no Mathlib) |
| `aeneas/` | The Rust code itself (`../core`), translated to Lean by Aeneas. | Lean + Aeneas library + Mathlib |

`V1` and `V2` build with `lake build` here (Lean 4.28; they also build on
4.36, the version the Aeneas library uses). Every theorem uses only Lean's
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

`../core` (the `keyshare-core` crate) holds all the arithmetic: GF(2^8),
polynomials, Berlekamp–Welch, and the Shamir and XOR share computations. It
has no dependencies and is written in the subset of Rust that Aeneas
translates: plain loops and indexing; no closures, iterator chains, `?`, trait
objects or hash maps. The main crate calls it for all of this math.

Steps (on a machine with normal internet access):

1. Get Charon and Aeneas at the pinned revision. With
   [Nix](https://nixos.org/download/):
   ```
   cd proofs/aeneas
   nix build github:AeneasVerif/aeneas/0d21a9ec7bbbb110110cacc14464a47fd71c8705 -o .aeneas
   ```
   (Without Nix: clone Aeneas at that revision, install OCaml 5 with opam,
   then `make setup-charon && make`, and set `AENEAS_BIN` to its `bin`.)
2. `./extract.sh`: writes the translated code to `KeyshareCore/`.
3. `lake exe cache get` (downloads prebuilt Mathlib), then `lake build`.
4. Write the theorems listed in `CodeProofs.lean`. Each states that an
   extracted function computes its V2 counterpart, so the V2 theorems apply
   to the code.

A cheap first check after step 3: evaluate the extracted functions on the
Rust tests' vectors with `#eval` (for example, `gf.mul 0x80 2 = 0x1d`).

### How much to trust Aeneas

Aeneas models Rust with a calculus called LLBC. Its ICFP 2024 paper proves,
on paper, that LLBC is a correct view of a low-level pointer model and that
Aeneas's symbolic execution soundly borrow-checks it. **The translation from
LLBC to Lean is not proved**; the paper leaves its correctness to future
work. Charon (which extracts the code from the Rust compiler), the Aeneas
implementation and its Lean models of `u8`, `usize` and `Vec` are trusted.
Theorems about `KeyshareCore` are therefore about Aeneas's model of the code.
Proof checking itself is done by Lean's kernel.
