/-
  # Definitions used by the statements in `KeyshareSpec.lean`

  Everything here is short and is meant to be read together with
  `KeyshareSpec.lean`. The functions named `keyshare_core.sharing.*` are the
  Rust functions of `core/src/sharing.rs`, translated to Lean by Aeneas
  (`KeyshareCore/Funs.lean`, generated, not edited).

  Reading guide for the Aeneas types:
  * `U8`, `Usize`: Rust's `u8` and `usize`; `x.val` is the value as a natural
    number. `Usize.max` is `2^64 - 1` on the 64-bit targets keyshare runs on.
  * `Slice U8`: a Rust `&[u8]`. `s.val` is its list of bytes, `s.length` the
    length.
  * `alloc.vec.Vec U8`: a Rust `Vec<u8>`; `v.val` is its list of bytes.
  * `Result α`: the result of running a Rust function: `ok v` if it returns
    `v`; otherwise it panicked or did not terminate.
  * `m ⦃ r => P r ⦄`: running `m` returns normally (no panic, terminates) and
    the returned value `r` satisfies `P`.
  * `core.result.Result.Ok` / `.Err`: Rust's `Result` variants.
-/
import Mathlib
import KeyshareCore

open Aeneas Aeneas.Std Result

namespace KeyshareSpec

/-! ## Shares as lists of bytes -/

/-- A Rust `Vec<Vec<u8>>` (the shares `split_*` returns) as a list of byte lists. -/
def shareList (v : alloc.vec.Vec (alloc.vec.Vec U8)) : List (List U8) := v.val.map (·.val)

/-- The shares with indices `J` (counting from 0), in the order of `J`. -/
def pick (shares : List (List U8)) (J : List Nat) : List (List U8) :=
  J.map (fun j => shares.getD j [])

/-- `combine` takes the shares one after another in `bytes`, with their
lengths in `lens`. -/
def Encodes (bytes : Slice U8) (lens : Slice Usize) (shares : List (List U8)) : Prop :=
  bytes.val = shares.flatten ∧ lens.val.map (·.val) = shares.map List.length

/-- The number of positions where two lists of shares differ. -/
def changed (a b : List (List U8)) : Nat :=
  (List.range a.length).countP (fun q => a.getD q [] != b.getD q [])

/-- The share list a call to `split_*` returned, or `[]` if it returned an
error or failed. -/
def splitOutput (r : Result (core.result.Result (alloc.vec.Vec (alloc.vec.Vec U8))
    keyshare_core.sharing.Error)) : List (List U8) :=
  match r.match with
  | .ok (.Ok shares) => shareList shares
  | _ => []

/-- A byte vector as the slice the Rust code takes (`L` bytes, `L ≤ Usize.max`). -/
def toSlice {L : Nat} (v : List.Vector U8 L) (h : L ≤ Usize.max) : Slice U8 :=
  Slice.from v.toList (by simpa using h)

/-! ## What a coalition sees -/

/-- **The view of the holders of shares `J`** when `secret` is split into `n`
Shamir shares with threshold `t`, using the coefficient bytes `coeffs`: the
shares with indices in `J`, exactly as `split_shamir` returns them. -/
def shamirView (L : Nat) (t n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hC : L * (t.val - 1) ≤ Usize.max)
    (secret : List.Vector U8 L) (coeffs : List.Vector U8 (L * (t.val - 1))) : List (List U8) :=
  pick (splitOutput (keyshare_core.sharing.split_shamir (toSlice secret hL) (toSlice coeffs hC) t n)) J

/-- **The view of the holders of XOR shares `J`** when `secret` is split into
`n` XOR shares using the random bytes `randoms`. -/
def xorView (L : Nat) (n : Usize) (J : List Nat) (hL : L ≤ Usize.max)
    (hR : (n.val - 1) * L ≤ Usize.max)
    (secret : List.Vector U8 L) (randoms : List.Vector U8 ((n.val - 1) * L)) : List (List U8) :=
  pick (splitOutput (keyshare_core.sharing.split_xor (toSlice secret hL) (toSlice randoms hR) n)) J

/-- How many choices of the randomness `r` give the view `v` for secret `s`.
With uniformly random `r`, the probability of seeing `v` is this count
divided by the number of possible `r`. -/
noncomputable def count {S R V : Type} [Fintype R] [DecidableEq V] (view : S → R → V)
    (s : S) (v : V) : Nat :=
  (Finset.univ.filter (fun r => view s r = v)).card

/-! ## The printed line format

A payload of `bytes` bytes is written as lines of 20 bytes (the last padded
with zeros), grouped into blocks of `k` data lines, each followed by `p`
parity lines. Line `q` of block `b` is line number `b · (k + p) + q`
(counting from 0) of the whole file. All lines are given to `fec::decode`
one after another in one byte list, with a flag per line saying whether it
was read.
-/

/-- The number of data lines: `bytes / 20`, rounded up. -/
def dataLines (bytes : Nat) : Nat := bytes / 20 + if bytes % 20 = 0 then 0 else 1

/-- The number of blocks: `dataLines / k`, rounded up. -/
def numBlocks (bytes k : Nat) : Nat :=
  dataLines bytes / k + if dataLines bytes % k = 0 then 0 else 1

/-- The number of data lines in block `b`: `k`, except in the last block. -/
def blockData (bytes k b : Nat) : Nat := min k (dataLines bytes - b * k)

/-- The number of lines in all. -/
def totalLines (bytes k p : Nat) : Nat := dataLines bytes + numBlocks bytes k * p

/-- Line `i` (its 20 bytes) of a list of lines. -/
def lineAt (lines : List U8) (i : Nat) : List U8 :=
  (List.range 20).map (fun c => lines.getD (i * 20 + c) 0#u8)

/-- The number of lines of block `b` that were read. -/
def readIn (present : List Bool) (bytes k p b : Nat) : Nat :=
  ((List.range (blockData bytes k b + p)).filter (fun q => present.getD (b * (k + p) + q) false)).length

/-- The number of lines of block `b` that were read but differ from the lines
`sent`. -/
def wrongLines (sent recv : List U8) (present : List Bool) (bytes k p b : Nat) : Nat :=
  ((List.range (blockData bytes k b + p)).filter (fun q => present.getD (b * (k + p) + q) false &&
    lineAt recv (b * (k + p) + q) != lineAt sent (b * (k + p) + q))).length

/-! ## The encrypted container -/

/-- What the container code assumes of its two primitives (implemented with
RustCrypto in `src/crypto.rs`): AES-256 on one block never fails and returns
16 bytes, and HMAC-SHA512 never fails and returns 64 bytes. Nothing else is
assumed about them. -/
structure PrimitivesOk {P : Type} (inst : keyshare_core.container.Primitives P) (p : P) : Prop where
  aes : ∀ k b, inst.aes256_block p k b ⦃ v => v.val.length = 16 ⦄
  hmac : ∀ k m, inst.hmac_sha512 p k m ⦃ v => v.val.length = 64 ⦄

/-! ## The printed text format -/

/-- What the text code assumes of SHA-512 (implemented with RustCrypto in
`src/crypto.rs`): it never fails and returns 64 bytes. -/
def HashOk {H : Type} (inst : keyshare_core.text.Hash H) (hash : H) : Prop :=
  ∀ m, inst.sha512 hash m ⦃ d => d.val.length = 64 ⦄

/-- Where numbered line `i` (counting from 0) is among the lines of a file:
after the header line, with an empty line between blocks of `k + p` lines. -/
def numberedAt (k p i : Nat) : Nat := 1 + i + i / (k + p)

/-- How many of block `b`'s numbered lines of the file `out` appear in
`input`. -/
def keptIn (out input : List (List U8)) (bytes k p b : Nat) : Nat :=
  ((List.range (blockData bytes k b + p)).filter
    (fun q => decide (out.getD (numberedAt k p (b * (k + p) + q)) [] ∈ input))).length

/-! ## Probability, for a real random number generator -/

/-- A probability distribution on a finite type: non-negative weights that
sum to 1. -/
structure ProbDist (X : Type) [Fintype X] where
  w : X → ℝ
  nonneg : ∀ x, 0 ≤ w x
  sum_one : ∑ x, w x = 1

variable {X : Type} [Fintype X]

/-- The probability that the test `T` accepts, under `ν`. -/
def ProbDist.prob (ν : ProbDist X) (T : X → Bool) : ℝ := ∑ x, if T x then ν.w x else 0

/-- The probability that `T` accepts on uniformly random input. -/
noncomputable def uprob (T : X → Bool) : ℝ :=
  ((Finset.univ.filter (fun x => T x = true)).card : ℝ) / Fintype.card X

/-- The advantage of the test `T` in telling `ν` from uniform. A generator is
good if every efficient test has small advantage. -/
noncomputable def ProbDist.adv (ν : ProbDist X) (T : X → Bool) : ℝ := |ν.prob T - uprob T|

end KeyshareSpec
